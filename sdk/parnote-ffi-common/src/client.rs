// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared `CommonClient`: thread-safe entry point over `parnote-sdk-core`.
//!
//! Remediates:
//! - `P32-C-P0-1`: constructs ONE `Arc<SharedFfiClock>` and shares it with
//!   `RouterActor` and every `CommonSwapSession`.
//! - `P32-C-P1-1`: serializes `sync_wallet` with `sync_lock`, applies only the
//!   quorum-verified prefix on `Verified::Prefix(p)`, and stores/reuses
//!   `last_synced_signature`.
//! - `P32-C-P1-2`: durable `BurnedKeys` persistence with staged atomic commit in
//!   `generate_origin_receipt`, and throwaway random `owner_pk` + `encryption::filler`
//!   for every `0`-lamport padding output slot.
//! - `P32-C-P1-4`: `CommonRecoveryPlan::Failed` on `recovery::plan` errors,
//!   pre-rescan `enabled_asset` + Bob `(S_b, U_b)` check, error propagation from
//!   `incoming_amounts_for_split`, and secret zeroization.
//! - `P32-C-I-1`: renamed `probe_wss_subscription`.

use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier};
use parnote_sdk_core::{
    adapters::escrow_ed25519::enabled_asset,
    consts::SDK_HINT_RESCAN_MARGIN,
    crypto::ed25519::{SwapRole, SwapScalars, split_sum, view_key},
    escrow::{
        ProfileCheck, Status, deployer_fee,
        ix::{EscrowDeployment, EscrowIxKind},
        state::EscrowState,
    },
    hex,
    keys::{WalletRoot, address},
    mirror::{
        chunk::{ReplayHead, SyncRecord},
        registry::{RegistryPolicy, endpoints_from_nodes, select_weighted, verify_registry},
        tail::{DEFAULT_SYNC_SLICE_SIGNATURES, TailSyncState, TailSyncStep, Verified},
    },
    note::{
        address::ShieldedAddress,
        commitment, encryption, owner_pk,
        receipt::{
            DisclosedDummy, DisclosedNote, OriginReceipt, QuorumChainView, VerifyContext, check_disclosable,
            verify as verify_receipt_core,
        },
    },
    pins::{Pins, VerifiedPins},
    pool::{
        PayeeBalances, PoolAccounts, TransactArgs, TransactKeys, check_plain_transact, pool_state_pda, transact_ix,
    },
    rpc::{Subscription, quorum::account_from_legs},
    solana::build::{TxParams, unsigned},
    swap::{
        engine::{SessionParams, SwapSession},
        negotiation,
        oracle_memo::OracleMemoConfig,
        recovery,
        rules::{Clocks, clock_sane},
        wal::Role,
    },
    wallet::SplitAddress,
};
use rand_core::RngCore;
use zeroize::{Zeroize, Zeroizing};

#[cfg(feature = "devnet")]
use parnote_sdk_core::pins::ProgramPin;
#[cfg(feature = "prover")]
use parnote_sdk_core::{
    consts::{CT_LEN, FLAG_BIND_FEE_RECIPIENT},
    crypto::bn254::{fr_from_wide, fr_to_be},
    mirror::roots::select_root,
    pool::PoolState,
    pool::{ExtInputs, ext_hash},
    prover::{
        TransactWitness,
        witness::{InputSlot, OutputSlot},
    },
    solana::pubkey::Pubkey,
};

use crate::{
    callbacks::{
        HostBurnedKeysStore, HostClockCallback, HostFeePayerCallback, HostHttpTransportCallback, HostKeyAllocatorStore,
        HostWalHeadStore, HostWalStorage, HostWalletCallback, HostWalletTwoPhaseCallback,
    },
    clock::SharedFfiClock,
    error::{CommonError, CommonResult},
    router_actor::RouterActor,
    rt::{OsRng, block_on},
    session::{CommonSwapSession, SessionInner},
    types::{
        CommonBroadcastResult, CommonCheckedTermsToken, CommonClientConfig, CommonCreateSwapParams,
        CommonDevnetPinsConfig, CommonEndpointCallCount, CommonFeeDisclosure, CommonFoundSwap,
        CommonOriginReceiptRequest, CommonOwnedNote, CommonPartyOffer, CommonPartyPoks, CommonReceiptReport,
        CommonRecoverSwapParams, CommonRecoveryPlan, CommonRegistrySummary, CommonResumeSwapParams, CommonRole,
        CommonRouterStats, CommonShieldedBalance, CommonSignedTransaction, CommonSplitAddress, CommonSubscriptionMode,
        CommonSwapStatus, CommonSwapTerms, CommonSyncSummary, CommonT0Profile, CommonTailVerified, parse_hex_n,
        parse_pubkey, parse_sig64_b58, wallet_root_from_mnemonic_or_bytes,
    },
    wal_storage::FfiWalStorage,
    wallet_state::{KeyAllocatorManager, WalletState},
};

#[cfg(feature = "prover")]
use crate::callbacks::HostWitnessCallback;

const CHECKED_TERMS_TOKEN_DOMAIN: &[u8] = b"parnote-checked-terms-v1";

fn checked_terms_signing_payload(role: CommonRole, profile: CommonT0Profile, terms_hash: &[u8; 32]) -> Vec<u8> {
    let role_b = match role {
        CommonRole::Alice => 0u8,
        CommonRole::Bob => 1u8,
    };
    let prof_b = match profile {
        CommonT0Profile::Standard => 0u8,
        CommonT0Profile::MakerBobForSolTaker => 1u8,
    };
    let mut msg = Vec::with_capacity(CHECKED_TERMS_TOKEN_DOMAIN.len() + 2 + 32);
    msg.extend_from_slice(CHECKED_TERMS_TOKEN_DOMAIN);
    msg.push(role_b);
    msg.push(prof_b);
    msg.extend_from_slice(terms_hash);
    msg
}

/// Shared async-safe, thread-safe Parnote v3 mobile FFI client core.
pub struct CommonClient {
    root: WalletRoot,
    cfg: CommonClientConfig,
    verified_pins: VerifiedPins,
    router: Arc<RouterActor>,
    clock: Arc<SharedFfiClock>,
    sync_lock: Mutex<()>,
    wallet_state: Mutex<WalletState>,
    key_allocator: Arc<Mutex<KeyAllocatorManager>>,
    terms_token_key: SigningKey,
    /// Host WAL log storage for builds without a file system (`wasm32`).
    wal_store: Mutex<Option<Arc<dyn HostWalStorage>>>,
    /// Cursor of a host-driven sliced sync.
    pending_sync: Mutex<Option<PendingSync>>,
}

/// State of a host-driven sliced wallet sync.
struct PendingSync {
    start_head: ReplayHead,
    state: TailSyncState,
    view_accounts: Vec<u32>,
    slice: usize,
}

impl CommonClient {
    #[allow(clippy::too_many_arguments)]
    fn init_with_pins(
        root: WalletRoot,
        cfg: CommonClientConfig,
        pins: Pins,
        clock_cb: Option<Arc<dyn HostClockCallback>>,
        http_cb: Option<Arc<dyn HostHttpTransportCallback>>,
        burned_keys_store: Option<Arc<dyn HostBurnedKeysStore>>,
        key_allocator_store: Option<Arc<dyn HostKeyAllocatorStore>>,
    ) -> CommonResult<Self> {
        // Builds without `native` have no system clock: refuse to start
        // instead of running every deadline check against epoch 0.
        #[cfg(not(feature = "native"))]
        if clock_cb.is_none() {
            return Err(CommonError::Config { message: "a HostClockCallback is required in this build".into() });
        }
        // P32-C-P0-1 / P32-F-P2-03: construct ONE persistent sleep-inclusive
        // SharedFfiClock for the client's entire lifetime.
        let clock = SharedFfiClock::new(clock_cb);
        let wallet_state = WalletState::new(cfg.burned_keys_path.as_deref(), burned_keys_store)?;
        let key_allocator =
            Arc::new(Mutex::new(KeyAllocatorManager::new(cfg.key_allocator_path.as_deref(), key_allocator_store)?));
        let router = Arc::new(RouterActor::spawn(&cfg, Arc::clone(&clock), http_cb)?);
        let verified_pins =
            router.exec_high(move |r, _, _| block_on(r.verify_pins(&pins)).map_err(CommonError::from))?;
        let mut token_seed = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(token_seed.as_mut());
        let terms_token_key = SigningKey::from_bytes(&token_seed);
        Ok(CommonClient {
            root,
            cfg,
            verified_pins,
            router,
            clock,
            sync_lock: Mutex::new(()),
            wallet_state: Mutex::new(wallet_state),
            key_allocator,
            terms_token_key,
            wal_store: Mutex::new(None),
            pending_sync: Mutex::new(None),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_mainnet(
        mnemonic: Option<String>,
        passphrase: String,
        root_bytes: Option<Vec<u8>>,
        config: CommonClientConfig,
        clock: Option<Arc<dyn HostClockCallback>>,
        http_transport: Option<Arc<dyn HostHttpTransportCallback>>,
        burned_keys_store: Option<Arc<dyn HostBurnedKeysStore>>,
        key_allocator_store: Option<Arc<dyn HostKeyAllocatorStore>>,
    ) -> CommonResult<Self> {
        let root = wallet_root_from_mnemonic_or_bytes(mnemonic, passphrase, root_bytes)?;
        let pins = Pins::mainnet().map_err(CommonError::from)?;
        Self::init_with_pins(root, config, pins, clock, http_transport, burned_keys_store, key_allocator_store)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_devnet(
        mnemonic: Option<String>,
        passphrase: String,
        root_bytes: Option<Vec<u8>>,
        config: CommonClientConfig,
        devnet_pins: CommonDevnetPinsConfig,
        clock: Option<Arc<dyn HostClockCallback>>,
        http_transport: Option<Arc<dyn HostHttpTransportCallback>>,
        burned_keys_store: Option<Arc<dyn HostBurnedKeysStore>>,
        key_allocator_store: Option<Arc<dyn HostKeyAllocatorStore>>,
    ) -> CommonResult<Self> {
        #[cfg(feature = "devnet")]
        {
            let root = wallet_root_from_mnemonic_or_bytes(mnemonic, passphrase, root_bytes)?;
            let pool_pin = ProgramPin {
                program_id: parse_pubkey(&devnet_pins.pool_program_id)?,
                elf_len: devnet_pins.pool_elf_len,
                elf_sha256: parse_hex_n(&devnet_pins.pool_elf_sha256_hex)?,
            };
            let escrow_id = parse_pubkey(&devnet_pins.escrow_program_id)?;
            let escrow_pin = ProgramPin {
                program_id: escrow_id,
                elf_len: devnet_pins.escrow_elf_len,
                elf_sha256: parse_hex_n(&devnet_pins.escrow_elf_sha256_hex)?,
            };
            let fee_rec = parse_pubkey(&devnet_pins.deployer_fee_recipient)?;
            let esc_dep =
                EscrowDeployment::new(escrow_id, devnet_pins.deployer_fee_bps, fee_rec).map_err(CommonError::from)?;
            let pins = Pins::devnet_override(pool_pin, escrow_pin, esc_dep).map_err(CommonError::from)?;
            Self::init_with_pins(root, config, pins, clock, http_transport, burned_keys_store, key_allocator_store)
        }
        #[cfg(not(feature = "devnet"))]
        {
            let _ = (
                mnemonic,
                passphrase,
                root_bytes,
                config,
                devnet_pins,
                clock,
                http_transport,
                burned_keys_store,
                key_allocator_store,
            );
            Err(CommonError::Config {
                message: "devnet feature is disabled in production builds; use new_mainnet".into(),
            })
        }
    }

    /// Routes every swap WAL opened by this client to `store` (keyed by
    /// `swap_id_hex`) instead of `wal_path` files. A `HostWalHeadStore` is then
    /// mandatory for every session (the head is never kept in the log store).
    pub fn set_host_wal_storage(&self, store: Arc<dyn HostWalStorage>) -> CommonResult<()> {
        *self.wal_store.lock().map_err(|_| CommonError::Other { message: "WAL store mutex poisoned".into() })? =
            Some(store);
        Ok(())
    }

    /// Installs the host witness generator used when no native witness graph
    /// is loaded (`wasm32`: circom `transact.wasm` inside the Worker).
    #[cfg(feature = "prover")]
    pub fn set_host_witness_generator(&self, cb: Arc<dyn HostWitnessCallback>) -> CommonResult<()> {
        self.wallet_state
            .lock()
            .map_err(|_| CommonError::Other { message: "wallet state mutex poisoned".into() })?
            .host_witness = Some(cb);
        Ok(())
    }

    fn open_wal(
        &self,
        wal_path: Option<&str>,
        head_path: Option<&str>,
        swap_id_hex: String,
        head_store: Option<Arc<dyn HostWalHeadStore>>,
    ) -> parnote_sdk_core::Result<FfiWalStorage> {
        let host =
            self.wal_store.lock().map_err(|_| parnote_sdk_core::Error::Wal("WAL store mutex poisoned".into()))?.clone();
        match host {
            Some(store) => FfiWalStorage::open_host(store, swap_id_hex, head_store),
            None => FfiWalStorage::open(wal_path, head_path, swap_id_hex, head_store),
        }
    }

    pub fn shared_clock(&self) -> Arc<SharedFfiClock> {
        Arc::clone(&self.clock)
    }

    #[cfg(feature = "prover")]
    fn fetch_pool_state_and_root_history(&self) -> CommonResult<(PoolAccounts, PoolState, Vec<u8>)> {
        let pool_prog = self.verified_pins.pins().pool().program_id;
        let (ps_pda, _) = pool_state_pda(&pool_prog);
        let (ps_bytes, rh_bytes) = self.router.exec(move |router, _, _| {
            let legs = block_on(router.quorum_accounts(&[ps_pda])).map_err(CommonError::from)?;
            let ps_data = account_from_legs(&legs, &pool_prog)
                .map_err(CommonError::from)?
                .ok_or_else(|| CommonError::Rpc { message: "PoolState account missing".into() })?;
            let ps = PoolState::decode(&ps_data).map_err(CommonError::from)?;
            let rh_legs = block_on(router.quorum_accounts(&[ps.root_history])).map_err(CommonError::from)?;
            let rh_data = account_from_legs(&rh_legs, &pool_prog)
                .map_err(CommonError::from)?
                .ok_or_else(|| CommonError::Rpc { message: "RootHistory account missing".into() })?;
            Ok((ps_data, rh_data))
        })?;
        let ps = PoolState::decode(&ps_bytes).map_err(CommonError::from)?;
        let pool_accounts = PoolAccounts::from_verified(&self.verified_pins, ps.root_history);
        Ok((pool_accounts, ps, rh_bytes))
    }

    #[cfg(feature = "prover")]
    fn make_output_slot_and_ct(
        addr: Option<&ShieldedAddress>,
        amount: u64,
    ) -> CommonResult<(OutputSlot, [u8; CT_LEN])> {
        let mut rand_wide = zeroize::Zeroizing::new([0u8; 64]);
        OsRng.fill_bytes(rand_wide.as_mut());
        let blind = fr_to_be(&fr_from_wide(&rand_wide));

        // P32-C-P1-2: whenever an output amount is 0, emit a throwaway random
        // canonical BN254 owner_pk and `encryption::filler(&mut OsRng)` so the
        // wallet never creates a 0-lamport unspent note under a real key_index
        // (which would otherwise permanently block Origin Receipt disclosure).
        if amount == 0 {
            OsRng.fill_bytes(rand_wide.as_mut());
            let throwaway_pk = fr_to_be(&fr_from_wide(&rand_wide));
            let ct = encryption::filler(&mut OsRng);
            Ok((OutputSlot { amount: 0, owner_pk: throwaway_pk, blind }, ct))
        } else {
            let a = addr.ok_or_else(|| CommonError::Config {
                message: "non-zero output slot requires a ShieldedAddress".into(),
            })?;
            let ct = encryption::encrypt(&mut OsRng, &a.view_pub, amount, &blind).map_err(CommonError::from)?;
            Ok((OutputSlot { amount, owner_pk: a.owner_pk, blind }, ct))
        }
    }

    #[cfg(feature = "prover")]
    #[allow(clippy::too_many_arguments)]
    fn build_plain_transact_internal(
        &self,
        public_in: u64,
        public_out: u64,
        fee: u64,
        recipient_opt: Option<Pubkey>,
        fee_recipient_opt: Option<Pubkey>,
        out0_addr: Option<ShieldedAddress>,
        out0_amount: u64,
        change_addr: Option<ShieldedAddress>,
        withdraw_change_in_slot0: bool,
        recent_blockhash_b58: &str,
        cu_limit: u32,
        unit_price: u64,
    ) -> CommonResult<CommonSignedTransaction> {
        let (pool_accounts, ps, rh_bytes) = self.fetch_pool_state_and_root_history()?;
        let payer_sk = self.root.solana_main_account();
        let payer = address(&payer_sk);
        let recipient = recipient_opt.unwrap_or(payer);
        let fee_recipient = fee_recipient_opt.unwrap_or(payer);
        let flags = if fee > 0 && fee_recipient_opt.is_some() { FLAG_BIND_FEE_RECIPIENT } else { 0 };
        let bh = parse_pubkey(recent_blockhash_b58)?.0;

        let ws = self
            .wallet_state
            .lock()
            .map_err(|_| CommonError::Other { message: "wallet state mutex poisoned".into() })?;
        let local_root = ws.tree.root();
        let (root, root_index) = select_root(&local_root, &ps, Some(&rh_bytes)).map_err(CommonError::from)?;

        let needed_from_notes = out0_amount.saturating_add(public_out).saturating_add(fee).saturating_sub(public_in);
        let selected = if needed_from_notes > 0 { ws.select_spendable_inputs(needed_from_notes)? } else { Vec::new() };
        let mut input_slots: Vec<InputSlot> = Vec::with_capacity(2);
        let mut in_total: u64 = public_in;
        for sn in selected {
            let sk = self.root.pool_sk(sn.note.key_index).map_err(CommonError::from)?;
            let path = ws.tree.path(sn.note.leaf_index).map_err(CommonError::from)?;
            in_total = in_total.saturating_add(sn.note.opening.amount);
            input_slots.push(InputSlot::Real {
                amount: sn.note.opening.amount,
                sk: *sk,
                blind: sn.note.opening.blind,
                leaf_index: sn.note.leaf_index,
                path,
            });
        }
        while input_slots.len() < 2 {
            let mut nonce = [0u8; 32];
            OsRng.fill_bytes(&mut nonce);
            nonce[0] &= 0x1f;
            input_slots.push(InputSlot::Dummy { nonce });
        }
        let inputs: [InputSlot; 2] = input_slots
            .try_into()
            .map_err(|_| CommonError::Other { message: "expected exactly 2 input slots".into() })?;

        let change = in_total
            .checked_sub(out0_amount.saturating_add(public_out).saturating_add(fee))
            .ok_or_else(|| CommonError::Refused { message: "value conservation check failed".into() })?;

        // P32-C-P1-2: for withdraw, put positive change in slot 0 and filler in
        // slot 1 (both filler when change == 0); for deposit/transfer, slot 0 is
        // primary output and slot 1 is change (or filler when 0).
        let (slot0, ct_0, slot1, ct_1) = if withdraw_change_in_slot0 {
            let (s0, c0) = Self::make_output_slot_and_ct(change_addr.as_ref(), change)?;
            let (s1, c1) = Self::make_output_slot_and_ct(None, 0)?;
            (s0, c0, s1, c1)
        } else {
            let (s0, c0) = Self::make_output_slot_and_ct(out0_addr.as_ref(), out0_amount)?;
            let (s1, c1) = Self::make_output_slot_and_ct(change_addr.as_ref(), change)?;
            (s0, c0, s1, c1)
        };

        let eh = ext_hash(&ExtInputs {
            program_id: &pool_accounts.program_id,
            flags,
            depositor: &payer,
            recipient: &recipient,
            fee_recipient: &fee_recipient,
            adapter_data_hash: None,
            public_in,
            public_out,
            fee,
            ct_0: &ct_0,
            ct_1: &ct_1,
        })
        .map_err(CommonError::from)?;

        let outputs = [slot0, slot1];
        let witness = TransactWitness::build(root, inputs, outputs, false, public_in, public_out, fee, eh)
            .map_err(CommonError::from)?;

        {
            let prover = ws
                .prover
                .as_ref()
                .ok_or_else(|| CommonError::Prover { message: "prover not loaded; call load_prover first".into() })?;
            let mut wires = ws.generate_wires(&witness)?;
            let proof = prover.prove_and_wipe(&mut wires, &witness.publics, &mut OsRng).map_err(CommonError::from)?;
            let args = TransactArgs {
                proof,
                root: witness.publics[0],
                nf_0: witness.publics[1],
                nf_1: witness.publics[2],
                cm_0: witness.publics[3],
                cm_1: witness.publics[4],
                public_in,
                public_out,
                fee,
                root_index,
                flags,
                ct_0,
                ct_1,
                adapter_data_hash: None,
            };
            drop(ws);

            let keys = TransactKeys {
                payer,
                depositor: payer,
                depositor_signs: public_in > 0,
                recipient,
                recipient_signs: false,
                fee_recipient,
            };
            let (rent, rec_bal, fee_bal) = self.router.exec(move |router, _, _| {
                let rent = block_on(router.rent_floor_safety()).map_err(CommonError::from)?;
                let mut keys = Vec::with_capacity(2);
                let rec_idx = if public_out > 0 {
                    let i = keys.len();
                    keys.push(recipient);
                    Some(i)
                } else {
                    None
                };
                let fee_idx = if fee > 0 {
                    let i = keys.len();
                    keys.push(fee_recipient);
                    Some(i)
                } else {
                    None
                };
                let bals = if keys.is_empty() {
                    Vec::new()
                } else {
                    block_on(router.quorum_balances(&keys)).map_err(CommonError::from)?
                };
                let rb = rec_idx.and_then(|i| bals.get(i).copied()).unwrap_or(0);
                let fb = fee_idx.and_then(|i| bals.get(i).copied()).unwrap_or(0);
                Ok((rent, rb, fb))
            })?;
            check_plain_transact(&args, &keys, &PayeeBalances { recipient: rec_bal, fee_recipient: fee_bal }, &rent)
                .map_err(CommonError::from)?;

            let ix = transact_ix(&pool_accounts, &args, &keys).map_err(CommonError::from)?;
            let tx_params =
                TxParams { fee_payer: payer, recent_blockhash: bh, cu_limit, unit_price, tables: Vec::new() };
            let mut tx = unsigned(&[ix], &tx_params).map_err(CommonError::from)?;
            tx.sign(&[&payer_sk]).map_err(CommonError::from)?;
            Ok(CommonSignedTransaction {
                wire_bytes: tx.serialize(),
                signature_b58: bs58::encode(tx.signature()).into_string(),
            })
        }
    }

    pub fn deployer_fee_bps(&self) -> CommonResult<u16> {
        let d = EscrowDeployment::from_verified(&self.verified_pins).map_err(CommonError::from)?;
        Ok(d.deployer_fee_bps)
    }

    pub fn deployer_fee_disclosure(&self, payout_lamports: u64) -> CommonResult<CommonFeeDisclosure> {
        let d = EscrowDeployment::from_verified(&self.verified_pins).map_err(CommonError::from)?;
        let fee = deployer_fee(payout_lamports, d.deployer_fee_bps).map_err(CommonError::from)?;
        Ok(CommonFeeDisclosure {
            deployer_fee_bps: d.deployer_fee_bps,
            deployer_fee_recipient: d.deployer_fee_recipient.to_base58(),
            payout_lamports,
            deployer_fee_lamports: fee,
        })
    }

    pub fn wallet_public_solana_address(&self) -> String {
        address(&self.root.solana_main_account()).to_base58()
    }

    pub fn derive_target_wallet_seed(&self, chain_tag: String) -> CommonResult<Vec<u8>> {
        let seed = self.root.derive_target_wallet_seed(&chain_tag).map_err(CommonError::from)?;
        Ok(seed.to_vec())
    }

    pub fn derive_cryptonote_spend_key(&self, chain_tag: String) -> CommonResult<Vec<u8>> {
        let key = self.root.derive_cryptonote_spend_key(&chain_tag).map_err(CommonError::from)?;
        Ok(key.to_vec())
    }

    pub fn wallet_swap_auth_address(&self, role: CommonRole, key_index: u32) -> String {
        let sk = match role {
            CommonRole::Alice => self.root.alice_refund_auth(key_index),
            CommonRole::Bob => self.root.bob_claim_auth(key_index),
        };
        address(&sk).to_base58()
    }

    /// Allocates and durably persists the next deterministic swap `key_index`
    /// for `role` (`R3-F-P2-04`, `P32-F-P2-02`), reusing abandoned indices and
    /// enforcing the recovery gap limit.
    pub fn allocate_swap_key_index(&self, role: CommonRole) -> CommonResult<u32> {
        let mut alloc = self
            .key_allocator
            .lock()
            .map_err(|_| CommonError::Other { message: "key allocator mutex poisoned".into() })?;
        alloc.allocate(role.into())
    }

    /// Marks an abandoned swap `key_index` reusable for future allocations and
    /// persists atomically (`R3-F-P2-04`, `P32-F-P2-02`).
    pub fn mark_swap_key_abandoned(&self, role: CommonRole, key_index: u32) -> CommonResult<()> {
        let mut alloc = self
            .key_allocator
            .lock()
            .map_err(|_| CommonError::Other { message: "key allocator mutex poisoned".into() })?;
        alloc.mark_abandoned(role.into(), key_index)
    }

    /// Records confirmed on-chain evidence for `key_index`, retiring it from
    /// reuse, advancing the recovery gap window, and persisting atomically
    /// (`R3-F-P2-04`, `P32-F-P2-02`).
    pub fn record_swap_key_on_chain(&self, role: CommonRole, key_index: u32) -> CommonResult<()> {
        let mut alloc = self
            .key_allocator
            .lock()
            .map_err(|_| CommonError::Other { message: "key allocator mutex poisoned".into() })?;
        alloc.record_on_chain_evidence(role.into(), key_index)
    }

    pub fn wallet_shielded_address(&self, key_index: u32, view_account: u32) -> CommonResult<String> {
        let mut ws = self
            .wallet_state
            .lock()
            .map_err(|_| CommonError::Other { message: "wallet state mutex poisoned".into() })?;
        if let Some(&prev_acct) = ws.pool_key_view_accounts.get(&key_index)
            && prev_acct != view_account
        {
            return Err(CommonError::Refused {
                message: format!(
                    "pool key index {key_index} is already bound to view account {prev_acct} and cannot be reused across persona {view_account}"
                ),
            });
        }
        let sk = self.root.pool_sk(key_index).map_err(CommonError::from)?;
        let pk = owner_pk(&sk).map_err(CommonError::from)?;
        let view_sec = self.root.note_view_secret_for(view_account);
        let view_pub: [u8; 32] = encryption::view_public(&view_sec);
        let addr = ShieldedAddress::issue(pk, key_index, view_pub, &ws.burned).map_err(CommonError::from)?;
        ws.pool_key_view_accounts.insert(key_index, view_account);
        Ok(addr.encode())
    }

    pub fn public_sol_balance(&self, pubkey_b58: Option<String>) -> CommonResult<u64> {
        let pk = match pubkey_b58 {
            Some(s) => parse_pubkey(&s)?,
            None => address(&self.root.solana_main_account()),
        };
        self.router.exec(move |router, _, _| block_on(router.balance(&pk)).map_err(CommonError::from))
    }

    fn sync_wallet_locked(
        &self,
        until_signature: Option<String>,
        view_accounts: &[u32],
        max_signatures_per_slice: usize,
    ) -> CommonResult<(CommonSyncSummary, Verified)> {
        if max_signatures_per_slice == 0 {
            return Err(CommonError::Refused { message: "max_signatures_per_slice must be >= 1".into() });
        }
        let (start_head, mut sync_state) = self.sync_begin_state(until_signature)?;
        // P32-R3-F-P2-01 / R3-P32-C-P2-1: cooperatively slice background tail
        // replay across RouterActor::exec calls so queued High-priority swap
        // jobs preempt between slices without ever truncating the tail before
        // quorum accumulator verification.
        loop {
            let (next_state, step) = self.sync_one_slice(sync_state, max_signatures_per_slice)?;
            sync_state = next_state;
            match step {
                TailSyncStep::InProgress { .. } => continue,
                TailSyncStep::Done(new_head, recs, verified) => {
                    let summary = self.sync_apply(start_head, new_head, &recs, verified, view_accounts)?;
                    return Ok((summary, verified));
                }
                _ => {
                    return Err(CommonError::Mirror { message: "unexpected cooperative tail sync step".into() });
                }
            }
        }
    }

    fn sync_begin_state(&self, until_signature: Option<String>) -> CommonResult<(ReplayHead, TailSyncState)> {
        let pool_prog = self.verified_pins.pins().pool().program_id;
        let (ps_pda, _) = pool_state_pda(&pool_prog);
        let (start_head, effective_until): (ReplayHead, Option<String>) = {
            let ws = self
                .wallet_state
                .lock()
                .map_err(|_| CommonError::Other { message: "wallet state mutex poisoned".into() })?;
            let cursor =
                until_signature.or_else(|| ws.last_synced_signature.map(|sig| bs58::encode(sig).into_string()));
            (ws.head, cursor)
        };
        Ok((start_head, TailSyncState::new(pool_prog, ps_pda, start_head, effective_until)))
    }

    fn sync_one_slice(
        &self,
        mut sync_state: TailSyncState,
        max_signatures_per_slice: usize,
    ) -> CommonResult<(TailSyncState, TailSyncStep)> {
        self.router.exec(move |router, _, _| {
            let step = block_on(router.step_tail_sync(&mut sync_state, max_signatures_per_slice))
                .map_err(CommonError::from)?;
            Ok((sync_state, step))
        })
    }

    fn sync_apply(
        &self,
        start_head: ReplayHead,
        new_head: ReplayHead,
        recs: &[SyncRecord],
        verified: Verified,
        view_accounts: &[u32],
    ) -> CommonResult<CommonSyncSummary> {
        let mut ws = self
            .wallet_state
            .lock()
            .map_err(|_| CommonError::Other { message: "wallet state mutex poisoned".into() })?;
        let (applied, new_notes, burned_found) =
            ws.apply_authenticated_records(&self.root, start_head, new_head, recs, verified, view_accounts)?;
        Ok(CommonSyncSummary {
            records_applied: applied,
            new_notes_found: new_notes,
            burned_unsafe_found: burned_found,
            next_leaf_index: ws.tree.len(),
            last_slot: ws.head.last_slot,
            accumulator_hex: hex::encode(&ws.head.acc),
            verified: CommonTailVerified::from(verified),
            last_signature_b58: ws.last_synced_signature.map(|s| bs58::encode(s).into_string()),
        })
    }

    /// Starts a resumable wallet sync whose slices the host drives one call at
    /// a time ([`Self::sync_wallet_sliced_step`]), so a single-threaded host
    /// (the browser Worker) can run deadline-bound swap steps between slices.
    /// Replaces any unfinished sliced sync. The tail is never truncated before
    /// quorum accumulator verification: records apply only on the final step.
    pub fn sync_wallet_sliced_begin(
        &self,
        until_signature: Option<String>,
        view_accounts: Vec<u32>,
        max_signatures_per_slice: Option<u32>,
    ) -> CommonResult<()> {
        let slice = match max_signatures_per_slice {
            Some(0) => return Err(CommonError::Refused { message: "max_signatures_per_slice must be >= 1".into() }),
            Some(n) => n as usize,
            None => DEFAULT_SYNC_SLICE_SIGNATURES,
        };
        let (start_head, state) = self.sync_begin_state(until_signature)?;
        *self.pending_sync.lock().map_err(|_| CommonError::Other { message: "sync cursor mutex poisoned".into() })? =
            Some(PendingSync { start_head, state, view_accounts, slice });
        Ok(())
    }

    /// Runs one slice of the sliced sync. Returns `None` while slices remain
    /// and the summary once the verified tail has been applied. Any error
    /// drops the cursor (the next sync starts from the last applied head).
    pub fn sync_wallet_sliced_step(&self) -> CommonResult<Option<CommonSyncSummary>> {
        let _sync_guard =
            self.sync_lock.lock().map_err(|_| CommonError::Other { message: "sync lock poisoned".into() })?;
        let pending = self
            .pending_sync
            .lock()
            .map_err(|_| CommonError::Other { message: "sync cursor mutex poisoned".into() })?
            .take()
            .ok_or_else(|| CommonError::Refused { message: "no sliced sync in progress".into() })?;
        let PendingSync { start_head, state, view_accounts, slice } = pending;
        let (state, step) = self.sync_one_slice(state, slice)?;
        match step {
            TailSyncStep::InProgress { .. } => {
                *self
                    .pending_sync
                    .lock()
                    .map_err(|_| CommonError::Other { message: "sync cursor mutex poisoned".into() })? =
                    Some(PendingSync { start_head, state, view_accounts, slice });
                Ok(None)
            }
            TailSyncStep::Done(new_head, recs, verified) => {
                self.sync_apply(start_head, new_head, &recs, verified, &view_accounts).map(Some)
            }
            _ => Err(CommonError::Mirror { message: "unexpected cooperative tail sync step".into() }),
        }
    }

    /// Serialized, prefix-authenticated, incrementally-cursored, cooperatively
    /// sliced wallet sync (`P32-C-P1-1`, `P32-R3-F-P2-01`, `R3-P32-C-P2-1`).
    ///
    /// Defaults `max_signatures_per_slice` to `32`
    /// (`DEFAULT_SYNC_SLICE_SIGNATURES`) so background tail replay yields the
    /// `RouterActor` worker thread to `RouterPriority::High` swap jobs between
    /// slices without ever truncating the backlog before accumulator
    /// verification.
    pub fn sync_wallet(
        &self,
        until_signature: Option<String>,
        view_accounts: Vec<u32>,
        max_signatures_per_slice: Option<u32>,
    ) -> CommonResult<CommonSyncSummary> {
        let _sync_guard =
            self.sync_lock.lock().map_err(|_| CommonError::Other { message: "sync lock poisoned".into() })?;
        let slice_size = match max_signatures_per_slice {
            Some(0) => return Err(CommonError::Refused { message: "max_signatures_per_slice must be >= 1".into() }),
            Some(n) => n as usize,
            None => DEFAULT_SYNC_SLICE_SIGNATURES,
        };
        let (summary, _) = self.sync_wallet_locked(until_signature, &view_accounts, slice_size)?;
        Ok(summary)
    }

    pub fn shielded_balance(&self) -> CommonResult<CommonShieldedBalance> {
        let ws = self
            .wallet_state
            .lock()
            .map_err(|_| CommonError::Other { message: "wallet state mutex poisoned".into() })?;
        Ok(ws.balance())
    }

    pub fn list_unspent_notes(&self) -> CommonResult<Vec<CommonOwnedNote>> {
        let ws = self
            .wallet_state
            .lock()
            .map_err(|_| CommonError::Other { message: "wallet state mutex poisoned".into() })?;
        Ok(ws.unspent_notes())
    }

    pub fn load_prover(
        &self,
        pk_ark_bytes: Vec<u8>,
        pk_sha256_hex: String,
        wcd_bytes: Option<Vec<u8>>,
        wcd_sha256_hex: Option<String>,
    ) -> CommonResult<()> {
        #[cfg(feature = "prover")]
        {
            let pk_pin: [u8; 32] = parse_hex_n(&pk_sha256_hex)?;
            let wcd_pin: Option<[u8; 32]> = match wcd_sha256_hex {
                Some(h) => Some(parse_hex_n(&h)?),
                None => None,
            };
            let mut ws = self
                .wallet_state
                .lock()
                .map_err(|_| CommonError::Other { message: "wallet state mutex poisoned".into() })?;
            ws.load_prover(&pk_ark_bytes, &pk_pin, wcd_bytes, wcd_pin)
        }
        #[cfg(not(feature = "prover"))]
        {
            let _ = (pk_ark_bytes, pk_sha256_hex, wcd_bytes, wcd_sha256_hex);
            Err(CommonError::Prover { message: "prover feature is disabled in this build".into() })
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_transact_deposit(
        &self,
        amount_lamports: u64,
        fee_lamports: u64,
        fee_recipient_pubkey: Option<String>,
        out_key_index: u32,
        view_account: u32,
        recent_blockhash_b58: String,
        cu_limit: u32,
        unit_price: u64,
    ) -> CommonResult<CommonSignedTransaction> {
        #[cfg(feature = "prover")]
        {
            let out_addr_str = self.wallet_shielded_address(out_key_index, view_account)?;
            let out_addr = ShieldedAddress::decode(&out_addr_str).map_err(CommonError::from)?;
            let fee_rec = fee_recipient_pubkey.as_deref().map(parse_pubkey).transpose()?;
            let net = amount_lamports
                .checked_sub(fee_lamports)
                .ok_or_else(|| CommonError::Refused { message: "fee exceeds deposit amount".into() })?;
            self.build_plain_transact_internal(
                amount_lamports,
                0,
                fee_lamports,
                None,
                fee_rec,
                Some(out_addr),
                net,
                None,
                false,
                &recent_blockhash_b58,
                cu_limit,
                unit_price,
            )
        }
        #[cfg(not(feature = "prover"))]
        {
            let _ = (
                amount_lamports,
                fee_lamports,
                fee_recipient_pubkey,
                out_key_index,
                view_account,
                recent_blockhash_b58,
                cu_limit,
                unit_price,
            );
            Err(CommonError::Prover { message: "prover feature disabled".into() })
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_transact_transfer(
        &self,
        recipient_shielded_address: String,
        amount_lamports: u64,
        fee_lamports: u64,
        fee_recipient_pubkey: Option<String>,
        change_key_index: u32,
        view_account: u32,
        recent_blockhash_b58: String,
        cu_limit: u32,
        unit_price: u64,
    ) -> CommonResult<CommonSignedTransaction> {
        #[cfg(feature = "prover")]
        {
            let rec_addr = ShieldedAddress::decode(&recipient_shielded_address).map_err(CommonError::from)?;
            let chg_str = self.wallet_shielded_address(change_key_index, view_account)?;
            let chg_addr = ShieldedAddress::decode(&chg_str).map_err(CommonError::from)?;
            let fee_rec = fee_recipient_pubkey.as_deref().map(parse_pubkey).transpose()?;
            self.build_plain_transact_internal(
                0,
                0,
                fee_lamports,
                None,
                fee_rec,
                Some(rec_addr),
                amount_lamports,
                Some(chg_addr),
                false,
                &recent_blockhash_b58,
                cu_limit,
                unit_price,
            )
        }
        #[cfg(not(feature = "prover"))]
        {
            let _ = (
                recipient_shielded_address,
                amount_lamports,
                fee_lamports,
                fee_recipient_pubkey,
                change_key_index,
                view_account,
                recent_blockhash_b58,
                cu_limit,
                unit_price,
            );
            Err(CommonError::Prover { message: "prover feature disabled".into() })
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_transact_withdraw(
        &self,
        recipient_pubkey: String,
        amount_lamports: u64,
        fee_lamports: u64,
        fee_recipient_pubkey: Option<String>,
        change_key_index: u32,
        view_account: u32,
        recent_blockhash_b58: String,
        cu_limit: u32,
        unit_price: u64,
    ) -> CommonResult<CommonSignedTransaction> {
        #[cfg(feature = "prover")]
        {
            let recipient = parse_pubkey(&recipient_pubkey)?;
            let chg_str = self.wallet_shielded_address(change_key_index, view_account)?;
            let chg_addr = ShieldedAddress::decode(&chg_str).map_err(CommonError::from)?;
            let fee_rec = fee_recipient_pubkey.as_deref().map(parse_pubkey).transpose()?;
            self.build_plain_transact_internal(
                0,
                amount_lamports,
                fee_lamports,
                Some(recipient),
                fee_rec,
                None,
                0,
                Some(chg_addr),
                true,
                &recent_blockhash_b58,
                cu_limit,
                unit_price,
            )
        }
        #[cfg(not(feature = "prover"))]
        {
            let _ = (
                recipient_pubkey,
                amount_lamports,
                fee_lamports,
                fee_recipient_pubkey,
                change_key_index,
                view_account,
                recent_blockhash_b58,
                cu_limit,
                unit_price,
            );
            Err(CommonError::Prover { message: "prover feature disabled".into() })
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_transact_from_args(
        &self,
        root_history_pubkey: String,
        transact_args_bytes: Vec<u8>,
        recipient_pubkey: Option<String>,
        fee_recipient_pubkey: Option<String>,
        recent_blockhash_b58: String,
        cu_limit: u32,
        unit_price: u64,
    ) -> CommonResult<CommonSignedTransaction> {
        let rh = parse_pubkey(&root_history_pubkey)?;
        let pool = PoolAccounts::from_verified(&self.verified_pins, rh);
        let args = TransactArgs::decode(&transact_args_bytes).map_err(CommonError::from)?;
        let payer_sk = self.root.solana_main_account();
        let payer = address(&payer_sk);
        let recipient = match recipient_pubkey {
            Some(s) => parse_pubkey(&s)?,
            None => payer,
        };
        let fee_recipient = match fee_recipient_pubkey {
            Some(s) => parse_pubkey(&s)?,
            None => payer,
        };
        let keys = TransactKeys {
            payer,
            depositor: payer,
            depositor_signs: args.public_in > 0,
            recipient,
            recipient_signs: false,
            fee_recipient,
        };
        let (rent, rb, fb) = self.router.exec(move |router, _, _| {
            let rent = block_on(router.rent_floor_safety()).map_err(CommonError::from)?;
            let mut keys = Vec::with_capacity(2);
            let rec_idx = if args.public_out > 0 {
                let i = keys.len();
                keys.push(recipient);
                Some(i)
            } else {
                None
            };
            let fee_idx = if args.fee > 0 {
                let i = keys.len();
                keys.push(fee_recipient);
                Some(i)
            } else {
                None
            };
            let bals = if keys.is_empty() {
                Vec::new()
            } else {
                block_on(router.quorum_balances(&keys)).map_err(CommonError::from)?
            };
            let rb = rec_idx.and_then(|i| bals.get(i).copied()).unwrap_or(0);
            let fb = fee_idx.and_then(|i| bals.get(i).copied()).unwrap_or(0);
            Ok((rent, rb, fb))
        })?;
        check_plain_transact(&args, &keys, &PayeeBalances { recipient: rb, fee_recipient: fb }, &rent)
            .map_err(CommonError::from)?;
        let ix = transact_ix(&pool, &args, &keys).map_err(CommonError::from)?;
        let bh = parse_pubkey(&recent_blockhash_b58)?.0;
        let tx_params = TxParams { fee_payer: payer, recent_blockhash: bh, cu_limit, unit_price, tables: Vec::new() };
        let mut tx = unsigned(&[ix], &tx_params).map_err(CommonError::from)?;
        tx.sign(&[&payer_sk]).map_err(CommonError::from)?;
        Ok(CommonSignedTransaction {
            wire_bytes: tx.serialize(),
            signature_b58: bs58::encode(tx.signature()).into_string(),
        })
    }

    /// A `"finalized"` recent blockhash from the safety route (base58), for
    /// hosts that build transactions without a swap session.
    pub fn finalized_blockhash_b58(&self) -> CommonResult<String> {
        self.router.exec_high(|router, _, _| {
            let bh = block_on(router.finalized_blockhash()).map_err(CommonError::from)?;
            Ok(bs58::encode(bh.blockhash).into_string())
        })
    }

    /// `Some(true)` once the signature is `"finalized"` without error,
    /// `Some(false)` while it is seen but not finalized (or failed), `None`
    /// while unknown to the safety route.
    pub fn signature_finalized(&self, signature_b58: String) -> CommonResult<Option<bool>> {
        let sig = parse_sig64_b58(&signature_b58)?;
        self.router.exec_high(move |router, _, _| block_on(router.signature_finalized(&sig)).map_err(CommonError::from))
    }

    pub fn broadcast_transaction(&self, wire_bytes: Vec<u8>) -> CommonResult<CommonBroadcastResult> {
        self.router.exec(move |router, _, _| {
            let b = block_on(router.broadcast_all(&wire_bytes)).map_err(CommonError::from)?;
            Ok(CommonBroadcastResult::from(b))
        })
    }

    /// Probes whether a pure-Rust TLS WebSocket (`accountSubscribe`) handshake
    /// succeeds on any configured WSS endpoint, falling back to HTTP polling
    /// (`P32-C-I-1`: does not hold a live push stream; callers keep polling).
    pub fn probe_wss_subscription(
        &self,
        account_pubkey: String,
        commitment: String,
    ) -> CommonResult<CommonSubscriptionMode> {
        let pk = parse_pubkey(&account_pubkey)?;
        let payload = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "accountSubscribe",
            "params": [pk.to_base58(), {"encoding": "base64", "commitment": commitment}]
        });
        let req_bytes = serde_json::to_vec(&payload).map_err(|e| CommonError::Encoding { message: e.to_string() })?;
        self.router.exec(move |router, ws, _| match block_on(router.subscribe_or_poll(ws, &req_bytes, 4_000)) {
            Subscription::Ws { url, .. } => Ok(CommonSubscriptionMode::WsConnected { url }),
            Subscription::Polling { interval_ms } => Ok(CommonSubscriptionMode::PollingFallback { interval_ms }),
            _ => Ok(CommonSubscriptionMode::PollingFallback { interval_ms: 4_000 }),
        })
    }

    pub fn fetch_and_merge_registry(
        &self,
        highest_seen_sequence: u64,
        max_nodes: u32,
    ) -> CommonResult<CommonRegistrySummary> {
        let reg_url = self
            .cfg
            .registry_url
            .clone()
            .ok_or_else(|| CommonError::Config { message: "registry_url not configured".into() })?;
        let signer_str = self
            .cfg
            .registry_signer_pubkey
            .clone()
            .ok_or_else(|| CommonError::Config { message: "registry_signer_pubkey not configured".into() })?;
        let signer = parse_pubkey(&signer_str)?;
        let sdk_pins = self.verified_pins.pins().named_programs();
        let policy = RegistryPolicy { allow_private_urls: self.cfg.allow_private_urls };
        let now_utc = self.clock.checked_device_utc()?;

        self.router.exec_ctx(move |ctx| {
            let resp = ctx
                .reg_http
                .fetch_get(&reg_url)
                .map_err(|e| CommonError::Rpc { message: format!("registry fetch: {e:?}") })?;
            if resp.status != 200 {
                return Err(CommonError::Rpc { message: format!("registry HTTP {}", resp.status) });
            }
            let doc: serde_json::Value = serde_json::from_slice(&resp.body)
                .map_err(|e| CommonError::Encoding { message: format!("registry JSON: {e}") })?;
            let reg = verify_registry(&doc, &signer, highest_seen_sequence, now_utc, &sdk_pins, &policy)
                .map_err(CommonError::from)?;
            let chosen = select_weighted(&reg.nodes, max_nodes as usize, now_utc, &mut OsRng);
            let eps = endpoints_from_nodes(&chosen).map_err(CommonError::from)?;
            let merged = ctx.merge_registry_endpoints(eps)?;
            Ok(CommonRegistrySummary {
                sequence: reg.sequence,
                expires_at: reg.expires_at,
                nodes_merged: merged,
                confirmed_pins: reg.confirmed_pins,
            })
        })
    }

    /// Generates a canonical Read-Only Origin Receipt v1 (`P32-C-P1-2`,
    /// `P32-F-P2-06`):
    /// - Runs a fresh tail sync under `sync_lock` and refuses unless
    ///   `Verified::Head` is reached so no unsynced on-chain note on `key_index`
    ///   can be exposed when burning `sk_j`.
    /// - Stages `BurnedKeys` updates in a clone and persists them atomically via
    ///   `BurnedKeysBackend::save_atomic` BEFORE committing to in-memory state.
    pub fn generate_origin_receipt(&self, req: CommonOriginReceiptRequest) -> CommonResult<Vec<u8>> {
        let pool_program = self.verified_pins.pins().pool().program_id;
        let target = parse_sig64_b58(&req.target_sig_b58)?;
        let challenge: [u8; 32] = match (&req.challenge_hex, req.sign_with_depositor_main_key) {
            (Some(h), true) => parse_hex_n(h)?,
            (Some(h), false) => {
                let b: [u8; 32] = parse_hex_n(h)?;
                if b != [0u8; 32] {
                    return Err(CommonError::Refused {
                        message: "unattested Origin Receipt must have all-zero challenge".into(),
                    });
                }
                b
            }
            (None, _) => [0u8; 32],
        };

        // P32-F-P2-06: serialize against sync_wallet and require a fresh
        // Verified::Head sync across all relevant view accounts before burning
        // any pool spending key.
        let _sync_guard =
            self.sync_lock.lock().map_err(|_| CommonError::Other { message: "sync lock poisoned".into() })?;
        let mut accounts: BTreeSet<u32> = BTreeSet::new();
        accounts.insert(0);
        {
            let ws = self
                .wallet_state
                .lock()
                .map_err(|_| CommonError::Other { message: "wallet state mutex poisoned".into() })?;
            for &a in &ws.scanned_view_accounts {
                accounts.insert(a);
            }
            for &a in ws.pool_key_view_accounts.values() {
                accounts.insert(a);
            }
        }
        for n in &req.notes {
            accounts.insert(n.view_account);
        }
        let view_accounts: Vec<u32> = accounts.into_iter().collect();
        let mut reached_head = false;
        for _ in 0..4 {
            let (summary, verified) = self.sync_wallet_locked(None, &view_accounts, DEFAULT_SYNC_SLICE_SIGNATURES)?;
            if verified == Verified::Head {
                reached_head = true;
                break;
            }
            if summary.records_applied == 0 {
                break;
            }
        }
        if !reached_head {
            return Err(CommonError::Refused {
                message: "generate_origin_receipt requires a fresh Verified::Head wallet sync before disclosing spending keys"
                    .into(),
            });
        }

        let mut ws = self
            .wallet_state
            .lock()
            .map_err(|_| CommonError::Other { message: "wallet state mutex poisoned".into() })?;
        let req_key_indices: Vec<u32> = req.notes.iter().map(|n| n.key_index).collect();
        ws.rescan_for_origin_receipt(&self.root, &view_accounts, &req_key_indices)?;

        let mut staged_burned = ws.burned.clone();
        let mut notes = Vec::with_capacity(req.notes.len());
        for n in &req.notes {
            let created_in = parse_sig64_b58(&n.created_in_sig_b58)?;
            let blind: [u8; 32] = parse_hex_n(&n.blind_hex)?;
            let sk = self.root.pool_sk(n.key_index).map_err(CommonError::from)?;
            let pk = owner_pk(&sk).map_err(CommonError::from)?;
            let target_cm = commitment(n.amount, &pk, &blind).map_err(CommonError::from)?;

            let notes_of_key: Vec<([u8; 32], bool)> = ws
                .notes
                .iter()
                .filter(|tn| tn.note.key_index == n.key_index)
                .map(|tn| (tn.note.cm, ws.spent_nfs.contains(&tn.nullifier)))
                .collect();
            check_disclosable(n.key_index, &target_cm, &notes_of_key, &mut staged_burned).map_err(CommonError::from)?;

            let ct_disclosure = if n.include_ct_disclosure {
                let rec = ws.records.iter().find(|r| r.cm_0 == target_cm || r.cm_1 == target_cm).ok_or_else(|| {
                    CommonError::Refused {
                        message: "cannot derive ciphertext disclosure: note record not synced".into(),
                    }
                })?;
                let ct = if rec.cm_0 == target_cm { &rec.ct_0 } else { &rec.ct_1 };
                let view_sec = self.root.note_view_secret_for(n.view_account);
                let view_pub = encryption::view_public(&view_sec);
                let shared = encryption::disclosure_key(&view_sec, ct)
                    .ok_or_else(|| CommonError::Crypto { message: "low-order ciphertext epk".into() })?;
                Some((view_pub, shared))
            } else {
                None
            };

            notes.push(DisclosedNote {
                created_in,
                leaf_index: n.leaf_index,
                amount: n.amount,
                blind,
                sk: *sk,
                ct_disclosure,
            });
        }

        let mut dummies = Vec::with_capacity(req.dummies.len());
        for d in &req.dummies {
            dummies.push(DisclosedDummy {
                spent_in: parse_sig64_b58(&d.spent_in_sig_b58)?,
                nonce: parse_hex_n(&d.nonce_hex)?,
            });
        }

        let mut receipt = OriginReceipt {
            pool_program,
            target,
            target_event: req.target_event,
            challenge,
            notes,
            dummies,
            attestation: None,
        };
        if req.sign_with_depositor_main_key {
            let dep_sk = self.root.solana_main_account();
            let dep_pk = address(&dep_sk);
            let sig = dep_sk.sign(&receipt.binding()).to_bytes();
            receipt.attestation = Some((dep_pk, sig));
        }
        let encoded = receipt.encode();
        // Persist staged burned keys atomically BEFORE mutating in-memory `ws.burned`.
        ws.burned_backend.save_atomic(&staged_burned)?;
        ws.burned = staged_burned;
        Ok(encoded)
    }

    pub fn verify_origin_receipt(
        &self,
        receipt_bytes: Vec<u8>,
        expected_challenge_hex: Option<String>,
    ) -> CommonResult<CommonReceiptReport> {
        let receipt = OriginReceipt::decode(&receipt_bytes).map_err(CommonError::from)?;
        let pool_program = self.verified_pins.pins().pool().program_id;
        let challenge: Option<[u8; 32]> = match expected_challenge_hex {
            Some(h) => Some(parse_hex_n(&h)?),
            None => None,
        };

        let mut sigs: BTreeSet<[u8; 64]> = BTreeSet::new();
        sigs.insert(receipt.target);
        for n in &receipt.notes {
            sigs.insert(n.created_in);
        }
        for d in &receipt.dummies {
            sigs.insert(d.spent_in);
        }
        let sig_strings: Vec<String> = sigs.into_iter().map(|s| bs58::encode(s).into_string()).collect();
        let records: Vec<SyncRecord> = {
            let ws = self
                .wallet_state
                .lock()
                .map_err(|_| CommonError::Other { message: "wallet state mutex poisoned".into() })?;
            ws.records.clone()
        };

        let tx_jsons = self.router.exec(move |router, _, _| {
            let mut out = Vec::with_capacity(sig_strings.len());
            for s in sig_strings {
                let v = block_on(router.quorum_transaction(&s)).map_err(CommonError::from)?;
                out.push(v);
            }
            Ok(out)
        })?;

        let mut view = QuorumChainView::new();
        for tx_json in &tx_jsons {
            view.add_quorum_transaction(tx_json, &pool_program, &records).map_err(CommonError::from)?;
        }
        let cx = VerifyContext { pool_program: &pool_program, challenge };
        let report = verify_receipt_core(&receipt, &view, &cx).map_err(CommonError::from)?;
        Ok(CommonReceiptReport::from(report))
    }

    pub fn new_swap_offer(&self, role: CommonRole) -> CommonResult<CommonPartyOffer> {
        let d = EscrowDeployment::from_verified(&self.verified_pins).map_err(CommonError::from)?;
        let seed = self.root.swap_seed();
        Ok(negotiation::new_offer(role.into(), &seed, &d.program_id, &mut OsRng).into())
    }

    pub fn prove_swap_keys(&self, role: CommonRole, terms: CommonSwapTerms) -> CommonResult<CommonPartyPoks> {
        let d = EscrowDeployment::from_verified(&self.verified_pins).map_err(CommonError::from)?;
        let core_terms = terms.to_core()?;
        let seed = self.root.swap_seed();
        let poks = negotiation::prove_keys(role.into(), &seed, &core_terms, &d.program_id, &mut OsRng)
            .map_err(CommonError::from)?;
        Ok(CommonPartyPoks::from_core(&poks))
    }

    /// Validates agreed swap terms, profile floors, own keys, and counterparty
    /// PoK proofs using router quorum clocks (`now_hi`) and safety rent floor
    /// (`P32-F-P2-08`, `P32-F-I-05`), returning an opaque signed
    /// [`CommonCheckedTermsToken`] required by [`Self::open_swap_session`].
    pub fn check_agreed_terms(
        &self,
        own_role: CommonRole,
        terms: CommonSwapTerms,
        counterparty_poks: CommonPartyPoks,
        t0_profile: CommonT0Profile,
        target_tip: u64,
    ) -> CommonResult<CommonCheckedTermsToken> {
        let d = EscrowDeployment::from_verified(&self.verified_pins).map_err(CommonError::from)?;
        let core_terms = terms.to_core()?;
        let cp = counterparty_poks.to_core()?;
        let device_utc = self.clock.checked_device_utc()?;
        let (clocks, rent) = self.router.exec_high(|router, _, _| {
            let (now_lo, now_hi) = block_on(router.quorum_clocks()).map_err(CommonError::from)?;
            let rent = block_on(router.rent_floor_safety()).map_err(CommonError::from)?;
            Ok((Clocks { now_lo, now_hi }, rent))
        })?;
        if !clock_sane(&clocks, device_utc) {
            return Err(CommonError::Refused {
                message: "quorum clock veto in check_agreed_terms (device clock skew exceeds limit)".into(),
            });
        }
        let floors = ProfileCheck {
            now_hi: clocks.now_hi,
            target_tip,
            profile: t0_profile.into(),
            deployer_fee_bps: d.deployer_fee_bps,
            rent_min_0: rent.lamports(),
        };
        let seed = self.root.swap_seed();
        negotiation::check_agreed_terms(own_role.into(), &seed, &core_terms, &d.program_id, &cp, &floors)
            .map_err(CommonError::from)?;
        let terms_hash = core_terms.addresses(&d.program_id).terms_hash;
        let payload = checked_terms_signing_payload(own_role, t0_profile, &terms_hash);
        let sig = self.terms_token_key.sign(&payload).to_bytes();
        Ok(CommonCheckedTermsToken {
            terms_hash_hex: hex::encode(&terms_hash),
            role: own_role,
            t0_profile,
            signature_hex: hex::encode(&sig),
        })
    }

    fn verify_checked_terms_token(
        &self,
        token: &CommonCheckedTermsToken,
        role: CommonRole,
        t0_profile: CommonT0Profile,
        terms_hash: &[u8; 32],
    ) -> CommonResult<()> {
        let expected_hash_hex = hex::encode(terms_hash);
        if token.terms_hash_hex != expected_hash_hex || token.role != role || token.t0_profile != t0_profile {
            return Err(CommonError::Refused {
                message: "checked_terms_token does not match swap terms_hash, role, or t0_profile".into(),
            });
        }
        let sig_bytes: [u8; 64] = parse_hex_n(&token.signature_hex)
            .map_err(|_| CommonError::Refused { message: "malformed checked_terms_token signature".into() })?;
        let sig = Signature::from_bytes(&sig_bytes);
        let payload = checked_terms_signing_payload(role, t0_profile, terms_hash);
        self.terms_token_key.verifying_key().verify(&payload, &sig).map_err(|_| CommonError::Refused {
            message: "invalid checked_terms_token; call check_agreed_terms on this client first".into(),
        })
    }

    pub fn open_swap_session(
        &self,
        params: CommonCreateSwapParams,
        head_store: Option<Arc<dyn HostWalHeadStore>>,
        fee_payer_cb: Option<Arc<dyn HostFeePayerCallback>>,
    ) -> CommonResult<CommonSwapSession> {
        let forbid_main = params.effective_forbid_main_linkage();
        let settle_shielded = params.settle_shielded;
        let core_terms = params.terms.to_core()?;
        if core_terms.target_amount == 0 {
            return Err(CommonError::Refused { message: "target_amount must be non-zero".into() });
        }
        if core_terms.target_min_conf == 0 {
            return Err(CommonError::Refused { message: "target_min_conf must be non-zero".into() });
        }
        let settle_dest = parse_pubkey(&params.settle_destination)?;
        let session_params = SessionParams::from_verified(
            &self.verified_pins,
            params.target_destination,
            settle_dest,
            params.t0_profile.into(),
        )
        .map_err(CommonError::from)?;
        let addrs = core_terms.addresses(&session_params.deployment.program_id);
        // P32-F-P2-08: require a valid client-issued token from `check_agreed_terms`.
        self.verify_checked_terms_token(
            &params.checked_terms_token,
            params.role,
            params.t0_profile,
            &addrs.terms_hash,
        )?;
        // ADR-005: validate bilaterally negotiated oracle memo before reserving
        // a key index or creating a WAL.
        let memo_cfg = OracleMemoConfig::from_negotiated(
            params.include_oracle_memo,
            params.oracle_memo.as_deref(),
            &core_terms,
            &addrs.state,
            session_params.deployment.deployer_fee_bps,
        )
        .map_err(CommonError::from)?;

        let swap_id_hex = hex::encode(&addrs.terms_hash);
        let role: Role = params.role.into();
        let key_index = params.key_index;

        // P32-F-P2-02 / P32-R3-F-I-03 / R3-P32-C-I-1: hold the key allocator
        // lock across reservation + WAL creation so allocator state is persisted
        // durably, allows idempotent retry of a header-only WAL for the same
        // swap, and ONLY rolls back the reservation if this call newly reserved
        // the key (never releasing an already-live swap's key on duplicate open).
        let mut alloc = self
            .key_allocator
            .lock()
            .map_err(|_| CommonError::Other { message: "key allocator mutex poisoned".into() })?;
        let newly_reserved = alloc.bind_or_reserve_for_open(role, key_index, &swap_id_hex)?;

        let storage = match self.open_wal(
            params.wal_path.as_deref(),
            params.head_path.as_deref(),
            swap_id_hex.clone(),
            head_store,
        ) {
            Ok(s) => s,
            Err(e) => {
                if newly_reserved {
                    let _ = alloc.mark_abandoned(role, key_index);
                }
                return Err(CommonError::from(e));
            }
        };
        let wal_key = *self.root.wal_key();
        let seed = self.root.swap_seed();
        let opening = params.opening.map(EscrowIxKind::from);
        let session = match SwapSession::create_verified_with_memo(
            storage,
            wal_key,
            role,
            core_terms,
            key_index,
            opening,
            &seed,
            &self.verified_pins,
            &session_params,
            &memo_cfg,
            &mut OsRng,
        ) {
            Ok(s) => s,
            Err(e) => {
                if newly_reserved {
                    let _ = alloc.mark_abandoned(role, key_index);
                }
                return Err(CommonError::from(e));
            }
        };
        drop(alloc);
        Ok(CommonSwapSession::new(SessionInner {
            session,
            root: self.root.clone(),
            verified_pins: self.verified_pins.clone(),
            router: Arc::clone(&self.router),
            clock: Arc::clone(&self.clock),
            key_allocator: Arc::clone(&self.key_allocator),
            key_evidenced_recorded: false,
            recovered_full_terms: false,
            bound_lock: None,
            settle_shielded,
            forbid_main_account_linkage: forbid_main,
            fee_payer_cb,
            pending_pool_action: None,
            pending_external_action: None,
            issued_cosign_blockhashes: Vec::new(),
            last_deployer_fee_recipient_unpayable: false,
            escrow_funded_seen: false,
        }))
    }

    pub fn resume_swap_session(
        &self,
        params: CommonResumeSwapParams,
        head_store: Option<Arc<dyn HostWalHeadStore>>,
        fee_payer_cb: Option<Arc<dyn HostFeePayerCallback>>,
    ) -> CommonResult<CommonSwapSession> {
        let swap_id: [u8; 32] = parse_hex_n(&params.swap_id_hex)?;
        let settle_dest = parse_pubkey(&params.settle_destination)?;
        let session_params = SessionParams::from_verified(
            &self.verified_pins,
            params.target_destination,
            settle_dest,
            params.t0_profile.into(),
        )
        .map_err(CommonError::from)?;
        let storage = self
            .open_wal(Some(&params.wal_path), params.head_path.as_deref(), params.swap_id_hex.clone(), head_store)
            .map_err(CommonError::from)?;
        let wal_key = *self.root.wal_key();
        let seed = self.root.swap_seed();
        #[allow(unused_mut)]
        let mut session = SwapSession::resume_verified(
            storage,
            wal_key,
            swap_id,
            &seed,
            &self.verified_pins,
            &session_params,
            &mut OsRng,
        )
        .map_err(CommonError::from)?;
        // A browser has no trusted anti-rollback anchor for the WAL head (the
        // head store and the log share one origin, one quota and one eviction
        // policy), so every resumed WAL head is unproven: the session durably
        // adopts the recovered-party rules of `ESCROW_ED25519.md` Section 6.4
        // item 5 (Alice never signs `set_ready`, Bob never co-signs
        // `cancel_mutual`).
        #[cfg(not(feature = "native"))]
        session
            .adopt_recovered_rules("browser WAL head is unproven (no trusted anti-rollback anchor)", &mut OsRng)
            .map_err(CommonError::from)?;
        // P32-F-P2-02: re-reserve or validate the resumed swap's key index in the
        // persistent allocator so subsequent allocations never hand it out.
        {
            let mut alloc = self
                .key_allocator
                .lock()
                .map_err(|_| CommonError::Other { message: "key allocator mutex poisoned".into() })?;
            alloc.reserve_for_resume(session.role(), session.key_index(), &params.swap_id_hex)?;
        }
        let full_terms = !session.has_partial_terms();
        let forbid_main = params
            .forbid_main_account_linkage
            .unwrap_or_else(|| params.settle_shielded || session.opening() == Some(EscrowIxKind::CreateSwap));
        Ok(CommonSwapSession::new(SessionInner {
            session,
            root: self.root.clone(),
            verified_pins: self.verified_pins.clone(),
            router: Arc::clone(&self.router),
            clock: Arc::clone(&self.clock),
            key_allocator: Arc::clone(&self.key_allocator),
            key_evidenced_recorded: false,
            recovered_full_terms: full_terms,
            bound_lock: None,
            settle_shielded: params.settle_shielded,
            forbid_main_account_linkage: forbid_main,
            fee_payer_cb,
            pending_pool_action: None,
            pending_external_action: None,
            issued_cosign_blockhashes: Vec::new(),
            last_deployer_fee_recipient_unpayable: false,
            escrow_funded_seen: false,
        }))
    }

    pub fn scan_seed_only_recovery(
        &self,
        target_destination: String,
        gap_limit: Option<u32>,
    ) -> CommonResult<Vec<CommonFoundSwap>> {
        let d = EscrowDeployment::from_verified(&self.verified_pins).map_err(CommonError::from)?;
        let escrow_prog = d.program_id;
        let root = self.root.clone();
        let found_with_raw = self.router.exec(move |router, _, _| {
            let list = block_on(recovery::scan(router, &escrow_prog, &root, gap_limit)).map_err(CommonError::from)?;
            let mut out = Vec::with_capacity(list.len());
            for f in list {
                let legs = block_on(router.quorum_accounts(&[f.state_address])).map_err(CommonError::from)?;
                let raw = account_from_legs(&legs, &escrow_prog).map_err(CommonError::from)?.unwrap_or_default();
                // P32-C-P1-4: never mask recovery::plan errors as Plan::Nothing.
                let plan = match recovery::plan(&f, &root, &escrow_prog, &target_destination) {
                    Ok(p) => CommonRecoveryPlan::from(p),
                    Err(e) => CommonRecoveryPlan::Failed { reason: e.to_string() },
                };
                out.push(CommonFoundSwap::from_core(&f, raw, plan));
            }
            Ok(out)
        })?;
        // R3-F-P2-04 / P32-F-P2-02 / R3-P32-C-P2-2: durably advance
        // KeyIndexAllocator on-chain evidence, skipping (Role::Bob, Status::Unfunded)
        // because neither create_swap nor close_unfunded references bob_claim_auth.
        let items: Vec<(Role, u32)> = found_with_raw
            .iter()
            .filter(|f| !(f.role == CommonRole::Bob && f.status == CommonSwapStatus::Unfunded))
            .map(|f| (f.role.into(), f.key_index))
            .collect();
        if !items.is_empty() {
            let mut alloc = self
                .key_allocator
                .lock()
                .map_err(|_| CommonError::Other { message: "key allocator mutex poisoned".into() })?;
            alloc.record_on_chain_evidence_batch(&items)?;
        }
        Ok(found_with_raw)
    }

    pub fn recover_bob_swap_terms(
        &self,
        found: CommonFoundSwap,
        candidate_amounts: Vec<u64>,
        max_conf: u32,
    ) -> CommonResult<Option<CommonSwapTerms>> {
        let d = EscrowDeployment::from_verified(&self.verified_pins).map_err(CommonError::from)?;
        let state = EscrowState::decode(&found.raw_state_bytes).map_err(CommonError::from)?;
        let EscrowState::Full(full) = state else {
            return Ok(None);
        };
        let max_c = if max_conf == 0 { 200 } else { max_conf };
        for amount in candidate_amounts {
            if let Some(terms) = recovery::recover_terms(&full, amount, &d.program_id, max_c) {
                return Ok(Some(CommonSwapTerms::from_core(&terms)));
            }
        }
        Ok(None)
    }

    pub fn recover_swap_session(
        &self,
        params: CommonRecoverSwapParams,
        head_store: Option<Arc<dyn HostWalHeadStore>>,
        _wallet: Option<Arc<dyn HostWalletCallback>>,
        two_phase: Option<Arc<dyn HostWalletTwoPhaseCallback>>,
        fee_payer_cb: Option<Arc<dyn HostFeePayerCallback>>,
    ) -> CommonResult<CommonSwapSession> {
        let state = EscrowState::decode(&params.found.raw_state_bytes).map_err(CommonError::from)?;
        let EscrowState::Full(full) = state else {
            return Err(CommonError::Refused {
                message: "recover_swap_session requires a 400-byte full EscrowState".into(),
            });
        };
        // P32-C-P1-4: validate asset_chain_tag via enabled_asset BEFORE rescanning.
        let asset = enabled_asset(full.asset_chain_tag.as_str()).map_err(CommonError::from)?;
        let state_addr = parse_pubkey(&params.found.state_address)?;
        let settle_dest = parse_pubkey(&params.settle_destination)?;
        let session_params = SessionParams::from_verified(
            &self.verified_pins,
            params.target_destination,
            settle_dest,
            params.t0_profile.into(),
        )
        .map_err(CommonError::from)?;
        let escrow_prog = session_params.deployment.program_id;
        let role: Role = params.found.role.into();
        let max_conf = if params.max_conf == 0 { 200 } else { params.max_conf };

        let mut candidates = params.candidate_amounts;
        if role == Role::Bob
            && candidates.is_empty()
            && let Some(tp) = &two_phase
        {
            let seed = self.root.swap_seed();
            let sc = SwapScalars::derive(SwapRole::Bob, &seed.0, &escrow_prog.0, &full.bob_salt)
                .ok_or_else(|| CommonError::Crypto { message: "failed to derive Bob swap scalars".into() })?;
            // P32-C-P1-4: verify derived Bob keys match on-chain S_b and U_b BEFORE
            // calling `incoming_amounts_for_split`.
            if sc.spend_pub() != full.S_b || sc.view_pub() != full.U_b {
                return Err(CommonError::Refused {
                    message: "derived Bob swap keys do not match on-chain EscrowState S_b / U_b".into(),
                });
            }
            let mut v = view_key(&sc.u, &full.U_a, &full.U_a, &full.U_b).map_err(CommonError::from)?;
            let s_sum = split_sum(&full.S_a, &full.S_b).map_err(CommonError::from)?;
            let split_res = SplitAddress::for_prefix(asset.address_prefix, s_sum, &v);
            let mut vk_hex = hex::encode(&v.to_bytes());
            v.zeroize();
            let split = match split_res {
                Ok(s) => s,
                Err(e) => {
                    vk_hex.zeroize();
                    return Err(CommonError::from(e));
                }
            };
            let restore_h = full.zeph_height_hint.saturating_sub(SDK_HINT_RESCAN_MARGIN);
            // P32-C-P1-4: propagate incoming_amounts_for_split errors instead of
            // silently downgrading Bob to partial_terms.
            let lookup_res =
                tp.incoming_amounts_for_split(CommonSplitAddress::from_core(&split), vk_hex.clone(), restore_h);
            vk_hex.zeroize();
            candidates = lookup_res?;
        }

        let matched_terms =
            candidates.into_iter().find_map(|amt| recovery::recover_terms(&full, amt, &escrow_prog, max_conf));

        let swap_id_hex = hex::encode(&full.terms_hash);
        let storage = self
            .open_wal(params.wal_path.as_deref(), params.head_path.as_deref(), swap_id_hex, head_store)
            .map_err(CommonError::from)?;
        let wal_key = *self.root.wal_key();
        let seed = self.root.swap_seed();

        let (session, recovered_full_terms) = match matched_terms {
            Some(terms) => (
                SwapSession::recovered_verified(
                    storage,
                    wal_key,
                    role,
                    terms,
                    params.found.key_index,
                    &seed,
                    &self.verified_pins,
                    &session_params,
                    &mut OsRng,
                )
                .map_err(CommonError::from)?,
                true,
            ),
            None => (
                SwapSession::recovered_from_state_verified(
                    storage,
                    wal_key,
                    role,
                    &full,
                    &state_addr,
                    params.found.key_index,
                    &seed,
                    &self.verified_pins,
                    &session_params,
                    &mut OsRng,
                )
                .map_err(CommonError::from)?,
                false,
            ),
        };
        // P32-F-P2-02 / R3-P32-C-P2-2: durably record on-chain evidence for
        // the recovered swap, skipping (Role::Bob, Status::Unfunded).
        let should_record_evidence = !(role == Role::Bob && full.status == Status::Unfunded);
        if should_record_evidence {
            let mut alloc = self
                .key_allocator
                .lock()
                .map_err(|_| CommonError::Other { message: "key allocator mutex poisoned".into() })?;
            alloc.record_on_chain_evidence(role, params.found.key_index)?;
        }
        let forbid_main = params.forbid_main_account_linkage.unwrap_or(params.settle_shielded);
        Ok(CommonSwapSession::new(SessionInner {
            session,
            root: self.root.clone(),
            verified_pins: self.verified_pins.clone(),
            router: Arc::clone(&self.router),
            clock: Arc::clone(&self.clock),
            key_allocator: Arc::clone(&self.key_allocator),
            key_evidenced_recorded: should_record_evidence,
            recovered_full_terms,
            bound_lock: None,
            settle_shielded: params.settle_shielded,
            forbid_main_account_linkage: forbid_main,
            fee_payer_cb,
            pending_pool_action: None,
            pending_external_action: None,
            issued_cosign_blockhashes: Vec::new(),
            last_deployer_fee_recipient_unpayable: false,
            escrow_funded_seen: false,
        }))
    }

    pub fn router_stats(&self) -> CommonResult<CommonRouterStats> {
        self.router.exec(|router, _, _| Ok(CommonRouterStats::from(router.stats())))
    }

    pub fn calls_per_endpoint(&self) -> CommonResult<Vec<CommonEndpointCallCount>> {
        self.router.exec(|router, _, _| {
            Ok(router
                .calls_per_endpoint()
                .into_iter()
                .map(|(url, calls)| CommonEndpointCallCount { url, calls })
                .collect())
        })
    }
}

#[cfg(all(test, feature = "prover"))]
mod tests {
    use super::*;
    use parnote_sdk_core::note::{burned::BurnedKeys, scan_output_checked};

    #[test]
    fn p32_c_p1_2_zero_lamport_padding_uses_throwaway_key_allowing_origin_receipt() {
        let root = WalletRoot::from_bytes([0x42u8; 64]);
        let sk0 = root.pool_sk(0).unwrap();
        let pk0 = owner_pk(&sk0).unwrap();
        let view_sec = root.note_view_secret_for(0);
        let view_pub = encryption::view_public(&view_sec);
        let mut burned = BurnedKeys::new();
        let addr0 = ShieldedAddress::issue(pk0, 0, view_pub, &burned).unwrap();

        // Slot 0: real 1 SOL deposit output; Slot 1: 0-lamport padding output.
        let (slot0, ct0) = CommonClient::make_output_slot_and_ct(Some(&addr0), 1_000_000_000).unwrap();
        let (slot1, ct1) = CommonClient::make_output_slot_and_ct(None, 0).unwrap();

        assert_eq!(slot0.owner_pk, pk0);
        assert_ne!(slot1.owner_pk, pk0, "0-lamport padding must use throwaway owner_pk");
        let cm0 = commitment(slot0.amount, &slot0.owner_pk, &slot0.blind).unwrap();
        let cm1 = commitment(slot1.amount, &slot1.owner_pk, &slot1.blind).unwrap();

        let owner_keys = vec![(0u32, pk0)];
        let scan0 = scan_output_checked(&view_sec, &owner_keys, &cm0, &ct0, 0, &burned);
        let scan1 = scan_output_checked(&view_sec, &owner_keys, &cm1, &ct1, 1, &burned);
        assert!(scan0.is_some(), "real deposit note must scan cleanly");
        assert!(scan1.is_none(), "0-lamport filler padding must never scan under wallet key_index 0");

        // After spending slot 0, only 1 note exists under key_index 0 -> check_disclosable succeeds!
        let notes_of_key = vec![(cm0, true)];
        check_disclosable(0, &cm0, &notes_of_key, &mut burned).unwrap();
        assert!(burned.is_burned(0));
    }
}
