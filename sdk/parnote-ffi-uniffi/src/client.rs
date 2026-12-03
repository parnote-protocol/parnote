// SPDX-License-Identifier: MIT OR Apache-2.0
//! `ParnoteClient`: thread-safe UniFFI entry point over `parnote-sdk-core`.
//!
//! Enforces `VerifiedPins` on every production constructor (`EscrowDeployment`,
//! `PoolAccounts`, `SessionParams`, `SwapSession`), keeps `!Send` `Router` on
//! a dedicated worker thread (`RouterActor`), and delegates 100% of protocol
//! and security invariants to `parnote-sdk-core`.

use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
};

use parnote_sdk_core::{
    consts::{CT_LEN, FLAG_BIND_FEE_RECIPIENT, SDK_HINT_RESCAN_MARGIN},
    crypto::{
        bn254::{fr_from_wide, fr_to_be},
        ed25519::{SwapRole, SwapScalars, split_sum, view_key},
    },
    escrow::{
        ProfileCheck, deployer_fee,
        ix::{EscrowDeployment, EscrowIxKind},
        state::EscrowState,
    },
    hex,
    keys::{WalletRoot, address},
    mirror::{
        chunk::{ReplayHead, SyncRecord},
        registry::{RegistryPolicy, endpoints_from_nodes, select_weighted, verify_registry},
        roots::select_root,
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
    platform::{Clock, block_on, native::OsRng},
    pool::{
        ExtInputs, PayeeBalances, PoolAccounts, PoolState, TransactArgs, TransactKeys, check_plain_transact, ext_hash,
        pool_state_pda, transact_ix,
    },
    rpc::{Subscription, quorum::account_from_legs},
    solana::{
        build::{TxParams, unsigned},
        pubkey::Pubkey,
    },
    swap::{
        engine::{SessionParams, SwapSession},
        negotiation,
        recovery::{self, Plan},
        wal::Role,
    },
    wallet::SplitAddress,
};
use rand_core::RngCore;
use zeroize::Zeroize;

#[cfg(feature = "devnet")]
use parnote_sdk_core::pins::ProgramPin;
#[cfg(feature = "witnesscalc")]
use parnote_sdk_core::prover::WitnessGenerator;
#[cfg(feature = "prover")]
use parnote_sdk_core::prover::{
    TransactWitness,
    witness::{InputSlot, OutputSlot},
};

use crate::{
    callbacks::{
        CryptoNoteChainWalletCallback, CryptoNoteChainWalletTwoPhaseCallback, FfiClock, FfiWalStorage,
        HttpTransportCallback, MonotonicClockCallback, WalHeadStore,
    },
    error::{FfiResult, ParnoteError, guard_ffi},
    router_actor::RouterActor,
    session::{ParnoteSwapSession, SessionInner},
    types::{
        FfiBroadcastResult, FfiClientConfig, FfiCreateSwapParams, FfiDevnetPinsConfig, FfiEndpointCallCount,
        FfiFeeDisclosure, FfiFoundSwap, FfiOriginReceiptRequest, FfiOwnedNote, FfiPartyOffer, FfiPartyPoks,
        FfiReceiptReport, FfiRecoverSwapParams, FfiRegistrySummary, FfiResumeSwapParams, FfiRole, FfiRouterStats,
        FfiShieldedBalance, FfiSignedTransaction, FfiSplitAddress, FfiSubscriptionMode, FfiSwapTerms, FfiSyncSummary,
        FfiT0Profile, FfiTailVerified, parse_hex_n, parse_pubkey,
    },
    wallet_state::WalletState,
};

/// Main async-safe, thread-safe Parnote v3 mobile FFI client.
#[derive(uniffi::Object)]
pub struct ParnoteClient {
    root: WalletRoot,
    cfg: FfiClientConfig,
    verified_pins: VerifiedPins,
    router: Arc<RouterActor>,
    clock_cb: Option<Arc<dyn MonotonicClockCallback>>,
    wallet_state: Mutex<WalletState>,
}

fn parse_sig64_b58(s: &str) -> FfiResult<[u8; 64]> {
    let b =
        bs58::decode(s).into_vec().map_err(|e| ParnoteError::Encoding { message: format!("signature base58: {e}") })?;
    b.try_into().map_err(|_| ParnoteError::Encoding { message: "signature must be 64 bytes".into() })
}

fn wallet_root_from_mnemonic_or_bytes(
    mnemonic: Option<String>,
    passphrase: String,
    root_bytes: Option<Vec<u8>>,
) -> FfiResult<WalletRoot> {
    match (mnemonic, root_bytes) {
        (Some(phrase), None) => WalletRoot::from_mnemonic(&phrase, &passphrase).map_err(ParnoteError::from),
        (None, Some(mut bytes)) => {
            let arr: [u8; 64] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| ParnoteError::Encoding { message: "wallet root must be 64 bytes".into() })?;
            bytes.zeroize();
            Ok(WalletRoot::from_bytes(arr))
        }
        _ => Err(ParnoteError::Config { message: "provide either mnemonic or 64-byte root_bytes (not both)".into() }),
    }
}

impl ParnoteClient {
    fn init_with_pins(
        root: WalletRoot,
        cfg: FfiClientConfig,
        pins: Pins,
        clock_cb: Option<Arc<dyn MonotonicClockCallback>>,
        http_cb: Option<Arc<dyn HttpTransportCallback>>,
    ) -> FfiResult<Self> {
        let router = Arc::new(RouterActor::spawn(&cfg, clock_cb.clone(), http_cb)?);
        let verified_pins = router.exec(move |r, _, _| block_on(r.verify_pins(&pins)).map_err(ParnoteError::from))?;
        Ok(ParnoteClient { root, cfg, verified_pins, router, clock_cb, wallet_state: Mutex::new(WalletState::new()) })
    }

    fn fetch_pool_state_and_root_history(&self) -> FfiResult<(PoolAccounts, PoolState, Vec<u8>)> {
        let pool_prog = self.verified_pins.pins().pool().program_id;
        let (ps_pda, _) = pool_state_pda(&pool_prog);
        let (ps_bytes, rh_bytes) = self.router.exec(move |router, _, _| {
            let legs = block_on(router.quorum_accounts(&[ps_pda])).map_err(ParnoteError::from)?;
            let ps_data = account_from_legs(&legs, &pool_prog)
                .map_err(ParnoteError::from)?
                .ok_or_else(|| ParnoteError::Rpc { message: "PoolState account missing".into() })?;
            let ps = PoolState::decode(&ps_data).map_err(ParnoteError::from)?;
            let rh_legs = block_on(router.quorum_accounts(&[ps.root_history])).map_err(ParnoteError::from)?;
            let rh_data = account_from_legs(&rh_legs, &pool_prog)
                .map_err(ParnoteError::from)?
                .ok_or_else(|| ParnoteError::Rpc { message: "RootHistory account missing".into() })?;
            Ok((ps_data, rh_data))
        })?;
        let ps = PoolState::decode(&ps_bytes).map_err(ParnoteError::from)?;
        let pool_accounts = PoolAccounts::from_verified(&self.verified_pins, ps.root_history);
        Ok((pool_accounts, ps, rh_bytes))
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
        out0_addr: ShieldedAddress,
        out0_amount: u64,
        out1_addr: ShieldedAddress,
        out1_amount: u64,
        recent_blockhash_b58: &str,
        cu_limit: u32,
        unit_price: u64,
    ) -> FfiResult<FfiSignedTransaction> {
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
            .map_err(|_| ParnoteError::Other { message: "wallet state mutex poisoned".into() })?;
        let local_root = ws.tree.root();
        let (root, root_index) = select_root(&local_root, &ps, Some(&rh_bytes)).map_err(ParnoteError::from)?;
        #[cfg(not(feature = "witnesscalc"))]
        let _ = root_index;

        // Build input slots (0 inputs for deposit, 1-2 spendable notes for transfer/withdraw).
        let needed_from_notes = out0_amount
            .saturating_add(out1_amount)
            .saturating_add(public_out)
            .saturating_add(fee)
            .saturating_sub(public_in);
        let selected = if needed_from_notes > 0 { ws.select_spendable_inputs(needed_from_notes)? } else { Vec::new() };
        let mut input_slots: Vec<InputSlot> = Vec::with_capacity(2);
        let mut in_total: u64 = public_in;
        for sn in selected {
            let sk = self.root.pool_sk(sn.note.key_index).map_err(ParnoteError::from)?;
            let path = ws.tree.path(sn.note.leaf_index).map_err(ParnoteError::from)?;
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
            .map_err(|_| ParnoteError::Other { message: "expected exactly 2 input slots".into() })?;

        let change = in_total
            .checked_sub(out0_amount.saturating_add(public_out).saturating_add(fee))
            .ok_or_else(|| ParnoteError::Refused { message: "value conservation check failed".into() })?;
        let actual_out1 = if out1_amount > 0 { out1_amount } else { change };

        let mut rand_wide = zeroize::Zeroizing::new([0u8; 64]);
        OsRng.fill_bytes(rand_wide.as_mut());
        let blind0 = fr_to_be(&fr_from_wide(&rand_wide));
        OsRng.fill_bytes(rand_wide.as_mut());
        let blind1 = fr_to_be(&fr_from_wide(&rand_wide));
        let ct_0: [u8; CT_LEN] =
            encryption::encrypt(&mut OsRng, &out0_addr.view_pub, out0_amount, &blind0).map_err(ParnoteError::from)?;
        let ct_1: [u8; CT_LEN] =
            encryption::encrypt(&mut OsRng, &out1_addr.view_pub, actual_out1, &blind1).map_err(ParnoteError::from)?;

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
        .map_err(ParnoteError::from)?;

        let outputs = [
            OutputSlot { amount: out0_amount, owner_pk: out0_addr.owner_pk, blind: blind0 },
            OutputSlot { amount: actual_out1, owner_pk: out1_addr.owner_pk, blind: blind1 },
        ];
        let witness = TransactWitness::build(root, inputs, outputs, false, public_in, public_out, fee, eh)
            .map_err(ParnoteError::from)?;

        #[cfg(not(feature = "witnesscalc"))]
        {
            let _ = (&ws, &witness, &pool_accounts, &bh, &cu_limit, &unit_price, &payer, &recipient, &fee_recipient);
            Err(ParnoteError::Prover {
                message: "witnesscalc feature not enabled in this build; enable witnesscalc feature or use build_transact_from_args".into(),
            })
        }
        #[cfg(feature = "witnesscalc")]
        {
            let prover = ws
                .prover
                .as_ref()
                .ok_or_else(|| ParnoteError::Prover { message: "prover not loaded; call load_prover first".into() })?;
            let calc = ws.witness_calc.as_ref().ok_or_else(|| ParnoteError::Prover {
                message: "witness graph not loaded; pass wcd_bytes to load_prover".into(),
            })?;
            let input_json = witness.to_circom_json();
            let mut wires = calc.generate(&input_json).map_err(ParnoteError::from)?;
            let proof = prover.prove_and_wipe(&mut wires, &witness.publics, &mut OsRng).map_err(ParnoteError::from)?;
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
            // Check SIMD-0392 rent floor and off-curve recipient guard on chain before signing.
            let (rent, rec_bal, fee_bal) = self.router.exec(move |router, _, _| {
                let rent = block_on(router.rent_floor()).map_err(ParnoteError::from)?;
                let rb =
                    if public_out > 0 { block_on(router.balance(&recipient)).map_err(ParnoteError::from)? } else { 0 };
                let fb =
                    if fee > 0 { block_on(router.balance(&fee_recipient)).map_err(ParnoteError::from)? } else { 0 };
                Ok((rent, rb, fb))
            })?;
            check_plain_transact(&args, &keys, &PayeeBalances { recipient: rec_bal, fee_recipient: fee_bal }, &rent)
                .map_err(ParnoteError::from)?;

            let ix = transact_ix(&pool_accounts, &args, &keys).map_err(ParnoteError::from)?;
            let tx_params =
                TxParams { fee_payer: payer, recent_blockhash: bh, cu_limit, unit_price, tables: Vec::new() };
            let mut tx = unsigned(&[ix], &tx_params).map_err(ParnoteError::from)?;
            tx.sign(&[&payer_sk]).map_err(ParnoteError::from)?;
            Ok(FfiSignedTransaction {
                wire_bytes: tx.serialize(),
                signature_b58: bs58::encode(tx.signature()).into_string(),
            })
        }
    }
}

#[uniffi::export]
impl ParnoteClient {
    /// Constructs a production mainnet client. Enforces `Pins::mainnet()` and
    /// verifies every pinned program (`--final`, ELF length, ELF SHA-256) on
    /// `>= 2` distinct operators before returning.
    #[uniffi::constructor]
    pub fn new_mainnet(
        mnemonic: Option<String>,
        passphrase: String,
        root_bytes: Option<Vec<u8>>,
        config: FfiClientConfig,
        clock: Option<Arc<dyn MonotonicClockCallback>>,
        http_transport: Option<Arc<dyn HttpTransportCallback>>,
    ) -> FfiResult<Arc<Self>> {
        guard_ffi(|| {
            let root = wallet_root_from_mnemonic_or_bytes(mnemonic, passphrase, root_bytes)?;
            let pins = Pins::mainnet().map_err(ParnoteError::from)?;
            Ok(Arc::new(Self::init_with_pins(root, config, pins, clock, http_transport)?))
        })
    }

    /// Constructs a devnet client (compiled ONLY with the `devnet` feature;
    /// fails closed in production builds). Even in devnet builds, `Router::verify_pins`
    /// STILL verifies every pinned program on chain before minting `VerifiedPins`.
    #[uniffi::constructor]
    pub fn new_devnet(
        mnemonic: Option<String>,
        passphrase: String,
        root_bytes: Option<Vec<u8>>,
        config: FfiClientConfig,
        devnet_pins: FfiDevnetPinsConfig,
        clock: Option<Arc<dyn MonotonicClockCallback>>,
        http_transport: Option<Arc<dyn HttpTransportCallback>>,
    ) -> FfiResult<Arc<Self>> {
        guard_ffi(|| {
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
                let esc_dep = EscrowDeployment::new(escrow_id, devnet_pins.deployer_fee_bps, fee_rec)
                    .map_err(ParnoteError::from)?;
                let pins = Pins::devnet_override(pool_pin, escrow_pin, esc_dep).map_err(ParnoteError::from)?;
                Ok(Arc::new(Self::init_with_pins(root, config, pins, clock, http_transport)?))
            }
            #[cfg(not(feature = "devnet"))]
            {
                let _ = (mnemonic, passphrase, root_bytes, config, devnet_pins, clock, http_transport);
                Err(ParnoteError::Config {
                    message: "devnet feature is disabled in production builds; use new_mainnet".into(),
                })
            }
        })
    }

    /// Upfront compile-time `DEPLOYER_FEE_BPS` from the verified escrow pin.
    pub fn deployer_fee_bps(&self) -> FfiResult<u16> {
        guard_ffi(|| {
            let d = EscrowDeployment::from_verified(&self.verified_pins).map_err(ParnoteError::from)?;
            Ok(d.deployer_fee_bps)
        })
    }

    /// Upfront fee disclosure for a given `payout_lamports` (computed strictly
    /// from `VerifiedPins::escrow_deployment()`).
    pub fn deployer_fee_disclosure(&self, payout_lamports: u64) -> FfiResult<FfiFeeDisclosure> {
        guard_ffi(|| {
            let d = EscrowDeployment::from_verified(&self.verified_pins).map_err(ParnoteError::from)?;
            let fee = deployer_fee(payout_lamports, d.deployer_fee_bps).map_err(ParnoteError::from)?;
            Ok(FfiFeeDisclosure {
                deployer_fee_bps: d.deployer_fee_bps,
                deployer_fee_recipient: d.deployer_fee_recipient.to_base58(),
                payout_lamports,
                deployer_fee_lamports: fee,
            })
        })
    }

    /// Standard Solana main account `m/44'/501'/0'/0'` (base58).
    pub fn wallet_public_solana_address(&self) -> String {
        address(&self.root.solana_main_account()).to_base58()
    }

    /// Generic 32-byte deterministic target-chain wallet seed (ADR-004).
    pub fn derive_target_wallet_seed(&self, chain_tag: String) -> FfiResult<Vec<u8>> {
        guard_ffi(|| {
            let seed = self.root.derive_target_wallet_seed(&chain_tag).map_err(ParnoteError::from)?;
            Ok(seed.to_vec())
        })
    }

    /// Canonical non-zero Ed25519 scalar spend key (`sc_reduce32`) for
    /// CryptoNote chains (`"ZPH"`, `"XMR"`, ADR-004).
    pub fn derive_cryptonote_spend_key(&self, chain_tag: String) -> FfiResult<Vec<u8>> {
        guard_ffi(|| {
            let key = self.root.derive_cryptonote_spend_key(&chain_tag).map_err(ParnoteError::from)?;
            Ok(key.to_vec())
        })
    }

    /// Swap authority address (`alice_refund_auth` or `bob_claim_auth`) at `key_index`.
    pub fn wallet_swap_auth_address(&self, role: FfiRole, key_index: u32) -> String {
        let sk = match role {
            FfiRole::Alice => self.root.alice_refund_auth(key_index),
            FfiRole::Bob => self.root.bob_claim_auth(key_index),
        };
        address(&sk).to_base58()
    }

    /// Issues a shielded address at `key_index` under `view_account`, refusing
    /// burned indices (`BurnedKeys`).
    pub fn wallet_shielded_address(&self, key_index: u32, view_account: u32) -> FfiResult<String> {
        guard_ffi(|| {
            let ws = self
                .wallet_state
                .lock()
                .map_err(|_| ParnoteError::Other { message: "wallet state mutex poisoned".into() })?;
            let sk = self.root.pool_sk(key_index).map_err(ParnoteError::from)?;
            let pk = owner_pk(&sk).map_err(ParnoteError::from)?;
            let view_sec = self.root.note_view_secret_for(view_account);
            let view_pub: [u8; 32] = encryption::view_public(&view_sec);
            let addr = ShieldedAddress::issue(pk, key_index, view_pub, &ws.burned).map_err(ParnoteError::from)?;
            Ok(addr.encode())
        })
    }

    /// Queries the public SOL balance of `wallet_public_solana_address()` (or
    /// an explicit `pubkey_b58`) via the RPC router.
    pub fn public_sol_balance(&self, pubkey_b58: Option<String>) -> FfiResult<u64> {
        guard_ffi(|| {
            let pk = match pubkey_b58 {
                Some(s) => parse_pubkey(&s)?,
                None => address(&self.root.solana_main_account()),
            };
            self.router.exec(move |router, _, _| block_on(router.balance(&pk)).map_err(ParnoteError::from))
        })
    }

    /// Syncs the finalized pool tail from `until_signature`, verifies the sync
    /// accumulator against `>= 2` distinct operators (`Router::sync_tail`),
    /// updates the local Merkle tree, and scans owned notes against `BurnedKeys`.
    pub fn sync_wallet(&self, until_signature: Option<String>, view_accounts: Vec<u32>) -> FfiResult<FfiSyncSummary> {
        guard_ffi(|| {
            let pool_prog = self.verified_pins.pins().pool().program_id;
            let (ps_pda, _) = pool_state_pda(&pool_prog);
            let start_head: ReplayHead = {
                let ws = self
                    .wallet_state
                    .lock()
                    .map_err(|_| ParnoteError::Other { message: "wallet state mutex poisoned".into() })?;
                ws.head
            };
            let (new_head, recs, verified) = self.router.exec(move |router, _, _| {
                block_on(router.sync_tail(&pool_prog, &ps_pda, &start_head, until_signature.as_deref()))
                    .map_err(ParnoteError::from)
            })?;

            let mut ws = self
                .wallet_state
                .lock()
                .map_err(|_| ParnoteError::Other { message: "wallet state mutex poisoned".into() })?;
            let (new_notes, burned_found) = ws.apply_records(&self.root, new_head, &recs, &view_accounts)?;
            Ok(FfiSyncSummary {
                records_applied: recs.len() as u64,
                new_notes_found: new_notes,
                burned_unsafe_found: burned_found,
                next_leaf_index: ws.tree.len(),
                last_slot: new_head.last_slot,
                accumulator_hex: hex::encode(&new_head.acc),
                verified: FfiTailVerified::from(verified),
            })
        })
    }

    /// Current spendable shielded balance and sync progress.
    pub fn shielded_balance(&self) -> FfiResult<FfiShieldedBalance> {
        guard_ffi(|| {
            let ws = self
                .wallet_state
                .lock()
                .map_err(|_| ParnoteError::Other { message: "wallet state mutex poisoned".into() })?;
            Ok(ws.balance())
        })
    }

    /// Lists all unspent owned notes (including safety classification).
    pub fn list_unspent_notes(&self) -> FfiResult<Vec<FfiOwnedNote>> {
        guard_ffi(|| {
            let ws = self
                .wallet_state
                .lock()
                .map_err(|_| ParnoteError::Other { message: "wallet state mutex poisoned".into() })?;
            Ok(ws.unspent_notes())
        })
    }

    /// Loads SHA-256-pinned Groth16 proving key (`transact_pk.ark`) and optional
    /// native witness graph (`transact.wcd`).
    pub fn load_prover(
        &self,
        pk_ark_bytes: Vec<u8>,
        pk_sha256_hex: String,
        wcd_bytes: Option<Vec<u8>>,
        wcd_sha256_hex: Option<String>,
    ) -> FfiResult<()> {
        guard_ffi(|| {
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
                    .map_err(|_| ParnoteError::Other { message: "wallet state mutex poisoned".into() })?;
                ws.load_prover(&pk_ark_bytes, &pk_pin, wcd_bytes, wcd_pin)
            }
            #[cfg(not(feature = "prover"))]
            {
                let _ = (pk_ark_bytes, pk_sha256_hex, wcd_bytes, wcd_sha256_hex);
                Err(ParnoteError::Prover { message: "prover feature is disabled in this build".into() })
            }
        })
    }

    /// Builds and signs a shielded pool `deposit` transaction (`transact` with
    /// `public_in = amount_lamports`, `public_out = 0`) using `PoolAccounts::from_verified`.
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
    ) -> FfiResult<FfiSignedTransaction> {
        guard_ffi(|| {
            #[cfg(feature = "prover")]
            {
                let out_addr_str = self.wallet_shielded_address(out_key_index, view_account)?;
                let out_addr = ShieldedAddress::decode(&out_addr_str).map_err(ParnoteError::from)?;
                let fee_rec = fee_recipient_pubkey.as_deref().map(parse_pubkey).transpose()?;
                let net = amount_lamports
                    .checked_sub(fee_lamports)
                    .ok_or_else(|| ParnoteError::Refused { message: "fee exceeds deposit amount".into() })?;
                self.build_plain_transact_internal(
                    amount_lamports,
                    0,
                    fee_lamports,
                    None,
                    fee_rec,
                    out_addr,
                    net,
                    out_addr,
                    0,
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
                Err(ParnoteError::Prover { message: "prover feature disabled".into() })
            }
        })
    }

    /// Builds and signs a shielded pool `transfer` transaction (`public_in = 0`,
    /// `public_out = 0`) using `PoolAccounts::from_verified`.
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
    ) -> FfiResult<FfiSignedTransaction> {
        guard_ffi(|| {
            #[cfg(feature = "prover")]
            {
                let rec_addr = ShieldedAddress::decode(&recipient_shielded_address).map_err(ParnoteError::from)?;
                let chg_str = self.wallet_shielded_address(change_key_index, view_account)?;
                let chg_addr = ShieldedAddress::decode(&chg_str).map_err(ParnoteError::from)?;
                let fee_rec = fee_recipient_pubkey.as_deref().map(parse_pubkey).transpose()?;
                self.build_plain_transact_internal(
                    0,
                    0,
                    fee_lamports,
                    None,
                    fee_rec,
                    rec_addr,
                    amount_lamports,
                    chg_addr,
                    0,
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
                Err(ParnoteError::Prover { message: "prover feature disabled".into() })
            }
        })
    }

    /// Builds and signs a shielded pool `withdraw` transaction (`public_in = 0`,
    /// `public_out = amount_lamports`) using `PoolAccounts::from_verified`.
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
    ) -> FfiResult<FfiSignedTransaction> {
        guard_ffi(|| {
            #[cfg(feature = "prover")]
            {
                let recipient = parse_pubkey(&recipient_pubkey)?;
                let chg_str = self.wallet_shielded_address(change_key_index, view_account)?;
                let chg_addr = ShieldedAddress::decode(&chg_str).map_err(ParnoteError::from)?;
                let fee_rec = fee_recipient_pubkey.as_deref().map(parse_pubkey).transpose()?;
                self.build_plain_transact_internal(
                    0,
                    amount_lamports,
                    fee_lamports,
                    Some(recipient),
                    fee_rec,
                    chg_addr,
                    0,
                    chg_addr,
                    0,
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
                Err(ParnoteError::Prover { message: "prover feature disabled".into() })
            }
        })
    }

    /// Builds and signs a plain `transact` transaction from externally encoded
    /// `TransactArgs` bytes (enforcing `PoolAccounts::from_verified` and
    /// `check_plain_transact` SIMD-0392 / off-curve guards).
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
    ) -> FfiResult<FfiSignedTransaction> {
        guard_ffi(|| {
            let rh = parse_pubkey(&root_history_pubkey)?;
            let pool = PoolAccounts::from_verified(&self.verified_pins, rh);
            let args = TransactArgs::decode(&transact_args_bytes).map_err(ParnoteError::from)?;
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
                let rent = block_on(router.rent_floor()).map_err(ParnoteError::from)?;
                let rb = if args.public_out > 0 {
                    block_on(router.balance(&recipient)).map_err(ParnoteError::from)?
                } else {
                    0
                };
                let fb = if args.fee > 0 {
                    block_on(router.balance(&fee_recipient)).map_err(ParnoteError::from)?
                } else {
                    0
                };
                Ok((rent, rb, fb))
            })?;
            check_plain_transact(&args, &keys, &PayeeBalances { recipient: rb, fee_recipient: fb }, &rent)
                .map_err(ParnoteError::from)?;
            let ix = transact_ix(&pool, &args, &keys).map_err(ParnoteError::from)?;
            let bh = parse_pubkey(&recent_blockhash_b58)?.0;
            let tx_params =
                TxParams { fee_payer: payer, recent_blockhash: bh, cu_limit, unit_price, tables: Vec::new() };
            let mut tx = unsigned(&[ix], &tx_params).map_err(ParnoteError::from)?;
            tx.sign(&[&payer_sk]).map_err(ParnoteError::from)?;
            Ok(FfiSignedTransaction {
                wire_bytes: tx.serialize(),
                signature_b58: bs58::encode(tx.signature()).into_string(),
            })
        })
    }

    /// Fans out a signed transaction to all eligible safety/quorum endpoints.
    pub fn broadcast_transaction(&self, wire_bytes: Vec<u8>) -> FfiResult<FfiBroadcastResult> {
        guard_ffi(|| {
            self.router.exec(move |router, _, _| {
                let b = block_on(router.broadcast_all(&wire_bytes)).map_err(ParnoteError::from)?;
                Ok(FfiBroadcastResult::from(b))
            })
        })
    }

    /// Subscribes to account notifications via the native pure-Rust `WsConnector`
    /// (`tungstenite` + `rustls` `ring`, zero OpenSSL), automatically falling
    /// back to HTTP polling if no WSS endpoint connects.
    pub fn subscribe_account(&self, account_pubkey: String, commitment: String) -> FfiResult<FfiSubscriptionMode> {
        guard_ffi(|| {
            let pk = parse_pubkey(&account_pubkey)?;
            let payload = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "accountSubscribe",
                "params": [pk.to_base58(), {"encoding": "base64", "commitment": commitment}]
            });
            let req_bytes =
                serde_json::to_vec(&payload).map_err(|e| ParnoteError::Encoding { message: e.to_string() })?;
            self.router.exec(move |router, ws, _| match block_on(router.subscribe_or_poll(ws, &req_bytes, 4_000)) {
                Subscription::Ws { url, .. } => Ok(FfiSubscriptionMode::WsConnected { url }),
                Subscription::Polling { interval_ms } => Ok(FfiSubscriptionMode::PollingFallback { interval_ms }),
                _ => Ok(FfiSubscriptionMode::PollingFallback { interval_ms: 4_000 }),
            })
        })
    }

    /// Fetches a signed `parnote-registry.json` from `config.registry_url`,
    /// verifies its signature, anti-rollback sequence, expiry, and pinned
    /// program confirmations against `VerifiedPins`, and merges selected diverse
    /// community bulk nodes into the live router.
    pub fn fetch_and_merge_registry(
        &self,
        highest_seen_sequence: u64,
        max_nodes: u32,
    ) -> FfiResult<FfiRegistrySummary> {
        guard_ffi(|| {
            let reg_url = self
                .cfg
                .registry_url
                .clone()
                .ok_or_else(|| ParnoteError::Config { message: "registry_url not configured".into() })?;
            let signer_str = self
                .cfg
                .registry_signer_pubkey
                .clone()
                .ok_or_else(|| ParnoteError::Config { message: "registry_signer_pubkey not configured".into() })?;
            let signer = parse_pubkey(&signer_str)?;
            let sdk_pins = self.verified_pins.pins().named_programs();
            let policy = RegistryPolicy { allow_private_urls: self.cfg.allow_private_urls };
            let clock = FfiClock::new(self.clock_cb.clone());
            let now_utc = clock.device_utc();

            self.router.exec_ctx(move |ctx| {
                let resp = ctx
                    .reg_http
                    .fetch_get(&reg_url)
                    .map_err(|e| ParnoteError::Rpc { message: format!("registry fetch: {e:?}") })?;
                if resp.status != 200 {
                    return Err(ParnoteError::Rpc { message: format!("registry HTTP {}", resp.status) });
                }
                let doc: serde_json::Value = serde_json::from_slice(&resp.body)
                    .map_err(|e| ParnoteError::Encoding { message: format!("registry JSON: {e}") })?;
                let reg = verify_registry(&doc, &signer, highest_seen_sequence, now_utc, &sdk_pins, &policy)
                    .map_err(ParnoteError::from)?;
                let chosen = select_weighted(&reg.nodes, max_nodes as usize, now_utc, &mut OsRng);
                let eps = endpoints_from_nodes(&chosen).map_err(ParnoteError::from)?;
                let merged = ctx.merge_registry_endpoints(eps)?;
                Ok(FfiRegistrySummary {
                    sequence: reg.sequence,
                    expires_at: reg.expires_at,
                    nodes_merged: merged,
                    confirmed_pins: reg.confirmed_pins,
                })
            })
        })
    }

    /// Generates a canonical Read-Only Origin Receipt v1 (enforcing
    /// `check_disclosable` finalized-spend + `target_cm` checks and burning
    /// disclosed key indices in `BurnedKeys`).
    pub fn generate_origin_receipt(&self, req: FfiOriginReceiptRequest) -> FfiResult<Vec<u8>> {
        guard_ffi(|| {
            let pool_program = self.verified_pins.pins().pool().program_id;
            let target = parse_sig64_b58(&req.target_sig_b58)?;
            let challenge: [u8; 32] = match (&req.challenge_hex, req.sign_with_depositor_main_key) {
                (Some(h), true) => parse_hex_n(h)?,
                (Some(h), false) => {
                    let b: [u8; 32] = parse_hex_n(h)?;
                    if b != [0u8; 32] {
                        return Err(ParnoteError::Refused {
                            message: "unattested Origin Receipt must have all-zero challenge".into(),
                        });
                    }
                    b
                }
                (None, _) => [0u8; 32],
            };

            let mut ws = self
                .wallet_state
                .lock()
                .map_err(|_| ParnoteError::Other { message: "wallet state mutex poisoned".into() })?;

            let mut notes = Vec::with_capacity(req.notes.len());
            for n in &req.notes {
                let created_in = parse_sig64_b58(&n.created_in_sig_b58)?;
                let blind: [u8; 32] = parse_hex_n(&n.blind_hex)?;
                let sk = self.root.pool_sk(n.key_index).map_err(ParnoteError::from)?;
                let pk = owner_pk(&sk).map_err(ParnoteError::from)?;
                let target_cm = commitment(n.amount, &pk, &blind).map_err(ParnoteError::from)?;

                let notes_of_key: Vec<([u8; 32], bool)> = ws
                    .notes
                    .iter()
                    .filter(|tn| tn.note.key_index == n.key_index)
                    .map(|tn| (tn.note.cm, ws.spent_nfs.contains(&tn.nullifier)))
                    .collect();
                check_disclosable(n.key_index, &target_cm, &notes_of_key, &mut ws.burned)
                    .map_err(ParnoteError::from)?;

                let ct_disclosure = if n.include_ct_disclosure {
                    let rec =
                        ws.records.iter().find(|r| r.cm_0 == target_cm || r.cm_1 == target_cm).ok_or_else(|| {
                            ParnoteError::Refused {
                                message: "cannot derive ciphertext disclosure: note record not synced".into(),
                            }
                        })?;
                    let ct = if rec.cm_0 == target_cm { &rec.ct_0 } else { &rec.ct_1 };
                    let view_sec = self.root.note_view_secret_for(n.view_account);
                    let view_pub = encryption::view_public(&view_sec);
                    let shared = encryption::disclosure_key(&view_sec, ct)
                        .ok_or_else(|| ParnoteError::Crypto { message: "low-order ciphertext epk".into() })?;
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
                use ed25519_dalek::Signer;
                let sig = dep_sk.sign(&receipt.binding()).to_bytes();
                receipt.attestation = Some((dep_pk, sig));
            }
            Ok(receipt.encode())
        })
    }

    /// Verifies a Read-Only Origin Receipt v1 using `Router::quorum_transaction`
    /// (`>= 2` distinct operators) matched against mirror-verified sync records
    /// (`QuorumChainView`) and `VerifiedPins`.
    pub fn verify_origin_receipt(
        &self,
        receipt_bytes: Vec<u8>,
        expected_challenge_hex: Option<String>,
    ) -> FfiResult<FfiReceiptReport> {
        guard_ffi(|| {
            let receipt = OriginReceipt::decode(&receipt_bytes).map_err(ParnoteError::from)?;
            let pool_program = self.verified_pins.pins().pool().program_id;
            let challenge: Option<[u8; 32]> = match expected_challenge_hex {
                Some(h) => Some(parse_hex_n(&h)?),
                None => None,
            };

            // Collect every distinct transaction signature referenced by the receipt.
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
                    .map_err(|_| ParnoteError::Other { message: "wallet state mutex poisoned".into() })?;
                ws.records.clone()
            };

            let tx_jsons = self.router.exec(move |router, _, _| {
                let mut out = Vec::with_capacity(sig_strings.len());
                for s in sig_strings {
                    let v = block_on(router.quorum_transaction(&s)).map_err(ParnoteError::from)?;
                    out.push(v);
                }
                Ok(out)
            })?;

            let mut view = QuorumChainView::new();
            for tx_json in &tx_jsons {
                view.add_quorum_transaction(tx_json, &pool_program, &records).map_err(ParnoteError::from)?;
            }
            let cx = VerifyContext { pool_program: &pool_program, challenge };
            let report = verify_receipt_core(&receipt, &view, &cx).map_err(ParnoteError::from)?;
            Ok(FfiReceiptReport::from(report))
        })
    }

    /// Generates a fresh swap offer `(S, U, salt)` for `role` against the
    /// verified escrow deployment.
    pub fn new_swap_offer(&self, role: FfiRole) -> FfiResult<FfiPartyOffer> {
        guard_ffi(|| {
            let d = EscrowDeployment::from_verified(&self.verified_pins).map_err(ParnoteError::from)?;
            let seed = self.root.swap_seed();
            Ok(negotiation::new_offer(role.into(), &seed, &d.program_id, &mut OsRng).into())
        })
    }

    /// Generates both context-bound PoKs for `role` over `terms`.
    pub fn prove_swap_keys(&self, role: FfiRole, terms: FfiSwapTerms) -> FfiResult<FfiPartyPoks> {
        guard_ffi(|| {
            let d = EscrowDeployment::from_verified(&self.verified_pins).map_err(ParnoteError::from)?;
            let core_terms = terms.to_core()?;
            let seed = self.root.swap_seed();
            let poks = negotiation::prove_keys(role.into(), &seed, &core_terms, &d.program_id, &mut OsRng)
                .map_err(ParnoteError::from)?;
            Ok(FfiPartyPoks::from_core(&poks))
        })
    }

    /// Validates agreed terms against Section 6.4 item 10 profile floors, curve
    /// rules, own keys, and counterparty PoKs using the verified deployment's
    /// `deployer_fee_bps` and live RPC `rent_floor()`.
    pub fn check_agreed_terms(
        &self,
        own_role: FfiRole,
        terms: FfiSwapTerms,
        counterparty_poks: FfiPartyPoks,
        t0_profile: FfiT0Profile,
        target_tip: u64,
        now_hi: i64,
    ) -> FfiResult<()> {
        guard_ffi(|| {
            let d = EscrowDeployment::from_verified(&self.verified_pins).map_err(ParnoteError::from)?;
            let core_terms = terms.to_core()?;
            let cp = counterparty_poks.to_core()?;
            let rent = self.router.exec(|router, _, _| block_on(router.rent_floor()).map_err(ParnoteError::from))?;
            let floors = ProfileCheck {
                now_hi,
                target_tip,
                profile: t0_profile.into(),
                deployer_fee_bps: d.deployer_fee_bps,
                rent_min_0: rent.lamports(),
            };
            let seed = self.root.swap_seed();
            negotiation::check_agreed_terms(own_role.into(), &seed, &core_terms, &d.program_id, &cp, &floors)
                .map_err(ParnoteError::from)
        })
    }

    /// Creates a new WAL-backed swap session using `SessionParams::from_verified`
    /// and `SwapSession::create_verified` (with separated `.head` path or
    /// host-supplied `WalHeadStore` callback).
    pub fn open_swap_session(
        &self,
        params: FfiCreateSwapParams,
        head_store: Option<Arc<dyn WalHeadStore>>,
    ) -> FfiResult<Arc<ParnoteSwapSession>> {
        guard_ffi(|| {
            let core_terms = params.terms.to_core()?;
            let settle_dest = parse_pubkey(&params.settle_destination)?;
            let session_params = SessionParams::from_verified(
                &self.verified_pins,
                params.target_destination,
                settle_dest,
                params.t0_profile.into(),
            )
            .map_err(ParnoteError::from)?;
            let addrs = core_terms.addresses(&session_params.deployment.program_id);
            let swap_id_hex = hex::encode(&addrs.terms_hash);
            let storage =
                FfiWalStorage::open(params.wal_path.as_deref(), params.head_path.as_deref(), swap_id_hex, head_store)
                    .map_err(ParnoteError::from)?;
            let wal_key = *self.root.wal_key();
            let seed = self.root.swap_seed();
            let opening = params.opening.map(EscrowIxKind::from);
            let session = SwapSession::create_verified(
                storage,
                wal_key,
                params.role.into(),
                core_terms,
                params.key_index,
                opening,
                &seed,
                &self.verified_pins,
                &session_params,
                &mut OsRng,
            )
            .map_err(ParnoteError::from)?;
            Ok(Arc::new(ParnoteSwapSession::new(SessionInner {
                session,
                root: self.root.clone(),
                verified_pins: self.verified_pins.clone(),
                router: self.router.clone(),
                clock_cb: self.clock_cb.clone(),
                recovered_full_terms: false,
                bound_lock: None,
            })))
        })
    }

    /// Resumes an existing swap session from its encrypted WAL using
    /// `SessionParams::from_verified` and `SwapSession::resume_verified`
    /// (verifying the separated `.head` anti-rollback commitment).
    pub fn resume_swap_session(
        &self,
        params: FfiResumeSwapParams,
        head_store: Option<Arc<dyn WalHeadStore>>,
    ) -> FfiResult<Arc<ParnoteSwapSession>> {
        guard_ffi(|| {
            let swap_id: [u8; 32] = parse_hex_n(&params.swap_id_hex)?;
            let settle_dest = parse_pubkey(&params.settle_destination)?;
            let session_params = SessionParams::from_verified(
                &self.verified_pins,
                params.target_destination,
                settle_dest,
                params.t0_profile.into(),
            )
            .map_err(ParnoteError::from)?;
            let storage = FfiWalStorage::open(
                Some(&params.wal_path),
                params.head_path.as_deref(),
                params.swap_id_hex,
                head_store,
            )
            .map_err(ParnoteError::from)?;
            let wal_key = *self.root.wal_key();
            let seed = self.root.swap_seed();
            let session = SwapSession::resume_verified(
                storage,
                wal_key,
                swap_id,
                &seed,
                &self.verified_pins,
                &session_params,
                &mut OsRng,
            )
            .map_err(ParnoteError::from)?;
            let full_terms = !session.has_partial_terms();
            Ok(Arc::new(ParnoteSwapSession::new(SessionInner {
                session,
                root: self.root.clone(),
                verified_pins: self.verified_pins.clone(),
                router: self.router.clone(),
                clock_cb: self.clock_cb.clone(),
                recovered_full_terms: full_terms,
                bound_lock: None,
            })))
        })
    }

    /// Seed-only recovery scan across both roles (`ESCROW_ED25519.md` Section 11,
    /// using `VerifiedPins::escrow_deployment()` and `recovery::scan` + `recovery::plan`).
    pub fn scan_seed_only_recovery(
        &self,
        target_destination: String,
        gap_limit: Option<u32>,
    ) -> FfiResult<Vec<FfiFoundSwap>> {
        guard_ffi(|| {
            let d = EscrowDeployment::from_verified(&self.verified_pins).map_err(ParnoteError::from)?;
            let escrow_prog = d.program_id;
            let root = self.root.clone();
            let found_with_raw = self.router.exec(move |router, _, _| {
                let list =
                    block_on(recovery::scan(router, &escrow_prog, &root, gap_limit)).map_err(ParnoteError::from)?;
                let mut out = Vec::with_capacity(list.len());
                for f in list {
                    let legs = block_on(router.quorum_accounts(&[f.state_address])).map_err(ParnoteError::from)?;
                    let raw = account_from_legs(&legs, &escrow_prog).map_err(ParnoteError::from)?.unwrap_or_default();
                    let plan = recovery::plan(&f, &root, &escrow_prog, &target_destination).unwrap_or(Plan::Nothing);
                    out.push(FfiFoundSwap::from_core(&f, raw, plan));
                }
                Ok(out)
            })?;
            Ok(found_with_raw)
        })
    }

    /// `R3-C-I-1` Bob seed-only recovery helper: tests each candidate amount
    /// with `recovery::recover_terms(&full, amount, &escrow_program, max_conf)`
    /// against `full.terms_hash`, returning the exact `SwapTerms` on match.
    pub fn recover_bob_swap_terms(
        &self,
        found: FfiFoundSwap,
        candidate_amounts: Vec<u64>,
        max_conf: u32,
    ) -> FfiResult<Option<FfiSwapTerms>> {
        guard_ffi(|| {
            let d = EscrowDeployment::from_verified(&self.verified_pins).map_err(ParnoteError::from)?;
            let state = EscrowState::decode(&found.raw_state_bytes).map_err(ParnoteError::from)?;
            let EscrowState::Full(full) = state else {
                return Ok(None);
            };
            let max_c = if max_conf == 0 { 200 } else { max_conf };
            for amount in candidate_amounts {
                if let Some(terms) = recovery::recover_terms(&full, amount, &d.program_id, max_c) {
                    return Ok(Some(FfiSwapTerms::from_core(&terms)));
                }
            }
            Ok(None)
        })
    }

    /// Restores a live swap session from seed-only recovery using `VerifiedPins`:
    ///
    /// For Bob (`R3-C-I-1`), tests `candidate_amounts` (or queries
    /// `two_phase.incoming_amounts_for_split` for the derived `(S, V)` split
    /// address when `candidate_amounts` is empty) via `recovery::recover_terms`
    /// against `full.terms_hash` FIRST, opening `SwapSession::recovered_verified`
    /// with full dust-immune terms on match and falling back to
    /// `SwapSession::recovered_from_state_verified` only when no candidate matches.
    pub fn recover_swap_session(
        &self,
        params: FfiRecoverSwapParams,
        head_store: Option<Arc<dyn WalHeadStore>>,
        _wallet: Option<Arc<dyn CryptoNoteChainWalletCallback>>,
        two_phase: Option<Arc<dyn CryptoNoteChainWalletTwoPhaseCallback>>,
    ) -> FfiResult<Arc<ParnoteSwapSession>> {
        guard_ffi(|| {
            let state = EscrowState::decode(&params.found.raw_state_bytes).map_err(ParnoteError::from)?;
            let EscrowState::Full(full) = state else {
                return Err(ParnoteError::Refused {
                    message: "recover_swap_session requires a 400-byte full EscrowState".into(),
                });
            };
            let state_addr = parse_pubkey(&params.found.state_address)?;
            let settle_dest = parse_pubkey(&params.settle_destination)?;
            let session_params = SessionParams::from_verified(
                &self.verified_pins,
                params.target_destination,
                settle_dest,
                params.t0_profile.into(),
            )
            .map_err(ParnoteError::from)?;
            let escrow_prog = session_params.deployment.program_id;
            let role: Role = params.found.role.into();
            let max_conf = if params.max_conf == 0 { 200 } else { params.max_conf };

            let mut candidates = params.candidate_amounts;
            if role == Role::Bob
                && candidates.is_empty()
                && let Some(tp) = &two_phase
                && let Some(asset) =
                    parnote_sdk_core::adapters::escrow_ed25519::asset_info(full.asset_chain_tag.as_str())
                && let Some(sc) =
                    SwapScalars::derive(SwapRole::Bob, &self.root.swap_seed().0, &escrow_prog.0, &full.bob_salt)
                && let Ok(v) = view_key(&sc.u, &full.U_a, &full.U_a, &full.U_b)
                && let Ok(s_sum) = split_sum(&full.S_a, &full.S_b)
                && let Ok(split) = SplitAddress::for_prefix(asset.address_prefix, s_sum, &v)
            {
                let restore_h = full.zeph_height_hint.saturating_sub(SDK_HINT_RESCAN_MARGIN);
                if let Ok(found_amounts) = tp.incoming_amounts_for_split(
                    FfiSplitAddress::from_core(&split),
                    hex::encode(&v.to_bytes()),
                    restore_h,
                ) {
                    candidates = found_amounts;
                }
            }

            let matched_terms =
                candidates.into_iter().find_map(|amt| recovery::recover_terms(&full, amt, &escrow_prog, max_conf));

            let swap_id_hex = hex::encode(&full.terms_hash);
            let storage =
                FfiWalStorage::open(params.wal_path.as_deref(), params.head_path.as_deref(), swap_id_hex, head_store)
                    .map_err(ParnoteError::from)?;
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
                    .map_err(ParnoteError::from)?,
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
                    .map_err(ParnoteError::from)?,
                    false,
                ),
            };
            Ok(Arc::new(ParnoteSwapSession::new(SessionInner {
                session,
                root: self.root.clone(),
                verified_pins: self.verified_pins.clone(),
                router: self.router.clone(),
                clock_cb: self.clock_cb.clone(),
                recovered_full_terms,
                bound_lock: None,
            })))
        })
    }

    /// Router diagnostics: cache hits, inserts, failovers, and rate limits.
    pub fn router_stats(&self) -> FfiResult<FfiRouterStats> {
        guard_ffi(|| self.router.exec(|router, _, _| Ok(FfiRouterStats::from(router.stats()))))
    }

    /// Per-endpoint RPC call counts (diagnostics and failover tests).
    pub fn calls_per_endpoint(&self) -> FfiResult<Vec<FfiEndpointCallCount>> {
        guard_ffi(|| {
            self.router.exec(|router, _, _| {
                Ok(router
                    .calls_per_endpoint()
                    .into_iter()
                    .map(|(url, calls)| FfiEndpointCallCount { url, calls })
                    .collect())
            })
        })
    }
}
