// SPDX-License-Identifier: MIT OR Apache-2.0
//! # `parnote-sdk-wasm`
//!
//! Thin `wasm-bindgen` binding of the Parnote v3 client for the static
//! browser wallet (`web/`). It plays the role `parnote-ffi-uniffi` and
//! `parnote-ffi-frb` play on mobile: every protocol decision lives in
//! `parnote-ffi-common` (the shared mobile client: pins, router, wallet sync,
//! transaction building, proving, swap sessions), `parnote-sdk-core` and
//! `parnote-oracle-verify`. This crate converts types and supplies the
//! browser host (`host`), nothing more.
//!
//! **Worker confinement.** The module is instantiated only inside one
//! dedicated Worker. [`WasmWallet`] keeps the 64-byte root, the recovery
//! phrase and every derived key in Rust memory; JavaScript holds an opaque
//! handle. The Worker posts public data and signatures to the page, the
//! recovery phrase only on an explicit, password re-authenticated export,
//! and (encrypted wallet file export only) authenticated ciphertext bytes.
//!
//! | Export | Forwards to |
//! | :--- | :--- |
//! | [`WasmWallet`] | `keys` (BIP-39, Section 8.1 external root, `ADR-004`), [`vault`], [`wallet_file`] (`parnote-wallet-v1`) |
//! | [`WasmClient`] | `parnote_ffi_common::client::CommonClient` |
//! | `derivation_message`, `classify_wallet_signature` | `keys::external` (Section 8.1) |
//! | `quorum_gate`, `split_bearer_url` | `rpc::{max_diverse_legs, host_key, validate_endpoint_url}` |
//! | `verify_oracle_snapshot` | `parnote_oracle_verify::snapshot` (pinned Devnet root) |
//! | `negotiate_oracle_memo`, `claim_memo_allowed` | `ADR-005` (`ffi-common`, `swap::oracle_memo`) |
//! | `lock_verdict_dual` | `ffi-common::evaluate_lock_verdict_dual` (Section 10.2) |
//! | `verify_build_manifest`, `check_artifact` | signed web build manifest (signer and features pinned per build) |
//! | [`WasmSwapSession`], `WasmClient::swap*` | `ffi-common::session::CommonSwapSession` (browser step driver, [`swap`]) |
//! | `checkMakerQuote`, `makerInitBody`, `solveMakerPow`, `checkMakerInit`, `makerConfirmBody` | `spec/MAKER_API.md` taker side ([`negotiate`]) |
//! | `zephyrLockVerdict` | `ffi-common::evaluate_lock_verdict{,_dual}` over the browser wallet's history ([`zephyr_view`]) |

#![forbid(unsafe_code)]

pub mod host;
pub mod negotiate;
pub mod profile;
pub mod pure;
pub mod swap;
pub mod vault;
pub mod wallet_file;
pub mod zephyr_view;

pub use swap::WasmSwapSession;

use std::sync::Arc;

use js_sys::Uint8Array;
use parnote_ffi_common::{
    client::CommonClient,
    types::{CommonClientConfig, CommonEndpointConfig, CommonTailVerified},
};
use parnote_sdk_core::{consts::CU_TRANSACT_PATH_LIMIT, keys::WalletRoot, prover::pins::DEVNET_PK_ARK_SHA256};
use serde_json::{Value, json};
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, Zeroizing};

use crate::{host::JsHost, vault::SecretKind};

fn err(msg: impl core::fmt::Display) -> JsError {
    JsError::new(&msg.to_string())
}

fn coded(code: &str, msg: impl core::fmt::Display) -> JsError {
    JsError::new(&format!("{code}: {msg}"))
}

fn file_err(e: wallet_file::FileError) -> JsError {
    coded(e.code(), e.message())
}

/// Crate version and pinned profile (public data only).
#[wasm_bindgen(js_name = buildInfo)]
pub fn build_info() -> String {
    json!({ "sdk_version": parnote_ffi_common::sdk_version(), "crate_version": env!("CARGO_PKG_VERSION"),
            "profile": profile::profile_json() })
    .to_string()
}

// ------------------------------------------------------------------ wallet -

/// The secrets of an unlocked wallet (zeroized on drop).
struct UnlockedWallet {
    kind: SecretKind,
    root: Zeroizing<[u8; 64]>,
    phrase: Zeroizing<String>,
    sealed: Vec<u8>,
}

/// The wallet handle. Secrets never leave this object except through
/// [`WasmWallet::export_phrase`] and [`WasmWallet::export_zephyr_spend_key`],
/// both of which re-check the password. After [`WasmWallet::lock`] the
/// secrets are gone and every method fails closed with `LOCKED`.
///
/// Secret inputs (passwords, phrases, passphrases) are taken as owned
/// `String`s and wrapped in `Zeroizing` at once, so the copy wasm-bindgen
/// makes in linear memory is wiped instead of merely freed.
#[wasm_bindgen]
pub struct WasmWallet {
    inner: Option<UnlockedWallet>,
}

impl core::fmt::Debug for WasmWallet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WasmWallet")
            .field("kind", &self.inner.as_ref().map(|u| u.kind))
            .field("locked", &self.inner.is_none())
            .finish_non_exhaustive()
    }
}

fn locked() -> JsError {
    coded("LOCKED", "the wallet is locked; unlock it first")
}

impl WasmWallet {
    fn unlocked(&self) -> Result<&UnlockedWallet, JsError> {
        self.inner.as_ref().ok_or_else(locked)
    }

    fn root(&self) -> Result<WalletRoot, JsError> {
        Ok(WalletRoot::from_bytes(*self.unlocked()?.root))
    }

    /// The root bytes for [`WasmClient::new`] (fails closed when locked).
    fn root_bytes(&self) -> Result<Zeroizing<Vec<u8>>, JsError> {
        Ok(Zeroizing::new(self.unlocked()?.root.to_vec()))
    }

    fn reauth(&self, password: &str) -> Result<vault::Opened, JsError> {
        let u = self.unlocked()?;
        let o = vault::open(&u.sealed, password).map_err(|e| coded("REAUTH_FAILED", e))?;
        if *o.root != *u.root {
            return Err(coded("REAUTH_FAILED", "the vault does not belong to this wallet"));
        }
        Ok(o)
    }

    fn from_parts(kind: SecretKind, phrase: &str, root: &[u8; 64], password: &str) -> Result<WasmWallet, JsError> {
        let sealed = vault::seal(&mut rand_core::OsRng, password, kind, phrase, root).map_err(|e| coded("VAULT", e))?;
        Ok(WasmWallet {
            inner: Some(UnlockedWallet {
                kind,
                root: Zeroizing::new(*root),
                phrase: Zeroizing::new(phrase.to_owned()),
                sealed,
            }),
        })
    }

    fn restore_normalized(phrase: &str, password: &str) -> Result<WasmWallet, JsError> {
        let normalized = Zeroizing::new(phrase.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase());
        let root = WalletRoot::from_mnemonic(&normalized, "").map_err(|e| coded("BAD_PHRASE", e))?;
        Self::from_parts(SecretKind::Mnemonic, &normalized, root.as_bytes(), password)
    }
}

#[wasm_bindgen]
impl WasmWallet {
    /// A fresh 24-word wallet sealed under `password`.
    pub fn create(password: String) -> Result<WasmWallet, JsError> {
        let password = Zeroizing::new(password);
        let phrase = parnote_sdk_core::keys::generate_mnemonic(&mut rand_core::OsRng);
        Self::restore_normalized(&phrase, &password)
    }

    /// Restores from a BIP-39 phrase (no BIP-39 passphrase in the web wallet).
    pub fn restore(phrase: String, password: String) -> Result<WasmWallet, JsError> {
        let (phrase, password) = (Zeroizing::new(phrase), Zeroizing::new(password));
        Self::restore_normalized(&phrase, &password)
    }

    /// Opens a sealed vault blob (the inner layer; the Worker strips the
    /// WebCrypto layer first).
    pub fn unlock(sealed: &[u8], password: String) -> Result<WasmWallet, JsError> {
        let password = Zeroizing::new(password);
        let o = vault::open(sealed, &password).map_err(|e| coded("UNLOCK_FAILED", e))?;
        Ok(WasmWallet {
            inner: Some(UnlockedWallet {
                kind: o.kind,
                root: Zeroizing::new(*o.root),
                phrase: o.phrase.clone(),
                sealed: sealed.to_vec(),
            }),
        })
    }

    /// Section 8.1 external-wallet root from two `signMessage` results. Fails
    /// with `OFFCHAIN_ENVELOPE`, `BAD_SIGNATURE`, `PASSPHRASE_REQUIRED`,
    /// `NON_DETERMINISTIC` or `REFUSED`.
    #[wasm_bindgen(js_name = fromExternal)]
    pub fn from_external(
        wallet_b58: &str,
        sig1: &[u8],
        sig2: &[u8],
        passphrase: Option<String>,
        allow_signature_only: bool,
        password: String,
    ) -> Result<WasmWallet, JsError> {
        let password = Zeroizing::new(password);
        let passphrase = passphrase.map(Zeroizing::new);
        // The shared mobile path takes the passphrase by value; hand it a
        // copy and wipe ours.
        let pass = passphrase.as_ref().map(|p| p.as_str().to_owned());
        match pure::external_root(wallet_b58, sig1, sig2, pass, allow_signature_only) {
            pure::ExternalRoot::Refused { code, message } => Err(coded(code, message)),
            pure::ExternalRoot::Root(r) => {
                let mut root = Zeroizing::new([0u8; 64]);
                root.copy_from_slice(&r);
                Self::from_parts(SecretKind::ExternalRoot, "", &root, &password)
            }
        }
    }

    /// The sealed vault blob to persist (wrapped again by the Worker).
    pub fn sealed(&self) -> Result<Vec<u8>, JsError> {
        Ok(self.unlocked()?.sealed.clone())
    }

    /// `"mnemonic"` or `"external"`.
    pub fn kind(&self) -> Result<String, JsError> {
        Ok(match self.unlocked()?.kind {
            SecretKind::Mnemonic => "mnemonic".into(),
            SecretKind::ExternalRoot => "external".into(),
        })
    }

    /// `true` once [`Self::lock`] has run (every other method then fails
    /// with `LOCKED`).
    #[wasm_bindgen(js_name = isLocked)]
    pub fn is_locked(&self) -> bool {
        self.inner.is_none()
    }

    /// The derived main Solana account (`m/44'/501'/0'/0'`).
    #[wasm_bindgen(js_name = solanaAddress)]
    pub fn solana_address(&self) -> Result<String, JsError> {
        Ok(parnote_sdk_core::keys::address(&self.root()?.solana_main_account()).to_base58())
    }

    /// Checks the password without exporting anything (re-authentication).
    #[wasm_bindgen(js_name = checkPassword)]
    pub fn check_password(&self, password: String) -> bool {
        let password = Zeroizing::new(password);
        self.reauth(&password).is_ok()
    }

    /// The recovery phrase, after re-authentication. External-wallet roots
    /// have no phrase (they are re-derived from the wallet and passphrase).
    #[wasm_bindgen(js_name = exportPhrase)]
    pub fn export_phrase(&self, password: String) -> Result<String, JsError> {
        let password = Zeroizing::new(password);
        let o = self.reauth(&password)?;
        if o.kind != SecretKind::Mnemonic {
            return Err(coded("NO_PHRASE", "a wallet-derived root has no recovery phrase"));
        }
        Ok(o.phrase.as_str().to_owned())
    }

    /// `ADR-004` one-way export: the canonical Zephyr private spend key
    /// derived from this root (`"ZPH"` chain tag), after re-authentication.
    /// Importing it elsewhere never leads back to this Parnote wallet.
    #[wasm_bindgen(js_name = exportZephyrSpendKey)]
    pub fn export_zephyr_spend_key(&self, password: String) -> Result<String, JsError> {
        let password = Zeroizing::new(password);
        self.reauth(&password)?;
        let k = self.root()?.derive_cryptonote_spend_key(pure::ADR004_CHAIN_TAG_ZPH).map_err(err)?;
        Ok(parnote_sdk_core::hex::encode(k.as_ref()))
    }

    /// `parnote-wallet-v1` export ([`wallet_file`]): a local phrase wallet
    /// only (`NO_FILE_EXPORT` for a wallet derived from a Solana wallet).
    /// Re-authenticates by actually opening the stored vault (its derived key
    /// is wiped and freed when that returns, and the opened secrets right
    /// after), then derives the file key with a fresh salt and seals the
    /// inner vault record. Returns ciphertext only.
    #[wasm_bindgen(js_name = exportFile)]
    pub fn export_file(&self, password: String) -> Result<Uint8Array, JsError> {
        let password = Zeroizing::new(password);
        let u = self.unlocked()?;
        wallet_file::export_allowed(u.kind, &password).map_err(file_err)?;
        drop(self.reauth(&password)?);
        let address = self.solana_address()?;
        let file = wallet_file::seal(&mut rand_core::OsRng, &password, &u.sealed, &address).map_err(file_err)?;
        Ok(Uint8Array::from(file.as_slice()))
    }

    /// `parnote-wallet-v1` import: every check of [`wallet_file::import`]
    /// (strict schema and bounds, AEAD, inner vault, the derived address
    /// equal to the authenticated header address) before a wallet exists.
    /// Nothing is persisted here: the Worker applies its overwrite guard and
    /// stores the returned wallet's vault record.
    #[wasm_bindgen(js_name = importFile)]
    pub fn import_file(file: &[u8], password: String) -> Result<WasmWallet, JsError> {
        let password = Zeroizing::new(password);
        let im = wallet_file::import(file, &password).map_err(file_err)?;
        Ok(WasmWallet {
            inner: Some(UnlockedWallet {
                kind: im.opened.kind,
                root: Zeroizing::new(*im.opened.root),
                phrase: im.opened.phrase.clone(),
                sealed: im.sealed.to_vec(),
            }),
        })
    }

    /// Wipes the secrets now (also done on drop); afterwards every call fails
    /// closed with `LOCKED`.
    pub fn lock(&mut self) {
        if let Some(mut u) = self.inner.take() {
            u.root.zeroize();
            u.phrase.zeroize();
            u.sealed.zeroize();
        }
    }
}

// ------------------------------------------------------------------ client -

/// The browser client: `CommonClient` over the Worker host.
#[wasm_bindgen]
pub struct WasmClient {
    inner: CommonClient,
    host: JsHost,
    gate: Value,
}

impl core::fmt::Debug for WasmClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WasmClient").finish_non_exhaustive()
    }
}

impl Drop for WasmClient {
    fn drop(&mut self) {
        self.host.release();
    }
}

fn endpoints_from_json(s: &str) -> Result<Vec<CommonEndpointConfig>, JsError> {
    let v: Value = serde_json::from_str(s).map_err(|e| coded("CONFIG", e))?;
    let arr = v.as_array().ok_or_else(|| coded("CONFIG", "endpoints must be an array"))?;
    arr.iter()
        .map(|e| {
            let st = |k: &str| e.get(k).and_then(Value::as_str).map(String::from);
            Ok(CommonEndpointConfig {
                url: st("url").ok_or_else(|| coded("CONFIG", "endpoint url"))?,
                wss_url: None,
                operator_id: st("operator_id").ok_or_else(|| coded("CONFIG", "endpoint operator_id"))?,
                caps: e
                    .get("caps")
                    .and_then(Value::as_array)
                    .map(|c| c.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                    .unwrap_or_default(),
                rps_cap: e.get("rps_cap").and_then(Value::as_u64).unwrap_or(4) as u32,
                daily_budget: None,
                monthly_budget: None,
                bearer_token: st("bearer_token"),
            })
        })
        .collect()
}

fn amount_arg(s: &str) -> Result<u64, JsError> {
    pure::parse_u64_amount(s).map_err(|e| coded("AMOUNT", e))
}

fn signed_json(t: &parnote_ffi_common::types::CommonSignedTransaction) -> Value {
    json!({ "signature": t.signature_b58, "wire_len": t.wire_bytes.len() })
}

#[wasm_bindgen]
impl WasmClient {
    /// Connects: verifies the program pins over a `>= 2` operator quorum (it
    /// fails closed otherwise), then wires the host WAL and witness callbacks.
    #[wasm_bindgen(constructor)]
    pub fn new(wallet: &WasmWallet, host: JsValue, endpoints_json: &str) -> Result<WasmClient, JsError> {
        let endpoints = endpoints_from_json(endpoints_json)?;
        let gate_input: Vec<Value> =
            endpoints.iter().map(|e| json!({ "operator_id": e.operator_id, "url": e.url })).collect();
        let gate = pure::quorum_gate(&Value::Array(gate_input).to_string()).map_err(|e| coded("CONFIG", e))?;
        let cfg = CommonClientConfig {
            endpoints,
            registry_url: Some(profile::endpoints::DIRECTORY.into()),
            registry_signer_pubkey: Some(profile::DIRECTORY_PUBKEY.into()),
            safety_allow_registry: false,
            allow_private_urls: profile::ALLOW_PRIVATE_URLS,
            http_timeout_ms: 20_000,
            rent_ttl_ms: 600_000,
            max_cache_entries: 512,
            burned_keys_path: None,
            key_allocator_path: None,
        };
        let mut root = wallet.root_bytes()?;
        let h = JsHost::register(host);
        let inner = CommonClient::new_devnet(
            None,
            String::new(),
            Some(core::mem::take(&mut *root)),
            cfg,
            profile::devnet_pins(),
            Some(Arc::new(h)),
            Some(Arc::new(h)),
            Some(Arc::new(h)),
            Some(Arc::new(h)),
        );
        let inner = match inner {
            Ok(c) => c,
            Err(e) => {
                h.release();
                return Err(coded("CONNECT", e));
            }
        };
        inner.set_host_wal_storage(Arc::new(h)).map_err(err)?;
        inner.set_host_witness_generator(Arc::new(h)).map_err(err)?;
        Ok(WasmClient { inner, host: h, gate })
    }

    /// Re-evaluates the fail-closed quorum gate over the legs the Worker's
    /// probes currently see as live (`[{ "operator_id", "url" }]`).
    #[wasm_bindgen(js_name = setLiveEndpoints)]
    pub fn set_live_endpoints(&mut self, active_json: &str) -> Result<String, JsError> {
        self.gate = pure::quorum_gate(active_json).map_err(|e| coded("CONFIG", e))?;
        Ok(self.gate.to_string())
    }

    #[wasm_bindgen(js_name = quorumGate)]
    pub fn quorum_gate(&self) -> String {
        self.gate.to_string()
    }

    fn require_quorum(&self) -> Result<(), JsError> {
        if self.gate.get("shielded_spends_allowed").and_then(Value::as_bool) == Some(true) {
            Ok(())
        } else {
            Err(coded(
                "QUORUM_BLOCKED",
                self.gate.get("reason").and_then(Value::as_str).unwrap_or("fewer than 2 diverse RPC legs"),
            ))
        }
    }

    /// Loads the Groth16 proving key after checking it against the signed
    /// manifest and the SDK's compiled pin.
    #[wasm_bindgen(js_name = loadProver)]
    pub fn load_prover(&self, pk: &[u8], manifest: &[u8], manifest_sig_hex: &str) -> Result<(), JsError> {
        let m = pure::verify_manifest(manifest, manifest_sig_hex).map_err(|e| coded("MANIFEST", e))?;
        pure::check_artifact(&m, "prover/transact_pk.ark", pk).map_err(|e| coded("MANIFEST", e))?;
        self.inner
            .load_prover(pk.to_vec(), parnote_sdk_core::hex::encode(&DEVNET_PK_ARK_SHA256), None, None)
            .map_err(|e| coded("PROVER", e))
    }

    #[wasm_bindgen(js_name = mainAddress)]
    pub fn main_address(&self) -> String {
        self.inner.wallet_public_solana_address()
    }

    #[wasm_bindgen(js_name = shieldedAddress)]
    pub fn shielded_address(&self, key_index: u32) -> Result<String, JsError> {
        self.inner.wallet_shielded_address(key_index, 0).map_err(err)
    }

    /// Public balance in lamports as a decimal string (`null` address: the
    /// derived main account). A string, because a JavaScript number is exact
    /// only up to `2^53`.
    #[wasm_bindgen(js_name = publicBalance)]
    pub fn public_balance(&self, address: Option<String>) -> Result<String, JsError> {
        self.inner.public_sol_balance(address).map(|v| v.to_string()).map_err(|e| coded("RPC", e))
    }

    /// Starts a cooperative sliced sync (one slice per [`Self::sync_step`]).
    #[wasm_bindgen(js_name = syncBegin)]
    pub fn sync_begin(&self, max_signatures_per_slice: u32) -> Result<(), JsError> {
        self.inner.sync_wallet_sliced_begin(None, vec![0], Some(max_signatures_per_slice)).map_err(|e| coded("SYNC", e))
    }

    /// One slice; `undefined` while slices remain, the summary JSON when done.
    #[wasm_bindgen(js_name = syncStep)]
    pub fn sync_step(&self) -> Result<Option<String>, JsError> {
        let s = self.inner.sync_wallet_sliced_step().map_err(|e| coded("SYNC", e))?;
        Ok(s.map(|s| {
            json!({
                "records_applied": s.records_applied,
                "new_notes_found": s.new_notes_found,
                "burned_unsafe_found": s.burned_unsafe_found,
                "next_leaf_index": s.next_leaf_index,
                "last_slot": s.last_slot,
                "accumulator": s.accumulator_hex,
                "verified": match s.verified {
                    CommonTailVerified::Head => "head".to_string(),
                    CommonTailVerified::Prefix { count } => format!("prefix:{count}"),
                    _ => "unknown".to_string(),
                },
            })
            .to_string()
        }))
    }

    #[wasm_bindgen(js_name = shieldedBalance)]
    pub fn shielded_balance(&self) -> Result<String, JsError> {
        let b = self.inner.shielded_balance().map_err(err)?;
        Ok(json!({
            "spendable_lamports": b.spendable_lamports,
            "unspent_note_count": b.unspent_note_count,
            "burned_unsafe_count": b.burned_unsafe_count,
            "next_leaf_index": b.next_leaf_index,
            "last_slot": b.last_slot,
        })
        .to_string())
    }

    fn send(&self, tx: parnote_ffi_common::types::CommonSignedTransaction) -> Result<String, JsError> {
        let b = self.inner.broadcast_transaction(tx.wire_bytes.clone()).map_err(|e| coded("BROADCAST", e))?;
        pure::broadcast_outcome(b.acks.len(), b.failed.len(), b.mismatched.len()).map_err(|e| coded("BROADCAST", e))?;
        let mut v = signed_json(&tx);
        v["acks"] = json!(b.acks.len());
        Ok(v.to_string())
    }

    /// Shield: deposits `amount` lamports from the derived main account into
    /// a note for shielded key `out_key_index` (signed locally in the Worker).
    /// Amounts are decimal `u64` strings ([`pure::parse_u64_amount`]).
    pub fn deposit(&self, amount: &str, out_key_index: u32) -> Result<String, JsError> {
        let amount = amount_arg(amount)?;
        self.require_quorum()?;
        let bh = self.inner.finalized_blockhash_b58().map_err(|e| coded("RPC", e))?;
        let tx = self
            .inner
            .build_transact_deposit(amount, 0, None, out_key_index, 0, bh, CU_TRANSACT_PATH_LIMIT, 0)
            .map_err(|e| coded("BUILD", e))?;
        self.send(tx)
    }

    /// Private transfer to a shielded address.
    pub fn transfer(&self, recipient: &str, amount: &str, change_key_index: u32) -> Result<String, JsError> {
        let amount = amount_arg(amount)?;
        self.require_quorum()?;
        let bh = self.inner.finalized_blockhash_b58().map_err(|e| coded("RPC", e))?;
        let tx = self
            .inner
            .build_transact_transfer(
                recipient.into(),
                amount,
                0,
                None,
                change_key_index,
                0,
                bh,
                CU_TRANSACT_PATH_LIMIT,
                0,
            )
            .map_err(|e| coded("BUILD", e))?;
        self.send(tx)
    }

    /// Unshield to a public Solana address.
    pub fn withdraw(&self, recipient: &str, amount: &str, change_key_index: u32) -> Result<String, JsError> {
        let amount = amount_arg(amount)?;
        self.require_quorum()?;
        let bh = self.inner.finalized_blockhash_b58().map_err(|e| coded("RPC", e))?;
        let tx = self
            .inner
            .build_transact_withdraw(
                recipient.into(),
                amount,
                0,
                None,
                change_key_index,
                0,
                bh,
                CU_TRANSACT_PATH_LIMIT,
                0,
            )
            .map_err(|e| coded("BUILD", e))?;
        self.send(tx)
    }

    /// `"finalized"`, `"pending"` or `"unknown"`.
    #[wasm_bindgen(js_name = signatureStatus)]
    pub fn signature_status(&self, signature: &str) -> Result<String, JsError> {
        Ok(match self.inner.signature_finalized(signature.into()).map_err(|e| coded("RPC", e))? {
            Some(true) => "finalized",
            Some(false) => "pending",
            None => "unknown",
        }
        .into())
    }

    /// A finalized blockhash (for the external-wallet funding message).
    #[wasm_bindgen(js_name = finalizedBlockhash)]
    pub fn finalized_blockhash(&self) -> Result<String, JsError> {
        self.inner.finalized_blockhash_b58().map_err(|e| coded("RPC", e))
    }

    /// The only message a connected external wallet is asked to sign: a
    /// plain `SystemProgram::Transfer` from `from` to this wallet's own
    /// derived main account. The destination is never taken from the page.
    #[wasm_bindgen(js_name = fundingMessage)]
    pub fn funding_message(&self, from: &str, lamports: &str, blockhash: &str) -> Result<Uint8Array, JsError> {
        let to = self.inner.wallet_public_solana_address();
        pure::funding_message(from, &to, amount_arg(lamports)?, blockhash)
            .map(|m| Uint8Array::from(m.as_slice()))
            .map_err(|e| coded("FUNDING", e))
    }

    /// Re-derives the funding message (destination: the derived main
    /// account), verifies the external wallet's signature strictly and
    /// broadcasts the transaction through the SDK (never through the
    /// wallet's `signAndSendTransaction`). Fails with `BROADCAST` when no
    /// endpoint acknowledged it.
    #[wasm_bindgen(js_name = submitFunding)]
    pub fn submit_funding(&self, from: &str, lamports: &str, blockhash: &str, sig: &[u8]) -> Result<String, JsError> {
        let to = self.inner.wallet_public_solana_address();
        let wire = pure::attach_funding_signature(from, &to, amount_arg(lamports)?, blockhash, sig)
            .map_err(|e| coded("FUNDING", e))?;
        self.broadcast_wire(&wire)
    }

    /// Broadcasts a signed wire transaction; an error unless at least one
    /// endpoint acknowledged it.
    #[wasm_bindgen(js_name = broadcastWire)]
    pub fn broadcast_wire(&self, wire: &[u8]) -> Result<String, JsError> {
        let b = self.inner.broadcast_transaction(wire.to_vec()).map_err(|e| coded("BROADCAST", e))?;
        pure::broadcast_outcome(b.acks.len(), b.failed.len(), b.mismatched.len())
            .map(|v| v.to_string())
            .map_err(|e| coded("BROADCAST", e))
    }

    /// Fetches and verifies `parnote-registry.json` (pinned directory key).
    #[wasm_bindgen(js_name = fetchRegistry)]
    pub fn fetch_registry(&self, highest_seen_sequence: &str) -> Result<String, JsError> {
        let r = self
            .inner
            .fetch_and_merge_registry(amount_arg(highest_seen_sequence)?, 0)
            .map_err(|e| coded("REGISTRY", e))?;
        Ok(json!({ "sequence": r.sequence, "expires_at": r.expires_at, "nodes_merged": r.nodes_merged,
                    "confirmed_pins": r.confirmed_pins })
        .to_string())
    }
}

// ------------------------------------------------------------- free fns ----

#[wasm_bindgen(js_name = derivationMessage)]
pub fn derivation_message(wallet_b58: &str) -> Result<Uint8Array, JsError> {
    pure::derivation_message_for(wallet_b58).map(|m| Uint8Array::from(m.as_slice())).map_err(err)
}

#[wasm_bindgen(js_name = classifyWalletSignature)]
pub fn classify_wallet_signature(wallet_b58: &str, sig: &[u8]) -> Result<String, JsError> {
    pure::classify_signature(wallet_b58, sig).map(String::from).map_err(err)
}

#[wasm_bindgen(js_name = quorumGate)]
pub fn quorum_gate(active_json: &str) -> Result<String, JsError> {
    pure::quorum_gate(active_json).map(|v| v.to_string()).map_err(|e| coded("CONFIG", e))
}

/// `{ "url", "bearer_token" }` from a `https://...#bearer=<token>` input.
#[wasm_bindgen(js_name = splitBearerUrl)]
pub fn split_bearer_url(raw: &str) -> Result<String, JsError> {
    let (url, tok) = pure::split_bearer_url(raw).map_err(|e| coded("CONFIG", e))?;
    Ok(json!({ "url": url, "bearer_token": tok }).to_string())
}

#[wasm_bindgen(js_name = verifyOracleSnapshot)]
pub fn verify_oracle_snapshot(raw: &str, prev_seq: Option<f64>, prev_sha: Option<String>, now_utc: f64) -> String {
    pure::verify_oracle(raw, prev_seq.map(|s| s as u64), prev_sha, now_utc as i64).to_string()
}

#[wasm_bindgen(js_name = defaultIncludeOracleMemo)]
pub fn default_include_oracle_memo() -> bool {
    parnote_ffi_common::default_include_oracle_memo()
}

#[wasm_bindgen(js_name = negotiateOracleMemo)]
pub fn negotiate_oracle_memo(
    local_opt_in: bool,
    peer_opt_in: bool,
    memo: Option<String>,
    terms_json: &str,
) -> Result<String, JsError> {
    pure::negotiate_memo(local_opt_in, peer_opt_in, memo, terms_json).map(|v| v.to_string()).map_err(err)
}

#[wasm_bindgen(js_name = claimMemoAllowed)]
pub fn claim_memo_allowed(now_utc: f64, t_claim_deadline: f64, is_resign: bool) -> bool {
    pure::claim_memo_allowed(now_utc as i64, t_claim_deadline as i64, is_resign)
}

#[allow(clippy::too_many_arguments)]
#[wasm_bindgen(js_name = lockVerdictDual)]
pub fn lock_verdict_dual(
    asset_chain_tag: &str,
    incoming_json: &str,
    a_txs: &str,
    b_txs: &str,
    a_headers: &str,
    b_headers: &str,
    split_json: &str,
    view_key_hex: String,
    target_amount: &str,
    min_conf: u32,
) -> Result<String, JsError> {
    let view_key_hex = Zeroizing::new(view_key_hex);
    pure::lock_verdict_dual(
        asset_chain_tag,
        incoming_json,
        a_txs,
        b_txs,
        a_headers,
        b_headers,
        split_json,
        view_key_hex.as_str().to_owned(),
        amount_arg(target_amount)?,
        min_conf,
    )
    .map(|v| v.to_string())
    .map_err(err)
}

/// The Section 10.2 lock verdict of a swap observation plan from the browser
/// view-only wallet's history and the daemon answers ([`zephyr_view`]).
/// `daemon_b_json` is `undefined` on the single-daemon Devnet.
#[wasm_bindgen(js_name = zephyrLockVerdict)]
pub fn zephyr_lock_verdict(
    plan_json: &str,
    view_key_hex: String,
    history_json: &str,
    daemon_a_json: &str,
    daemon_b_json: Option<String>,
    headers_a: &str,
    headers_b: &str,
) -> Result<String, JsError> {
    let view_key_hex = Zeroizing::new(view_key_hex);
    let parse = |s: &str, what: &str| {
        serde_json::from_str::<Value>(s).map_err(|e| coded("ZEPHYR_VIEW", format!("{what}: {e}")))
    };
    let b = match daemon_b_json.as_deref() {
        Some(s) => Some(parse(s, "daemon B")?),
        None => None,
    };
    zephyr_view::lock_verdict(
        &parse(plan_json, "plan")?,
        &view_key_hex,
        &parse(history_json, "history")?,
        &parse(daemon_a_json, "daemon A")?,
        b.as_ref(),
        headers_a,
        headers_b,
    )
    .map(|v| v.to_string())
    .map_err(|e| coded("ZEPHYR_VIEW", e))
}

#[wasm_bindgen(js_name = verifyBuildManifest)]
pub fn verify_build_manifest(manifest: &[u8], sig_hex: &str) -> Result<String, JsError> {
    pure::verify_manifest(manifest, sig_hex).map(|v| v.to_string()).map_err(|e| coded("MANIFEST", e))
}

#[wasm_bindgen(js_name = checkArtifact)]
pub fn check_artifact(manifest: &[u8], sig_hex: &str, path: &str, bytes: &[u8]) -> Result<(), JsError> {
    let m = pure::verify_manifest(manifest, sig_hex).map_err(|e| coded("MANIFEST", e))?;
    pure::check_artifact(&m, path, bytes).map_err(|e| coded("MANIFEST", e))
}

#[wasm_bindgen(js_name = sha256Hex)]
pub fn sha256_hex(bytes: &[u8]) -> String {
    pure::sha256_hex(bytes)
}

#[wasm_bindgen(js_name = solvePow)]
pub fn solve_pow(nonce: &str, bits: u32, start: f64, max_iters: f64) -> Option<String> {
    pure::solve_pow(nonce, bits, start as u64, max_iters as u64)
}

#[wasm_bindgen(js_name = latestSafeReturn)]
pub fn latest_safe_return(
    role: &str,
    t_ready_deadline: f64,
    claim_window: u32,
    t2: f64,
    t_claim_deadline: Option<f64>,
    margin_s: f64,
) -> Result<String, JsError> {
    pure::latest_safe_return(
        role,
        t_ready_deadline as i64,
        claim_window,
        t2 as i64,
        t_claim_deadline.map(|v| v as i64),
        margin_s as i64,
    )
    .map(|v| v.to_string())
    .map_err(err)
}

#[wasm_bindgen(js_name = devnetSwapCapOk)]
pub fn devnet_swap_cap_ok(payout_lamports: &str) -> bool {
    pure::parse_u64_amount(payout_lamports).is_ok_and(pure::devnet_swap_cap_ok)
}
