// SPDX-License-Identifier: AGPL-3.0-or-later
//! The swap `OriginReceipt` (`PARNOTE_STUDIO_M2_PLAN.md` Section 3).
//!
//! A JSON record of one swap's provenance that walletd signs with its
//! Ed25519 device key: the quote, the maker announcement, the terms, every
//! escrow transaction signature, the Zephyr transaction and depth, both
//! nodes' heights and top hashes at decision time, the `summary_digest`
//! the user confirmed out of band, and the swap's terminal `outcome`
//! (`completed`, `refunded`, `never_opened`, `punished`), which is under
//! the signature like every other field.
//!
//! Receipts are stored durably ([`ReceiptStore`]): one `0600` file per
//! swap under `walletd/receipts/` (`0700`), written atomically, loaded
//! again at start, so a restart never loses one.
//!
//! This is not the shielded-pool "Read-Only Origin Receipt v1" of
//! `parnote-sdk-core::note::receipt` (ADR-001), which discloses spent note
//! openings; the two share a name in the plan only. The domain tags differ,
//! so a signature over one can never verify as the other.
//!
//! Signed message: `"parnote-walletd-origin-receipt-v2" || 0x00 || JCS(receipt)`,
//! where JCS is the integer-only RFC 8785 subset of [`crate::jcs`]. The
//! envelope carries the device public key, but that key proves nothing by
//! itself: anyone can sign a self-consistent receipt with a key of their
//! own. [`verify`] therefore reports whether the signer is a pinned,
//! trusted key; a receipt is valid only against the key pinned at pairing
//! time (`--pubkey`, or walletd's own device key).

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use parnote_sdk_core::hex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::jcs::to_jcs;

pub const FORMAT: &str = "parnote-walletd-origin-receipt";
pub const VERSION: u64 = 2;
pub const DOMAIN: &[u8] = b"parnote-walletd-origin-receipt-v2";

/// One Zephyr node's view at decision time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeView {
    pub height: u64,
    /// 64 lowercase hex characters.
    pub top_hash: String,
}

/// Solana transaction signatures (base58), `null` until sent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EscrowSignatures {
    pub open: Option<String>,
    pub set_ready: Option<String>,
    pub claim: Option<String>,
    pub refund: Option<String>,
    /// Which `settle_*` instruction settled the escrow, if any.
    pub settle_ix: Option<String>,
    pub settle: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZephyrLeg {
    pub txid: Option<String>,
    pub confirmations: u64,
}

/// The signed body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginReceipt {
    pub swap_id: String,
    pub network: String,
    pub created_at_ms: u64,
    pub quote_id: String,
    pub maker_key: String,
    pub maker_announcement_hash: String,
    pub maker_announcement_sig: String,
    pub terms_hash: String,
    pub escrow_pda: Option<String>,
    pub solana: EscrowSignatures,
    pub zephyr: ZephyrLeg,
    pub node_a: NodeView,
    pub node_b: NodeView,
    pub summary_digest: String,
    /// The terminal outcome (`crate::executor::Outcome::as_str`).
    pub outcome: String,
}

/// What is exported from the Inspector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedReceipt {
    pub format: String,
    pub v: u64,
    pub receipt: OriginReceipt,
    pub device_pubkey: String,
    pub sig: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiptError {
    Parse,
    Format,
    Version,
    Pubkey,
    /// The envelope's key is not the one the verifier pinned.
    UnexpectedSigner,
    Signature,
    Canonical,
}

impl core::fmt::Display for ReceiptError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            ReceiptError::Parse => "receipt is not strict JSON of the receipt schema",
            ReceiptError::Format => "not a walletd origin receipt",
            ReceiptError::Version => "unsupported receipt version",
            ReceiptError::Pubkey => "bad device public key",
            ReceiptError::UnexpectedSigner => "signed by a different device key",
            ReceiptError::Signature => "signature does not verify",
            ReceiptError::Canonical => "receipt has no canonical form",
        })
    }
}

impl std::error::Error for ReceiptError {}

fn message(body: &Value) -> Result<Vec<u8>, ReceiptError> {
    let c = to_jcs(body).map_err(|_| ReceiptError::Canonical)?;
    let mut m = Vec::with_capacity(DOMAIN.len() + 1 + c.len());
    m.extend_from_slice(DOMAIN);
    m.push(0);
    m.extend_from_slice(c.as_bytes());
    Ok(m)
}

/// Signs `receipt` with the device key.
pub fn sign(receipt: OriginReceipt, device: &SigningKey) -> Result<SignedReceipt, ReceiptError> {
    let body = serde_json::to_value(&receipt).map_err(|_| ReceiptError::Canonical)?;
    let sig = device.sign(&message(&body)?);
    Ok(SignedReceipt {
        format: FORMAT.to_owned(),
        v: VERSION,
        receipt,
        device_pubkey: hex::encode(device.verifying_key().as_bytes()),
        sig: hex::encode(&sig.to_bytes()),
    })
}

/// Offline verification of an exported receipt file. With `pinned`, the
/// envelope's key must equal it. Returns the verified body.
pub fn verify(text: &str, pinned: Option<&VerifyingKey>) -> Result<OriginReceipt, ReceiptError> {
    // Strict parse first: a repeated key could make two parsers disagree on
    // what was signed.
    let v = crate::frame::parse_strict(text).map_err(|_| ReceiptError::Parse)?;
    let body = v.get("receipt").cloned().ok_or(ReceiptError::Parse)?;
    let env: SignedReceipt = serde_json::from_value(v).map_err(|_| ReceiptError::Parse)?;
    if env.format != FORMAT {
        return Err(ReceiptError::Format);
    }
    if env.v != VERSION {
        return Err(ReceiptError::Version);
    }
    let pk_bytes: [u8; 32] = hex::decode_n(&env.device_pubkey).map_err(|_| ReceiptError::Pubkey)?;
    let pk = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| ReceiptError::Pubkey)?;
    if let Some(p) = pinned
        && p.as_bytes() != pk.as_bytes()
    {
        return Err(ReceiptError::UnexpectedSigner);
    }
    let sig_bytes: [u8; 64] = hex::decode_n(&env.sig).map_err(|_| ReceiptError::Signature)?;
    let sig = Signature::from_bytes(&sig_bytes);
    pk.verify_strict(&message(&body)?, &sig).map_err(|_| ReceiptError::Signature)?;
    Ok(env.receipt)
}

impl SignedReceipt {
    pub fn to_json(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }
}

/// A file name for a receipt key: 1 to 128 ASCII letters, digits, `-` or
/// `_` (swap ids are 64 hex characters, intent ids 32).
fn safe_key(k: &str) -> bool {
    !k.is_empty() && k.len() <= 128 && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Durable receipts: `<dir>/<key>.json`, `0600`, written atomically. A
/// receipt is stored under its `swap_id` and, when the executor knows it,
/// under the intent id too (`intent-<id>.json`).
#[derive(Debug, Clone)]
pub struct ReceiptStore {
    dir: std::path::PathBuf,
}

impl ReceiptStore {
    /// `dir` must already be a private directory (`ensure_private_dir`).
    pub fn new(dir: std::path::PathBuf) -> Self {
        ReceiptStore { dir }
    }

    fn path(&self, key: &str) -> std::path::PathBuf {
        self.dir.join(format!("{key}.json"))
    }

    /// Writes `r` under its swap id and, if given, `intent-<intent_id>`.
    pub fn save(&self, r: &SignedReceipt, intent_id: Option<&str>) -> std::io::Result<()> {
        let bytes = serde_json::to_vec_pretty(r).map_err(std::io::Error::other)?;
        let mut keys = vec![r.receipt.swap_id.clone()];
        if let Some(i) = intent_id {
            keys.push(format!("intent-{i}"));
        }
        for k in &keys {
            if !safe_key(k) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "receipt key is not a safe file name",
                ));
            }
        }
        for k in keys {
            crate::paths::write_private_atomic(&self.path(&k), &bytes)?;
        }
        Ok(())
    }

    /// Every stored receipt that verifies against `device` (others are
    /// skipped), keyed by swap id or intent id. Without a device key
    /// nothing can be trusted, so nothing is loaded.
    pub fn load(&self, device: Option<&VerifyingKey>) -> Vec<(String, SignedReceipt)> {
        let mut out = Vec::new();
        let Some(device) = device else { return out };
        let Ok(rd) = std::fs::read_dir(&self.dir) else { return out };
        let mut paths: Vec<std::path::PathBuf> = rd.flatten().map(|e| e.path()).collect();
        paths.sort();
        for p in paths {
            let Some(stem) = p.file_name().and_then(|n| n.to_str()).and_then(|n| n.strip_suffix(".json")) else {
                continue;
            };
            let key = stem.strip_prefix("intent-").unwrap_or(stem).to_owned();
            if !safe_key(stem) {
                continue;
            }
            let Ok(text) = crate::paths::read_private_file(&p, MAX_RECEIPT_FILE) else { continue };
            let Ok(text) = String::from_utf8(text.to_vec()) else { continue };
            if verify(&text, Some(device)).is_err() {
                continue;
            }
            if let Ok(env) = serde_json::from_str::<SignedReceipt>(&text) {
                out.push((key, env));
            }
        }
        out
    }
}

/// Largest receipt file read back.
pub const MAX_RECEIPT_FILE: u64 = 256 * 1024;

#[cfg(test)]
pub(crate) fn sample(swap_id: &str, digest: &str) -> OriginReceipt {
    OriginReceipt {
        swap_id: swap_id.to_owned(),
        network: "devnet".into(),
        created_at_ms: 1_796_350_000_000,
        quote_id: "a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0".into(),
        maker_key: "4Ss5JMkXAD9Z7cktFEdrqeMuT6jGMF1pVozTyPHZ6zT4".into(),
        maker_announcement_hash: "11".repeat(32),
        maker_announcement_sig: "22".repeat(64),
        terms_hash: "33".repeat(32),
        escrow_pda: Some("9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin".into()),
        solana: EscrowSignatures { open: Some("5j7s".into()), ..Default::default() },
        zephyr: ZephyrLeg { txid: Some("44".repeat(32)), confirmations: 10 },
        node_a: NodeView { height: 100, top_hash: "55".repeat(32) },
        node_b: NodeView { height: 100, top_hash: "55".repeat(32) },
        summary_digest: digest.to_owned(),
        outcome: "completed".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> SigningKey {
        SigningKey::from_bytes(&[b; 32])
    }

    #[test]
    fn sign_then_verify_offline() {
        let k = key(1);
        let s = sign(sample("s1", &"ab".repeat(32)), &k).unwrap();
        let text = serde_json::to_string_pretty(&s).unwrap();
        let back = verify(&text, None).unwrap();
        assert_eq!(back, s.receipt);
        assert_eq!(verify(&text, Some(&k.verifying_key())).unwrap(), s.receipt);
    }

    #[test]
    fn verification_is_independent_of_key_order_and_whitespace() {
        let k = key(2);
        let s = sign(sample("s2", &"cd".repeat(32)), &k).unwrap();
        // Re-serialize the body with keys in reverse order.
        let mut v = s.to_json();
        let body = v["receipt"].as_object().unwrap().clone();
        let mut rev = serde_json::Map::new();
        for (kk, vv) in body.into_iter().rev() {
            rev.insert(kk, vv);
        }
        v["receipt"] = Value::Object(rev);
        assert!(verify(&serde_json::to_string(&v).unwrap(), None).is_ok());
    }

    #[test]
    fn any_tampering_fails() {
        let k = key(3);
        let s = sign(sample("s3", &"ef".repeat(32)), &k).unwrap();
        let mut t = s.to_json();
        t["receipt"]["summary_digest"] = Value::String("00".repeat(32));
        assert_eq!(verify(&t.to_string(), None), Err(ReceiptError::Signature));
        let mut t = s.to_json();
        t["receipt"]["node_b"]["height"] = 101.into();
        assert_eq!(verify(&t.to_string(), None), Err(ReceiptError::Signature));
        let mut t = s.to_json();
        t["receipt"]["extra"] = 1.into();
        assert_eq!(verify(&t.to_string(), None), Err(ReceiptError::Parse));
        let mut t = s.to_json();
        t["format"] = "x".into();
        assert_eq!(verify(&t.to_string(), None), Err(ReceiptError::Format));
        // The v1 schema (no outcome, other domain) and unknown versions.
        for v in [1u64, 3] {
            let mut t = s.to_json();
            t["v"] = v.into();
            assert_eq!(verify(&t.to_string(), None), Err(ReceiptError::Version));
        }
    }

    #[test]
    fn outcome_is_under_the_signature() {
        let k = key(8);
        let s = sign(sample("s7", &"78".repeat(32)), &k).unwrap();
        assert_eq!(verify(&s.to_json().to_string(), Some(&k.verifying_key())).unwrap().outcome, "completed");
        let mut t = s.to_json();
        t["receipt"]["outcome"] = "refunded".into();
        assert_eq!(verify(&t.to_string(), Some(&k.verifying_key())), Err(ReceiptError::Signature));
        // A receipt without an outcome is not of this schema.
        let mut t = s.to_json();
        t["receipt"].as_object_mut().unwrap().remove("outcome");
        assert_eq!(verify(&t.to_string(), None), Err(ReceiptError::Parse));
    }

    #[cfg(unix)]
    #[test]
    fn store_survives_a_restart_with_0600_files() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("receipts");
        crate::paths::ensure_private_dir(&dir).unwrap();
        let k = key(9);
        let s = sign(sample(&"ab".repeat(32), &"90".repeat(32)), &k).unwrap();
        ReceiptStore::new(dir.clone()).save(&s, Some(&"cd".repeat(16))).unwrap();
        let mode = std::fs::metadata(dir.join(format!("{}.json", "ab".repeat(32)))).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // A new store (a restarted walletd) finds both keys.
        let back = ReceiptStore::new(dir.clone()).load(Some(&k.verifying_key()));
        let keys: Vec<&str> = back.iter().map(|(k, _)| k.as_str()).collect();
        assert!(keys.contains(&"ab".repeat(32).as_str()) && keys.contains(&"cd".repeat(16).as_str()), "{keys:?}");
        assert!(back.iter().all(|(_, r)| r == &s));
        // Another device's key loads nothing; no key loads nothing.
        assert!(ReceiptStore::new(dir.clone()).load(Some(&key(10).verifying_key())).is_empty());
        assert!(ReceiptStore::new(dir.clone()).load(None).is_empty());
        // A tampered file is skipped.
        std::fs::write(dir.join("zz.json"), s.to_json().to_string().replace("completed", "refunded")).unwrap();
        std::fs::set_permissions(dir.join("zz.json"), std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(ReceiptStore::new(dir.clone()).load(Some(&k.verifying_key())).len(), 2);
        // Unsafe keys are refused.
        let bad = sign(sample("../x", &"90".repeat(32)), &k).unwrap();
        assert!(ReceiptStore::new(dir).save(&bad, None).is_err());
    }

    #[test]
    fn pinned_key_mismatch_and_resigned_by_attacker() {
        let k = key(4);
        let attacker = key(5);
        let forged = sign(sample("s4", &"12".repeat(32)), &attacker).unwrap();
        let text = forged.to_json().to_string();
        assert!(verify(&text, None).is_ok(), "self-consistent forgery verifies without a pin");
        assert_eq!(verify(&text, Some(&k.verifying_key())), Err(ReceiptError::UnexpectedSigner));
    }

    #[test]
    fn duplicate_keys_are_refused() {
        let k = key(6);
        let s = sign(sample("s5", &"34".repeat(32)), &k).unwrap();
        let text = s.to_json().to_string();
        let dup = text.replacen("{\"device_pubkey\"", "{\"format\":\"x\",\"device_pubkey\"", 1);
        assert_ne!(dup, text);
        assert_eq!(verify(&dup, None), Err(ReceiptError::Parse));
    }

    #[test]
    fn domain_separation_from_raw_jcs() {
        // A signature over the bare JCS body (no domain tag) must not verify.
        let k = key(7);
        let r = sample("s6", &"56".repeat(32));
        let body = serde_json::to_value(&r).unwrap();
        let sig = k.sign(to_jcs(&body).unwrap().as_bytes());
        let env = SignedReceipt {
            format: FORMAT.into(),
            v: VERSION,
            receipt: r,
            device_pubkey: hex::encode(k.verifying_key().as_bytes()),
            sig: hex::encode(&sig.to_bytes()),
        };
        assert_eq!(verify(&env.to_json().to_string(), None), Err(ReceiptError::Signature));
    }
}
