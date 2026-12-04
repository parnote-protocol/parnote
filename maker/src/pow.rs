// SPDX-License-Identifier: AGPL-3.0-or-later
//! Single-use PoW challenge (`<= 120 s` expiry, bound to `maker_key`, server
//! nonce, and `request_hash`) and PoW-bound session-token rate limiting
//! (`spec/MAKER_API.md` Section 5.1, `MK-08`).

use std::collections::{BTreeMap, BTreeSet};

use hmac::{Hmac, Mac};
use parnote_sdk_core::platform::native::OsRng;
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{HttpErrorCode, MakerError, Result};

type HmacSha256 = Hmac<Sha256>;

const POW_DOMAIN: &[u8] = b"parnote-pow-v1";
const NONCE_MAC_DOMAIN: &[u8] = b"parnote-pow-nonce-v1";
/// Epoch anchor for stateless 32-bit challenge expiry encoding (`2024-01-01T00:00:00Z`).
const POW_EPOCH_BASE: i64 = 1_704_067_200;
const MAX_SESSION_BUCKETS: usize = 4_096;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PowChallenge {
    pub nonce_hex: String,
    pub pow_bits: u8,
    pub expires_at: i64,
    pub maker_key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PowSolution {
    pub nonce_hex: String,
    pub solution_hex: String,
}

/// Counts leading zero bits in a 32-byte SHA-256 digest.
pub fn leading_zero_bits(digest: &[u8; 32]) -> u32 {
    let mut bits = 0u32;
    for &b in digest {
        if b == 0 {
            bits += 8;
        } else {
            bits += b.leading_zeros();
            break;
        }
    }
    bits
}

/// Computes `SHA256("parnote-pow-v1" || maker_key[32] || nonce[16] || request_hash[32] || solution)`.
pub fn pow_digest(
    maker_key: &[u8; 32],
    nonce: &[u8; 16],
    request_hash: &[u8; 32],
    solution: &[u8],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(POW_DOMAIN);
    h.update(maker_key);
    h.update(nonce);
    h.update(request_hash);
    h.update(solution);
    h.finalize().into()
}

/// Solves a PoW challenge locally (used by clients and tests).
pub fn solve_pow(
    maker_key: &[u8; 32],
    nonce: &[u8; 16],
    request_hash: &[u8; 32],
    pow_bits: u8,
) -> Vec<u8> {
    let mut counter: u64 = 0;
    loop {
        let sol = counter.to_le_bytes();
        let d = pow_digest(maker_key, nonce, request_hash, &sol);
        if leading_zero_bits(&d) >= pow_bits as u32 {
            return sol.to_vec();
        }
        counter = counter.wrapping_add(1);
    }
}

#[derive(Clone, Debug)]
struct TokenBucket {
    tokens: u32,
    last_refill_utc: i64,
}

/// Manages stateless HMAC single-use PoW challenges (immune to `GET /quote`
/// eviction floods, `M2-P2-04`) and PoW-bound session rate limits.
#[derive(Debug)]
pub struct PowGate {
    maker_key_bytes: [u8; 32],
    maker_key_b58: String,
    challenge_mac_key: Zeroizing<[u8; 32]>,
    default_pow_bits: u8,
    challenge_ttl_s: i64,
    /// Consumed single-use nonces keyed by nonce -> `expires_at` (pruned strictly on expiry).
    consumed: BTreeMap<[u8; 16], i64>,
    /// PoW-bound session token -> bucket (refills 1 token every 5s, burst 8).
    session_buckets: BTreeMap<String, TokenBucket>,
    /// Active-swap session tokens exempt from 4,096-entry eviction (`R2-M2-P2-04`).
    pinned_tokens: BTreeSet<String>,
    /// Optional soft HTTPS signal (`CF-Connecting-IP` only on clearnet when explicitly trusted).
    soft_ip_buckets: BTreeMap<String, TokenBucket>,
    /// Global request cap per minute.
    global_window_start: i64,
    global_count: u32,
    pub global_per_min_cap: u32,
}

impl PowGate {
    pub fn new(maker_key_bytes: [u8; 32], default_pow_bits: u8, challenge_ttl_s: i64) -> Self {
        let mut mac_key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(mac_key.as_mut());
        PowGate {
            maker_key_bytes,
            maker_key_b58: bs58::encode(maker_key_bytes).into_string(),
            challenge_mac_key: mac_key,
            default_pow_bits,
            challenge_ttl_s: challenge_ttl_s.clamp(1, 120),
            consumed: BTreeMap::new(),
            session_buckets: BTreeMap::new(),
            pinned_tokens: BTreeSet::new(),
            soft_ip_buckets: BTreeMap::new(),
            global_window_start: 0,
            global_count: 0,
            global_per_min_cap: 300,
        }
    }

    fn nonce_mac(&self, prefix: &[u8; 8]) -> [u8; 8] {
        let mut mac =
            HmacSha256::new_from_slice(&self.challenge_mac_key[..]).expect("HMAC key length");
        mac.update(NONCE_MAC_DOMAIN);
        mac.update(&self.maker_key_bytes);
        mac.update(prefix);
        let tag = mac.finalize().into_bytes();
        let mut out = [0u8; 8];
        out.copy_from_slice(&tag[..8]);
        out
    }

    fn verify_stateless_nonce(&self, nonce: &[u8; 16]) -> Result<(i64, u8)> {
        let prefix: [u8; 8] = nonce[0..8].try_into().expect("8");
        let expected_tag = self.nonce_mac(&prefix);
        let mut diff = 0u8;
        for i in 0..8 {
            diff |= expected_tag[i] ^ nonce[8 + i];
        }
        if diff != 0 {
            return Err(MakerError::http(
                HttpErrorCode::PowInvalid,
                "unknown or forged pow nonce",
            ));
        }
        let rel_exp = u32::from_le_bytes(prefix[0..4].try_into().expect("4"));
        let expires_at = POW_EPOCH_BASE.saturating_add(rel_exp as i64);
        let pow_bits = prefix[4];
        Ok((expires_at, pow_bits))
    }

    pub fn prune(&mut self, now_utc: i64) {
        // Strictly expire only past-TTL consumed nonces; never clear live nonces.
        self.consumed.retain(|_, exp| *exp >= now_utc);
        if self.session_buckets.len() > MAX_SESSION_BUCKETS {
            let pinned = &self.pinned_tokens;
            self.session_buckets.retain(|tok, b| {
                pinned.contains(tok) || now_utc.saturating_sub(b.last_refill_utc) <= 3_600
            });
        }
        if self.soft_ip_buckets.len() > MAX_SESSION_BUCKETS {
            self.soft_ip_buckets
                .retain(|_, b| now_utc.saturating_sub(b.last_refill_utc) <= 600);
        }
    }

    /// Registers and pins an active swap's `session_token` so it survives daemon
    /// restarts and is exempt from the 4,096-entry eviction map (`R2-M2-P2-04`).
    pub fn register_active_session_token(&mut self, token: &str, now_utc: i64) {
        if token.is_empty() {
            return;
        }
        self.pinned_tokens.insert(token.to_string());
        self.session_buckets
            .entry(token.to_string())
            .or_insert(TokenBucket {
                tokens: 8,
                last_refill_utc: now_utc,
            });
    }

    /// Unpins an active swap's `session_token` once the swap reaches a terminal state.
    pub fn unpin_session_token(&mut self, token: &str) {
        self.pinned_tokens.remove(token);
    }

    /// Issues a stateless HMAC single-use PoW challenge bound to `maker_key`
    /// without allocating any server memory (`GET /quote` flood cannot evict
    /// honest challenges).
    pub fn issue_challenge<R: RngCore + CryptoRng>(
        &mut self,
        now_utc: i64,
        rng: &mut R,
    ) -> PowChallenge {
        self.prune(now_utc);
        let expires_at = now_utc.saturating_add(self.challenge_ttl_s);
        let rel_exp = expires_at
            .saturating_sub(POW_EPOCH_BASE)
            .clamp(0, u32::MAX as i64) as u32;
        let encoded_expires_at = POW_EPOCH_BASE.saturating_add(rel_exp as i64);
        let mut prefix = [0u8; 8];
        prefix[0..4].copy_from_slice(&rel_exp.to_le_bytes());
        prefix[4] = self.default_pow_bits;
        rng.fill_bytes(&mut prefix[5..8]);
        let tag = self.nonce_mac(&prefix);
        let mut nonce = [0u8; 16];
        nonce[0..8].copy_from_slice(&prefix);
        nonce[8..16].copy_from_slice(&tag);
        PowChallenge {
            nonce_hex: hex::encode(nonce),
            pow_bits: self.default_pow_bits,
            expires_at: encoded_expires_at,
            maker_key: self.maker_key_b58.clone(),
        }
    }

    /// Verifies and consumes a single-use PoW solution, returning a fresh
    /// PoW-bound session token. Never consumes key allocator indices.
    pub fn verify_and_consume(
        &mut self,
        sol: &PowSolution,
        request_hash: &[u8; 32],
        now_utc: i64,
        cf_connecting_ip_https: Option<&str>,
    ) -> Result<String> {
        self.prune(now_utc);

        // Global rate limit (protects Tor and HTTPS alike)
        if now_utc.saturating_sub(self.global_window_start) >= 60 {
            self.global_window_start = now_utc;
            self.global_count = 0;
        }
        if self.global_count >= self.global_per_min_cap {
            return Err(MakerError::rate_limited(
                "global init rate limit exceeded",
                15,
            ));
        }

        // Soft HTTPS-only CF-Connecting-IP signal (higher burst; never applied to Tor)
        if let Some(ip) = cf_connecting_ip_https
            && !ip.is_empty()
        {
            let b = self
                .soft_ip_buckets
                .entry(ip.to_string())
                .or_insert(TokenBucket {
                    tokens: 30,
                    last_refill_utc: now_utc,
                });
            let elapsed = now_utc.saturating_sub(b.last_refill_utc).max(0) as u32;
            let refill = elapsed / 2;
            if refill > 0 {
                b.tokens = b.tokens.saturating_add(refill).min(30);
                b.last_refill_utc = now_utc;
            }
            if b.tokens == 0 {
                return Err(MakerError::rate_limited(
                    "HTTPS edge rate limit exceeded",
                    10,
                ));
            }
            b.tokens -= 1;
        }

        let nonce_vec = hex::decode(&sol.nonce_hex)
            .map_err(|_| MakerError::http(HttpErrorCode::PowInvalid, "malformed pow nonce_hex"))?;
        let nonce: [u8; 16] = nonce_vec.try_into().map_err(|_| {
            MakerError::http(HttpErrorCode::PowInvalid, "pow nonce must be 16 bytes")
        })?;
        let solution_bytes = hex::decode(&sol.solution_hex).map_err(|_| {
            MakerError::http(HttpErrorCode::PowInvalid, "malformed pow solution_hex")
        })?;
        if !(8..=32).contains(&solution_bytes.len()) {
            return Err(MakerError::http(
                HttpErrorCode::PowInvalid,
                "pow solution must be 8..=32 bytes",
            ));
        }

        if self.consumed.contains_key(&nonce) {
            return Err(MakerError::http(
                HttpErrorCode::PowInvalid,
                "pow nonce already consumed",
            ));
        }
        let (expires_at, issued_bits) = self.verify_stateless_nonce(&nonce)?;
        if now_utc > expires_at {
            return Err(MakerError::http(
                HttpErrorCode::PowInvalid,
                "pow challenge expired",
            ));
        }
        let required_bits = issued_bits.max(self.default_pow_bits);
        let d = pow_digest(&self.maker_key_bytes, &nonce, request_hash, &solution_bytes);
        if leading_zero_bits(&d) < required_bits as u32 {
            return Err(MakerError::http(
                HttpErrorCode::PowInvalid,
                format!("pow difficulty below required {required_bits} bits"),
            ));
        }

        // Single-use consumption BEFORE allocating any swap key index.
        self.consumed.insert(nonce, expires_at);
        self.global_count = self.global_count.saturating_add(1);

        let token = hex::encode(&d[..16]);
        self.session_buckets.insert(
            token.clone(),
            TokenBucket {
                tokens: 8,
                last_refill_utc: now_utc,
            },
        );
        Ok(token)
    }

    /// Checks and consumes 1 token for an already-issued PoW-bound session token.
    pub fn check_session_token(&mut self, token: &str, now_utc: i64) -> Result<()> {
        let Some(b) = self.session_buckets.get_mut(token) else {
            return Err(MakerError::http(
                HttpErrorCode::PowInvalid,
                "unknown session_token",
            ));
        };
        let elapsed = now_utc.saturating_sub(b.last_refill_utc).max(0) as u32;
        let refill = elapsed / 5;
        if refill > 0 {
            b.tokens = b.tokens.saturating_add(refill).min(8);
            b.last_refill_utc = now_utc;
        }
        if b.tokens == 0 {
            return Err(MakerError::rate_limited(
                "session token rate limit exceeded",
                5,
            ));
        }
        b.tokens -= 1;
        Ok(())
    }

    pub fn default_pow_bits(&self) -> u8 {
        self.default_pow_bits
    }
}
