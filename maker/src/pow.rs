// SPDX-License-Identifier: AGPL-3.0-or-later
//! Single-use PoW challenge (`<= 120 s` expiry, bound to `maker_key`, server
//! nonce, and `request_hash`) and PoW-bound session-token rate limiting
//! (`spec/MAKER_API.md` Section 5.1, `MK-08`).

use std::collections::{BTreeMap, BTreeSet};

use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{HttpErrorCode, MakerError, Result};

const POW_DOMAIN: &[u8] = b"parnote-pow-v1";
const MAX_STORED_CHALLENGES: usize = 8_192;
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
struct IssuedChallenge {
    pow_bits: u8,
    expires_at: i64,
}

#[derive(Clone, Debug)]
struct TokenBucket {
    tokens: u32,
    last_refill_utc: i64,
}

/// Manages single-use PoW challenges and PoW-bound session rate limits.
#[derive(Debug)]
pub struct PowGate {
    maker_key_bytes: [u8; 32],
    maker_key_b58: String,
    default_pow_bits: u8,
    challenge_ttl_s: i64,
    issued: BTreeMap<[u8; 16], IssuedChallenge>,
    consumed: BTreeSet<[u8; 16]>,
    /// PoW-bound session token -> bucket (refills 1 token every 5s, burst 8).
    session_buckets: BTreeMap<String, TokenBucket>,
    /// Optional soft HTTPS signal (`CF-Connecting-IP` only on HTTPS, never Tor).
    soft_ip_buckets: BTreeMap<String, TokenBucket>,
    /// Global request cap per minute.
    global_window_start: i64,
    global_count: u32,
    pub global_per_min_cap: u32,
}

impl PowGate {
    pub fn new(maker_key_bytes: [u8; 32], default_pow_bits: u8, challenge_ttl_s: i64) -> Self {
        PowGate {
            maker_key_bytes,
            maker_key_b58: bs58::encode(maker_key_bytes).into_string(),
            default_pow_bits,
            challenge_ttl_s: challenge_ttl_s.clamp(1, 120),
            issued: BTreeMap::new(),
            consumed: BTreeSet::new(),
            session_buckets: BTreeMap::new(),
            soft_ip_buckets: BTreeMap::new(),
            global_window_start: 0,
            global_count: 0,
            global_per_min_cap: 300,
        }
    }

    pub fn prune(&mut self, now_utc: i64) {
        self.issued.retain(|_, c| c.expires_at >= now_utc);
        if self.consumed.len() > MAX_STORED_CHALLENGES * 2 {
            self.consumed.clear();
        }
        if self.session_buckets.len() > MAX_SESSION_BUCKETS {
            self.session_buckets
                .retain(|_, b| now_utc.saturating_sub(b.last_refill_utc) <= 3_600);
        }
        if self.soft_ip_buckets.len() > MAX_SESSION_BUCKETS {
            self.soft_ip_buckets
                .retain(|_, b| now_utc.saturating_sub(b.last_refill_utc) <= 600);
        }
    }

    /// Issues a fresh single-use PoW challenge bound to `maker_key`.
    pub fn issue_challenge<R: RngCore + CryptoRng>(
        &mut self,
        now_utc: i64,
        rng: &mut R,
    ) -> PowChallenge {
        self.prune(now_utc);
        let mut nonce = [0u8; 16];
        rng.fill_bytes(&mut nonce);
        if self.issued.len() >= MAX_STORED_CHALLENGES
            && let Some(first_k) = self.issued.keys().next().copied()
        {
            self.issued.remove(&first_k);
        }
        let expires_at = now_utc.saturating_add(self.challenge_ttl_s);
        self.issued.insert(
            nonce,
            IssuedChallenge {
                pow_bits: self.default_pow_bits,
                expires_at,
            },
        );
        PowChallenge {
            nonce_hex: hex::encode(nonce),
            pow_bits: self.default_pow_bits,
            expires_at,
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

        if self.consumed.contains(&nonce) {
            return Err(MakerError::http(
                HttpErrorCode::PowInvalid,
                "pow nonce already consumed",
            ));
        }
        let issued = self.issued.get(&nonce).cloned().ok_or_else(|| {
            MakerError::http(HttpErrorCode::PowInvalid, "unknown or expired pow nonce")
        })?;
        if now_utc > issued.expires_at {
            self.issued.remove(&nonce);
            return Err(MakerError::http(
                HttpErrorCode::PowInvalid,
                "pow challenge expired",
            ));
        }
        let required_bits = issued.pow_bits.max(self.default_pow_bits);
        let d = pow_digest(&self.maker_key_bytes, &nonce, request_hash, &solution_bytes);
        if leading_zero_bits(&d) < required_bits as u32 {
            return Err(MakerError::http(
                HttpErrorCode::PowInvalid,
                format!("pow difficulty below required {required_bits} bits"),
            ));
        }

        // Single-use consumption BEFORE allocating any swap key index.
        self.issued.remove(&nonce);
        self.consumed.insert(nonce);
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
