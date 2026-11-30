// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verifying-key non-degeneracy and constraint-budget checks for the Parnote
//! v3 `transact` circuit (`PROTOCOL_POOL.md` Sections 7.1, 7.3 and 13).
//!
//! The checks never stop at the first problem: every check produces a
//! [`Finding`], and the gate passes only if none of them failed.

use std::str::FromStr;

use ark_bn254::{Bn254, Fq, Fq2, Fq6, Fq12, Fr, G1Affine, G2Affine};
use ark_ec::pairing::Pairing;
use ark_ff::{BigInteger, PrimeField};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Public inputs of `transact.circom`, in verifier order (Section 7.1).
pub const PUBLIC_INPUTS: [&str; 7] = [
    "root",
    "nf_0",
    "nf_1",
    "cm_0",
    "cm_1",
    "packed_amounts",
    "ext_hash",
];
/// `ic[0]` (the constant term) plus one point per public input.
pub const EXPECTED_IC_LEN: usize = 8;
/// Exact R1CS size of the frozen circuit (`circom 2.2.3 --O2`).
pub const EXPECTED_CONSTRAINTS: u32 = 18_663;
/// Hard ceiling: the circuit must fit a `2^15` powers-of-tau file.
pub const CONSTRAINT_CEILING: u32 = 32_768;
/// Groth16 setup domain: constraints + public inputs + public outputs + 1.
pub const EXPECTED_DOMAIN: u32 = 18_671;
/// SHA-256 of `build/transact.r1cs` that the committed verifying key was
/// generated from. A circuit change makes the committed key stale.
pub const EXPECTED_R1CS_SHA256: &str =
    "03de1703208956c8f7c1c742f5cb26fc4db743aba14e6faae6fd419acdc23412";

/// Result of one check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub ok: bool,
    pub what: String,
}

#[derive(Default)]
struct Report(Vec<Finding>);

impl Report {
    fn check(&mut self, ok: bool, what: impl Into<String>) -> bool {
        self.0.push(Finding {
            ok,
            what: what.into(),
        });
        ok
    }
}

/// True when every finding passed.
pub fn all_ok(findings: &[Finding]) -> bool {
    !findings.is_empty() && findings.iter().all(|f| f.ok)
}

// ---------------------------------------------------------------------------
// Field and curve parsing (snarkjs JSON: decimal strings, projective
// coordinates with z = 1 for affine points and z = 0 for the identity).

fn parse_fq(v: &Value) -> Result<Fq, String> {
    let s = v.as_str().ok_or_else(|| format!("expected a decimal string, got {v}"))?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
        return Err(format!("not a canonical decimal integer: {s:?}"));
    }
    let x = Fq::from_str(s).map_err(|_| format!("not a base-field element: {s}"))?;
    // Reject values >= q, which Fq::from_str would silently reduce.
    if x.into_bigint().to_string() != s {
        return Err(format!("base-field element is not reduced (>= q): {s}"));
    }
    Ok(x)
}

fn parse_fq2(v: &Value) -> Result<Fq2, String> {
    let a = v.as_array().filter(|a| a.len() == 2).ok_or("expected an Fq2 pair")?;
    Ok(Fq2::new(parse_fq(&a[0])?, parse_fq(&a[1])?))
}

/// A G1 point that is either the identity or a valid affine point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Point<P> {
    Identity,
    Affine(P),
}

fn parse_g1(v: &Value) -> Result<Point<G1Affine>, String> {
    let a = v.as_array().filter(|a| a.len() == 3).ok_or("expected [x, y, z]")?;
    let z = parse_fq(&a[2])?;
    if z == Fq::from(0u64) {
        return Ok(Point::Identity);
    }
    if z != Fq::from(1u64) {
        return Err("G1 point is not normalized (z must be 0 or 1)".into());
    }
    let p = G1Affine::new_unchecked(parse_fq(&a[0])?, parse_fq(&a[1])?);
    if !p.is_on_curve() {
        return Err("G1 point is not on the BN254 curve".into());
    }
    if !p.is_in_correct_subgroup_assuming_on_curve() {
        return Err("G1 point is not in the prime-order subgroup".into());
    }
    Ok(Point::Affine(p))
}

fn parse_g2(v: &Value) -> Result<Point<G2Affine>, String> {
    let a = v.as_array().filter(|a| a.len() == 3).ok_or("expected [x, y, z]")?;
    let z = parse_fq2(&a[2])?;
    if z == Fq2::from(0u64) {
        return Ok(Point::Identity);
    }
    if z != Fq2::from(1u64) {
        return Err("G2 point is not normalized (z must be 0 or 1)".into());
    }
    let p = G2Affine::new_unchecked(parse_fq2(&a[0])?, parse_fq2(&a[1])?);
    if !p.is_on_curve() {
        return Err("G2 point is not on the BN254 twist".into());
    }
    if !p.is_in_correct_subgroup_assuming_on_curve() {
        return Err("G2 point is not in the prime-order subgroup".into());
    }
    Ok(Point::Affine(p))
}

fn parse_fq12(v: &Value) -> Result<Fq12, String> {
    let a = v.as_array().filter(|a| a.len() == 2).ok_or("expected an Fq12 pair")?;
    let fq6 = |w: &Value| -> Result<Fq6, String> {
        let b = w.as_array().filter(|b| b.len() == 3).ok_or("expected an Fq6 triple")?;
        Ok(Fq6::new(parse_fq2(&b[0])?, parse_fq2(&b[1])?, parse_fq2(&b[2])?))
    };
    Ok(Fq12::new(fq6(&a[0])?, fq6(&a[1])?))
}

// ---------------------------------------------------------------------------
// Verifying key.

/// Checks a snarkjs Groth16 `verification_key.json`.
pub fn check_vk(json: &str) -> Vec<Finding> {
    let mut r = Report::default();
    let vk: Value = match serde_json::from_str(json) {
        Ok(v) => v,
        Err(e) => {
            r.check(false, format!("verifying key is valid JSON ({e})"));
            return r.0;
        }
    };
    r.check(vk["protocol"] == "groth16", "protocol is groth16");
    r.check(vk["curve"] == "bn128", "curve is bn128 (BN254)");
    let n_public = vk["nPublic"].as_u64();
    r.check(
        n_public == Some(PUBLIC_INPUTS.len() as u64),
        format!("nPublic = {n_public:?} (expected {})", PUBLIC_INPUTS.len()),
    );

    let g2 = |r: &mut Report, key: &str| -> Option<G2Affine> {
        match parse_g2(&vk[key]) {
            Ok(Point::Affine(p)) => {
                r.check(true, format!("{key} is a valid non-identity G2 point"));
                Some(p)
            }
            Ok(Point::Identity) => {
                r.check(false, format!("{key} is the G2 identity"));
                None
            }
            Err(e) => {
                r.check(false, format!("{key}: {e}"));
                None
            }
        }
    };
    let alpha = match parse_g1(&vk["vk_alpha_1"]) {
        Ok(Point::Affine(p)) => {
            r.check(true, "vk_alpha_1 is a valid non-identity G1 point");
            Some(p)
        }
        Ok(Point::Identity) => {
            r.check(false, "vk_alpha_1 is the G1 identity");
            None
        }
        Err(e) => {
            r.check(false, format!("vk_alpha_1: {e}"));
            None
        }
    };
    let beta = g2(&mut r, "vk_beta_2");
    let gamma = g2(&mut r, "vk_gamma_2");
    let delta = g2(&mut r, "vk_delta_2");
    if let (Some(g), Some(d)) = (gamma, delta) {
        // gamma == delta means no phase-2 contribution was applied, which
        // lets anyone forge proofs.
        r.check(g != d, "vk_delta_2 != vk_gamma_2 (phase-2 contribution applied)");
    }
    if let (Some(a), Some(b)) = (alpha, beta) {
        match parse_fq12(&vk["vk_alphabeta_12"]) {
            Ok(ab) => {
                let e = Bn254::pairing(a, b).0;
                r.check(e == ab, "vk_alphabeta_12 = e(vk_alpha_1, vk_beta_2)");
            }
            Err(e) => {
                r.check(false, format!("vk_alphabeta_12: {e}"));
            }
        }
    }

    let ic = vk["IC"].as_array().cloned().unwrap_or_default();
    r.check(
        ic.len() == EXPECTED_IC_LEN,
        format!("IC has {} points (expected {EXPECTED_IC_LEN} = nPublic + 1)", ic.len()),
    );
    let mut points: Vec<(usize, G1Affine)> = Vec::new();
    for (j, v) in ic.iter().enumerate() {
        let label = if j == 0 {
            "constant term".to_string()
        } else {
            PUBLIC_INPUTS.get(j - 1).map_or("unexpected extra input".into(), |s| s.to_string())
        };
        match parse_g1(v) {
            Ok(Point::Affine(p)) => {
                r.check(true, format!("vk.ic[{j}] ({label}) != G1::zero() and is on the curve"));
                points.push((j, p));
            }
            Ok(Point::Identity) => {
                r.check(false, format!("vk.ic[{j}] ({label}) == G1::zero() (degenerate verifying key)"));
            }
            Err(e) => {
                r.check(false, format!("vk.ic[{j}] ({label}): {e}"));
            }
        }
    }
    let mut distinct = true;
    for (a, (i, p)) in points.iter().enumerate() {
        for (j, q) in points.iter().skip(a + 1) {
            if p == q {
                distinct = false;
                r.check(false, format!("vk.ic[{i}] == vk.ic[{j}] (public inputs not separated)"));
            }
        }
    }
    if distinct && points.len() == ic.len() {
        r.check(true, "all IC points are pairwise distinct");
    }
    r.0
}

// ---------------------------------------------------------------------------
// R1CS (iden3 binary format, header section only).

/// Header fields of an iden3 `.r1cs` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct R1csHeader {
    pub prime_le: Vec<u8>,
    pub n_wires: u32,
    pub n_pub_out: u32,
    pub n_pub_in: u32,
    pub n_prv_in: u32,
    pub n_constraints: u32,
}

/// Parses the header section of an iden3 `.r1cs` file.
pub fn parse_r1cs_header(bytes: &[u8]) -> Result<R1csHeader, String> {
    let u32_at = |o: usize| -> Result<u32, String> {
        bytes
            .get(o..o + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            .ok_or_else(|| "truncated r1cs".to_string())
    };
    let u64_at = |o: usize| -> Result<u64, String> {
        bytes
            .get(o..o + 8)
            .map(|b| u64::from_le_bytes(b.try_into().expect("8 bytes")))
            .ok_or_else(|| "truncated r1cs".to_string())
    };
    if bytes.get(0..4) != Some(b"r1cs") {
        return Err("not an r1cs file (bad magic)".into());
    }
    if u32_at(4)? != 1 {
        return Err("unsupported r1cs version".into());
    }
    let n_sections = u32_at(8)?;
    let mut off = 12usize;
    for _ in 0..n_sections {
        let kind = u32_at(off)?;
        let size = usize::try_from(u64_at(off + 4)?).map_err(|_| "section too large")?;
        let start = off + 12;
        if kind == 1 {
            let n8 = u32_at(start)? as usize;
            let p = start + 4;
            let prime_le = bytes.get(p..p + n8).ok_or("truncated r1cs header")?.to_vec();
            let q = p + n8;
            return Ok(R1csHeader {
                prime_le,
                n_wires: u32_at(q)?,
                n_pub_out: u32_at(q + 4)?,
                n_pub_in: u32_at(q + 8)?,
                n_prv_in: u32_at(q + 12)?,
                n_constraints: u32_at(q + 24)?,
            });
        }
        off = start + size;
    }
    Err("r1cs has no header section".into())
}

/// Occurrences of one public input in the circuit's own constraints.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PublicUsage {
    pub a: usize,
    pub b: usize,
    pub c: usize,
    /// Number of constraints with the wire on both the A and the B side.
    pub a_and_b: usize,
}

/// Counts, for wires 1..=n_pub, how often each occurs with a non-zero
/// coefficient (mod r) in the A, B and C linear combinations of the
/// constraints section (iden3 format, section 2). A term whose coefficient is
/// 0 or r does not count.
pub fn parse_public_usage(bytes: &[u8], n_pub: usize) -> Result<Vec<PublicUsage>, String> {
    let h = parse_r1cs_header(bytes)?;
    let n8 = h.prime_le.len();
    let u32_at = |o: usize| -> Result<u32, String> {
        bytes
            .get(o..o + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            .ok_or_else(|| "truncated r1cs constraints section".to_string())
    };
    let u64_at = |o: usize| -> Result<u64, String> {
        bytes
            .get(o..o + 8)
            .map(|b| u64::from_le_bytes(b.try_into().expect("8 bytes")))
            .ok_or_else(|| "truncated r1cs".to_string())
    };
    let zero = vec![0u8; n8];
    let n_sections = u32_at(8)?;
    let mut off = 12usize;
    for _ in 0..n_sections {
        let kind = u32_at(off)?;
        let size = usize::try_from(u64_at(off + 4)?).map_err(|_| "section too large")?;
        let start = off + 12;
        if kind == 2 {
            let end = start.checked_add(size).ok_or("section too large")?;
            let mut usage = vec![PublicUsage::default(); n_pub];
            let mut p = start;
            for _ in 0..h.n_constraints {
                let mut seen = [vec![false; n_pub], vec![false; n_pub], vec![false; n_pub]];
                for side in seen.iter_mut() {
                    let n_terms = u32_at(p)? as usize;
                    p += 4;
                    for _ in 0..n_terms {
                        let wire = u32_at(p)? as usize;
                        let coeff = bytes.get(p + 4..p + 4 + n8).ok_or("truncated r1cs coefficient")?;
                        p += 4 + n8;
                        let nonzero = coeff != zero.as_slice() && coeff != h.prime_le.as_slice();
                        if nonzero && (1..=n_pub).contains(&wire) {
                            side[wire - 1] = true;
                        }
                    }
                }
                if p > end {
                    return Err("constraints overrun the constraints section".into());
                }
                for j in 0..n_pub {
                    let u = &mut usage[j];
                    u.a += seen[0][j] as usize;
                    u.b += seen[1][j] as usize;
                    u.c += seen[2][j] as usize;
                    u.a_and_b += (seen[0][j] && seen[1][j]) as usize;
                }
            }
            return Ok(usage);
        }
        off = start + size;
    }
    Err("r1cs has no constraints section".into())
}

/// Checks the R1CS budget and that the verifying key matches its shape.
/// `pin_hash` additionally requires the exact R1CS the key was built from.
pub fn check_r1cs(bytes: &[u8], ic_len: Option<usize>, pin_hash: bool) -> Vec<Finding> {
    let mut r = Report::default();
    let h = match parse_r1cs_header(bytes) {
        Ok(h) => h,
        Err(e) => {
            r.check(false, format!("r1cs header parses ({e})"));
            return r.0;
        }
    };
    let r_le = Fr::MODULUS.to_bytes_le();
    r.check(h.prime_le == r_le, "r1cs prime is the BN254 scalar field order r");
    r.check(
        h.n_constraints == EXPECTED_CONSTRAINTS,
        format!("r1cs.num_constraints = {} (expected {EXPECTED_CONSTRAINTS})", h.n_constraints),
    );
    r.check(
        h.n_constraints < CONSTRAINT_CEILING,
        format!("r1cs.num_constraints {} < {CONSTRAINT_CEILING} (2^15)", h.n_constraints),
    );
    r.check(
        h.n_pub_in == PUBLIC_INPUTS.len() as u32 && h.n_pub_out == 0,
        format!("r1cs has {} public inputs and {} public outputs (expected 7 and 0)", h.n_pub_in, h.n_pub_out),
    );
    let domain = h.n_constraints as u64 + h.n_pub_in as u64 + h.n_pub_out as u64 + 1;
    r.check(
        domain == EXPECTED_DOMAIN as u64,
        format!("Groth16 domain = {domain} (expected {EXPECTED_DOMAIN})"),
    );
    r.check(
        domain <= CONSTRAINT_CEILING as u64,
        format!("Groth16 domain {domain} <= {CONSTRAINT_CEILING} (fits 2^15)"),
    );
    // Statement-level non-degeneracy. vk.ic[j] != 0 alone cannot show that a
    // public input is used: snarkjs (and arkworks) Groth16 setup appends one
    // padding row per public input, which keeps every IC point non-zero even
    // for an input that occurs in no circuit constraint. So every public input
    // must occur in a circuit constraint, and ext_hash, which is only bound by
    // the quadratic pin (PROTOCOL_POOL.md Section 13 item 5), must occur on
    // both the A and the B side of one constraint.
    match parse_public_usage(bytes, h.n_pub_in as usize) {
        Ok(usage) => {
            for (j, u) in usage.iter().enumerate() {
                let name = PUBLIC_INPUTS.get(j).copied().unwrap_or("unexpected public input");
                let total = u.a + u.b + u.c;
                r.check(
                    total > 0,
                    format!(
                        "public input {name} occurs in the circuit constraints (A {}, B {}, C {})",
                        u.a, u.b, u.c
                    ),
                );
            }
            if let Some(u) = usage.get(PUBLIC_INPUTS.len() - 1) {
                r.check(
                    u.a_and_b > 0,
                    format!("ext_hash occurs on both A and B of a constraint (quadratic pin; {} found)", u.a_and_b),
                );
            }
        }
        Err(e) => {
            r.check(false, format!("r1cs constraints section parses ({e})"));
        }
    }
    if let Some(n) = ic_len {
        let want = (h.n_pub_in + h.n_pub_out) as usize + 1;
        r.check(n == want, format!("vk IC length {n} = r1cs public signals + 1 ({want})"));
    }
    if pin_hash {
        let got: String = Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect();
        r.check(
            got == EXPECTED_R1CS_SHA256,
            format!("r1cs sha256 {got} matches the key's source R1CS {EXPECTED_R1CS_SHA256}"),
        );
    }
    r.0
}

#[cfg(test)]
mod tests {
    use super::*;

    const VK: &str = include_str!("../../keys/devnet_test_only/verification_key.json");

    fn mutate(f: impl FnOnce(&mut Value)) -> String {
        let mut v: Value = serde_json::from_str(VK).unwrap();
        f(&mut v);
        v.to_string()
    }

    fn failed(findings: &[Finding], needle: &str) -> bool {
        findings.iter().any(|f| !f.ok && f.what.contains(needle))
    }

    #[test]
    fn committed_key_passes() {
        let f = check_vk(VK);
        assert!(all_ok(&f), "{f:#?}");
        assert_eq!(f.iter().filter(|x| x.what.starts_with("vk.ic[")).count(), 8);
    }

    #[test]
    fn every_zero_ic_point_is_detected() {
        for j in 0..EXPECTED_IC_LEN {
            let vk = mutate(|v| v["IC"][j] = serde_json::json!(["0", "1", "0"]));
            let f = check_vk(&vk);
            assert!(!all_ok(&f));
            assert!(failed(&f, &format!("vk.ic[{j}]")), "ic[{j}] zero not detected");
        }
    }

    #[test]
    fn off_curve_and_unreduced_points_are_rejected() {
        let vk = mutate(|v| v["IC"][3][1] = serde_json::json!("1"));
        assert!(failed(&check_vk(&vk), "not on the BN254 curve"));
        let q = Fq::MODULUS.to_string();
        let vk = mutate(|v| v["IC"][2][0] = serde_json::json!(q));
        assert!(failed(&check_vk(&vk), "not reduced"));
    }

    #[test]
    fn duplicate_ic_points_are_rejected() {
        let vk = mutate(|v| v["IC"][7] = v["IC"][6].clone());
        assert!(failed(&check_vk(&vk), "vk.ic[6] == vk.ic[7]"));
    }

    #[test]
    fn missing_ic_point_and_wrong_npublic_are_rejected() {
        let vk = mutate(|v| {
            v["IC"].as_array_mut().unwrap().pop();
        });
        assert!(failed(&check_vk(&vk), "IC has 7 points"));
        let vk = mutate(|v| v["nPublic"] = serde_json::json!(6));
        assert!(failed(&check_vk(&vk), "nPublic"));
    }

    #[test]
    fn gamma_equal_delta_and_bad_alphabeta_are_rejected() {
        let vk = mutate(|v| v["vk_delta_2"] = v["vk_gamma_2"].clone());
        assert!(failed(&check_vk(&vk), "vk_delta_2 != vk_gamma_2"));
        let vk = mutate(|v| v["vk_alphabeta_12"][0][0][0] = serde_json::json!("1"));
        assert!(failed(&check_vk(&vk), "vk_alphabeta_12"));
    }

    /// A synthetic R1CS with the given header counts and constraints, each
    /// constraint given as (A, B, C) wire lists with unit coefficients.
    fn r1cs(n_constraints: u32, n_pub_in: u32, rows: &[(&[u32], &[u32], &[u32])]) -> Vec<u8> {
        r1cs_with_zero(n_constraints, n_pub_in, rows, None)
    }

    /// Like `r1cs`, but the term (constraint, side, wire) given in `zero` gets
    /// coefficient r (zero mod r) instead of 1.
    fn r1cs_with_zero(
        n_constraints: u32,
        n_pub_in: u32,
        rows: &[(&[u32], &[u32], &[u32])],
        zero: Option<(usize, usize, u32)>,
    ) -> Vec<u8> {
        let mut hdr = Vec::new();
        hdr.extend_from_slice(&32u32.to_le_bytes());
        hdr.extend_from_slice(&Fr::MODULUS.to_bytes_le());
        for x in [18_733u32, 0, n_pub_in, 86] {
            hdr.extend_from_slice(&x.to_le_bytes());
        }
        hdr.extend_from_slice(&19_537u64.to_le_bytes());
        hdr.extend_from_slice(&n_constraints.to_le_bytes());
        let mut cons = Vec::new();
        for (i, (a, b, c)) in rows.iter().enumerate() {
            for (side, lc) in [a, b, c].into_iter().enumerate() {
                cons.extend_from_slice(&(lc.len() as u32).to_le_bytes());
                for w in lc.iter() {
                    cons.extend_from_slice(&w.to_le_bytes());
                    if zero == Some((i, side, *w)) {
                        cons.extend_from_slice(&Fr::MODULUS.to_bytes_le());
                    } else {
                        let mut one = [0u8; 32];
                        one[0] = 1;
                        cons.extend_from_slice(&one);
                    }
                }
            }
        }
        let mut b = Vec::new();
        b.extend_from_slice(b"r1cs");
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&2u32.to_le_bytes());
        for (kind, body) in [(1u32, &hdr), (2u32, &cons)] {
            b.extend_from_slice(&kind.to_le_bytes());
            b.extend_from_slice(&(body.len() as u64).to_le_bytes());
            b.extend_from_slice(body);
        }
        b
    }

    /// Rows that use all 7 public inputs, with ext_hash (wire 7) squared.
    const GOOD_ROWS: &[(&[u32], &[u32], &[u32])] = &[
        (&[8], &[1], &[2, 3]),
        (&[9], &[9], &[4, 5, 6]),
        (&[7], &[7], &[10]),
    ];

    fn budget_ok(f: &[Finding]) -> bool {
        f.iter().filter(|x| x.what.contains("num_constraints") || x.what.contains("domain")).all(|x| x.ok)
    }

    #[test]
    fn r1cs_budget_and_shape() {
        let f = check_r1cs(&r1cs(3, 7, GOOD_ROWS), Some(8), false);
        assert!(f.iter().filter(|x| x.what.starts_with("public input") || x.what.starts_with("ext_hash")).all(|x| x.ok), "{f:#?}");
        assert!(failed(&f, "num_constraints = 3"));
        let f = check_r1cs(&r1cs(18_664, 7, &[]), Some(8), false);
        assert!(failed(&f, "num_constraints = 18664"));
        let f = check_r1cs(&r1cs(32_768, 7, &[]), Some(8), false);
        assert!(failed(&f, "< 32768"));
        assert!(failed(&f, "<= 32768"));
        let f = check_r1cs(&r1cs(3, 6, GOOD_ROWS), Some(8), false);
        assert!(failed(&f, "public inputs"));
        assert!(failed(&f, "vk IC length 8"));
        let f = check_r1cs(&r1cs(3, 7, GOOD_ROWS), Some(8), true);
        assert!(failed(&f, "sha256"));
        assert!(failed(&check_r1cs(b"nope", None, false), "r1cs header parses"));
        assert!(!budget_ok(&check_r1cs(&r1cs(18_664, 7, &[]), None, false)));
    }

    #[test]
    fn unused_public_input_and_missing_pin_are_rejected() {
        // ext_hash only linear (pin removed): used, but not on A and B.
        let rows: &[(&[u32], &[u32], &[u32])] = &[(&[8], &[1], &[2, 3]), (&[9], &[9], &[4, 5, 6]), (&[], &[], &[7, 10])];
        let f = check_r1cs(&r1cs(3, 7, rows), None, false);
        assert!(failed(&f, "ext_hash occurs on both A and B"));
        // ext_hash in no constraint at all.
        let rows: &[(&[u32], &[u32], &[u32])] = &[(&[8], &[1], &[2, 3]), (&[9], &[9], &[4, 5, 6])];
        let f = check_r1cs(&r1cs(2, 7, rows), None, false);
        assert!(failed(&f, "public input ext_hash occurs"));
        // root unused.
        let rows: &[(&[u32], &[u32], &[u32])] = &[(&[8], &[8], &[2, 3]), (&[9], &[9], &[4, 5, 6]), (&[7], &[7], &[10])];
        assert!(failed(&check_r1cs(&r1cs(3, 7, rows), None, false), "public input root occurs"));
        // ext_hash on A of one row and on B of another: not the same row.
        let rows: &[(&[u32], &[u32], &[u32])] = &[(&[8], &[1], &[2, 3]), (&[9], &[9], &[4, 5, 6]), (&[7], &[10], &[11]), (&[10], &[7], &[12])];
        let f = check_r1cs(&r1cs(4, 7, rows), None, false);
        assert!(failed(&f, "ext_hash occurs on both A and B"));
        // ext_hash * ext_hash with coefficient r (zero mod r) on the B side.
        let f = check_r1cs(&r1cs_with_zero(3, 7, GOOD_ROWS, Some((2, 1, 7))), None, false);
        assert!(failed(&f, "ext_hash occurs on both A and B"));
        // Header claims more constraints than the section holds.
        assert!(failed(&check_r1cs(&r1cs(4, 7, GOOD_ROWS), None, false), "constraints section parses"));
    }

    #[test]
    fn built_r1cs_passes_when_present() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../build/transact.r1cs");
        let Ok(bytes) = std::fs::read(path) else {
            return;
        };
        let f = check_r1cs(&bytes, Some(EXPECTED_IC_LEN), false);
        assert!(all_ok(&f), "{f:#?}");
    }
}
