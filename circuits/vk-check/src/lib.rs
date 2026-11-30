// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verifying-key non-degeneracy and constraint-budget checks for the Parnote
//! v3 `transact` circuit (`PROTOCOL_POOL.md` Sections 7.1, 7.3 and 13).
//!
//! Two layers. `check_vk` checks the key itself (every `IC` point valid,
//! non-zero and distinct). That alone does not show that a public input is
//! bound by the circuit, because Groth16 setup padding keeps `vk.ic[j]`
//! non-zero even for an unused input. `check_r1cs` therefore checks the R1CS
//! directly: every public input occurs in a circuit constraint, and `ext_hash`
//! has its exact quadratic-pin constraint.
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
    /// Number of constraints of the exact quadratic-pin shape
    /// `(c_a * w) * (c_b * w) = c_c * s`: A and B each consist of the single
    /// term `w`, C of a single term on a private wire `s`, and all three
    /// coefficients are non-zero.
    pub pin: usize,
}

/// One linear combination: `(wire, coefficient)` terms with canonical
/// coefficients and pairwise distinct wires.
type Lc = Vec<(u32, Fr)>;

/// Reads the constraints section (iden3 format, section 2) strictly:
///
/// * every coefficient must be canonical (raw little-endian value `< r`), so
///   an encoding such as `r` or `2r` cannot pose as a non-zero term;
/// * a wire may occur at most once per linear combination, so a cancelling
///   pair such as `(w, 1) + (w, r - 1)` cannot pose as a use of `w`;
/// * every wire index must be below the header's wire count;
/// * the `n_constraints` rows must fill the section exactly (no missing rows
///   and no trailing bytes).
fn parse_constraints(bytes: &[u8], h: &R1csHeader) -> Result<Vec<[Lc; 3]>, String> {
    let n8 = h.prime_le.len();
    if h.prime_le != Fr::MODULUS.to_bytes_le() {
        return Err("r1cs prime is not the BN254 scalar field order r".into());
    }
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
    let n_sections = u32_at(8)?;
    let mut off = 12usize;
    for _ in 0..n_sections {
        let kind = u32_at(off)?;
        let size = usize::try_from(u64_at(off + 4)?).map_err(|_| "section too large")?;
        let start = off + 12;
        let end = start.checked_add(size).ok_or("section too large")?;
        if kind != 2 {
            off = end;
            continue;
        }
        if end > bytes.len() {
            return Err("truncated r1cs constraints section".into());
        }
        let mut rows = Vec::new();
        let mut p = start;
        for i in 0..h.n_constraints {
            let mut row: [Lc; 3] = [Vec::new(), Vec::new(), Vec::new()];
            for (side, lc) in row.iter_mut().enumerate() {
                let name = ["A", "B", "C"][side];
                if p + 4 > end {
                    return Err(format!("constraint {i} overruns the constraints section"));
                }
                let n_terms = u32_at(p)? as usize;
                p += 4;
                for _ in 0..n_terms {
                    if p + 4 + n8 > end {
                        return Err(format!("constraint {i} overruns the constraints section"));
                    }
                    let wire = u32_at(p)?;
                    let raw = &bytes[p + 4..p + 4 + n8];
                    p += 4 + n8;
                    let coeff = Fr::from_le_bytes_mod_order(raw);
                    if coeff.into_bigint().to_bytes_le() != raw {
                        return Err(format!(
                            "constraint {i} side {name}: coefficient of wire {wire} is not canonical (>= r)"
                        ));
                    }
                    if wire >= h.n_wires {
                        return Err(format!("constraint {i} side {name}: wire {wire} is out of range"));
                    }
                    if lc.iter().any(|(w, _)| *w == wire) {
                        return Err(format!("constraint {i} side {name}: duplicate wire {wire} in one linear combination"));
                    }
                    lc.push((wire, coeff));
                }
            }
            rows.push(row);
        }
        if p != end {
            return Err(format!("{} trailing byte(s) after the last constraint", end - p));
        }
        return Ok(rows);
    }
    Err("r1cs has no constraints section".into())
}

/// Counts, for every public input wire, how often it occurs with a non-zero
/// coefficient in the A, B and C linear combinations of the constraints, and
/// how many exact quadratic-pin constraints it has (see [`PublicUsage`]).
///
/// Wire 0 is the constant, wires `1..=n_pub_out` are the public outputs and
/// wires `n_pub_out + 1..=n_pub_out + n_pub_in` the public inputs. The
/// constraints are read strictly (canonical coefficients, no duplicate wire
/// in a linear combination, no trailing bytes); any violation is an error.
/// A term with coefficient 0 does not count as an occurrence.
pub fn parse_public_usage(bytes: &[u8]) -> Result<Vec<PublicUsage>, String> {
    let h = parse_r1cs_header(bytes)?;
    let rows = parse_constraints(bytes, &h)?;
    let first = h.n_pub_out.checked_add(1).ok_or("too many public outputs")?;
    let last = h.n_pub_out.checked_add(h.n_pub_in).ok_or("too many public signals")?;
    let zero = Fr::from(0u64);
    let has = |lc: &Lc, wire: u32| lc.iter().any(|(w, k)| *w == wire && *k != zero);
    // The single term of a one-term linear combination, if its coefficient
    // is non-zero.
    let single = |lc: &Lc| -> Option<u32> {
        match lc.as_slice() {
            [(w, k)] if *k != zero => Some(*w),
            _ => None,
        }
    };
    let mut usage = Vec::new();
    for wire in first..=last {
        let mut u = PublicUsage::default();
        for [a, b, c] in &rows {
            let (in_a, in_b, in_c) = (has(a, wire), has(b, wire), has(c, wire));
            u.a += in_a as usize;
            u.b += in_b as usize;
            u.c += in_c as usize;
            u.a_and_b += (in_a && in_b) as usize;
            let pinned = single(a) == Some(wire)
                && single(b) == Some(wire)
                && single(c).is_some_and(|sq| sq > last);
            u.pin += pinned as usize;
        }
        usage.push(u);
    }
    Ok(usage)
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
    // the quadratic pin (PROTOCOL_POOL.md Section 13 item 5), must have a
    // constraint of the exact shape (c_a * ext_hash) * (c_b * ext_hash) =
    // c_c * s with s a private wire. Looser shapes do not qualify: a row such
    // as (ext_hash - k)^2 = 0 or ext_hash^2 = 0 also has ext_hash on A and B,
    // but it restricts ext_hash to one value instead of leaving it free.
    match parse_public_usage(bytes) {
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
                    u.pin > 0,
                    format!(
                        "ext_hash has an exact quadratic-pin constraint (c_a * ext_hash) * (c_b * ext_hash) = c_c * private wire ({} found; {} constraint(s) with ext_hash on both A and B)",
                        u.pin, u.a_and_b
                    ),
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

    /// One term of a synthetic linear combination: wire and raw 32-byte
    /// little-endian coefficient (which may be non-canonical on purpose).
    type Term = (u32, [u8; 32]);
    type Row = [Vec<Term>; 3];

    fn raw(k: u64) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[..8].copy_from_slice(&k.to_le_bytes());
        b
    }

    /// `m * r` as raw bytes (fits 32 bytes for m <= 5).
    fn r_times(m: u16) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut carry = 0u16;
        for (o, x) in out.iter_mut().zip(Fr::MODULUS.to_bytes_le()) {
            let v = x as u16 * m + carry;
            *o = v as u8;
            carry = v >> 8;
        }
        assert_eq!(carry, 0, "m * r does not fit 32 bytes");
        out
    }

    /// `r - k` as raw bytes (canonical for 0 < k < r).
    fn r_minus(k: u64) -> [u8; 32] {
        let mut b = [0u8; 32];
        b.copy_from_slice(&(-Fr::from(k)).into_bigint().to_bytes_le());
        b
    }

    /// A synthetic R1CS with the given header counts, rows and trailing bytes
    /// appended inside the constraints section.
    fn build(n_constraints: u32, n_pub_out: u32, n_pub_in: u32, rows: &[Row], trailing: &[u8]) -> Vec<u8> {
        let mut hdr = Vec::new();
        hdr.extend_from_slice(&32u32.to_le_bytes());
        hdr.extend_from_slice(&Fr::MODULUS.to_bytes_le());
        for x in [18_733u32, n_pub_out, n_pub_in, 86] {
            hdr.extend_from_slice(&x.to_le_bytes());
        }
        hdr.extend_from_slice(&19_537u64.to_le_bytes());
        hdr.extend_from_slice(&n_constraints.to_le_bytes());
        let mut cons = Vec::new();
        for row in rows {
            for lc in row {
                cons.extend_from_slice(&(lc.len() as u32).to_le_bytes());
                for (w, k) in lc {
                    cons.extend_from_slice(&w.to_le_bytes());
                    cons.extend_from_slice(k);
                }
            }
        }
        cons.extend_from_slice(trailing);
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

    /// Rows given as (A, B, C) wire lists with unit coefficients.
    fn unit_rows(rows: &[(&[u32], &[u32], &[u32])]) -> Vec<Row> {
        let lc = |ws: &[u32]| ws.iter().map(|w| (*w, raw(1))).collect::<Vec<Term>>();
        rows.iter().map(|(a, b, c)| [lc(a), lc(b), lc(c)]).collect()
    }

    /// A synthetic R1CS with 0 public outputs and unit coefficients.
    fn r1cs(n_constraints: u32, n_pub_in: u32, rows: &[(&[u32], &[u32], &[u32])]) -> Vec<u8> {
        build(n_constraints, 0, n_pub_in, &unit_rows(rows), &[])
    }

    /// GOOD_ROWS with the pin row (row 2) replaced.
    fn with_pin_row(pin: Row) -> Vec<u8> {
        let mut rows = unit_rows(GOOD_ROWS);
        rows[2] = pin;
        build(3, 0, 7, &rows, &[])
    }

    /// Rows that use all 7 public inputs, with ext_hash (wire 7) squared into
    /// the private wire 10.
    const GOOD_ROWS: &[(&[u32], &[u32], &[u32])] = &[
        (&[8], &[1], &[2, 3]),
        (&[9], &[9], &[4, 5, 6]),
        (&[7], &[7], &[10]),
    ];
    const PIN_FAIL: &str = "ext_hash has an exact quadratic-pin constraint";
    const PARSE_FAIL: &str = "r1cs constraints section parses";

    fn budget_ok(f: &[Finding]) -> bool {
        f.iter().filter(|x| x.what.contains("num_constraints") || x.what.contains("domain")).all(|x| x.ok)
    }

    fn usage_ok(f: &[Finding]) -> bool {
        let mine: Vec<_> = f.iter().filter(|x| x.what.starts_with("public input") || x.what.starts_with("ext_hash")).collect();
        mine.len() == 8 && mine.iter().all(|x| x.ok)
    }

    #[test]
    fn r1cs_budget_and_shape() {
        let f = check_r1cs(&r1cs(3, 7, GOOD_ROWS), Some(8), false);
        assert!(usage_ok(&f), "{f:#?}");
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
        // ext_hash only linear (pin removed): used, but not pinned.
        let rows: &[(&[u32], &[u32], &[u32])] = &[(&[8], &[1], &[2, 3]), (&[9], &[9], &[4, 5, 6]), (&[], &[], &[7, 10])];
        let f = check_r1cs(&r1cs(3, 7, rows), None, false);
        assert!(failed(&f, PIN_FAIL));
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
        assert!(failed(&f, PIN_FAIL));
        // Header claims more constraints than the section holds.
        assert!(failed(&check_r1cs(&r1cs(4, 7, GOOD_ROWS), None, false), PARSE_FAIL));
        // Header claims fewer constraints than the section holds.
        assert!(failed(&check_r1cs(&r1cs(2, 7, GOOD_ROWS), None, false), PARSE_FAIL));
    }

    #[test]
    fn degenerate_pin_shapes_are_rejected() {
        // The production shape with non-unit coefficients is accepted:
        // (-ext_hash) * ext_hash = -square.
        let f = check_r1cs(&with_pin_row([vec![(7, r_minus(1))], vec![(7, raw(1))], vec![(10, r_minus(1))]]), None, false);
        assert!(usage_ok(&f), "{f:#?}");
        // (ext_hash - mask)^2 === 0: ext_hash is on A and B, but forced to mask.
        let shifted = vec![(0, r_minus(5)), (7, raw(1))];
        let f = check_r1cs(&with_pin_row([shifted.clone(), shifted, vec![]]), None, false);
        assert!(failed(&f, PIN_FAIL), "{f:#?}");
        assert!(!failed(&f, "public input ext_hash occurs"));
        // ext_hash^2 === 0: forced to zero, no square wire.
        let f = check_r1cs(&with_pin_row([vec![(7, raw(1))], vec![(7, raw(1))], vec![]]), None, false);
        assert!(failed(&f, PIN_FAIL), "{f:#?}");
        // ext_hash^2 === constant.
        let f = check_r1cs(&with_pin_row([vec![(7, raw(1))], vec![(7, raw(1))], vec![(0, raw(4))]]), None, false);
        assert!(failed(&f, PIN_FAIL), "{f:#?}");
        // The "square" is a public input, not a private wire.
        let f = check_r1cs(&with_pin_row([vec![(7, raw(1))], vec![(7, raw(1))], vec![(1, raw(1))]]), None, false);
        assert!(failed(&f, PIN_FAIL), "{f:#?}");
        // An extra term on C: not the exact shape.
        let f = check_r1cs(&with_pin_row([vec![(7, raw(1))], vec![(7, raw(1))], vec![(10, raw(1)), (11, raw(1))]]), None, false);
        assert!(failed(&f, PIN_FAIL), "{f:#?}");
        // A canonical zero coefficient on B: the term does not count.
        let f = check_r1cs(&with_pin_row([vec![(7, raw(1))], vec![(7, raw(0))], vec![(10, raw(1))]]), None, false);
        assert!(failed(&f, PIN_FAIL), "{f:#?}");
    }

    #[test]
    fn non_canonical_coefficients_are_rejected() {
        // r itself and every multiple of r that fits 32 bytes (zero mod r).
        for m in 1..=5 {
            let f = check_r1cs(&with_pin_row([vec![(7, raw(1))], vec![(7, r_times(m))], vec![(10, raw(1))]]), None, false);
            assert!(failed(&f, PARSE_FAIL), "{m} * r accepted: {f:#?}");
            assert!(failed(&f, "not canonical"));
        }
        // r + 1 (one mod r) is still not canonical.
        let mut r_plus_1 = r_times(1);
        r_plus_1[0] += 1;
        let f = check_r1cs(&with_pin_row([vec![(7, raw(1))], vec![(7, r_plus_1)], vec![(10, raw(1))]]), None, false);
        assert!(failed(&f, "not canonical"));
        // r - 1 is canonical.
        let f = check_r1cs(&with_pin_row([vec![(7, raw(1))], vec![(7, r_minus(1))], vec![(10, raw(1))]]), None, false);
        assert!(usage_ok(&f), "{f:#?}");
    }

    #[test]
    fn duplicate_wires_in_one_lc_are_rejected() {
        // (7, 1) + (7, r - 1) cancels to zero but would count as a use.
        let cancel = vec![(7, raw(1)), (7, r_minus(1))];
        let f = check_r1cs(&with_pin_row([cancel.clone(), cancel, vec![(10, raw(1))]]), None, false);
        assert!(failed(&f, PARSE_FAIL), "{f:#?}");
        assert!(failed(&f, "duplicate wire 7"));
        // The same wire on different sides of one row is fine (GOOD_ROWS).
        assert!(parse_public_usage(&r1cs(3, 7, GOOD_ROWS)).is_ok());
    }

    #[test]
    fn trailing_bytes_and_bad_wires_are_rejected() {
        let rows = unit_rows(GOOD_ROWS);
        for extra in [&[0u8][..], &[0u8; 4][..], &[0u8; 108][..]] {
            let f = check_r1cs(&build(3, 0, 7, &rows, extra), None, false);
            assert!(failed(&f, PARSE_FAIL), "{f:#?}");
            assert!(failed(&f, "trailing byte"));
        }
        // A wire index beyond the header's wire count.
        let f = check_r1cs(&with_pin_row([vec![(7, raw(1))], vec![(7, raw(1))], vec![(18_733, raw(1))]]), None, false);
        assert!(failed(&f, "out of range"));
    }

    #[test]
    fn public_input_wires_follow_the_public_outputs() {
        // With one public output the public inputs are wires 2..=8.
        let shifted: &[(&[u32], &[u32], &[u32])] = &[(&[9], &[2], &[3, 4]), (&[10], &[10], &[5, 6, 7]), (&[8], &[8], &[11])];
        let u = parse_public_usage(&build(3, 1, 7, &unit_rows(shifted), &[])).unwrap();
        assert_eq!(u.len(), 7);
        assert!(u.iter().all(|x| x.a + x.b + x.c > 0), "{u:#?}");
        assert_eq!(u[6].pin, 1);
        // Rows laid out for 0 public outputs leave wire 8 (now the last
        // public input) unused, and their pin is on wire 7, which is now
        // packed_amounts.
        let unshifted: &[(&[u32], &[u32], &[u32])] = &[(&[9], &[1], &[2, 3]), (&[10], &[10], &[4, 5, 6]), (&[7], &[7], &[11])];
        let u = parse_public_usage(&build(3, 1, 7, &unit_rows(unshifted), &[])).unwrap();
        assert_eq!(u[6], PublicUsage::default());
        assert_eq!(u[5].pin, 1);
        // A square stored in a public input wire is not a pin.
        let rows: &[(&[u32], &[u32], &[u32])] = &[(&[8], &[8], &[2])];
        let u = parse_public_usage(&build(1, 1, 7, &unit_rows(rows), &[])).unwrap();
        assert_eq!((u[6].a_and_b, u[6].pin), (1, 0));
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
