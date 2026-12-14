// SPDX-License-Identifier: CC0-1.0
//! Verifies every vector in `spec/vectors/escrow_secp256k1_recovery_v1.json`
//! (`ESCROW_SECP256K1.md` Sections 8.2 to 8.7) with an independent
//! `num-bigint` implementation of secp256k1, BIP340, BIP327 `KeyAgg`, the
//! BIP341 tweak and sighash, BIP173 / BIP350 addresses and HMAC. No curve
//! library is used; this file never generates vectors.

use num_bigint::BigUint;
use serde_json::Value;
use sha2::{Digest, Sha256, Sha512};
use std::sync::OnceLock;

fn doc() -> &'static Value {
    static DOC: OnceLock<Value> = OnceLock::new();
    DOC.get_or_init(|| {
        let p = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../vectors/escrow_secp256k1_recovery_v1.json"
        );
        serde_json::from_str(&std::fs::read_to_string(p).expect("read vectors"))
            .expect("parse vectors")
    })
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str()
        .unwrap_or_else(|| panic!("missing string {k}"))
}
fn h(v: &Value, k: &str) -> Vec<u8> {
    hex::decode(s(v, k)).unwrap()
}
fn n64(v: &Value, k: &str) -> u64 {
    v[k].as_u64()
        .unwrap_or_else(|| panic!("missing number {k}"))
}

// ------------------------------------------------------------------ field and curve

fn big(hex_be: &str) -> BigUint {
    BigUint::parse_bytes(hex_be.as_bytes(), 16).unwrap()
}
fn p() -> BigUint {
    big("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f")
}
fn n() -> BigUint {
    big("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
}
fn g() -> Pt {
    Some((
        big("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
        big("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"),
    ))
}
fn be32(x: &BigUint) -> [u8; 32] {
    let b = x.to_bytes_be();
    let mut o = [0u8; 32];
    o[32 - b.len()..].copy_from_slice(&b);
    o
}
fn int(b: &[u8]) -> BigUint {
    BigUint::from_bytes_be(b)
}

type Pt = Option<(BigUint, BigUint)>;

fn inv(a: &BigUint, m: &BigUint) -> BigUint {
    a.modpow(&(m - 2u32), m)
}
fn add(a: &Pt, b: &Pt) -> Pt {
    let p = p();
    match (a, b) {
        (None, x) | (x, None) => x.clone(),
        (Some((x1, y1)), Some((x2, y2))) => {
            if x1 == x2 && (y1 + y2) % &p == BigUint::ZERO {
                return None;
            }
            let lam = if x1 == x2 {
                (BigUint::from(3u32) * x1 * x1) % &p * inv(&((BigUint::from(2u32) * y1) % &p), &p)
                    % &p
            } else {
                ((y2 + &p - y1) % &p) * inv(&((x2 + &p - x1) % &p), &p) % &p
            };
            let x3 = (&lam * &lam + &p + &p - x1 - x2) % &p;
            let y3 = (&lam * ((x1 + &p - &x3) % &p) + &p - y1) % &p;
            Some((x3, y3))
        }
    }
}
fn mul(pt: &Pt, k: &BigUint) -> Pt {
    let mut r: Pt = None;
    let mut q = pt.clone();
    for i in 0..k.bits() {
        if k.bit(i) {
            r = add(&r, &q);
        }
        q = add(&q, &q);
    }
    r
}
fn lift_x(x: &BigUint) -> Pt {
    let p = p();
    if x >= &p {
        return None;
    }
    let c = (x.modpow(&BigUint::from(3u32), &p) + 7u32) % &p;
    let y = c.modpow(&((&p + 1u32) / 4u32), &p);
    if (&y * &y) % &p != c {
        return None;
    }
    Some((x.clone(), if y.bit(0) { &p - &y } else { y }))
}
fn decompress(c: &[u8]) -> Pt {
    assert!(c.len() == 33 && (c[0] == 2 || c[0] == 3));
    let (x, y) = lift_x(&int(&c[1..])).expect("on curve");
    Some(if y.bit(0) == (c[0] == 3) {
        (x, y)
    } else {
        (x.clone(), p() - y)
    })
}
fn compress(pt: &Pt) -> [u8; 33] {
    let (x, y) = pt.as_ref().unwrap();
    let mut o = [0u8; 33];
    o[0] = if y.bit(0) { 3 } else { 2 };
    o[1..].copy_from_slice(&be32(x));
    o
}
fn x_of(pt: &Pt) -> [u8; 32] {
    be32(&pt.as_ref().unwrap().0)
}
fn y_odd(pt: &Pt) -> bool {
    pt.as_ref().unwrap().1.bit(0)
}

// ------------------------------------------------------------------ hashes

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut d = Sha256::new();
    for x in parts {
        d.update(x);
    }
    d.finalize().into()
}
fn tagged(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    let t = sha(&[tag.as_bytes()]);
    let mut all: Vec<&[u8]> = vec![&t, &t];
    all.extend_from_slice(parts);
    sha(&all)
}
fn hmac<D: Digest + Clone>(block: usize, key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut k = if key.len() > block {
        D::digest(key).to_vec()
    } else {
        key.to_vec()
    };
    k.resize(block, 0);
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    let mut i = D::new();
    i.update(&ipad);
    i.update(data);
    let inner = i.finalize();
    let mut o = D::new();
    o.update(&opad);
    o.update(inner);
    o.finalize().to_vec()
}

fn bip340_verify(xonly: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let pk = match lift_x(&int(xonly)) {
        Some(p) => Some(p),
        None => return false,
    };
    let (r, s_) = (int(&sig[..32]), int(&sig[32..]));
    if r >= p() || s_ >= n() {
        return false;
    }
    let e = int(&tagged("BIP0340/challenge", &[&sig[..32], xonly, msg])) % n();
    let rr = add(&mul(&g(), &s_), &mul(&pk, &((n() - e) % n())));
    rr.is_some() && !y_odd(&rr) && rr.unwrap().0 == r
}

// ------------------------------------------------------------------ Bech32 / Bech32m

const CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn polymod(v: &[u8]) -> u32 {
    let generator = [
        0x3b6a57b2u32,
        0x26508e6d,
        0x1ea119fa,
        0x3d4233dd,
        0x2a1462b3,
    ];
    let mut chk = 1u32;
    for &x in v {
        let b = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ x as u32;
        for (i, gi) in generator.iter().enumerate() {
            if (b >> i) & 1 == 1 {
                chk ^= gi;
            }
        }
    }
    chk
}
fn hrp_expand(hrp: &str) -> Vec<u8> {
    let mut v: Vec<u8> = hrp.bytes().map(|c| c >> 5).collect();
    v.push(0);
    v.extend(hrp.bytes().map(|c| c & 31));
    v
}
fn segwit_addr(hrp: &str, version: u8, prog: &[u8]) -> String {
    let mut data = vec![version];
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in prog {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            data.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        data.push(((acc << (5 - bits)) & 31) as u8);
    }
    let constant = if version == 0 { 1 } else { 0x2bc830a3 };
    let mut v = hrp_expand(hrp);
    v.extend_from_slice(&data);
    v.extend_from_slice(&[0; 6]);
    let pm = polymod(&v) ^ constant;
    let mut out = format!("{hrp}1");
    for d in data
        .iter()
        .copied()
        .chain((0..6).map(|i| ((pm >> (5 * (5 - i))) & 31) as u8))
    {
        out.push(CHARSET[d as usize] as char);
    }
    out
}

// ------------------------------------------------------------------ transactions

struct Tx {
    version: u32,
    prevout: ([u8; 32], u32),
    sequence: u32,
    outputs: Vec<(u64, Vec<u8>)>,
    witness: Vec<Vec<u8>>,
    locktime: u32,
    stripped_len: usize,
    total_len: usize,
}

fn rd(b: &[u8], o: &mut usize, n: usize) -> Vec<u8> {
    let r = b[*o..*o + n].to_vec();
    *o += n;
    r
}
fn compact(b: &[u8], o: &mut usize) -> usize {
    let x = b[*o];
    *o += 1;
    assert!(x < 0xfd, "small vectors only");
    x as usize
}
fn parse_segwit_1in(b: &[u8]) -> Tx {
    let mut o = 0;
    let version = u32::from_le_bytes(rd(b, &mut o, 4).try_into().unwrap());
    assert_eq!(rd(b, &mut o, 2), [0, 1], "segwit marker and flag");
    assert_eq!(compact(b, &mut o), 1);
    let txid: [u8; 32] = rd(b, &mut o, 32).try_into().unwrap();
    let vout = u32::from_le_bytes(rd(b, &mut o, 4).try_into().unwrap());
    assert_eq!(compact(b, &mut o), 0, "empty scriptSig");
    let sequence = u32::from_le_bytes(rd(b, &mut o, 4).try_into().unwrap());
    let nout = compact(b, &mut o);
    let mut outputs = vec![];
    for _ in 0..nout {
        let v = u64::from_le_bytes(rd(b, &mut o, 8).try_into().unwrap());
        let l = compact(b, &mut o);
        outputs.push((v, rd(b, &mut o, l)));
    }
    let wit_start = o;
    let items = compact(b, &mut o);
    let mut witness = vec![];
    for _ in 0..items {
        let l = compact(b, &mut o);
        witness.push(rd(b, &mut o, l));
    }
    let wit_len = o - wit_start;
    let locktime = u32::from_le_bytes(rd(b, &mut o, 4).try_into().unwrap());
    assert_eq!(o, b.len());
    Tx {
        version,
        prevout: (txid, vout),
        sequence,
        outputs,
        witness,
        locktime,
        stripped_len: b.len() - 2 - wit_len,
        total_len: b.len(),
    }
}
fn stripped(tx: &Tx) -> Vec<u8> {
    let mut v = tx.version.to_le_bytes().to_vec();
    v.push(1);
    v.extend_from_slice(&tx.prevout.0);
    v.extend_from_slice(&tx.prevout.1.to_le_bytes());
    v.push(0);
    v.extend_from_slice(&tx.sequence.to_le_bytes());
    v.push(tx.outputs.len() as u8);
    for (val, spk) in &tx.outputs {
        v.extend_from_slice(&val.to_le_bytes());
        v.push(spk.len() as u8);
        v.extend_from_slice(spk);
    }
    v.extend_from_slice(&tx.locktime.to_le_bytes());
    v
}
fn sighash(tx: &Tx, amount: u64, spk: &[u8], leaf: Option<&[u8; 32]>) -> [u8; 32] {
    let mut m = vec![0u8, 0u8];
    m.extend_from_slice(&tx.version.to_le_bytes());
    m.extend_from_slice(&tx.locktime.to_le_bytes());
    let mut po = tx.prevout.0.to_vec();
    po.extend_from_slice(&tx.prevout.1.to_le_bytes());
    m.extend_from_slice(&sha(&[&po]));
    m.extend_from_slice(&sha(&[&amount.to_le_bytes()]));
    m.extend_from_slice(&sha(&[&[spk.len() as u8], spk]));
    m.extend_from_slice(&sha(&[&tx.sequence.to_le_bytes()]));
    let mut outs = vec![];
    for (val, s_) in &tx.outputs {
        outs.extend_from_slice(&val.to_le_bytes());
        outs.push(s_.len() as u8);
        outs.extend_from_slice(s_);
    }
    m.extend_from_slice(&sha(&[&outs]));
    m.push(if leaf.is_some() { 2 } else { 0 });
    m.extend_from_slice(&0u32.to_le_bytes());
    if let Some(l) = leaf {
        m.extend_from_slice(l);
        m.push(0);
        m.extend_from_slice(&[0xff; 4]);
    }
    tagged("TapSighash", &[&m])
}

fn cscriptnum(t: u64) -> Vec<u8> {
    let le = (t as u32).to_le_bytes();
    let mut v = vec![if t >= 0x8000_0000 { 5 } else { 4 }];
    v.extend_from_slice(&le);
    if t >= 0x8000_0000 {
        v.push(0);
    }
    v
}

// ------------------------------------------------------------------ tests

#[test]
fn recovery_vectors_verify_independently() {
    let d = doc();
    let c0 = &d["constants"];
    assert_eq!(s(c0, "SECP_KEY_TAG"), "parnote-secp-key-v1");
    assert_eq!(s(c0, "ADAPTER_ID"), "escrow-secp256k1");
    let cases = d["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 6);
    let mut parities = std::collections::BTreeSet::new();
    let mut paths = std::collections::BTreeSet::new();
    for c in cases {
        let name = s(c, "name");
        let pid = h(c, "program_id_hex");
        let terms = h(c, "terms_hex");
        assert_eq!(terms.len(), 316);
        let tag16 = &terms[0..16];
        let network_id = &terms[280..312];
        // seed_X and the Section 8.2 derivation of every secret.
        let mut secrets = std::collections::BTreeMap::new();
        for (party, keys, salt_at) in [
            ("alice", vec!["u_a"], 184usize),
            ("bob", vec!["u_b", "bob_refund"], 200usize),
        ] {
            let pv = &c[party];
            let root = h(pv, "root_hex");
            let seed_x = hmac::<Sha512>(128, b"parnote-swap-seed-v3", &root)[..32].to_vec();
            assert_eq!(hex::encode(&seed_x), s(pv, "seed_x_hex"), "{name}: seed_X");
            for k in keys {
                let kv = &pv[k];
                let role = n64(kv, "role") as u32;
                let label = s(kv, "label").as_bytes();
                let mut ctx = b"parnote-secp-key-v1".to_vec();
                ctx.push(16);
                ctx.extend_from_slice(b"escrow-secp256k1");
                ctx.extend_from_slice(&role.to_be_bytes());
                ctx.push(label.len() as u8);
                ctx.extend_from_slice(label);
                ctx.extend_from_slice(&pid);
                ctx.extend_from_slice(tag16);
                ctx.extend_from_slice(network_id);
                ctx.extend_from_slice(&terms[salt_at..salt_at + 16]);
                assert_eq!(hex::encode(&ctx), s(kv, "ctx_hex"), "{name}: {k} ctx");
                let mut x = None;
                for ctr in 0u8..=255 {
                    let mut data = ctx.clone();
                    data.push(ctr);
                    let cand = int(&hmac::<Sha256>(64, &seed_x, &data));
                    if cand > BigUint::ZERO && cand < n() {
                        assert_eq!(ctr as u64, n64(kv, "ctr"));
                        x = Some(cand);
                        break;
                    }
                }
                let x = x.unwrap();
                assert_eq!(hex::encode(be32(&x)), s(kv, "secret_hex"), "{name}: {k}");
                secrets.insert(k, x);
            }
        }
        let (u_a, u_b, r_sk) = (&secrets["u_a"], &secrets["u_b"], &secrets["bob_refund"]);
        let ua_pt = mul(&g(), u_a);
        let ub_pt = mul(&g(), u_b);
        assert_eq!(compress(&ua_pt).to_vec(), terms[80..113], "{name}: U_a");
        assert_eq!(compress(&ub_pt).to_vec(), terms[113..146], "{name}: U_b");
        assert_eq!(
            x_of(&mul(&g(), r_sk)).to_vec(),
            terms[146..178],
            "{name}: bob_refund_xonly"
        );
        // terms_hash.
        let th = sha(&[b"parnote-secp-v02", &pid, &terms]);
        assert_eq!(hex::encode(th), s(c, "terms_hash_hex"));
        // KeyAgg, Tapleaf, tweak, output key.
        let (ua, ub) = (&terms[80..113], &terms[113..146]);
        let l = tagged("KeyAgg list", &[ua, ub]);
        let a1 = int(&tagged("KeyAgg coefficient", &[&l, ua])) % n();
        let a2 = BigUint::from(1u32);
        let tap = &c["taproot"];
        assert_eq!(hex::encode(be32(&a1)), s(tap, "keyagg_coeff_a_hex"));
        assert_eq!(hex::encode(be32(&a2)), s(tap, "keyagg_coeff_b_hex"));
        let pp = add(&mul(&decompress(ua), &a1), &mul(&decompress(ub), &a2));
        assert_eq!(hex::encode(x_of(&pp)), s(tap, "internal_key_xonly_hex"));
        assert_eq!(y_odd(&pp), tap["internal_key_y_odd"].as_bool().unwrap());
        let t_ref = u64::from_le_bytes(terms[264..272].try_into().unwrap());
        let mut script = vec![0x20];
        script.extend_from_slice(&th);
        script.push(0x75);
        script.extend(cscriptnum(t_ref));
        script.extend_from_slice(&[0xb1, 0x75, 0x20]);
        script.extend_from_slice(&terms[146..178]);
        script.push(0xac);
        assert_eq!(hex::encode(&script), s(tap, "tapleaf_script_hex"));
        let leaf = tagged("TapLeaf", &[&[0xc0, script.len() as u8], &script]);
        assert_eq!(hex::encode(leaf), s(tap, "tapleaf_hash_hex"));
        let tw = int(&tagged("TapTweak", &[&x_of(&pp), &leaf]));
        assert!(tw < n());
        let q = add(&lift_x(&int(&x_of(&pp))), &mul(&g(), &tw));
        assert_eq!(
            hex::encode(x_of(&q)),
            s(tap, "output_key_xonly_hex"),
            "{name}: Q"
        );
        assert_eq!(y_odd(&q), tap["output_key_y_odd"].as_bool().unwrap());
        parities.insert((y_odd(&pp), y_odd(&q), s(&c["sweep"], "path").to_string()));
        let mut spk = vec![0x51, 0x20];
        spk.extend_from_slice(&x_of(&q));
        assert_eq!(hex::encode(&spk), s(tap, "script_pubkey_hex"));
        assert_eq!(segwit_addr(s(c, "hrp"), 1, &x_of(&q)), s(tap, "address"));
        let mut control = vec![0xc0 | y_odd(&q) as u8];
        control.extend_from_slice(&x_of(&pp));
        assert_eq!(hex::encode(&control), s(tap, "control_block_hex"));
        // d_Q = g * (a1 u_a + a2 u_b) + t.
        let mut dsum = (&a1 * u_a + &a2 * u_b) % n();
        if y_odd(&pp) {
            dsum = (n() - dsum) % n();
        }
        let d_q = (dsum + &tw) % n();
        assert_eq!(hex::encode(be32(&d_q)), s(tap, "d_q_hex"));
        assert_eq!(x_of(&mul(&g(), &d_q)), x_of(&q));
        // Negotiation proofs (Section 8.6).
        let pok = &c["pok"];
        let mut ctx = tag16.to_vec();
        ctx.extend_from_slice(network_id);
        ctx.extend_from_slice(&pid);
        ctx.extend_from_slice(&terms[184..216]);
        ctx.extend_from_slice(ua);
        ctx.extend_from_slice(ub);
        ctx.extend_from_slice(&terms[146..178]);
        assert_eq!(hex::encode(&ctx), s(pok, "ctx_hex"));
        for (role, key, m, sig) in [
            (1u8, ua, "alice_msg_hex", "alice_sig_hex"),
            (2u8, ub, "bob_msg_hex", "bob_sig_hex"),
        ] {
            let msg = tagged("parnote-secp-pok-v1", &[&[role], &ctx]);
            assert_eq!(hex::encode(msg), s(pok, m));
            assert!(
                bip340_verify(&key[1..], &msg, &h(pok, sig)),
                "{name}: PoK role {role}"
            );
        }
        // The settled layout carries exactly the recovery record of the outcome.
        let st = h(c, "escrow_state_settled_hex");
        assert_eq!((st.len(), st[0], st[1], st[3]), (312, 1, 2, 0x02));
        assert_eq!(st[88..120], th);
        assert_eq!(st[120..152], terms[146..178]);
        assert_eq!(u64::from_le_bytes(st[152..160].try_into().unwrap()), t_ref);
        let outcome = s(c, "outcome");
        let (cp, salt) = if outcome == "claimed" {
            (ub, &terms[184..200])
        } else {
            (ua, &terms[200..216])
        };
        assert_eq!(&st[160..193], cp);
        assert_eq!(&st[200..216], salt);
        let revealed = &st[216..248];
        // The opaque integrator_id (terms offset 312) is kept at settled offset 296;
        // the remaining 12 reserved bytes stay zero.
        assert_eq!(st[296..300], terms[312..316]);
        assert_eq!(st[300..312], [0u8; 12]);
        match outcome {
            "claimed" => assert_eq!(revealed, be32(u_b)),
            "refunded" => assert_eq!(revealed, be32(u_a)),
            _ => assert_eq!(revealed, [0u8; 32]),
        }
        // The lock pays target_amount to the P2TR output; its txid is the sweep's prevout.
        let lock = h(c, "lock_tx_hex");
        let lock_txid: Vec<u8> = Sha256::digest(Sha256::digest(&lock))
            .iter()
            .rev()
            .copied()
            .collect();
        assert_eq!(hex::encode(&lock_txid), s(c, "lock_txid_hex"));
        let target = u64::from_le_bytes(terms[240..248].try_into().unwrap());
        // Sweep transaction: sighash, BIP340 signature, sizes, fee, timelocks.
        let sw = &c["sweep"];
        let tx = parse_segwit_1in(&h(sw, "tx_hex"));
        let mut prev = lock_txid.clone();
        prev.reverse();
        assert_eq!((tx.prevout.0.to_vec(), tx.prevout.1), (prev, 0));
        assert_eq!(tx.version, 2);
        assert_eq!(tx.outputs.len(), 1);
        assert_eq!(hex::encode(&tx.outputs[0].1), s(sw, "destination_spk_hex"));
        let weight = 3 * tx.stripped_len + tx.total_len;
        assert_eq!(weight as u64, n64(sw, "weight"));
        let vsize = weight.div_ceil(4) as u64;
        assert_eq!(vsize, n64(sw, "vsize"));
        assert_eq!(n64(sw, "fee"), n64(sw, "fee_rate_sat_per_vb") * vsize);
        assert_eq!(tx.outputs[0].0, target - n64(sw, "fee"));
        let txid: Vec<u8> = Sha256::digest(Sha256::digest(stripped(&tx)))
            .iter()
            .rev()
            .copied()
            .collect();
        assert_eq!(hex::encode(txid), s(sw, "txid_hex"));
        let key_path = s(sw, "path") == "key";
        paths.insert((key_path, cscriptnum(t_ref).len()));
        if key_path {
            assert_eq!((tx.sequence, tx.locktime), (0xffff_fffd, 0));
            assert_eq!(tx.witness.len(), 1);
            let m = sighash(&tx, target, &spk, None);
            assert_eq!(hex::encode(m), s(sw, "sighash_hex"));
            assert!(
                bip340_verify(&x_of(&q), &m, &tx.witness[0]),
                "{name}: key-path signature"
            );
        } else {
            assert_eq!(
                (tx.sequence as u64, tx.locktime as u64),
                (0xffff_fffe, t_ref),
                "{name}: CLTV timelocks"
            );
            assert_eq!(tx.witness.len(), 3);
            assert_eq!(tx.witness[1], script);
            assert_eq!(tx.witness[2], control);
            // The control block commits to Q: lift_x(internal) + H_TapTweak(internal || leaf) * G, parity bit.
            let p_int = lift_x(&int(&tx.witness[2][1..]));
            let tw2 = int(&tagged("TapTweak", &[&tx.witness[2][1..], &leaf]));
            let q2 = add(&p_int, &mul(&g(), &tw2));
            assert_eq!(
                (x_of(&q2), y_odd(&q2) as u8),
                (x_of(&q), tx.witness[2][0] & 1)
            );
            let m = sighash(&tx, target, &spk, Some(&leaf));
            assert_eq!(hex::encode(m), s(sw, "sighash_hex"));
            assert!(
                bip340_verify(&terms[146..178], &m, &tx.witness[0]),
                "{name}: CLTV leaf signature"
            );
        }
        println!("{name}: OK");
    }
    let key_parities: std::collections::BTreeSet<_> = parities
        .iter()
        .filter(|(_, _, p)| p == "key")
        .map(|(a, b, _)| (*a, *b))
        .collect();
    assert_eq!(key_parities.len(), 4, "key path covers all (P, Q) parities");
    assert!(
        paths.contains(&(false, 5)) && paths.contains(&(false, 6)),
        "4-byte and 5-byte CScriptNum"
    );
    // Every network row encodes the first case's output key with its HRP.
    let xq = h(&cases[0]["taproot"], "output_key_xonly_hex");
    for row in d["networks"].as_array().unwrap() {
        assert_eq!(segwit_addr(s(row, "hrp"), 1, &xq), s(row, "address"));
    }
    for v in d["segwit_address_positive"].as_array().unwrap() {
        let addr = segwit_addr(s(v, "hrp"), n64(v, "version") as u8, &h(v, "program_hex"));
        assert_eq!(addr, s(v, "address").to_lowercase());
    }
}
