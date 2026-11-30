// SPDX-License-Identifier: MIT OR Apache-2.0
//! `parnote-cpi` against the frozen `spec/vectors/v3_test_vectors.json`
//! families `truncate248`, `packed_amounts`, `ext_hash` and the return data
//! of `merkle_insert`, plus the wire layout of `PROTOCOL_POOL.md` Section 5.2.2.

use parnote_cpi::{
    Address, CpiError, EXT_PREIMAGE_LEN, ExtHashInputs, FLAG_HAS_ADAPTER_DATA_HASH, PLACEHOLDER_POOL_PROGRAM_ID,
    POOL_PROGRAM_ID, POOL_PROGRAM_ID_IS_PLACEHOLDER, TRANSACT_DATA_LEN, TRANSACT_DATA_LEN_WITH_ADAPTER, TransactArgs,
    TransactView, ct_hash, encode_return_data, ext_hash, ext_hash_from_inputs, ext_preimage,
    hash::{sha256v, truncate248_msb},
    offsets, pack_amounts, parse_program_id, parse_return_data, recipient_signer_required, unpack_amounts,
};
use serde_json::Value;

fn vectors() -> Vec<Value> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../spec/vectors/v3_test_vectors.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).expect("read vectors")).expect("json");
    assert_eq!(v["status"], "FROZEN");
    v["vectors"].as_array().expect("vectors").clone()
}

fn family(name: &str) -> Vec<Value> {
    let out: Vec<Value> = vectors().into_iter().filter(|v| v["family"] == name).collect();
    assert!(!out.is_empty(), "no vectors for family {name}");
    out
}

fn hex(s: &Value) -> Vec<u8> {
    let s = s.as_str().expect("hex string");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

fn h32(s: &Value) -> [u8; 32] {
    hex(s).try_into().expect("32 bytes")
}

fn h89(s: &Value) -> [u8; 89] {
    hex(s).try_into().expect("89 bytes")
}

fn dec(s: &Value) -> u64 {
    s.as_str().expect("decimal string").parse().expect("u64")
}

#[test]
fn truncate248_vectors() {
    let vs = family("truncate248");
    assert_eq!(vs.len(), 4);
    for v in vs {
        let d = h32(&v["input"]["digest_hex"]);
        assert_eq!(truncate248_msb(&d), h32(&v["expected"]["truncated_be_hex"]), "{}", v["id"]);
    }
    // SHA-256 sanity against the empty-string vector.
    assert_eq!(truncate248_msb(&sha256v(&[])), h32(&family("truncate248")[0]["expected"]["truncated_be_hex"]));
}

#[test]
fn packed_amounts_vectors() {
    let vs = family("packed_amounts");
    assert_eq!(vs.len(), 8);
    for v in vs {
        let (pin, pout, fee) = (dec(&v["input"]["public_in"]), dec(&v["input"]["public_out"]), dec(&v["input"]["fee"]));
        let e = &v["expected"];
        let p = pack_amounts(pin, pout, fee);
        assert_eq!(p, h32(&e["packed_be_hex"]), "{}", v["id"]);
        assert_eq!(p[0..8], hex(&e["bytes_0_8_hex"])[..]);
        assert_eq!(p[8..16], hex(&e["fee_bytes_8_16_hex"])[..]);
        assert_eq!(p[16..24], hex(&e["public_out_bytes_16_24_hex"])[..]);
        assert_eq!(p[24..32], hex(&e["public_in_bytes_24_32_hex"])[..]);
        assert_eq!(unpack_amounts(&p), Some((pin, pout, fee)));
        // One-sided amount rule (PROTOCOL_POOL.md Section 5.2.3 step 3).
        assert_eq!(!(pin > 0 && pout > 0), e["transact_amount_rule_ok"].as_bool().unwrap(), "{}", v["id"]);
    }
    let mut bad = pack_amounts(1, 2, 3);
    bad[7] = 1;
    assert_eq!(unpack_amounts(&bad), None);
}

fn ext_args(i: &Value) -> TransactArgs {
    let flags = i["flags"].as_u64().unwrap() as u8;
    TransactArgs {
        proof: [0u8; 128],
        root: [0u8; 32],
        nf_0: [0u8; 32],
        nf_1: [0u8; 32],
        cm_0: [0u8; 32],
        cm_1: [0u8; 32],
        public_in: dec(&i["public_in"]),
        public_out: dec(&i["public_out"]),
        fee: dec(&i["fee"]),
        root_index: 0,
        flags,
        ct_0: h89(&i["ct_0_hex"]),
        ct_1: h89(&i["ct_1_hex"]),
        adapter_data_hash: (flags & FLAG_HAS_ADAPTER_DATA_HASH != 0).then(|| h32(&i["adapter_data_hash_hex"])),
    }
}

#[test]
fn ext_hash_vectors() {
    let vs = family("ext_hash");
    assert_eq!(vs.len(), 9);
    for v in vs {
        let (i, e) = (&v["input"], &v["expected"]);
        let args = ext_args(i);
        let program_id = Address::new_from_array(h32(&i["program_id_hex"]));
        let depositor = Address::new_from_array(h32(&i["depositor_hex"]));
        let recipient = Address::new_from_array(h32(&i["recipient_hex"]));
        let fee_recipient = Address::new_from_array(h32(&i["fee_recipient_hex"]));

        let ct_digest = ct_hash(&args.ct_0, &args.ct_1);
        assert_eq!(ct_digest, h32(&e["ct_hash_hex"]), "{}", v["id"]);

        // The vector always supplies an adapter hash; the formula must ignore
        // it unless flags bit 1 is set.
        let raw = h32(&i["adapter_data_hash_hex"]);
        let inputs = ExtHashInputs {
            program_id: program_id.as_array(),
            flags: args.flags,
            depositor: depositor.as_array(),
            recipient: recipient.as_array(),
            fee_recipient: fee_recipient.as_array(),
            adapter_data_hash: Some(&raw),
            public_in: args.public_in,
            public_out: args.public_out,
            fee: args.fee,
            ct_0: &args.ct_0,
            ct_1: &args.ct_1,
        };
        let pre = ext_preimage(&inputs, &ct_digest);
        assert_eq!(e["preimage_len"].as_u64().unwrap() as usize, EXT_PREIMAGE_LEN);
        assert_eq!(pre[..], hex(&e["preimage_hex"])[..], "{}", v["id"]);
        assert_eq!(sha256v(&[&pre]), h32(&e["sha256_full_hex"]), "{}", v["id"]);

        let want = h32(&e["ext_hash_be_hex"]);
        assert_eq!(ext_hash_from_inputs(&inputs), want, "{}", v["id"]);
        assert_eq!(ext_hash(&program_id, &args, &depositor, &recipient, &fee_recipient), want, "{}", v["id"]);
        assert_eq!(want[0], 0, "Truncate248_MSB clears the top byte");
        assert_eq!(
            recipient_signer_required(args.flags, args.public_out),
            e["recipient_signer_required"].as_bool().unwrap(),
            "{}",
            v["id"]
        );
    }
}

#[test]
fn ext_hash_binds_every_field() {
    let i = &family("ext_hash")
        .into_iter()
        .find(|v| v["id"] == "ext_hash.flags11_private_transfer_bound_fee_and_adapter")
        .unwrap()["input"];
    let mut args = ext_args(i);
    args.public_out = 7; // make the recipient bound too
    let k = |s: &str| Address::new_from_array(h32(&i[s]));
    let (p, d, r, f) = (k("program_id_hex"), k("depositor_hex"), k("recipient_hex"), k("fee_recipient_hex"));
    let base = ext_hash(&p, &args, &d, &r, &f);
    let other = Address::new_from_array([0x55; 32]);
    assert_ne!(base, ext_hash(&other, &args, &d, &r, &f), "program_id");
    assert_ne!(base, ext_hash(&p, &args, &d, &other, &f), "recipient");
    assert_ne!(base, ext_hash(&p, &args, &d, &r, &other), "fee_recipient (flags bit 0)");
    assert_eq!(base, ext_hash(&p, &args, &other, &r, &f), "depositor unused when public_in == 0");
    let mut a = args.clone();
    a.adapter_data_hash = Some([9; 32]);
    assert_ne!(base, ext_hash(&p, &a, &d, &r, &f), "adapter_data_hash");
    let mut a = args.clone();
    a.ct_1[88] ^= 1;
    assert_ne!(base, ext_hash(&p, &a, &d, &r, &f), "ct_1");
    // Shifting a byte between ct_0 and ct_1 changes the digest.
    let mut a = args.clone();
    a.ct_0.rotate_left(1);
    assert_ne!(base, ext_hash(&p, &a, &d, &r, &f), "ct_0");
    for (field, delta) in [("fee", 1u64), ("public_out", 1)] {
        let mut a = args.clone();
        match field {
            "fee" => a.fee += delta,
            _ => a.public_out += delta,
        }
        assert_ne!(base, ext_hash(&p, &a, &d, &r, &f), "{field}");
    }
}

#[test]
fn return_data_vectors() {
    let v = &family("merkle_insert")[0];
    for step in v["expected"]["steps"].as_array().unwrap() {
        let idx = dec(&step["leaf_idx"]);
        let root = h32(&step["new_root_be_hex"]);
        let rd = encode_return_data(idx, &root);
        assert_eq!(rd[..], hex(&step["return_data_hex"])[..]);
        assert_eq!(parse_return_data(&rd), Ok((idx, root)));
    }
    assert_eq!(parse_return_data(&[0u8; 39]), Err(CpiError::InvalidReturnData));
    assert_eq!(parse_return_data(&[0u8; 41]), Err(CpiError::InvalidReturnData));
}

fn sample_args(with_adapter: bool) -> TransactArgs {
    let mut a = TransactArgs {
        proof: core::array::from_fn(|i| i as u8),
        root: [1; 32],
        nf_0: [2; 32],
        nf_1: [3; 32],
        cm_0: [4; 32],
        cm_1: [5; 32],
        public_in: 0x0102_0304_0506_0708,
        public_out: 0,
        fee: 0x1112_1314_1516_1718,
        root_index: 0x0a0b,
        flags: 0x01,
        ct_0: [6; 89],
        ct_1: [7; 89],
        adapter_data_hash: None,
    };
    if with_adapter {
        a.flags |= FLAG_HAS_ADAPTER_DATA_HASH;
        a.adapter_data_hash = Some([8; 32]);
    }
    a
}

#[test]
fn wire_layout_matches_section_5_2_2() {
    for with_adapter in [false, true] {
        let a = sample_args(with_adapter);
        let enc = a.encode().unwrap();
        let d = enc.as_slice();
        assert_eq!(d.len(), if with_adapter { TRANSACT_DATA_LEN_WITH_ADAPTER } else { TRANSACT_DATA_LEN });
        assert_eq!(d[0], 0x01);
        assert_eq!(&d[1..129], &a.proof[..]);
        assert_eq!(&d[offsets::ROOT..offsets::ROOT + 32], &[1; 32]);
        assert_eq!(&d[offsets::NF_0..offsets::NF_0 + 32], &[2; 32]);
        assert_eq!(&d[offsets::NF_1..offsets::NF_1 + 32], &[3; 32]);
        assert_eq!(&d[offsets::CM_0..offsets::CM_0 + 32], &[4; 32]);
        assert_eq!(&d[offsets::CM_1..offsets::CM_1 + 32], &[5; 32]);
        assert_eq!(&d[289..297], &0x0102_0304_0506_0708u64.to_le_bytes());
        assert_eq!(&d[297..305], &[0; 8]);
        assert_eq!(&d[305..313], &0x1112_1314_1516_1718u64.to_le_bytes());
        assert_eq!(&d[313..315], &[0x0b, 0x0a]);
        assert_eq!(d[315], a.flags);
        assert_eq!(&d[316..405], &[6; 89]);
        assert_eq!(&d[405..494], &[7; 89]);
        if with_adapter {
            assert_eq!(&d[494..526], &[8; 32]);
        }
        assert_eq!(TransactArgs::decode(d).unwrap(), a);
        let view = TransactView::parse(d).unwrap();
        assert_eq!(view.ct[..89], view.ct_0[..]);
        assert_eq!(view.ct[89..], view.ct_1[..]);
    }
}

#[test]
fn parse_rejects_bad_lengths_and_discriminator() {
    let d = sample_args(false).encode().unwrap().as_slice().to_vec();
    for len in [0usize, 1, 493, 495, 525, 527] {
        let mut v = d.clone();
        v.resize(len, 0);
        assert_eq!(TransactView::parse(&v).err(), Some(CpiError::InvalidTransactData), "len {len}");
    }
    let mut v = d.clone();
    v[0] = 0x00;
    assert_eq!(TransactView::parse(&v).err(), Some(CpiError::InvalidTransactData));
    // Parsing is layout only: reserved flags and a missing adapter hash are left
    // to the pool's ordered checks, and the presence follows the length.
    let mut v = d.clone();
    v[offsets::FLAGS] = 0xfe;
    let view = TransactView::parse(&v).unwrap();
    assert_eq!(view.flags, 0xfe);
    assert!(view.adapter_data_hash.is_none());
}

#[test]
fn encode_rejects_adapter_hash_mismatch() {
    let mut a = sample_args(false);
    a.flags |= FLAG_HAS_ADAPTER_DATA_HASH;
    assert_eq!(a.encode().err(), Some(CpiError::AdapterHashMismatch));
    let mut a = sample_args(true);
    a.flags &= !FLAG_HAS_ADAPTER_DATA_HASH;
    assert_eq!(a.encode().err(), Some(CpiError::AdapterHashMismatch));
}

#[test]
fn recipient_signer_rule_truth_table() {
    for flags in 0u8..=3 {
        for out in [0u64, 1, u64::MAX] {
            assert_eq!(recipient_signer_required(flags, out), out > 0 && flags & 0x02 != 0);
        }
    }
}

#[test]
fn decode_rejects_reserved_flags_and_adapter_mismatch() {
    // Reserved flag bits: layout parsing accepts them (the pool checks flags in
    // order), but TransactArgs::decode must not.
    for bit in 2..8 {
        let mut d = sample_args(false).encode().unwrap().as_slice().to_vec();
        d[offsets::FLAGS] |= 1 << bit;
        assert!(TransactView::parse(&d).is_ok());
        assert_eq!(TransactArgs::decode(&d), Err(CpiError::InvalidTransactData), "bit {bit}");
    }
    // flags & 0x02 with no appended hash (494 bytes).
    let mut d = sample_args(false).encode().unwrap().as_slice().to_vec();
    d[offsets::FLAGS] |= FLAG_HAS_ADAPTER_DATA_HASH;
    assert_eq!(TransactArgs::decode(&d), Err(CpiError::AdapterHashMismatch));
    // An appended hash (526 bytes) without flags & 0x02.
    let mut d = sample_args(true).encode().unwrap().as_slice().to_vec();
    d[offsets::FLAGS] &= !FLAG_HAS_ADAPTER_DATA_HASH;
    assert_eq!(TransactArgs::decode(&d), Err(CpiError::AdapterHashMismatch));
    // Every decoded value re-encodes byte for byte.
    for a in [sample_args(false), sample_args(true)] {
        let d = a.encode().unwrap();
        assert_eq!(TransactArgs::decode(d.as_slice()).unwrap().encode().unwrap().as_slice(), d.as_slice());
    }
}

#[test]
fn instruction_account_privileges() {
    use pinocchio::account::{NOT_BORROWED, RuntimeAccount};
    // Ten distinct, zeroed runtime accounts; the metas only read the addresses.
    let mut raw: Vec<RuntimeAccount> = (0..10u8)
        .map(|i| {
            let mut r: RuntimeAccount = unsafe { core::mem::zeroed() };
            r.borrow_state = NOT_BORROWED;
            r.address = Address::new_from_array([i + 1; 32]);
            r
        })
        .collect();
    let views: Vec<pinocchio::AccountView> =
        raw.iter_mut().map(|r| unsafe { pinocchio::AccountView::new_unchecked(r as *mut RuntimeAccount) }).collect();
    let accounts = parnote_cpi::TransactAccounts {
        pool_state: &views[0],
        root_history: &views[1],
        pool_vault: &views[2],
        nf_0: &views[3],
        nf_1: &views[4],
        payer: &views[5],
        depositor: &views[6],
        recipient: &views[7],
        fee_recipient: &views[8],
        system_program: &views[9],
    };
    // (name, public_in, public_out, fee, flags) -> expected (writable, signer) for #6, #7, #8.
    type Row = (&'static str, u64, u64, u64, u8, [(bool, bool); 3]);
    let rows: [Row; 6] = [
        ("deposit", 5, 0, 0, 0, [(true, true), (false, false), (false, false)]),
        ("deposit with fee", 5, 0, 1, 0, [(true, true), (false, false), (true, false)]),
        ("plain withdrawal", 0, 5, 0, 0, [(false, false), (true, false), (false, false)]),
        ("plain withdrawal with bound fee", 0, 5, 1, 1, [(false, false), (true, false), (true, false)]),
        ("adapter-bound withdrawal", 0, 5, 0, 2, [(false, false), (true, true), (false, false)]),
        ("adapter-bound private transfer", 0, 0, 1, 3, [(false, false), (false, false), (true, false)]),
    ];
    for (name, pin, pout, fee, flags, want) in rows {
        let mut a = sample_args(flags & 2 != 0);
        (a.public_in, a.public_out, a.fee, a.flags) = (pin, pout, fee, flags);
        let metas = accounts.instruction_accounts(&a);
        for (i, m) in metas.iter().enumerate() {
            assert_eq!(m.address, views[i].address(), "{name}: order #{i}");
        }
        for (i, m) in metas.iter().take(5).enumerate() {
            assert!(m.is_writable && !m.is_signer, "{name}: #{i}");
        }
        assert!(metas[5].is_writable && metas[5].is_signer, "{name}: payer");
        for (k, (w, sg)) in want.iter().enumerate() {
            assert_eq!((metas[6 + k].is_writable, metas[6 + k].is_signer), (*w, *sg), "{name}: #{}", 6 + k);
        }
        assert!(!metas[9].is_writable && !metas[9].is_signer, "{name}: system program");
    }
}

#[test]
fn program_id_parsing_matches_vector_pairs() {
    // base58 and hex spellings of the same IDs from the frozen vectors.
    for v in family("pda").iter().chain(family("terms_hash").iter()) {
        let (b58, hx) = (&v["input"]["program_id_b58"], &v["input"]["program_id_hex"]);
        let want = h32(hx);
        assert_eq!(parse_program_id(b58.as_str().unwrap()), want, "{}", v["id"]);
        assert_eq!(parse_program_id(hx.as_str().unwrap()), want, "{}", v["id"]);
        assert_eq!(parse_program_id(&hx.as_str().unwrap().to_uppercase()), want, "{}", v["id"]);
    }
    // Invalid spellings panic (a compile error when used for POOL_PROGRAM_ID).
    for bad in [
        "",
        "0OIl",                                                            // not base58
        "11111111111111111111111111111111",                                // the System program
        "1AYp17WttCZX6SKiXuY5DH91653Mt41WDNL9mmXz7xTCg",                   // non-canonical leading 1
        "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",                    // exceeds 32 bytes
        "8ddf552a6098139ea10dc7a43aaa20d54a80e475e909ef144964d4bfbea72f6", // 63 hex digits
    ] {
        assert!(std::panic::catch_unwind(|| parse_program_id(bad)).is_err(), "accepted {bad:?}");
    }
}

#[test]
fn pool_program_id_for_this_build() {
    // scripts/check_vk_blocklist.sh sets PARNOTE_EXPECT_POOL_ID_HEX together
    // with PARNOTE_POOL_PROGRAM_ID to check the compile-time override.
    match std::env::var("PARNOTE_EXPECT_POOL_ID_HEX") {
        Ok(hx) => {
            assert_eq!(POOL_PROGRAM_ID.as_array()[..], hex(&Value::String(hx))[..]);
            assert!(!std::hint::black_box(POOL_PROGRAM_ID_IS_PLACEHOLDER));
        }
        Err(_) => {
            assert!(option_env!("PARNOTE_POOL_PROGRAM_ID").is_none());
            assert_eq!(POOL_PROGRAM_ID.as_array(), b"parnote-pool-UNSET-PHASE5-DEPLOY");
            assert_eq!(POOL_PROGRAM_ID.as_array(), &PLACEHOLDER_POOL_PROGRAM_ID);
            assert!(std::hint::black_box(POOL_PROGRAM_ID_IS_PLACEHOLDER));
        }
    }
    assert_ne!(POOL_PROGRAM_ID.as_array(), &[0u8; 32]);
}

/// Gate 2.2 audit P1-2: every `devnet-test-id` build carries the placeholder
/// bytes as a sentinel, whatever `PARNOTE_POOL_PROGRAM_ID` says.
#[cfg(feature = "devnet-test-id")]
#[test]
fn devnet_sentinel_is_the_placeholder() {
    assert_eq!(parnote_cpi::DEVNET_ID_SENTINEL, parnote_cpi::PLACEHOLDER_POOL_PROGRAM_ID);
    parnote_cpi::retain_devnet_sentinel();
}
