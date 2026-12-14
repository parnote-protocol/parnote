// SPDX-License-Identifier: MIT OR Apache-2.0
//! Wire identity with the Gate 2 frozen ELFs (`d01e224`).
//!
//! `tests/fixtures/elf_conformance.json` is written by
//! `sdk/conformance/litesvm-elf`, which asserts every entry equal to the
//! independent Gate 2 harness encoder and executes the SDK builders on the
//! pinned ELFs. This suite rebuilds every recorded instruction from its
//! recorded inputs with the current SDK and requires byte and meta equality,
//! so an encoder change cannot pass `cargo test` without re-running the
//! conformance tool.

mod common;

use common::*;
use parnote_sdk_core::{
    escrow::{SwapTerms, ix as eix},
    pool::{PoolAccounts, TransactArgs, TransactKeys, transact_ix},
    solana::{
        Pubkey,
        message::{AccountMeta, Instruction, LookupTable, Message, Transaction, decode_transaction},
    },
};
use serde_json::Value;

const GOLDEN: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/elf_conformance.json");

fn pk(s: &str) -> Pubkey {
    Pubkey::from_base58(s).unwrap()
}

fn golden() -> Value {
    serde_json::from_str(&std::fs::read_to_string(GOLDEN).expect("golden fixture")).unwrap()
}

fn check(label: &str, ix: &Instruction, e: &Value) {
    assert_eq!(ix.program_id.to_base58(), s(e, "program_id"), "{label}: program");
    let want = e["accounts"].as_array().unwrap();
    assert_eq!(ix.accounts.len(), want.len(), "{label}: account count");
    for (i, (m, w)) in ix.accounts.iter().zip(want).enumerate() {
        assert_eq!(
            (m.pubkey.to_base58(), m.is_signer, m.is_writable),
            (w[0].as_str().unwrap().to_string(), w[1].as_bool().unwrap(), w[2].as_bool().unwrap()),
            "{label}: meta {i}"
        );
    }
    assert_eq!(hx(&ix.data), s(e, "data_hex"), "{label}: data");
}

#[test]
fn every_golden_instruction_is_rebuilt_byte_identically() {
    let g = golden();
    let escrow_pid = pk(s(&g, "escrow_program_id"));
    let pool_pid = pk(s(&g, "pool_program_id"));
    let entries = g["instructions"].as_array().unwrap();
    assert!(entries.len() >= 119, "fixture covers every encoder");
    let mut kinds = std::collections::BTreeSet::new();
    for e in entries {
        let label = s(e, "label");
        let kind = label.split('/').next().unwrap();
        kinds.insert(kind.to_string());
        let inp = &e["inputs"];
        if kind == "transact" {
            let args = TransactArgs::decode(&bytes(inp, "args_data_hex")).unwrap();
            let pa = PoolAccounts::new(pool_pid, pk(s(inp, "root_history")));
            let payer = pk(s(inp, "payer"));
            let k = if label.ends_with("deposit") {
                TransactKeys {
                    depositor: pk(s(inp, "depositor")),
                    depositor_signs: true,
                    ..TransactKeys::payer_only(payer)
                }
            } else {
                TransactKeys {
                    recipient: pk(s(inp, "recipient")),
                    fee_recipient: pk(s(inp, "fee_recipient")),
                    ..TransactKeys::payer_only(payer)
                }
            };
            check(label, &transact_ix(&pa, &args, &k).unwrap(), e);
            continue;
        }
        let bps = inp["build_bps"].as_u64().unwrap() as u16;
        // The deployer fee recipient is the 5th account of settle_public.
        let sp_entry = entries.iter().find(|x| s(x, "label") == format!("settle_public/sw0/bps{bps}")).unwrap();
        let dfr = pk(sp_entry["accounts"][4][0].as_str().unwrap());
        let d = eix::EscrowDeployment::new(escrow_pid, bps, dfr).unwrap();
        let t = SwapTerms::from_bytes(&bytes(inp, "terms_hex")).unwrap();
        let a = t.addresses(&escrow_pid);
        let x = &inp["extra"];
        let ix = match kind {
            "open_swap_public" => eix::open_swap_public(&d, &pk(s(x, "payer")), &t, &a),
            "create_swap" => eix::create_swap(&d, &pk(s(x, "payer")), &t, &a),
            "set_ready" => eix::set_ready(&d, &t, &a),
            "claim" => eix::claim(&d, &t, &a, &b32(x, "scalar")),
            "refund" => eix::refund(&d, &t, &a, &b32(x, "scalar")),
            "punish" => eix::punish(&d, &t, &a),
            "cancel_mutual" => eix::cancel_mutual(&d, &t, &a),
            "settle_public" => eix::settle_public(
                &d,
                &a.state,
                &a.vault,
                &t.bob_claim_auth,
                &pk(s(x, "destination")),
                &pk(s(x, "fee_payer")),
            )
            .unwrap(),
            "close_settled_state" | "close_settled_state_cosigned" => {
                let ix = eix::close_settled_state(
                    &d,
                    &a.state,
                    &t.alice_refund_auth,
                    &t.bob_claim_auth,
                    x["cosigned"].as_bool().unwrap(),
                );
                assert_eq!((ix.accounts.len(), ix.data.as_slice()), (3, &[0x08u8][..]), "3 accounts, 1 byte (0x08)");
                assert!(!ix.accounts.iter().any(|m| m.pubkey == a.vault), "never touches escrow_vault_pda");
                ix
            }
            "close_unfunded" => eix::close_unfunded(&d, &t, &a),
            "fund_swap_from_pool" => {
                let mut args = TransactArgs::decode_fields(&bytes(x, "args_fields_hex")).unwrap();
                args.adapter_data_hash = Some(b32(x, "adapter_data_hash"));
                let pa = PoolAccounts::new(pool_pid, pk(s(x, "root_history")));
                eix::fund_swap_from_pool(&d, &pa, &pk(s(x, "payer")), &a, &args, &pk(s(x, "pool_fee_recipient")))
                    .unwrap()
            }
            "settle_to_pool" => {
                let args = TransactArgs::decode_fields(&bytes(x, "args_fields_hex")).unwrap();
                let pa = PoolAccounts::new(pool_pid, pk(s(x, "root_history")));
                eix::settle_to_pool(
                    &d,
                    &pa,
                    &a.state,
                    &a.vault,
                    &t.bob_claim_auth,
                    &pk(s(x, "fee_payer")),
                    &args,
                    &pk(s(x, "pool_fee_recipient")),
                )
                .unwrap()
            }
            other => panic!("unknown kind {other}"),
        };
        check(label, &ix, e);
    }
    let want: std::collections::BTreeSet<String> = [
        "open_swap_public",
        "create_swap",
        "set_ready",
        "claim",
        "refund",
        "punish",
        "cancel_mutual",
        "settle_public",
        "close_settled_state",
        "close_settled_state_cosigned",
        "close_unfunded",
        "fund_swap_from_pool",
        "settle_to_pool",
        "transact",
    ]
    .iter()
    .map(|x| x.to_string())
    .collect();
    assert_eq!(kinds, want, "all 12 escrow instructions plus top-level transact");
    // The fixture records the ELF pins it was produced against.
    let pins: Vec<&str> = g["elf_sha256"].as_array().unwrap().iter().map(|p| s(p, "sha256")).collect();
    assert!(pins.contains(&"ac4a73c429f0a5a34fc9cc1ee5bce8846e783f7c76de79abdb8d69828ecd5c73"));
    let sizes: Vec<u64> = g["v0_sizes"].as_array().unwrap().iter().map(|r| r["bytes"].as_u64().unwrap()).collect();
    assert_eq!(sizes, vec![548, 876, 581, 879], "CPI_INTERFACE.md Section 7 rows (308 B terms)");
}

#[test]
fn deployer_fee_recipient_meta_follows_bps() {
    let sys = Pubkey([0; 32]);
    let d0 = eix::EscrowDeployment::new(Pubkey([1; 32]), 0, sys).unwrap();
    assert!(!d0.deployer_fee_recipient_meta().is_writable, "0 bps: read-only System program");
    let r = Pubkey([9; 32]);
    let d5 = eix::EscrowDeployment::new(Pubkey([1; 32]), 5, r).unwrap();
    assert!(d5.deployer_fee_recipient_meta().is_writable);
    assert!(eix::EscrowDeployment::new(Pubkey([1; 32]), 201, r).is_err(), "bps above 200");
    assert!(eix::EscrowDeployment::new(Pubkey([1; 32]), 0, r).is_err(), "0 bps must use the System program");
}

#[test]
fn transaction_round_trip_and_external_signing() {
    let payer = ed25519_dalek::SigningKey::from_bytes(&[4; 32]);
    let other = ed25519_dalek::SigningKey::from_bytes(&[5; 32]);
    let p = Pubkey(payer.verifying_key().to_bytes());
    let o = Pubkey(other.verifying_key().to_bytes());
    let prog = Pubkey([0x33; 32]);
    let ix = Instruction {
        program_id: prog,
        accounts: vec![
            AccountMeta::writable(Pubkey([0x44; 32]), false),
            AccountMeta::readonly(o, true),
            AccountMeta::readonly(Pubkey([0x55; 32]), false),
        ],
        data: vec![1, 2, 3],
    };
    let table = LookupTable { key: Pubkey([0x66; 32]), addresses: vec![Pubkey([0x55; 32]), Pubkey([0x44; 32])] };
    let msg = Message::compile_v0(&p, &[ix], &[table], [7; 32]).unwrap();
    assert_eq!(msg.signers(), &[p, o]);
    assert_eq!(msg.loaded_writable, vec![Pubkey([0x44; 32])]);
    assert_eq!(msg.loaded_readonly, vec![Pubkey([0x55; 32])]);
    // External (Wallet Standard) signing: unsigned bytes out, signatures in.
    let mut tx = Transaction::unsigned(msg.clone());
    assert!(!tx.is_fully_signed());
    use ed25519_dalek::Signer;
    let bytes = msg.serialize();
    tx.attach_signature(&p, payer.sign(&bytes).to_bytes()).unwrap();
    assert!(tx.attach_signature(&o, payer.sign(&bytes).to_bytes()).is_err(), "a wrong signature is refused");
    tx.sign(&[&other]).unwrap();
    assert!(tx.is_fully_signed());
    let wire = tx.serialize();
    let d = decode_transaction(&wire).unwrap();
    assert!(d.versioned);
    assert_eq!(d.static_keys, msg.static_keys);
    assert_eq!(d.signatures, tx.signatures);
    assert!(decode_transaction(&wire[..wire.len() - 1]).is_err(), "truncated input never panics");
}

/// Builds a SIMD-0385 v1 transaction by hand (signatures at the tail).
fn v1_wire(
    keys: &[Pubkey],
    ixs: &[(u8, Vec<u8>, Vec<u8>)],
    mask: u32,
    cfg: &[u32],
    header: [u8; 3],
    sigs: &[[u8; 64]],
) -> Vec<u8> {
    let mut b = vec![0x81];
    b.extend_from_slice(&header);
    b.extend_from_slice(&mask.to_le_bytes());
    b.extend_from_slice(&[9u8; 32]);
    b.push(ixs.len() as u8);
    b.push(keys.len() as u8);
    for k in keys {
        b.extend_from_slice(&k.0);
    }
    for c in cfg {
        b.extend_from_slice(&c.to_le_bytes());
    }
    for (p, a, d) in ixs {
        b.push(*p);
        b.push(a.len() as u8);
        b.extend_from_slice(&(d.len() as u16).to_le_bytes());
    }
    for (_, a, d) in ixs {
        b.extend_from_slice(a);
        b.extend_from_slice(d);
    }
    for s in sigs {
        b.extend_from_slice(s);
    }
    b
}

/// F-P1-08: Tx v1 decodes (and its signatures verify over the message
/// bytes); a v1 pool `transact` is parsed by the tail sync; malformed v1
/// input (unknown config bits, duplicate keys, truncation) never panics.
#[test]
fn tx_v1_decodes_and_feeds_the_tail_parser() {
    use parnote_sdk_core::{
        mirror::tail::parse_transacts,
        rpc::quorum::base64_encode,
        solana::message::{TxVersion, decode_transaction},
    };
    let payer = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let pk = Pubkey(payer.verifying_key().to_bytes());
    let pool = Pubkey([0x70; 32]);
    // A transact needs 10 accounts: payer plus nine others, then the pool program.
    let mut keys = vec![pk];
    keys.extend((1..10u8).map(|i| Pubkey([i; 32])));
    keys.push(pool);
    // Real transact data (a top-level deposit) from the golden ELF fixture.
    let g = golden();
    let pool_pid = s(&g, "pool_program_id").to_string();
    let data = g["instructions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| s(e, "program_id") == pool_pid && s(e, "data_hex").len() == 988)
        .map(|e| parnote_sdk_core::hex::decode(s(e, "data_hex")).unwrap())
        .expect("a transact in the golden fixture");
    assert!(parnote_sdk_core::pool::TransactArgs::decode(&data).is_ok());
    let ixs = vec![(10u8, (0..10u8).collect::<Vec<u8>>(), data)];
    let header = [1u8, 0, 1];
    let unsigned = v1_wire(&keys, &ixs, 0b111, &[5_000, 0, 200_000], header, &[]);
    use ed25519_dalek::Signer;
    let sig = payer.sign(&unsigned).to_bytes();
    let wire = v1_wire(&keys, &ixs, 0b111, &[5_000, 0, 200_000], header, &[sig]);
    let d = decode_transaction(&wire).unwrap();
    assert_eq!(d.version, TxVersion::V1);
    assert!(d.versioned && d.lookups.is_empty());
    assert_eq!(d.v1_config.unwrap().priority_fee_lamports, Some(5_000));
    assert_eq!(d.v1_config.unwrap().compute_unit_limit, Some(200_000));
    assert!(d.signatures_verify(), "v1 signatures cover the message bytes");
    let json = serde_json::json!({"slot": 9, "transaction": [base64_encode(&wire), "base64"], "meta": {"err": null, "loadedAddresses": {"writable": [], "readonly": []}, "innerInstructions": []}});
    let (slot, s, found) = parse_transacts(&json, &pool).unwrap();
    assert_eq!((slot, s, found.len()), (9, sig, 1), "a v1 transact never halts sync");
    // Malformed v1 input.
    assert!(
        decode_transaction(&v1_wire(&keys, &ixs, 0b1_0000_0000, &[], header, &[sig])).is_err(),
        "unknown config bit"
    );
    assert!(decode_transaction(&v1_wire(&keys, &ixs, 0b001, &[1], header, &[sig])).is_err(), "half a priority fee");
    let mut dup = keys.clone();
    dup[1] = dup[2];
    assert!(decode_transaction(&v1_wire(&dup, &ixs, 0, &[], header, &[sig])).is_err(), "duplicate keys");
    for cut in 1..wire.len() {
        assert!(decode_transaction(&wire[..cut]).is_err());
    }
}

/// F-P2-10 / C-P2-4: shortvecs above u16::MAX and counts larger than the
/// input are refused before any allocation; malformed headers never panic.
#[test]
fn decoder_bounds_counts_before_allocating() {
    use parnote_sdk_core::solana::message::decode_transaction;
    // 3-byte shortvec with a third byte above 0x03 (> u16::MAX).
    assert!(decode_transaction(&[0xff, 0xff, 0x7f]).is_err());
    // A signature count of 65,535 with no bytes behind it.
    assert!(decode_transaction(&[0xff, 0xff, 0x03]).is_err());
    // Header with zero signers, or read-only signers covering the payer.
    let ok = Message::compile_legacy(&Pubkey([1; 32]), &[], [0; 32]).unwrap();
    let mut tx = Transaction::unsigned(ok.clone());
    tx.signatures[0] = [1; 64];
    assert!(decode_transaction(&tx.serialize()).is_ok());
    for h in [[0u8, 0, 0], [1, 1, 0], [1, 0, 5]] {
        let mut m = ok.clone();
        m.header.num_required_signatures = h[0];
        m.header.num_readonly_signed = h[1];
        m.header.num_readonly_unsigned = h[2];
        let mut w = vec![h[0]];
        for _ in 0..h[0] {
            w.extend_from_slice(&[1; 64]);
        }
        w.extend(m.serialize());
        assert!(decode_transaction(&w).is_err(), "header {h:?}");
        assert!(Message::decode(&m.serialize()).is_err());
    }
}
