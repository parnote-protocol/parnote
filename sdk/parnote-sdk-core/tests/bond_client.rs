// SPDX-License-Identifier: MIT OR Apache-2.0
//! `parnote-bond` client parity with `spec/vectors/bond_v1_vectors.json`
//! (independent Python provenance): PDAs, the 220-byte adapter preimage,
//! the 168-byte `BondState`, the onion address, instruction data and the
//! zero-fee withdrawal amounts (`BOND-D12`).

use parnote_sdk_core::{
    bond::{self, BondCluster, BondDeployment, BondSpec, BondState, BondStatus},
    hex,
    pool::{PoolAccounts, TransactArgs},
    solana::pubkey::{Pubkey, well_known::SYSTEM_PROGRAM},
};
use serde_json::Value;

fn doc() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec/vectors/bond_v1_vectors.json");
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("missing {k}"))
}
fn h32(v: &Value, k: &str) -> [u8; 32] {
    hex::decode(s(v, k)).unwrap().try_into().unwrap()
}
fn n(v: &Value, k: &str) -> u64 {
    v[k].as_u64().unwrap_or_else(|| panic!("missing {k}"))
}

#[test]
fn bond_vectors_match_the_sdk_client() {
    let d = doc();
    let c = &d["constants"];
    assert_eq!(n(c, "BOND_STATE_LEN") as usize, bond::BOND_STATE_LEN);
    assert_eq!(n(c, "ADAPTER_HASH_PREIMAGE_LEN") as usize, bond::ADAPTER_HASH_PREIMAGE_LEN);
    assert_eq!(n(c, "CREATE_BOND_DATA_LEN") as usize, bond::CREATE_BOND_DATA_LEN);
    assert_eq!(n(c, "MIN_BOND_LAMPORTS"), bond::MIN_BOND_LAMPORTS);
    let ixa: Vec<usize> = c["IX_ACCOUNTS"].as_array().unwrap().iter().map(|x| x.as_u64().unwrap() as usize).collect();
    assert_eq!(ixa, bond::IX_ACCOUNTS);
    assert_eq!(n(&c["devnet"], "UNBONDING_DELAY_SLOTS"), BondCluster::Devnet.unbonding_delay_slots());
    assert_eq!(n(&c["mainnet"], "ACTIVATION_DELAY_SLOTS"), BondCluster::Mainnet.activation_delay_slots());
    for v in d["bonds"].as_array().unwrap() {
        let name = s(v, "name");
        let dep = BondDeployment::new(
            Pubkey(h32(v, "program_id_hex")),
            Pubkey(h32(v, "pool_program_id_hex")),
            BondCluster::Devnet,
        );
        let spec = BondSpec {
            bonded_lamports: n(v, "bonded_lamports"),
            cold_authority: Pubkey(h32(v, "cold_authority_hex")),
            hot_pubkey: Pubkey(h32(v, "hot_pubkey_hex")),
            salt: hex::decode(s(v, "salt_hex")).unwrap().try_into().unwrap(),
            onion_v3_pubkey: h32(v, "onion_v3_pubkey_hex"),
            supported_assets_bitmask: n(v, "supported_assets_bitmask"),
        };
        let a = spec.addresses(&dep);
        assert_eq!(
            (hex::encode(&a.bond.0), a.bond_bump as u64),
            (s(v, "bond_pda_hex").into(), n(v, "bond_bump")),
            "{name}"
        );
        assert_eq!((hex::encode(&a.vault.0), a.vault_bump as u64), (s(v, "vault_pda_hex").into(), n(v, "vault_bump")));
        let pre = dep.adapter_preimage(&a, spec.bonded_lamports, &spec.cold_authority, &spec.hot_pubkey);
        assert_eq!(hex::encode(&pre), s(v, "adapter_hash_preimage_hex"));
        assert_eq!(
            hex::encode(&dep.adapter_data_hash(&a, spec.bonded_lamports, &spec.cold_authority, &spec.hot_pubkey)),
            s(v, "adapter_data_hash_hex")
        );
        let raw = hex::decode(s(v, "bond_state_active_hex")).unwrap();
        let st = BondState::decode_strict(&raw).unwrap();
        assert_eq!(st.encode().to_vec(), raw, "{name}: round trip");
        let f = &v["bond_state_active_fields"];
        assert_eq!(st.state, BondStatus::Active);
        assert_eq!(
            (st.descriptor_rev, st.funded_slot, st.unlock_requested_slot, st.descriptor_updated_slot),
            (
                n(f, "descriptor_rev"),
                n(f, "funded_slot"),
                n(f, "unlock_requested_slot"),
                n(f, "descriptor_updated_slot")
            )
        );
        assert_eq!((st.bond_bump, st.vault_bump), (a.bond_bump, a.vault_bump));
        assert_eq!(st.onion_address(), s(v, "onion_v3_address"), "{name}: onion");
        assert_eq!(st.onion_address().len(), 62);
        // Strictness: version, state, reserved bytes and the bond grid.
        for (at, val) in [(0usize, 2u8), (1, 6), (5, 1), (8, 1)] {
            let mut x = raw.clone();
            x[at] ^= val;
            assert!(BondState::decode_strict(&x).is_err(), "{name}: byte {at}");
        }
        assert!(BondState::decode_strict(&raw[..167]).is_err());
        let create = bond::create_bond(&dep, &Pubkey([9; 32]), &spec).unwrap();
        assert_eq!(hex::encode(&create.data), s(v, "create_bond_ix_hex"));
        assert_eq!(create.accounts.len(), bond::IX_ACCOUNTS[0]);
        let upd = bond::update_descriptor(
            &dep,
            &spec.hot_pubkey,
            &a.bond,
            &spec.onion_v3_pubkey,
            spec.supported_assets_bitmask,
        )
        .unwrap();
        assert_eq!(hex::encode(&upd.data), s(v, "update_descriptor_ix_hex"));
        // Discovery: Active, matured and the asset bit set.
        let tag = bond::ASSET_BITS.iter().find(|(_, b)| st.supported_assets_bitmask & b != 0).unwrap().0;
        assert!(!st.serves(tag, st.funded_slot + 149, BondCluster::Devnet));
        assert!(st.serves(tag, st.funded_slot + 150, BondCluster::Devnet));
        let paused = BondState { supported_assets_bitmask: 0, ..st.clone() };
        assert!(!paused.serves(tag, u64::MAX, BondCluster::Devnet), "BOND-D11 soft-pause hides the maker");
    }
    let v0 = &d["bonds"][0];
    let dep = BondDeployment::new(
        Pubkey(h32(v0, "program_id_hex")),
        Pubkey(h32(v0, "pool_program_id_hex")),
        BondCluster::Devnet,
    );
    let base = BondSpec {
        bonded_lamports: bond::MIN_BOND_LAMPORTS,
        cold_authority: Pubkey([3; 32]),
        hot_pubkey: Pubkey([4; 32]),
        salt: [5; 16],
        onion_v3_pubkey: [6; 32],
        supported_assets_bitmask: 1,
    };
    for neg in d["create_negative"].as_array().unwrap() {
        let mut b = base;
        match s(neg, "name") {
            "cold_eq_hot" => b.hot_pubkey = b.cold_authority,
            "onion_zero" => b.onion_v3_pubkey = [0; 32],
            _ => b.bonded_lamports = n(neg, "bonded_lamports"),
        }
        let e = format!("{}", bond::create_bond(&dep, &Pubkey([9; 32]), &b).unwrap_err());
        assert!(e.contains(s(neg, "error")), "{}: {e}", s(neg, "name"));
    }
    for pos in d["create_positive_assets"].as_array().unwrap() {
        let b = BondSpec { supported_assets_bitmask: n(pos, "supported_assets_bitmask"), ..base };
        assert!(bond::create_bond(&dep, &Pubkey([9; 32]), &b).is_ok(), "{}", s(pos, "name"));
        assert!(
            bond::update_descriptor(
                &dep,
                &b.hot_pubkey,
                &Pubkey([8; 32]),
                &b.onion_v3_pubkey,
                b.supported_assets_bitmask
            )
            .is_ok()
        );
    }
}

/// Zero-fee withdrawals (`BOND-D12`): exact 6- and 13-account layouts matching
/// `spec/BOND.md` Sections 7.8 and 7.9, and `public_in == bonded_lamports`.
#[test]
fn zero_fee_withdrawal_builders() {
    let d = doc();
    let dep = BondDeployment::new(Pubkey([1; 32]), Pubkey([2; 32]), BondCluster::Devnet);
    let pool = PoolAccounts {
        program_id: Pubkey([2; 32]),
        pool_state: Pubkey([20; 32]),
        root_history: Pubkey([21; 32]),
        pool_vault: Pubkey([22; 32]),
    };
    let (payer, exit, rent, relayer) = (Pubkey([30; 32]), Pubkey([31; 32]), Pubkey([32; 32]), Pubkey([33; 32]));
    for w in d["withdraw_zero_fee"].as_array().unwrap() {
        let bonded = n(w, "bonded_lamports");
        assert_eq!((n(w, "public_in_to_pool"), n(w, "public_exit_lamports")), (bonded, bonded));
        let spec = BondSpec {
            bonded_lamports: bonded,
            cold_authority: Pubkey([3; 32]),
            hot_pubkey: Pubkey([4; 32]),
            salt: [5; 16],
            onion_v3_pubkey: [6; 32],
            supported_assets_bitmask: 1,
        };
        let a = spec.addresses(&dep);

        let ix = bond::withdraw_public(&dep, &spec, &exit, &rent).unwrap();
        assert_eq!((ix.data.as_slice(), ix.accounts.len()), (&[0x07u8][..], bond::IX_ACCOUNTS[7]));
        assert_eq!(ix.accounts.len(), 6);
        let want = [
            (spec.cold_authority, true, false),
            (a.bond, false, true),
            (a.vault, false, true),
            (exit, false, true),
            (rent, false, true),
            (SYSTEM_PROGRAM, false, false),
        ];
        for (m, (k, s, w)) in ix.accounts.iter().zip(want) {
            assert_eq!((m.pubkey, m.is_signer, m.is_writable), (k, s, w));
        }
        assert!(bond::withdraw_public(&dep, &spec, &a.vault, &rent).is_err(), "exit_recipient aliases vault_pda");
        assert!(bond::withdraw_public(&dep, &spec, &exit, &a.bond).is_err(), "rent_recipient aliases bond_pda");

        let args = TransactArgs {
            proof: [0; 128],
            root: [1; 32],
            nf_0: [2; 32],
            nf_1: [3; 32],
            cm_0: [4; 32],
            cm_1: [5; 32],
            public_in: bonded,
            public_out: 0,
            fee: 0,
            root_index: 0,
            flags: 0,
            ct_0: [0; 89],
            ct_1: [0; 89],
            adapter_data_hash: None,
        };
        let ix = bond::withdraw_to_pool(&dep, &pool, &payer, &spec, &rent, &args, &relayer).unwrap();
        assert_eq!((ix.data.len(), ix.data[0], ix.accounts.len()), (494, 0x08, bond::IX_ACCOUNTS[8]));
        assert_eq!(ix.accounts.len(), 13);
        let head = [
            (payer, true, true),
            (spec.cold_authority, true, false),
            (a.bond, false, true),
            (a.vault, false, true),
            (rent, false, true),
            (SYSTEM_PROGRAM, false, false),
            (pool.program_id, false, false),
            (pool.pool_state, false, true),
            (pool.root_history, false, true),
            (pool.pool_vault, false, true),
        ];
        for (m, (k, s, w)) in ix.accounts.iter().zip(head) {
            assert_eq!((m.pubkey, m.is_signer, m.is_writable), (k, s, w));
        }
        assert_eq!(ix.accounts[12].pubkey, relayer);
        // No fee is ever deducted: one lamport short of the bond is refused.
        let short = TransactArgs { public_in: bonded - 1, ..args.clone() };
        assert!(bond::withdraw_to_pool(&dep, &pool, &payer, &spec, &rent, &short, &relayer).is_err());
        assert!(bond::withdraw_to_pool(&dep, &pool, &payer, &spec, &rent, &args, &a.vault).is_err());
    }
}
