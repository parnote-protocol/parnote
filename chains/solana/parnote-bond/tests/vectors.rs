// SPDX-License-Identifier: MIT OR Apache-2.0
//! `spec/vectors/bond_v1_vectors.json` (independent Python provenance) against
//! this crate: PDAs, the 221-byte adapter preimage and hash, the 168-byte
//! layout, the fee table, the CPI flag mapping, and the create rejections.

use parnote_bond::{
    adapter, cluster,
    constants::{ADAPTER_HASH_PREIMAGE_LEN, BOND_SEED, BOND_STATE_LEN, IX_ACCOUNTS, MAX_IX_ACCOUNTS, VAULT_SEED},
    error::BondError,
    layout,
    state::{BondStatus, deployer_fee, fund_cpi_flags, validate_create},
};
use pinocchio::Address;
use serde_json::Value;

fn vectors() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../spec/vectors/bond_v1_vectors.json");
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn h32(v: &Value) -> [u8; 32] {
    hex(v.as_str().unwrap()).try_into().unwrap()
}

#[test]
fn constants_match() {
    let v = vectors();
    let c = &v["constants"];
    assert_eq!(c["BOND_STATE_LEN"], BOND_STATE_LEN);
    assert_eq!(c["ADAPTER_HASH_PREIMAGE_LEN"], ADAPTER_HASH_PREIMAGE_LEN);
    assert_eq!(c["MAX_IX_ACCOUNTS"], MAX_IX_ACCOUNTS);
    assert_eq!(c["ENTRYPOINT_MAX_ACCOUNTS"], MAX_IX_ACCOUNTS + 1);
    let ix: Vec<usize> = c["IX_ACCOUNTS"].as_array().unwrap().iter().map(|x| x.as_u64().unwrap() as usize).collect();
    assert_eq!(ix, IX_ACCOUNTS);
    let dev: Vec<u64> = c["devnet"]["tier_lamports"].as_array().unwrap().iter().map(|x| x.as_u64().unwrap()).collect();
    assert_eq!(dev, cluster::TIER_LAMPORTS);
    assert_eq!(c["devnet"]["UNBONDING_DELAY_SLOTS"], cluster::UNBONDING_DELAY_SLOTS);
    assert_eq!(c["devnet"]["ACTIVATION_DELAY_SLOTS"], cluster::ACTIVATION_DELAY_SLOTS);
    for (name, code) in c["errors"].as_object().unwrap() {
        let e = match name.as_str() {
            "InvalidInstructionData" => BondError::InvalidInstructionData,
            "WrongAccountCount" => BondError::WrongAccountCount,
            "MissingSigner" => BondError::MissingSigner,
            "AccountNotWritable" => BondError::AccountNotWritable,
            "InvalidSystemProgram" => BondError::InvalidSystemProgram,
            "InvalidPoolProgram" => BondError::InvalidPoolProgram,
            "InvalidPda" => BondError::InvalidPda,
            "InvalidOwner" => BondError::InvalidOwner,
            "AccountAlreadyInitialized" => BondError::AccountAlreadyInitialized,
            "InvalidState" => BondError::InvalidState,
            "InvalidTier" => BondError::InvalidTier,
            "InvalidAuthority" => BondError::InvalidAuthority,
            "InvalidOnionPubkey" => BondError::InvalidOnionPubkey,
            "InvalidAssetsBitmask" => BondError::InvalidAssetsBitmask,
            "AliasedRecipient" => BondError::AliasedRecipient,
            "InvalidTransactArgs" => BondError::InvalidTransactArgs,
            "VaultBalanceMismatch" => BondError::VaultBalanceMismatch,
            "UnbondingNotElapsed" => BondError::UnbondingNotElapsed,
            "ArithmeticOverflow" => BondError::ArithmeticOverflow,
            other => panic!("unknown error {other}"),
        };
        assert_eq!(e as u32 as u64, code.as_u64().unwrap(), "{name}");
    }
}

#[test]
fn pdas_adapter_hash_and_layout_match() {
    let v = vectors();
    for b in v["bonds"].as_array().unwrap() {
        let name = b["name"].as_str().unwrap();
        let program_id = Address::new_from_array(h32(&b["program_id_hex"]));
        let cold = h32(&b["cold_authority_hex"]);
        let hot = h32(&b["hot_pubkey_hex"]);
        let salt: [u8; 16] = hex(b["salt_hex"].as_str().unwrap()).try_into().unwrap();
        let (bond_pda, bond_bump) = Address::find_program_address(&[BOND_SEED, &cold, &salt], &program_id);
        assert_eq!(bond_pda.as_array(), &h32(&b["bond_pda_hex"]), "{name}");
        assert_eq!(bond_bump as u64, b["bond_bump"].as_u64().unwrap(), "{name}");
        let (vault_pda, vault_bump) = Address::find_program_address(&[VAULT_SEED, bond_pda.as_ref()], &program_id);
        assert_eq!(vault_pda.as_array(), &h32(&b["vault_pda_hex"]), "{name}");
        assert_eq!(vault_bump as u64, b["vault_bump"].as_u64().unwrap(), "{name}");
        // Stored-bump derivation (the post-init path) reproduces both PDAs.
        assert_eq!(Address::derive_address(&[BOND_SEED, &cold, &salt], Some(bond_bump), &program_id), bond_pda);
        assert_eq!(Address::derive_address(&[VAULT_SEED, bond_pda.as_ref()], Some(vault_bump), &program_id), vault_pda);
        let tier_id = b["tier_id"].as_u64().unwrap() as u8;
        let tier_lamports = b["tier_lamports"].as_u64().unwrap();
        let pre = adapter::preimage(
            program_id.as_array(),
            &h32(&b["pool_program_id_hex"]),
            bond_pda.as_array(),
            vault_pda.as_array(),
            tier_id,
            tier_lamports,
            &cold,
            &hot,
        );
        assert_eq!(pre.to_vec(), hex(b["adapter_hash_preimage_hex"].as_str().unwrap()), "{name}");
        assert_eq!(parnote_cpi::hash::sha256v(&[&pre]), h32(&b["adapter_data_hash_hex"]), "{name}");
        if b["cluster"] == "devnet" {
            // The devnet build's runtime hash binds parnote_cpi::POOL_PROGRAM_ID (the placeholder here).
            assert_eq!(parnote_cpi::POOL_PROGRAM_ID.as_array(), &h32(&b["pool_program_id_hex"]));
            assert_eq!(
                adapter::adapter_data_hash(
                    program_id.as_array(),
                    bond_pda.as_array(),
                    vault_pda.as_array(),
                    tier_id,
                    tier_lamports,
                    &cold,
                    &hot
                ),
                h32(&b["adapter_data_hash_hex"])
            );
            assert_eq!(cluster::tier_lamports(tier_id), Some(tier_lamports));
        }
        let raw = hex(b["bond_state_active_hex"].as_str().unwrap());
        let s = layout::decode(&raw).expect(name);
        let f = &b["bond_state_active_fields"];
        assert_eq!(s.state, BondStatus::Active);
        assert_eq!(s.tier_id, tier_id);
        assert_eq!((s.bond_bump, s.vault_bump), (bond_bump, vault_bump));
        assert_eq!((s.cold_authority, s.hot_pubkey, s.salt), (cold, hot, salt));
        assert_eq!(s.onion_v3_pubkey, h32(&b["onion_v3_pubkey_hex"]));
        assert_eq!(s.supported_assets_bitmask, b["supported_assets_bitmask"].as_u64().unwrap());
        assert_eq!(s.descriptor_rev, f["descriptor_rev"].as_u64().unwrap());
        assert_eq!(s.funded_slot, f["funded_slot"].as_u64().unwrap());
        assert_eq!(s.unlock_requested_slot, f["unlock_requested_slot"].as_u64().unwrap());
        assert_eq!(s.descriptor_updated_slot, f["descriptor_updated_slot"].as_u64().unwrap());
        let mut back = vec![0u8; BOND_STATE_LEN];
        assert!(layout::encode(&s, &mut back));
        assert_eq!(back, raw, "{name}: encode(decode(x)) == x");
        // Strict decoding: every corruption of a fixed field is rejected.
        for (at, val) in [(0usize, 2u8), (1, 3), (2, 0), (2, 4), (5, 1), (6, 1), (7, 1), (160, 1), (167, 1)] {
            let mut bad = raw.clone();
            bad[at] = val;
            assert!(layout::decode(&bad).is_none(), "{name}: byte {at} = {val} accepted");
        }
        assert!(layout::decode(&raw[..167]).is_none());
        // Instruction encodings.
        let create = hex(b["create_bond_ix_hex"].as_str().unwrap());
        assert_eq!(create.len(), 58);
        assert_eq!((create[0], create[1]), (0x00, tier_id));
        assert_eq!(&create[2..18], &salt);
        let upd = hex(b["update_descriptor_ix_hex"].as_str().unwrap());
        assert_eq!((upd.len(), upd[0]), (41, 0x03));
    }
}

#[test]
fn fee_table_and_flags_match() {
    let v = vectors();
    for f in v["deployer_fee"].as_array().unwrap() {
        let t = f["tier_lamports"].as_u64().unwrap();
        let bps = f["bps"].as_u64().unwrap() as u16;
        let fee = deployer_fee(t, bps);
        assert_eq!(fee, f["fee"].as_u64().unwrap());
        assert_eq!(t - fee, f["public_in_to_pool"].as_u64().unwrap());
    }
    for f in v["fund_flags"].as_array().unwrap() {
        let flags = f["caller_flags"].as_u64().unwrap() as u8;
        assert_eq!(f["accepted"].as_bool().unwrap(), flags & !parnote_cpi::FLAGS_DEFINED == 0);
        if let Some(cpi) = f["cpi_flags"].as_u64() {
            assert_eq!(fund_cpi_flags(flags) as u64, cpi);
        }
    }
}

#[test]
fn create_negatives_match() {
    let v = vectors();
    let (cold, hot, onion) = ([1u8; 32], [2u8; 32], [3u8; 32]);
    for n in v["create_negative"].as_array().unwrap() {
        let tier = n["tier_id"].as_u64().map_or(1, |x| x as u8);
        let assets = n["supported_assets_bitmask"].as_u64().unwrap_or(1);
        let name = n["name"].as_str().unwrap();
        let (h, o) = match name {
            "cold_eq_hot" => (cold, onion),
            "onion_zero" => (hot, [0u8; 32]),
            _ => (hot, onion),
        };
        let err = validate_create(tier, &cold, &h, &o, assets).unwrap_err();
        assert_eq!(format!("{err:?}"), n["error"].as_str().unwrap(), "{name}");
    }
}
