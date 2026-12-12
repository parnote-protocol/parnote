// SPDX-License-Identifier: MIT OR Apache-2.0
//! The parameters of the Phase 5 PEX proof fixtures (`fixtures/pex_params.json`):
//! bond PDAs and adapter hashes (including one tampered preimage per bound
//! field), and the secp256k1 swap vaults and amounts. The JS generator
//! `fixtures/gen/gen_pex_inputs.mjs` reads them.
//!
//! `cargo test --release --test pex_params write_pex_params -- --ignored` rewrites
//! the file; `pex_params_match_the_harness` checks the committed file.

use parnote_litesvm_tests::{
    consts::{FeeBuild, pool_id},
    pex::{self, BondSpec, bond_a, bond_b, bond_id, secp_swap},
    to_hex,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use solana_address::Address;

fn flip(a: &Address) -> Address {
    let mut b = a.to_bytes();
    b[0] ^= 1;
    Address::new_from_array(b)
}

fn bond_json(b: &BondSpec) -> Value {
    let base = |tag: &[u8],
                prog: &Address,
                pool: &Address,
                bond: &Address,
                vault: &Address,
                tier: u8,
                tl: u64,
                cold: &Address,
                hot: &Address| {
        to_hex(&Sha256::digest(BondSpec::preimage_of(tag, prog, pool, bond, vault, tier, tl, cold, hot)))
    };
    let (pid, pool, bond, vault, tier, tl, cold, hot) =
        (bond_id(), pool_id(), b.pda(), b.vault(), b.tier, b.tier_lamports(), b.cold, b.hot);
    json!({
        "bond_pda_hex": to_hex(bond.as_ref()),
        "vault_pda_hex": to_hex(vault.as_ref()),
        "tier_lamports": tl.to_string(),
        "adapter_data_hash_hex": to_hex(&b.adapter_hash()),
        "tampered": {
            "tag": base(b"parnote-bond-fund-v2", &pid, &pool, &bond, &vault, tier, tl, &cold, &hot),
            "program_id": base(b"parnote-bond-fund-v1", &flip(&pid), &pool, &bond, &vault, tier, tl, &cold, &hot),
            "pool_program_id": base(b"parnote-bond-fund-v1", &pid, &flip(&pool), &bond, &vault, tier, tl, &cold, &hot),
            "bond_pda": base(b"parnote-bond-fund-v1", &pid, &pool, &flip(&bond), &vault, tier, tl, &cold, &hot),
            "vault_pda": base(b"parnote-bond-fund-v1", &pid, &pool, &bond, &flip(&vault), tier, tl, &cold, &hot),
            "tier_id": base(b"parnote-bond-fund-v1", &pid, &pool, &bond, &vault, tier + 1, tl, &cold, &hot),
            "tier_lamports": base(b"parnote-bond-fund-v1", &pid, &pool, &bond, &vault, tier, tl + 1, &cold, &hot),
            "cold_authority": base(b"parnote-bond-fund-v1", &pid, &pool, &bond, &vault, tier, tl, &flip(&cold), &hot),
            "hot_pubkey": base(b"parnote-bond-fund-v1", &pid, &pool, &bond, &vault, tier, tl, &cold, &flip(&hot)),
        },
        "fee": {"0": "0", "5": (tl * 5 / 10_000).to_string(), "200": (tl * 200 / 10_000).to_string()},
    })
}

fn params() -> Value {
    let swaps: Vec<Value> = (0..2)
        .map(|i| {
            let s = secp_swap(i);
            let t = &s.terms;
            json!({
                "vault_hex": to_hex(t.vault().as_ref()),
                "terms_hash_hex": to_hex(&t.hash()),
                "payout": t.payout.to_string(),
                "stipend": t.stipend.to_string(),
                "fee_5bps": t.fee(FeeBuild::Bps5).to_string(),
                "fee_200bps": t.fee(FeeBuild::Bps200).to_string(),
            })
        })
        .collect();
    json!({
        "description": "Phase 5 PEX LiteSVM proof fixture parameters (tests/pex_params.rs)",
        "bond_program_id_hex": to_hex(pex::bond_id().as_ref()),
        "secp_program_id_hex": to_hex(pex::secp_id().as_ref()),
        "bond_a": bond_json(&bond_a()),
        "bond_b": bond_json(&bond_b()),
        "secp_swaps": swaps,
    })
}

#[test]
#[ignore = "rewrites fixtures/pex_params.json"]
fn write_pex_params() {
    std::fs::write(pex::PEX_PARAMS_PATH, serde_json::to_string_pretty(&params()).unwrap() + "\n").unwrap();
}

#[test]
fn pex_params_match_the_harness() {
    let text = std::fs::read_to_string(pex::PEX_PARAMS_PATH).expect("fixtures/pex_params.json");
    let committed: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(committed, params(), "fixtures/pex_params.json is stale: rerun write_pex_params");
}
