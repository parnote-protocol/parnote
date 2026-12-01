// SPDX-License-Identifier: MIT OR Apache-2.0
//! Writes `fixtures/params.json`, the input of `fixtures/gen/gen_inputs.mjs`
//! (run once before regenerating the proof fixtures; see `README.md`), and
//! checks that the committed parameters still match the harness.

use parnote_litesvm_tests::{
    consts::{FeeBuild, key, pool_id, seed},
    escrow::fixture_swap,
    to_hex,
};
use serde_json::{Value, json};

const PARAMS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/params.json");

fn params() -> Value {
    let swaps: Vec<Value> = (0..3)
        .map(|i| {
            let t = fixture_swap(i);
            json!({
                "name": format!("sw{i}"),
                "terms_hex": to_hex(&t.bytes()),
                "terms_hash_hex": to_hex(&t.hash()),
                "escrow_state_hex": to_hex(t.state().as_ref()),
                "escrow_vault_hex": to_hex(t.vault().as_ref()),
                "payout": t.payout.to_string(),
                "stipend": t.stipend.to_string(),
                "fee_5bps": FeeBuild::Bps5.fee(t.payout).to_string(),
                "fee_200bps": FeeBuild::Bps200.fee(t.payout).to_string(),
            })
        })
        .collect();
    let k = |s: u8| to_hex(key(s).as_ref());
    json!({
        "pool_program_id_hex": to_hex(pool_id().as_ref()),
        "payer_hex": k(seed::PAYER),
        "depositor_hex": k(seed::DEPOSITOR),
        "recipient_hex": k(seed::RECIPIENT),
        "relayer_hex": k(seed::RELAYER),
        "wallet_hex": k(seed::WALLET),
        "swaps": swaps,
    })
}

#[test]
#[ignore = "writes fixtures/params.json"]
fn write_params() {
    std::fs::write(PARAMS, serde_json::to_string_pretty(&params()).unwrap() + "\n").unwrap();
}

#[test]
fn committed_params_match_the_harness() {
    let text = std::fs::read_to_string(PARAMS).expect("fixtures/params.json");
    let committed: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(committed, params(), "regenerate params.json and the proofs (README.md)");
}

/// The canonical prefix on the real ELFs leaves every fixture root at its declared
/// `RootHistory` index, and the on-chain tree matches the circuit tree.
#[test]
fn prefix_places_every_fixture_root() {
    use parnote_litesvm_tests::{
        hex32,
        pool::{self, EMPTY_ROOT},
        svm::{Env, Opts},
    };
    let env = Env::prefixed(FeeBuild::Bps0, Opts::default());
    let rh = env.data(&env.root_history());
    assert_eq!(&rh[..32], &hex32(EMPTY_ROOT), "RootHistory[0] keeps the empty root");
    for p in pool::proofs().values() {
        let i = p.root_index as usize;
        assert_eq!(&rh[32 * i..32 * i + 32], p.root(), "{}: root at RootHistory[{i}]", p.name);
    }
    let st = env.pool_state();
    assert_eq!(st.next_leaf_index, 12);
    assert_eq!(st.root_head, 6);
    assert_eq!(st.tracked_tvl, 27_000_000_000);
}
