// SPDX-License-Identifier: MIT OR Apache-2.0
//! `monero:XMR` readiness (Monero stagenet behind the `devnet` feature):
//! address prefixes, the asset table and its gating, and the single-asset
//! dialect of the lock predicate and `wallet2` balance parsing, side by side
//! with the Zephyr multi-asset rules.

use curve25519_dalek::scalar::Scalar;
use parnote_sdk_core::{
    adapters::escrow_ed25519::{
        self as ed, MONERO_XMR_ENABLED, MONERO_XMR_PREFIX, asset_info, enabled_asset, enabled_wire_asset,
        is_single_asset_wire,
        wallet::{
            SplitAddress,
            cryptonote::{
                MONERO_STAGENET_STD_PREFIX, MONERO_STD_PREFIX, MONERO_TESTNET_STD_PREFIX, StdAddress, ZEPHYR_STD_PREFIX,
            },
            lock::{asset_field_matches, is_enabled_wire_asset},
            wallet2::parse_get_balance_result,
        },
    },
    crypto::ed25519::mul_base,
    escrow::AssetChainTag,
};
use serde_json::json;

#[test]
fn published_stagenet_address_decodes_with_prefix_24() {
    // A published Monero stagenet address: base58 block encoding, varint prefix 24, Keccak-256 checksum.
    let a = "55LTR8KniP4LQGJSPtbYDacR7dz8RBFnsfAKMaMuwUNYX6aQbBcovzDPyrQF9KXF9tVU6Xk3K8no1BywnJX6GvZX8yJsXvt";
    let d = StdAddress::decode(a).unwrap();
    assert_eq!(d.prefix, MONERO_STAGENET_STD_PREFIX);
    assert_eq!(d.encode(), a);
    let mut bad = a.as_bytes().to_vec();
    bad[40] = if bad[40] == b'a' { b'b' } else { b'a' };
    assert!(StdAddress::decode(core::str::from_utf8(&bad).unwrap()).is_err(), "checksum");
}

#[test]
fn stagenet_split_address_from_s_and_v() {
    let s = mul_base(&Scalar::from(7u64));
    let v = Scalar::from(11u64);
    for (prefix, first) in
        [(MONERO_STD_PREFIX, '4'), (MONERO_STAGENET_STD_PREFIX, '5'), (MONERO_TESTNET_STD_PREFIX, '9')]
    {
        let a = SplitAddress::for_prefix(prefix, s, &v).unwrap();
        assert_eq!(a.address.len(), 95, "standard address length");
        assert!(a.address.starts_with(first), "{prefix}: {}", a.address);
        let d = StdAddress::decode(&a.address).unwrap();
        assert_eq!((d.prefix, d.spend, d.view), (prefix, s, mul_base(&v)));
    }
    // The same keys never decode as another network.
    let z = SplitAddress::for_prefix(ZEPHYR_STD_PREFIX, s, &v).unwrap();
    let m = SplitAddress::for_prefix(MONERO_STAGENET_STD_PREFIX, s, &v).unwrap();
    assert_ne!(z.address, m.address);
}

#[test]
fn asset_table_gating_and_wire_mapping() {
    let xmr = asset_info("monero:XMR").unwrap();
    assert_eq!((xmr.wire_asset, xmr.single_asset), ("XMR", true));
    assert_eq!(xmr.enabled, cfg!(feature = "devnet"));
    assert_eq!(MONERO_XMR_ENABLED, cfg!(feature = "devnet"));
    assert_eq!(xmr.address_prefix, MONERO_XMR_PREFIX);
    assert_eq!(MONERO_XMR_PREFIX, if cfg!(feature = "devnet") { 24 } else { 18 });
    assert_eq!(AssetChainTag::new("monero:XMR").unwrap().is_enabled(), cfg!(feature = "devnet"));
    assert_eq!(enabled_asset("monero:XMR").is_ok(), cfg!(feature = "devnet"));
    assert_eq!(enabled_wire_asset("XMR").is_some(), cfg!(feature = "devnet"));
    assert_eq!(is_single_asset_wire("XMR"), cfg!(feature = "devnet"));
    // Zephyr is unchanged: four multi-asset rows on one prefix, never single-asset.
    let z: Vec<_> = ed::enabled_zephyr_assets().map(|a| a.wire_asset).collect();
    assert_eq!(z, ["ZPH", "ZSD", "ZRS", "ZYS"]);
    for w in z {
        assert!(is_enabled_wire_asset(w) && !is_single_asset_wire(w));
        assert_eq!(enabled_wire_asset(w).unwrap().address_prefix, ZEPHYR_STD_PREFIX);
    }
    assert_eq!(ed::enabled_assets().count(), 4 + cfg!(feature = "devnet") as usize);
}

#[test]
fn single_asset_dialect_never_crosses_chains() {
    // Zephyr: the exact tag only; an untagged (Monero-shaped) field never matches.
    assert!(asset_field_matches(Some("ZSD"), "ZSD"));
    assert!(!asset_field_matches(None, "ZSD"));
    assert!(!asset_field_matches(Some("ZPH"), "ZSD"));
    // Monero: only an untagged field matches, and only where XMR is enabled.
    assert_eq!(asset_field_matches(None, "XMR"), cfg!(feature = "devnet"));
    assert!(!asset_field_matches(Some("XMR"), "XMR"));
    assert!(!asset_field_matches(Some("ZPH"), "XMR"));
    // get_balance: Monero's top-level total answers XMR only; Zephyr's per-asset rule holds.
    let monero = json!({"balance": 42u64, "unlocked_balance": 40u64, "per_subaddress": []});
    assert_eq!(parse_get_balance_result(&monero, "XMR"), cfg!(feature = "devnet").then_some(42));
    assert_eq!(parse_get_balance_result(&monero, "ZSD"), None);
    assert_eq!(parse_get_balance_result(&monero, "ZPH"), Some(42), "legacy ZPH total");
    let zephyr = json!({"balances": [{"asset_type": "ZSD", "balance": 5u64}, {"asset_type": "ZPH", "balance": 9u64}]});
    assert_eq!(parse_get_balance_result(&zephyr, "ZSD"), Some(5));
    assert_eq!(parse_get_balance_result(&zephyr, "XMR"), Some(0), "no untagged entry in a multi-asset list");
}

fn facts(wire: Option<&str>, wallet: Option<&str>) -> parnote_sdk_core::wallet::lock::OutputFacts {
    parnote_sdk_core::wallet::lock::OutputFacts {
        tx_hash: "aa".repeat(32),
        output_key: "bb".repeat(32),
        amount: Some(2_000),
        wallet_asset_type: wallet.map(String::from),
        wallet_subaddr_index: Some((0, 0)),
        wallet_frozen: Some(false),
        wallet_unlocked: Some(true),
        daemon_in_pool: Some(false),
        daemon_double_spend_seen: Some(false),
        daemon_block_height: Some(100),
        daemon_confirmations: Some(10),
        unlock_time: Some(0),
        wire_key_matches: 1,
        wire_asset_type: wire.map(String::from),
        outputs_to_split_in_tx: 1,
        extra_ok: true,
        wire_amount_ok: Some(true),
    }
}

#[test]
fn lock_predicate_monero_and_zephyr_shapes() {
    use parnote_sdk_core::wallet::lock::failures;
    // A Monero-shaped confirmed output (no asset fields) qualifies for XMR exactly where XMR is enabled.
    assert_eq!(failures(&facts(None, None), "XMR", 2_000, 10).is_empty(), cfg!(feature = "devnet"));
    // It never qualifies for a Zephyr asset, and Zephyr-shaped outputs never qualify for XMR.
    assert!(!failures(&facts(None, None), "ZPH", 2_000, 10).is_empty());
    assert!(!failures(&facts(Some("ZPH"), Some("ZPH")), "XMR", 2_000, 10).is_empty());
    assert!(failures(&facts(Some("ZPH"), Some("ZPH")), "ZPH", 2_000, 10).is_empty());
    // A half-tagged output fails both dialects.
    assert!(!failures(&facts(None, Some("ZPH")), "ZPH", 2_000, 10).is_empty());
    assert!(!failures(&facts(Some("XMR"), None), "XMR", 2_000, 10).is_empty());
}
