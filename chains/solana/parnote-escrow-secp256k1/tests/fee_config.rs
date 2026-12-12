// SPDX-License-Identifier: MIT OR Apache-2.0
//! The compile-time deployer fee configuration of this build (`ESCROW_SECP256K1.md`
//! Section 2 item 3). `scripts/check_pex.sh` runs this test for the
//! 0, 5 and 200 bps builds and checks that 201 bps fails to compile.

use parnote_escrow_secp256k1::{
    config::{DEPLOYER_FEE_BPS, DEPLOYER_FEE_RECIPIENT, parse_bps, parse_key},
    constants::MAX_DEPLOYER_FEE_BPS,
    state::deployer_fee,
};

#[allow(clippy::absurd_extreme_comparisons, clippy::assertions_on_constants)]
#[test]
fn compiled_constants_match_build_environment() {
    let want_bps = option_env!("PARNOTE_DEPLOYER_FEE_BPS").map_or(0, parse_bps);
    let want_rcpt = option_env!("PARNOTE_DEPLOYER_FEE_RECIPIENT").map_or([0u8; 32], parse_key);
    assert_eq!(DEPLOYER_FEE_BPS, want_bps);
    assert_eq!(DEPLOYER_FEE_RECIPIENT.as_array(), &want_rcpt);
    assert!(DEPLOYER_FEE_BPS <= MAX_DEPLOYER_FEE_BPS);
    assert_eq!(DEPLOYER_FEE_BPS == 0, DEPLOYER_FEE_RECIPIENT.as_array() == &[0u8; 32]);
    if let Some(expect) = option_env!("PARNOTE_EXPECT_DEPLOYER_FEE_BPS") {
        assert_eq!(DEPLOYER_FEE_BPS, parse_bps(expect), "the build used an unexpected fee");
    }
    for t in [890_880u64, 1_300_480, 1_000_000_000, 250_000_000_000, u64::MAX] {
        let fee = deployer_fee(t, DEPLOYER_FEE_BPS);

        assert!(fee <= t / 50);
        assert_eq!(fee as u128, t as u128 * DEPLOYER_FEE_BPS as u128 / 10_000);
    }
    eprintln!("secp fee_config: DEPLOYER_FEE_BPS = {DEPLOYER_FEE_BPS}");
}
