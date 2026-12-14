// SPDX-License-Identifier: MIT OR Apache-2.0
//! The compile-time ADR-003 configuration of this build.
//!
//! `scripts/check_escrow_fee_config.sh` runs this test for the reference build
//! (`DEPLOYER_FEE_BPS = 0`, recipient = System program) and for
//! `PARNOTE_DEPLOYER_FEE_BPS = 5` and `200` with a recipient, and checks that
//! `201`, a non-zero fee without a recipient, and malformed values fail to compile.

use parnote_escrow_ed25519::{
    config::{DEPLOYER_FEE_BPS, DEPLOYER_FEE_RECIPIENT, parse_bps, parse_key},
    constants::MAX_DEPLOYER_FEE_BPS,
    curve::SyscallCurve,
    state::{EscrowState, SettleChecks, SettleLedger, SettleRoute, deployer_fee, validate_open},
    terms::SwapTerms,
};

const RENT: u64 = 890_880;

// The constants are compile-time values: for the reference build some comparisons are trivially true.
#[allow(clippy::absurd_extreme_comparisons, clippy::assertions_on_constants)]
#[test]
fn compiled_constants_match_build_environment() {
    let want_bps = option_env!("PARNOTE_DEPLOYER_FEE_BPS").map_or(0, parse_bps);
    let want_rcpt = option_env!("PARNOTE_DEPLOYER_FEE_RECIPIENT").map_or([0u8; 32], parse_key);
    assert_eq!(DEPLOYER_FEE_BPS, want_bps);
    assert_eq!(DEPLOYER_FEE_RECIPIENT.as_array(), &want_rcpt);
    assert!(DEPLOYER_FEE_BPS <= MAX_DEPLOYER_FEE_BPS);
    if DEPLOYER_FEE_BPS > 0 {
        assert_ne!(DEPLOYER_FEE_RECIPIENT.as_array(), &[0u8; 32]);
    }
    if let Some(expect) = option_env!("PARNOTE_EXPECT_DEPLOYER_FEE_BPS") {
        assert_eq!(DEPLOYER_FEE_BPS, parse_bps(expect), "the build used an unexpected fee");
    }
    eprintln!(
        "fee_config: DEPLOYER_FEE_BPS = {DEPLOYER_FEE_BPS}, DEPLOYER_FEE_RECIPIENT = {:02x?}",
        DEPLOYER_FEE_RECIPIENT.as_array()
    );
}

struct Ledger {
    vault: u64,
    winner: u64,
    fee_rcpt: u64,
    fee_payer: u64,
}

impl SettleLedger for Ledger {
    type Error = parnote_escrow_ed25519::EscrowError;
    fn pay_winner(&mut self, a: u64) -> Result<(), Self::Error> {
        self.vault -= a;
        self.winner += a;
        Ok(())
    }
    fn deployer_fee_recipient_lamports(&self) -> u64 {
        self.fee_rcpt
    }
    fn pay_deployer_fee(&mut self, a: u64) -> Result<(), Self::Error> {
        self.vault -= a;
        self.fee_rcpt += a;
        Ok(())
    }
    fn vault_lamports(&self) -> u64 {
        self.vault
    }
    fn sweep_to_fee_payer(&mut self, a: u64) -> Result<(), Self::Error> {
        self.vault -= a;
        self.fee_payer += a;
        Ok(())
    }
}

/// A full public swap at the compiled fee: the recipient receives exactly
/// `payout_amount`, the deployer exactly `deployer_fee` (rent-payable case).
#[allow(clippy::absurd_extreme_comparisons)]
#[test]
fn claimed_settlement_at_compiled_fee() {
    let p = |n: u64| {
        use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT, scalar::Scalar};
        (Scalar::from(n) * ED25519_BASEPOINT_POINT).compress().to_bytes()
    };
    let t0 = 1_830_003_600;
    let terms = SwapTerms {
        asset_chain_tag: *b"zephyr:ZPH\0\0\0\0\0\0",
        alice_refund_auth: [1; 32],
        bob_claim_auth: [2; 32],
        s_a: p(3),
        s_b: p(5),
        u_a: p(7),
        u_b: p(9),
        alice_salt: [3; 16],
        bob_salt: [4; 16],
        zeph_height_hint: 1,
        payout_amount: 2_000_000_000,
        claim_stipend: 3_000_000,
        target_amount: 1,
        t0,
        t_ready_deadline: t0 + 3_600,
        t2: t0 + 3_600 + 1_800 + 86_400,
        claim_window: 1_800,
        target_min_conf: 30,
        integrator_id: 0,
    };
    let plan = validate_open(&SyscallCurve, &terms, t0 - 900, DEPLOYER_FEE_BPS, RENT).unwrap();
    let fee = deployer_fee(terms.payout_amount, DEPLOYER_FEE_BPS);
    assert_eq!(plan.deployer_fee, fee);
    assert_eq!(fee, 2_000_000_000 * DEPLOYER_FEE_BPS as u64 / 10_000);
    let mut e = EscrowState::new_unfunded(&terms, &[0; 32], 1, 2, t0 - 900, &plan);
    e.mark_open();
    let stipend = e.set_ready(t0, 0, RENT, false).unwrap();
    let mut s5 = [0u8; 32];
    s5[0] = 5;
    e.claim(&SyscallCurve, t0 + 1, &s5).unwrap();
    let checks = SettleChecks {
        fee_payer_is_escrow_pda: false,
        deployer_fee_recipient_is_escrow_pda: false,
        deployer_fee_recipient_writable: DEPLOYER_FEE_BPS > 0,
        deployer_fee_recipient_unpayable: false,
        route: SettleRoute::Public { destination_is_escrow_pda: false, destination_system_owned: true },
    };
    let win = e.settle_check(&checks).unwrap();
    let mut l = Ledger { vault: plan.vault_required - stipend + 1, winner: 0, fee_rcpt: RENT, fee_payer: 0 };
    let out = e.settle_flows(&mut l, win, RENT).unwrap();
    assert_eq!(l.winner, 2_000_000_000);
    assert_eq!(l.fee_rcpt, RENT + fee);
    assert_eq!(out.deployer_fee_paid, fee > 0);
    assert_eq!((l.vault, l.fee_payer), (0, 1));
}
