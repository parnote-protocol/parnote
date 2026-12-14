// SPDX-License-Identifier: MIT OR Apache-2.0
//! Phase E `AWS Kani` proof harnesses of `parnote-bond` (`cargo kani` only).
//!
//! Every harness calls the contract's own pure functions (`state`, `layout`,
//! `adapter`), never a parallel copy. `parnote-bond` is zero-fee
//! (`BOND.md` `BOND-D12`), so no harness needs a fee stub.
//!
//! | Harness | Property |
//! | :--- | :--- |
//! | `kani_bond_transitions_and_monotonicity` | every transition moves only along `Unfunded -> Active <-> Unlocking`, changes exactly its fields, never changes the fields fixed by `create_bond` (`bonded_lamports`, `cold_authority`, `salt`, both bumps), bumps `descriptor_rev` by exactly 1, rejects `Unlocking` for update / rotate, preserves `Unfunded` on rotate, keeps `hot != cold`, leaves the state untouched on error, and `create_bond` accepts only on-grid amounts (`>= 0.05 SOL`, multiple of it) |
//! | `kani_bond_withdraw_check_iff` | `withdraw_check` succeeds iff `Unlocking`, cold signer, `slot >= unlock_requested_slot + UNBONDING_DELAY_SLOTS` (saturating), no aliasing (`exit_recipient` or pool `fee_recipient`, and `rent_recipient`, are neither `bond_pda` nor `vault_pda`), and (to pool) `flags & 0x02 == 0`, no reserved bits, `public_in == bonded_lamports` (zero fee), `public_out == 0` |
//! | `kani_bond_withdraw_conservation_and_zero_dust` | the zero-fee withdrawal flows conserve lamports, deposit exactly `bonded_lamports` to the pool (to pool) or sweep the whole vault to `exit_recipient` (public), and leave exactly `0` in the vault |
//! | `kani_bond_layout_and_adapter_preimage` | `decode(encode(s)) == s`, every accepted 168-byte layout is canonical (`encode(decode(d)) == d`) and on the `0.05 SOL` grid, and the 220-byte adapter preimage places every field at its offset |

use crate::{
    adapter,
    cluster::{MIN_BOND_LAMPORTS, UNBONDING_DELAY_SLOTS},
    constants::{ADAPTER_HASH_PREIMAGE_LEN, ADAPTER_HASH_TAG, BOND_STATE_LEN},
    error::BondError,
    layout,
    state::{BondState, BondStatus, WithdrawChecks, WithdrawLedger, WithdrawRoute, validate_create},
};

fn any_status() -> BondStatus {
    let s: u8 = kani::any();
    kani::assume(s <= 2);
    BondStatus::from_u8(s).unwrap()
}

/// A symbolic on-grid `bonded_lamports` (`k * MIN_BOND_LAMPORTS`, `1 <= k <= u16::MAX`,
/// i.e. `0.05 SOL` up to `3,276.75 SOL`).
fn any_bonded() -> u64 {
    let k: u16 = kani::any();
    kani::assume(k >= 1);
    k as u64 * MIN_BOND_LAMPORTS
}

/// A symbolic amount `k * MIN + j` around the grid: `k < 256`, and `j` either
/// any `u16` or `MIN / 2` (on grid iff `k >= 1 && j == 0`).
fn any_amount() -> (u64, bool) {
    let k: u8 = kani::any();
    let small: u16 = kani::any();
    let half: bool = kani::any();
    let j = if half { MIN_BOND_LAMPORTS / 2 } else { small as u64 };
    (k as u64 * MIN_BOND_LAMPORTS + j, k >= 1 && j == 0)
}

/// A decodable `BondState` with symbolic contents (`hot != cold`, as written by `create_bond`).
fn any_state() -> BondState {
    let s = BondState {
        state: any_status(),
        bonded_lamports: any_bonded(),
        bond_bump: kani::any(),
        vault_bump: kani::any(),
        cold_authority: kani::any(),
        hot_pubkey: kani::any(),
        onion_v3_pubkey: kani::any(),
        supported_assets_bitmask: kani::any(),
        descriptor_rev: kani::any(),
        funded_slot: kani::any(),
        unlock_requested_slot: kani::any(),
        salt: kani::any(),
        descriptor_updated_slot: kani::any(),
    };
    kani::assume(s.hot_pubkey != s.cold_authority);
    s
}

#[kani::proof]
fn kani_bond_transitions_and_monotonicity() {
    let before = any_state();
    let mut s = before;
    let slot: u64 = kani::any();
    let op: u8 = kani::any();
    kani::assume(op < 6);
    match op {
        0 => {
            let auth: [u8; 32] = kani::any();
            let onion: [u8; 32] = kani::any();
            let assets: u64 = kani::any();
            let r = s.update_descriptor(slot, &auth, &onion, assets);
            if r.is_ok() {
                assert!(before.state != BondStatus::Unlocking, "update_descriptor while Unlocking");
                assert!(auth == before.hot_pubkey || auth == before.cold_authority);
                assert!(onion != [0u8; 32]);
                assert!(s.supported_assets_bitmask == assets && s.onion_v3_pubkey == onion);
                assert!(s.descriptor_rev == before.descriptor_rev + 1);
                assert!(s.state == before.state && s.funded_slot == before.funded_slot);
                assert!(s.hot_pubkey == before.hot_pubkey && s.cold_authority == before.cold_authority);
                assert!(s.descriptor_updated_slot == slot);
                kani::cover!(true, "update_descriptor succeeds");
                kani::cover!(assets & !0x7f != 0, "update_descriptor accepts future asset bits");
                kani::cover!(
                    assets == 0 && before.state == BondStatus::Active,
                    "update_descriptor soft-pauses an Active bond (assets == 0)"
                );
                kani::cover!(
                    assets != 0 && before.supported_assets_bitmask == 0 && before.state == BondStatus::Active,
                    "update_descriptor resumes a soft-paused Active bond"
                );
            } else {
                assert!(s == before, "a failed update_descriptor changed the state");
                if before.state == BondStatus::Unlocking {
                    assert!(r == Err(BondError::InvalidState));
                }
                // Completeness: every assets value (the 0 soft-pause included)
                // passes; only the state, authority, onion and revision can fail.
                let valid = before.state != BondStatus::Unlocking
                    && (auth == before.hot_pubkey || auth == before.cold_authority)
                    && onion != [0u8; 32];
                assert!(!valid || before.descriptor_rev == u64::MAX, "update_descriptor rejected a valid descriptor");
                if valid {
                    assert!(r == Err(BondError::ArithmeticOverflow));
                }
            }
        }
        1 => {
            let cold_matches: bool = kani::any();
            let new_hot: [u8; 32] = kani::any();
            let r = s.rotate_hot_key(slot, cold_matches, &new_hot);
            if r.is_ok() {
                assert!(before.state != BondStatus::Unlocking && cold_matches);
                assert!(s.hot_pubkey == new_hot, "rotate installs the new hot key");
                assert!(new_hot != s.cold_authority, "rotate to the cold key");
                assert!(new_hot != before.hot_pubkey, "rotate to the same hot key");
                assert!(s.state == before.state, "rotate_hot_key preserves the state (Unfunded included)");
                assert!(s.funded_slot == before.funded_slot);
                assert!(s.descriptor_rev == before.descriptor_rev + 1);
                kani::cover!(before.state == BondStatus::Unfunded, "rotate while Unfunded");
            } else {
                assert!(s == before, "a failed rotate_hot_key changed the state");
            }
        }
        2 => {
            let cold_matches: bool = kani::any();
            let r = s.request_unlock(slot, cold_matches);
            if r.is_ok() {
                assert!(before.state == BondStatus::Active && cold_matches);
                assert!(s.state == BondStatus::Unlocking && s.unlock_requested_slot == slot);
                assert!(s.funded_slot == before.funded_slot && s.hot_pubkey == before.hot_pubkey);
                kani::cover!(true, "request_unlock succeeds");
            } else {
                assert!(s == before);
            }
        }
        3 => {
            let cold_matches: bool = kani::any();
            let r = s.cancel_unlock(slot, cold_matches);
            if r.is_ok() {
                assert!(before.state == BondStatus::Unlocking && cold_matches);
                assert!(s.state == BondStatus::Active && s.unlock_requested_slot == 0 && s.funded_slot == slot);
                kani::cover!(true, "cancel_unlock succeeds");
            } else {
                assert!(s == before);
            }
        }
        4 => {
            // create_bond's semantic checks: only on-grid amounts and distinct keys pass.
            let (bonded, on_grid) = any_amount();
            let (cold, hot, onion): ([u8; 32], [u8; 32], [u8; 32]) = (kani::any(), kani::any(), kani::any());
            let assets: u64 = kani::any();
            let r = validate_create(bonded, &cold, &hot, &onion, assets);
            if r.is_ok() {
                assert!(on_grid, "create accepts an off-grid amount");
                assert!(cold != hot && onion != [0u8; 32]);
                kani::cover!(bonded == MIN_BOND_LAMPORTS, "the 0.05 SOL floor is accepted");
                kani::cover!(assets & !0x7f != 0, "create accepts future asset bits");
                kani::cover!(assets == 0, "create accepts the assets == 0 soft-pause");
            } else if !on_grid {
                assert!(r == Err(BondError::InvalidBondAmount), "off-grid amounts fail with InvalidBondAmount");
            } else {
                // Completeness: an on-grid amount fails only on the keys or the onion, never on assets.
                assert!(cold == hot || onion == [0u8; 32], "create rejected valid arguments");
            }
        }
        _ => {
            let delta: Option<u64> = kani::any();
            let r = s.fund_finish(delta, slot);
            if r.is_ok() {
                assert!(before.state == BondStatus::Unfunded, "fund_finish outside Unfunded");
                assert!(delta == Some(before.bonded_lamports));
                assert!(s.state == BondStatus::Active && s.funded_slot == slot && s.descriptor_updated_slot == slot);
                kani::cover!(true, "fund_finish succeeds");
            } else {
                assert!(s == before);
            }
        }
    }
    // The only state edges: Unfunded -> Active, Active -> Unlocking, Unlocking -> Active.
    let edge_ok = s.state == before.state
        || (before.state == BondStatus::Unfunded && s.state == BondStatus::Active)
        || (before.state == BondStatus::Active && s.state == BondStatus::Unlocking)
        || (before.state == BondStatus::Unlocking && s.state == BondStatus::Active);
    assert!(edge_ok, "illegal state edge");
    assert!(s.hot_pubkey != s.cold_authority, "hot == cold");
    // Fixed by create_bond for the whole life of the bond: no transition, successful
    // or not, changes the bond amount, the cold authority, the PDA salt or the bumps.
    assert!(s.bonded_lamports == before.bonded_lamports, "a transition changed bonded_lamports");
    assert!(s.cold_authority == before.cold_authority, "a transition changed cold_authority");
    assert!(
        s.salt == before.salt && s.bond_bump == before.bond_bump && s.vault_bump == before.vault_bump,
        "a transition changed the PDA salt or a bump"
    );
}

fn any_checks() -> WithdrawChecks {
    let to_pool: bool = kani::any();
    WithdrawChecks {
        rent_recipient_is_bond_pda: kani::any(),
        route: if to_pool {
            WithdrawRoute::ToPool {
                fee_recipient_is_bond_pda: kani::any(),
                flags: kani::any(),
                public_in: kani::any(),
                public_out: kani::any(),
            }
        } else {
            WithdrawRoute::Public { exit_recipient_is_bond_pda: kani::any() }
        },
    }
}

#[kani::proof]
fn kani_bond_withdraw_check_iff() {
    let s = any_state();
    let slot: u64 = kani::any();
    let cold_matches: bool = kani::any();
    let c = any_checks();
    let r = s.withdraw_check(slot, cold_matches, &c);
    let bonded = s.bonded_lamports;
    let first_alias = match c.route {
        WithdrawRoute::Public { exit_recipient_is_bond_pda } => exit_recipient_is_bond_pda,
        WithdrawRoute::ToPool { fee_recipient_is_bond_pda, .. } => fee_recipient_is_bond_pda,
    };
    let route_ok = match c.route {
        WithdrawRoute::Public { .. } => true,
        WithdrawRoute::ToPool { flags, public_in, public_out, .. } => {
            flags & 0x02 == 0 && flags & !0x03 == 0 && public_in == bonded && public_out == 0
        }
    };
    let expect = s.state == BondStatus::Unlocking
        && cold_matches
        && slot >= s.unlock_requested_slot.saturating_add(UNBONDING_DELAY_SLOTS)
        && !first_alias
        && !c.rent_recipient_is_bond_pda
        && route_ok;
    assert!(r.is_ok() == expect, "withdraw_check iff");
    if r.is_ok() {
        kani::cover!(matches!(c.route, WithdrawRoute::ToPool { .. }), "withdraw_to_pool accepted");
        kani::cover!(matches!(c.route, WithdrawRoute::Public { .. }), "withdraw_public accepted");
    }
    // Non-aliasing: past the state, authority and delay gates, an aliased
    // recipient is always rejected with AliasedRecipient.
    if s.state == BondStatus::Unlocking
        && cold_matches
        && slot >= s.unlock_requested_slot.saturating_add(UNBONDING_DELAY_SLOTS)
        && (first_alias || c.rent_recipient_is_bond_pda)
    {
        assert!(r == Err(BondError::AliasedRecipient));
    }
    // Zero fee: a to-pool deposit of anything but the full bonded amount is rejected.
    if let WithdrawRoute::ToPool { public_in, .. } = c.route
        && public_in != bonded
    {
        assert!(r.is_err(), "withdraw_to_pool accepted a partial deposit");
        kani::cover!(r == Err(BondError::InvalidTransactArgs), "partial deposit rejected");
    }
    // The unbonding delay is exact: one slot earlier is always rejected with UnbondingNotElapsed.
    if s.state == BondStatus::Unlocking
        && cold_matches
        && slot < s.unlock_requested_slot.saturating_add(UNBONDING_DELAY_SLOTS)
    {
        assert!(r == Err(BondError::UnbondingNotElapsed));
    }
    kani::cover!(r == Err(BondError::UnbondingNotElapsed), "early withdrawal rejected");
    kani::cover!(r == Err(BondError::AliasedRecipient), "aliased recipient rejected");
}

/// A model ledger of the withdrawal flows (u128 sums, no wrap).
struct Ledger {
    vault: u64,
    pool: u64,
    sweep: u64,
    deposits: u8,
}

impl WithdrawLedger for Ledger {
    type Error = BondError;
    fn deposit_to_pool(&mut self, a: u64) -> Result<(), BondError> {
        assert!(self.vault >= a, "deposit exceeds the vault");
        self.vault -= a;
        self.pool += a;
        self.deposits += 1;
        Ok(())
    }
    fn vault_lamports(&self) -> u64 {
        self.vault
    }
    fn sweep(&mut self, a: u64) -> Result<(), BondError> {
        assert!(self.vault >= a);
        self.vault -= a;
        self.sweep += a;
        Ok(())
    }
}

#[kani::proof]
fn kani_bond_withdraw_conservation_and_zero_dust() {
    let mut s = any_state();
    s.state = BondStatus::Unlocking;
    let bonded = s.bonded_lamports;
    let to_pool: bool = kani::any();
    let dust: u32 = kani::any();
    let vault0 = bonded + dust as u64;
    let mut l = Ledger { vault: vault0, pool: 0, sweep: 0, deposits: 0 };
    let deposit = if to_pool { Some(bonded) } else { None };
    let out = s.withdraw_flows(&mut l, deposit).unwrap();
    // Zero dust and conservation.
    assert!(l.vault == 0, "the vault must end at 0 lamports");
    assert!(l.pool as u128 + l.sweep as u128 == vault0 as u128, "lamport conservation");
    assert!(out.swept == l.sweep);
    // Zero fee: the full bond goes to the pool (to pool) or to `exit_recipient` (public).
    if to_pool {
        assert!(l.deposits == 1 && l.pool == bonded, "withdraw_to_pool deposits exactly bonded_lamports");
        assert!(l.sweep == dust as u64, "only dust sweeps to rent_recipient");
    } else {
        assert!(l.deposits == 0 && l.pool == 0);
        assert!(l.sweep == vault0, "withdraw_public sweeps 100% of the vault");
    }
    kani::cover!(to_pool && dust > 0, "withdraw_to_pool sweeps griefer dust");
    kani::cover!(!to_pool && dust == 0, "withdraw_public sweeps exactly bonded_lamports");
}

#[kani::proof]
fn kani_bond_layout_and_adapter_preimage() {
    // (a) decode(encode(s)) == s.
    let s = any_state();
    let mut d = [0u8; BOND_STATE_LEN];
    assert!(layout::encode(&s, &mut d));
    assert!(layout::decode(&d) == Some(s), "decode(encode(s)) == s");
    assert!(d[0] == 1 && d[4..8] == [0, 0, 0, 0] && d[8..16] == s.bonded_lamports.to_le_bytes());
    // (b) Canonicity: decoding reads the structural bytes (version, state,
    // `_reserved0`) and the amount and copies every other byte verbatim, so
    // any structural byte set to any value, or any amount `k * MIN + j`, is
    // either rejected or re-encodes to exactly the same bytes on the grid.
    let mut raw = d;
    let mut on_grid = true;
    if kani::any() {
        let i: usize = kani::any();
        kani::assume(i < 2 || (4..8).contains(&i));
        raw[i] = kani::any();
    } else {
        let (amount, grid) = any_amount();
        raw[8..16].copy_from_slice(&amount.to_le_bytes());
        on_grid = grid;
    }
    if let Some(t) = layout::decode(&raw) {
        let mut back = [0u8; BOND_STATE_LEN];
        assert!(layout::encode(&t, &mut back));
        assert!(back == raw, "accepted a non-canonical layout");
        assert!(on_grid, "decoded bond amount off the grid");
        kani::cover!(t.state != s.state, "another valid state byte decodes");
    }
    // (c) The 220-byte adapter preimage.
    let (p, q, b, v, c, h): ([u8; 32], [u8; 32], [u8; 32], [u8; 32], [u8; 32], [u8; 32]) =
        (kani::any(), kani::any(), kani::any(), kani::any(), kani::any(), kani::any());
    let lamports: u64 = kani::any();
    let pre = adapter::preimage(&p, &q, &b, &v, lamports, &c, &h);
    assert!(pre.len() == ADAPTER_HASH_PREIMAGE_LEN && ADAPTER_HASH_PREIMAGE_LEN == 220);
    assert!(pre[..20] == ADAPTER_HASH_TAG[..]);
    assert!(pre[20..52] == p && pre[52..84] == q && pre[84..116] == b && pre[116..148] == v);
    assert!(pre[148..156] == lamports.to_le_bytes());
    assert!(pre[156..188] == c && pre[188..220] == h);
}
