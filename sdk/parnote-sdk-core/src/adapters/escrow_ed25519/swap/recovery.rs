// SPDX-License-Identifier: MIT OR Apache-2.0
//! Seed-only recovery (`ESCROW_ED25519.md` Section 11): no local WAL, only the
//! wallet root and the chain.
//!
//! 1. Derive `alice_refund_auth` / `bob_claim_auth` keys from index `0`.
//! 2. For every candidate index, query `getProgramAccounts` on up to two
//!    distinct user-configured `gpa` operators (registry nodes never serve
//!    `gpa`) with `dataSize = 400` (`memcmp` at 40 / 72) and `dataSize = 220`
//!    (`memcmp` at 24 / 56), take the deduplicated candidate pubkey union, and
//!    re-read every candidate through the `>= 2` distinct-operator,
//!    distinct-host quorum before decoding: only agreed bytes owned by the
//!    escrow program, passing the strict layout decoders and matching the role
//!    key are accepted.
//! 3. An index is "used" if either (a) a quorum-confirmed live/retained swap
//!    account matched at that index, or (b) when none matched, at least one of
//!    up to two distinct user-configured bulk operators (never registry nodes)
//!    reports finalized signature history (`getSignaturesForAddress`), which
//!    survives account closure. The scan stops after `gap_limit` consecutive
//!    unused indices.
//! 4. Route by `asset_chain_tag`; an unknown tag aborts.
//! 5. Dispatch on `(role, status)`.
//! 6. Sweep branch: every key check before `generate_from_keys`.

use alloc::vec::Vec;

use curve25519_dalek::scalar::Scalar;

use crate::{
    consts::{ESCROW_STATE_FULL_LEN, ESCROW_STATE_SETTLED_LEN, SDK_HINT_RESCAN_MARGIN},
    crypto::ed25519::{SwapRole, SwapScalars, decode_checked, mul_base, scalar_matches, split_ok, split_sum, view_key},
    error::{Result, err},
    escrow::{AssetChainTag, Status, SwapTerms, state::EscrowState},
    keys::{DEFAULT_GAP_LIMIT, WalletRoot, address},
    platform::{Clock, HttpTransport},
    rpc::{Router, quorum::account_from_legs},
    solana::pubkey::Pubkey,
    swap::wal::Role,
    wallet::{SplitAddress, SweepRequest},
};

/// One escrow account found for this seed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    pub role: Role,
    pub key_index: u32,
    pub auth: Pubkey,
    pub state_address: Pubkey,
    pub state: EscrowState,
}

/// The `(dataSize, memcmp offset)` filters for one role.
pub fn filters(role: Role) -> [(usize, usize); 2] {
    match role {
        Role::Alice => [(ESCROW_STATE_FULL_LEN, 40), (ESCROW_STATE_SETTLED_LEN, 24)],
        Role::Bob => [(ESCROW_STATE_FULL_LEN, 72), (ESCROW_STATE_SETTLED_LEN, 56)],
    }
}

/// Scans both roles across the gap limit (see the module documentation).
/// Accounts agreed by the quorum to be absent or owned by another program, or
/// failing the layout decoders, are skipped; quorum read errors propagate so a
/// transient or hostile operator outage never silently hides an active swap.
pub async fn scan<T: HttpTransport, C: Clock>(
    router: &Router<T, C>,
    escrow_program: &Pubkey,
    root: &WalletRoot,
    gap_limit: Option<u32>,
) -> Result<Vec<Found>> {
    let gap = gap_limit.unwrap_or(DEFAULT_GAP_LIMIT);
    let mut out: Vec<Found> = Vec::new();
    for role in [Role::Alice, Role::Bob] {
        let mut unused_run = 0u32;
        let mut i = 0u32;
        while unused_run < gap {
            let key = match role {
                Role::Alice => address(&root.alice_refund_auth(i)),
                Role::Bob => address(&root.bob_claim_auth(i)),
            };
            let mut found_here = false;
            for (size, off) in filters(role) {
                for acc in router.program_accounts_union(escrow_program, size, Some((off, &key.0))).await? {
                    if let Some(prev) = out.iter().find(|f| f.state_address == acc.pubkey && f.role == role) {
                        if prev.key_index == i {
                            found_here = true;
                        }
                        continue;
                    }
                    // Quorum re-read: the gpa union is only an untrusted candidate pubkey list.
                    // Propagate quorum errors (`Err`) so an operator outage or 1-of-2 split
                    // never silently hides a live swap; skip only quorum-agreed `Ok(None)`.
                    let legs = router.quorum_accounts(&[acc.pubkey]).await?;
                    let Some(data) = account_from_legs(&legs, escrow_program)? else { continue };
                    if data.len() != size || data[off..off + 32] != key.0 {
                        continue;
                    }
                    let Ok(state) = EscrowState::decode(&data) else { continue };
                    found_here = true;
                    out.push(Found { role, key_index: i, auth: key, state_address: acc.pubkey, state });
                }
            }
            let used = found_here || router.address_used(&key).await?;
            unused_run = if used { 0 } else { unused_run + 1 };
            i = i.checked_add(1).ok_or_else(|| err!(Refused, "key index space exhausted"))?;
        }
    }
    Ok(out)
}

/// What a recovered party does for one found state.
#[derive(Debug)]
#[non_exhaustive]
pub enum Plan {
    /// (Alice, `Claimed`) / (Bob, `Refunded`): sweep the target-chain output.
    Sweep(alloc::boxed::Box<SweepRequest>),
    /// `Open` / `Ready`: continue under the recovered-party rules.
    Live { role: Role, status: Status, own_spend_ok: bool },
    /// The party won the `SOL` and the vault is not settled yet.
    Settle,
    /// Nothing to do on chain.
    Nothing,
}

fn own_scalars(role: Role, root: &WalletRoot, program: &Pubkey, salt: &[u8; 16]) -> Result<SwapScalars> {
    let r = match role {
        Role::Alice => SwapRole::Alice,
        Role::Bob => SwapRole::Bob,
    };
    SwapScalars::derive(r, &root.swap_seed().0, &program.0, salt).ok_or_else(|| err!(Crypto, "zero swap scalar"))
}

/// Section 11 steps 3 to 5 for one found state.
pub fn plan(f: &Found, root: &WalletRoot, program: &Pubkey, destination: &str) -> Result<Plan> {
    let tag = f.state.asset_chain_tag();
    if !tag.is_enabled() {
        return Err(err!(Refused, "unsupported asset_chain_tag {}: the SDK never guesses a chain", tag.as_str()));
    }
    let status = f.state.status();
    match (f.role, status) {
        (Role::Alice, Status::Claimed) | (Role::Bob, Status::Refunded) => {
            sweep_plan(f, root, program, destination, tag).map(|s| Plan::Sweep(alloc::boxed::Box::new(s)))
        }
        (_, Status::Open | Status::Ready) => {
            let EscrowState::Full(full) = &f.state else {
                return Err(err!(Encoding, "live status in the settled layout"));
            };
            let (salt, stored_s) = match f.role {
                Role::Alice => (&full.alice_salt, &full.S_a),
                Role::Bob => (&full.bob_salt, &full.S_b),
            };
            let sc = own_scalars(f.role, root, program, salt)?;
            Ok(Plan::Live { role: f.role, status, own_spend_ok: sc.spend_pub() == *stored_s })
        }
        (Role::Bob, Status::Claimed | Status::Punished) | (Role::Alice, Status::Refunded | Status::Cancelled) => {
            Ok(if f.state.vault_settled() { Plan::Nothing } else { Plan::Settle })
        }
        _ => Ok(Plan::Nothing),
    }
}

fn sweep_plan(
    f: &Found,
    root: &WalletRoot,
    program: &Pubkey,
    destination: &str,
    tag: AssetChainTag,
) -> Result<SweepRequest> {
    // Gather (own salt, counterparty U, counterparty S, revealed, hint, stored own S).
    let (salt, cp_u, cp_s, revealed, hint, stored_own) = match &f.state {
        EscrowState::Settled(s) => {
            (s.recovery_salt, s.counterparty_u, s.counterparty_s, s.revealed_scalar, s.zeph_height_hint, None)
        }
        EscrowState::Full(full) => match f.role {
            Role::Alice => {
                (full.alice_salt, full.U_b, full.S_b, full.revealed_scalar, full.zeph_height_hint, Some(full.S_a))
            }
            Role::Bob => {
                (full.bob_salt, full.U_a, full.S_a, full.revealed_scalar, full.zeph_height_hint, Some(full.S_b))
            }
        },
    };
    let sc = own_scalars(f.role, root, program, &salt)?;
    let s_self = sc.spend_pub();
    let u_self = sc.view_pub();
    if decode_checked(&cp_u).is_none() || decode_checked(&cp_s).is_none() {
        return Err(err!(Crypto, "counterparty U or S fails escrow_point_check"));
    }
    if revealed == [0u8; 32] || !scalar_matches(&revealed, &cp_s) {
        return Err(err!(Crypto, "revealed scalar is zero, not canonical, or revealed * G != counterparty_S"));
    }
    if !split_ok(&s_self, &cp_s) {
        return Err(err!(Crypto, "rogue-key rule fails for (S_self, counterparty_S)"));
    }
    if let Some(stored) = stored_own
        && stored != s_self
    {
        return Err(err!(Crypto, "stored own spend key does not match the seed"));
    }
    let (ua, ub) = match f.role {
        Role::Alice => (u_self, cp_u),
        Role::Bob => (cp_u, u_self),
    };
    let v = view_key(&sc.u, &cp_u, &ua, &ub)?;
    let spend_pub = split_sum(&s_self, &cp_s)?;
    let split = SplitAddress::for_prefix(
        crate::adapters::escrow_ed25519::enabled_asset(tag.as_str())?.address_prefix,
        spend_pub,
        &v,
    )?;
    let spend_key = sc.s + Scalar::from_bytes_mod_order(revealed);
    if mul_base(&spend_key) != spend_pub {
        return Err(err!(Crypto, "s * G != S"));
    }
    split.check(&v, Some(&spend_key))?;
    let asset = crate::adapters::escrow_ed25519::enabled_asset(tag.as_str())?;
    let asset_type = asset.wire_asset;
    Ok(SweepRequest {
        split,
        spend_key,
        view_key: v,
        asset_type: asset_type.into(),
        restore_height: hint.saturating_sub(SDK_HINT_RESCAN_MARGIN),
        destination: destination.into(),
    })
}

/// Rebuilds full terms from the 400-byte layout. The layout lacks
/// `target_amount` and `target_min_conf`; a recovered Bob knows the amount he
/// sent from his own wallet, and `target_min_conf` is searched over
/// `1..=max_conf` until `terms_hash` matches.
pub fn recover_terms(
    full: &crate::escrow::state::EscrowFull,
    target_amount: u64,
    program: &Pubkey,
    max_conf: u32,
) -> Option<SwapTerms> {
    let mut t = SwapTerms {
        asset_chain_tag: full.asset_chain_tag,
        alice_refund_auth: full.alice_refund_auth,
        bob_claim_auth: full.bob_claim_auth,
        S_a: full.S_a,
        S_b: full.S_b,
        U_a: full.U_a,
        U_b: full.U_b,
        alice_salt: full.alice_salt,
        bob_salt: full.bob_salt,
        zeph_height_hint: full.zeph_height_hint,
        payout_amount: full.payout_amount,
        claim_stipend: full.claim_stipend,
        target_amount,
        t0: full.t0,
        t_ready_deadline: full.t_ready_deadline,
        t2: full.t2,
        claim_window: full.claim_window,
        target_min_conf: 0,
        integrator_id: full.integrator_id,
    };
    for conf in 1..=max_conf {
        t.target_min_conf = conf;
        if t.terms_hash(program) == full.terms_hash {
            return Some(t);
        }
    }
    None
}
