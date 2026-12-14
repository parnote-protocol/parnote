// SPDX-License-Identifier: MIT OR Apache-2.0
//! Seed-only recovery engine of the `escrow-secp256k1` adapter
//! (`ESCROW_SECP256K1.md` Sections 8.2 and 8.5): from the wallet's `seed_X`
//! and a strictly decoded full or settled `EscrowState` alone, it re-derives
//! the party's own secrets, validates every public value, rebuilds the P2TR
//! output and returns the exact target-chain action, ready to sign.

use alloc::string::String;

use zeroize::Zeroizing;

use super::{
    TargetNetwork,
    bech32::encode_segwit,
    btc::{self, LockUtxo, SignedSweep, SweepParams},
    curve::{self, TaprootOutput},
    derive::{self, SecpKeyContext},
    network_for,
    rules::{Party, SDK_MTP_FUTURE_MARGIN_S},
    state::{EscrowStateSecp, Status},
};
use crate::{
    error::{Result, err},
    keys::SwapSeed,
    solana::pubkey::Pubkey,
};

/// What the recovered party does next.
#[derive(Debug)]
#[non_exhaustive]
pub enum RecoveryAction {
    /// Key-path sweep with `d_Q` ((Alice, `Claimed`), (Bob, `Refunded` with `u_a`)).
    /// Alice must have it confirmed before `deadline` (wall clock); Bob has none.
    SweepKeyPath { d_q: Zeroizing<[u8; 32]>, deadline: Option<i64> },
    /// CLTV script-path sweep with `bob_refund_sk` ((Bob, `Refunded` secretless or
    /// `Cancelled`)): broadcast once the target tip MTP exceeds `t_target_refund`.
    SweepScriptPath { bob_refund_sk: Zeroizing<[u8; 32]>, t_target_refund: i64 },
    /// The party won the `SOL`: settle (`settle_public` / `settle_to_pool`) if not settled.
    SettleSol { vault_settled: bool },
    /// Live (`Open` / `Ready`): continue the Solana transitions under the recovered-party
    /// rules (Alice never signs `set_ready`; Bob never co-signs `cancel_mutual`).
    Live { status: Status },
    /// No action ((Alice, `Cancelled`) with nothing to sweep, `Unfunded`).
    Nothing,
}

/// A recovery plan: the network, the rebuilt output and the action.
#[derive(Debug)]
pub struct RecoveryPlan {
    pub party: Party,
    pub status: Status,
    pub network: &'static TargetNetwork,
    /// The rebuilt P2TR output; `None` for a non-sweeper reading the settled
    /// layout (it stores the sweeper's salt only).
    pub output: Option<TaprootOutput>,
    /// The P2TR address of the lock output (the HRP of `network`).
    pub lock_address: Option<String>,
    /// Scan start for the lock (`target_height_hint`).
    pub target_height_hint: u64,
    pub action: RecoveryAction,
}

/// Rebuilds the recovery plan of `party` from its seed and the on-chain account.
///
/// Fails closed (Section 8.2, recovery-time validation): an unknown network,
/// a mismatching own key (full layout), an invalid counterparty point,
/// `U_a == +/- U_b`, a revealed secret that does not open the counterparty key,
/// `P == O`, `Q == O`, or a `d_Q` that does not open `Q`.
pub fn recover(seed: &SwapSeed, program_id: &Pubkey, party: Party, state: &EscrowStateSecp) -> Result<RecoveryPlan> {
    // The common recovery record of both layouts.
    let (status, tag, network_id, terms_hash, t_ref, xonly, hint, revealed, own_salt, counterparty, own_stored) =
        match state {
            EscrowStateSecp::Full(f) => {
                let (salt, cp, own) = match party {
                    Party::Alice => (f.alice_salt, f.U_b, Some(f.U_a)),
                    Party::Bob => (f.bob_salt, f.U_a, Some(f.U_b)),
                };
                (
                    f.status,
                    f.asset_chain_tag,
                    f.target_network_id,
                    f.terms_hash,
                    f.t_target_refund,
                    f.bob_refund_xonly,
                    f.target_height_hint,
                    f.revealed_secret,
                    salt,
                    cp,
                    own,
                )
            }
            EscrowStateSecp::Settled(s) => {
                // The settled record carries the sweeper's salt and the counterparty key only.
                let sweeper = match s.status {
                    Status::Claimed => Party::Alice,
                    _ => Party::Bob,
                };
                if sweeper != party {
                    // The SOL winner (or Alice on Cancelled) has nothing to rebuild.
                    let net = network_for(s.asset_chain_tag.as_str(), &s.target_network_id)?;
                    return non_sweeper_plan(party, s.status, net, state);
                }
                (
                    s.status,
                    s.asset_chain_tag,
                    s.target_network_id,
                    s.terms_hash,
                    s.t_target_refund,
                    s.bob_refund_xonly,
                    s.target_height_hint,
                    s.revealed_secret,
                    s.recovery_salt,
                    s.counterparty_u,
                    None,
                )
            }
        };
    let network = network_for(tag.as_str(), &network_id)?;
    let ctx = SecpKeyContext { escrow_program_id: program_id, asset_chain_tag: &tag.0, target_network_id: &network_id };
    let own = match party {
        Party::Alice => derive::derive_u_a(seed, &ctx, &own_salt)?,
        Party::Bob => derive::derive_u_b(seed, &ctx, &own_salt)?,
    };
    let own_public = curve::public_compressed(&own.secret)?;
    if let Some(stored) = own_stored
        && stored != own_public
    {
        return Err(err!(Crypto, "re-derived own key share does not match the stored key (another wallet or salt)"));
    }
    curve::point_from_compressed(&counterparty)?;
    let (u_a_pub, u_b_pub) = match party {
        Party::Alice => (own_public, counterparty),
        Party::Bob => (counterparty, own_public),
    };
    let output = TaprootOutput::new(&u_a_pub, &u_b_pub, &terms_hash, t_ref, &xonly)?;
    let lock_address = encode_segwit(network.hrp, 1, &output.output_xonly())?;
    let revealed_nonzero = revealed != [0u8; 32];
    if revealed_nonzero {
        let r = curve::public_compressed(&revealed)
            .map_err(|_| err!(Crypto, "revealed secret is not a canonical scalar"))?;
        if r != counterparty {
            return Err(err!(Crypto, "revealed secret does not open the counterparty key"));
        }
    }
    let action = match (party, status) {
        (Party::Alice, Status::Claimed) => {
            if !revealed_nonzero {
                return Err(err!(Crypto, "Claimed without a revealed u_b"));
            }
            let d_q = output.spend_key(&own.secret, &revealed)?;
            RecoveryAction::SweepKeyPath { d_q, deadline: Some(t_ref - SDK_MTP_FUTURE_MARGIN_S) }
        }
        (Party::Bob, Status::Refunded) if revealed_nonzero => {
            let d_q = output.spend_key(&revealed, &own.secret)?;
            RecoveryAction::SweepKeyPath { d_q, deadline: None }
        }
        (Party::Bob, Status::Refunded) | (Party::Bob, Status::Cancelled) => {
            let r = derive::derive_bob_refund_sk(seed, &ctx, &own_salt)?;
            if curve::public_xonly(&r.secret)? != xonly {
                return Err(err!(Crypto, "re-derived bob_refund_sk does not match bob_refund_xonly"));
            }
            RecoveryAction::SweepScriptPath { bob_refund_sk: r.secret, t_target_refund: t_ref }
        }
        (Party::Bob, Status::Claimed) | (Party::Alice, Status::Refunded) => {
            RecoveryAction::SettleSol { vault_settled: state.vault_settled() }
        }
        (Party::Alice, Status::Cancelled) => RecoveryAction::SettleSol { vault_settled: state.vault_settled() },
        (_, s @ (Status::Open | Status::Ready)) => RecoveryAction::Live { status: s },
        _ => RecoveryAction::Nothing,
    };
    Ok(RecoveryPlan {
        party,
        status,
        network,
        output: Some(output),
        lock_address: Some(lock_address),
        target_height_hint: hint,
        action,
    })
}

fn non_sweeper_plan(
    party: Party,
    status: Status,
    network: &'static TargetNetwork,
    state: &EscrowStateSecp,
) -> Result<RecoveryPlan> {
    let EscrowStateSecp::Settled(s) = state else {
        return Err(err!(Refused, "non-sweeper plans come from the settled layout"));
    };
    // The settled record keeps only the sweeper's salt and the counterparty key,
    // so the non-sweeper cannot rebuild Q; it has nothing to sign on the target chain.
    let action = match (party, status) {
        (Party::Bob, Status::Claimed) | (Party::Alice, Status::Refunded) | (Party::Alice, Status::Cancelled) => {
            RecoveryAction::SettleSol { vault_settled: true }
        }
        _ => RecoveryAction::Nothing,
    };
    Ok(RecoveryPlan {
        party,
        status,
        network,
        output: None,
        lock_address: None,
        target_height_hint: s.target_height_hint,
        action,
    })
}

impl RecoveryPlan {
    /// Signs the sweep of the plan's action against a located lock UTXO, after
    /// checking that its `scriptPubKey` is the rebuilt P2TR output (the settled
    /// layout's substitute for the own-key check, Section 8.2 rule 1).
    pub fn sweep(
        &self,
        lock: LockUtxo,
        destination: super::bech32::Destination,
        fee_rate: u64,
        aux_rand: &[u8; 32],
    ) -> Result<SignedSweep> {
        let output =
            self.output.as_ref().ok_or_else(|| err!(Refused, "this recovery plan has no target-chain output"))?;
        if lock.script_pubkey != output.script_pubkey() {
            return Err(err!(Refused, "the located UTXO does not pay the rebuilt P2TR output"));
        }
        let p = SweepParams { lock, destination, fee_rate };
        match &self.action {
            RecoveryAction::SweepKeyPath { d_q, .. } => btc::sweep_key_path(output, d_q, &p, aux_rand),
            RecoveryAction::SweepScriptPath { bob_refund_sk, t_target_refund } => {
                btc::sweep_script_path(output, *t_target_refund, bob_refund_sk, &p, aux_rand)
            }
            _ => Err(err!(Refused, "this recovery plan has no target-chain sweep")),
        }
    }
}
