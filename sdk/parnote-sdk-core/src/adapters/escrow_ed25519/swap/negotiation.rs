// SPDX-License-Identifier: MIT OR Apache-2.0
//! Swap setup: per-swap salts and keys, the two context-bound PoKs per party,
//! and the full pre-signing check of agreed terms (`ESCROW_ED25519.md`
//! Sections 6.4 item 10, 9.2 and 9.4).

use rand_core::{CryptoRng, RngCore};

use crate::{
    crypto::{
        ed25519::{SwapRole, SwapScalars},
        pok::{self, Pok, ROLE_ALICE_SPEND, ROLE_ALICE_VIEW, ROLE_BOB_SPEND, ROLE_BOB_VIEW},
    },
    error::{Result, err},
    escrow::{ProfileCheck, SwapTerms, check_profile_floors},
    keys::SwapSeed,
    solana::pubkey::Pubkey,
    swap::wal::Role,
};

/// This party's public setup values `(S, U, salt)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartyOffer {
    pub spend_pub: [u8; 32],
    pub view_pub: [u8; 32],
    pub salt: [u8; 16],
}

/// Draws a fresh 16-byte salt (redrawn on the `2^-252` zero-scalar event).
pub fn new_offer<R: RngCore + CryptoRng>(role: Role, seed: &SwapSeed, program: &Pubkey, rng: &mut R) -> PartyOffer {
    let r = match role {
        Role::Alice => SwapRole::Alice,
        Role::Bob => SwapRole::Bob,
    };
    loop {
        let mut salt = [0u8; 16];
        rng.fill_bytes(&mut salt);
        if let Some(sc) = SwapScalars::derive(r, &seed.0, &program.0, &salt) {
            return PartyOffer { spend_pub: sc.spend_pub(), view_pub: sc.view_pub(), salt };
        }
    }
}

/// The two PoKs of one party.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartyPoks {
    pub spend: Pok,
    pub view: Pok,
}

fn role_bytes(role: Role) -> (u8, u8) {
    match role {
        Role::Alice => (ROLE_ALICE_SPEND, ROLE_ALICE_VIEW),
        Role::Bob => (ROLE_BOB_SPEND, ROLE_BOB_VIEW),
    }
}

/// Proves both keys of `role` against the exact terms context.
pub fn prove_keys<R: RngCore + CryptoRng>(
    role: Role,
    seed: &SwapSeed,
    terms: &SwapTerms,
    program: &Pubkey,
    rng: &mut R,
) -> Result<PartyPoks> {
    let (salt, r) = match role {
        Role::Alice => (&terms.alice_salt, SwapRole::Alice),
        Role::Bob => (&terms.bob_salt, SwapRole::Bob),
    };
    let sc = SwapScalars::derive(r, &seed.0, &program.0, salt).ok_or_else(|| err!(Crypto, "zero swap scalar"))?;
    let ctx = terms.pok_context(program);
    let (rs, rv) = role_bytes(role);
    let spend =
        pok::prove(rs, &ctx, &sc.s, rng).ok_or_else(|| err!(Refused, "terms do not carry this party's spend key"))?;
    let view =
        pok::prove(rv, &ctx, &sc.u, rng).ok_or_else(|| err!(Refused, "terms do not carry this party's view key"))?;
    Ok(PartyPoks { spend, view })
}

/// Verifies the counterparty's two PoKs against the terms context.
pub fn verify_counterparty(own_role: Role, terms: &SwapTerms, program: &Pubkey, cp: &PartyPoks) -> Result<()> {
    let cp_role = match own_role {
        Role::Alice => Role::Bob,
        Role::Bob => Role::Alice,
    };
    let ctx = terms.pok_context(program);
    let (rs, rv) = role_bytes(cp_role);
    if !pok::verify(rs, &ctx, &cp.spend) || !pok::verify(rv, &ctx, &cp.view) {
        return Err(err!(Refused, "counterparty proof of knowledge does not verify"));
    }
    Ok(())
}

/// Everything a party checks before Alice signs an opening or Bob locks:
/// profile floors (item 10), curve rules, its own keys in the terms, and the
/// counterparty's PoKs. Failing terms are refused, never adjusted.
pub fn check_agreed_terms(
    own_role: Role,
    seed: &SwapSeed,
    terms: &SwapTerms,
    program: &Pubkey,
    cp_poks: &PartyPoks,
    floors: &ProfileCheck,
) -> Result<()> {
    check_profile_floors(terms, floors)?;
    let (salt, own_s, own_u, r) = match own_role {
        Role::Alice => (&terms.alice_salt, &terms.S_a, &terms.U_a, SwapRole::Alice),
        Role::Bob => (&terms.bob_salt, &terms.S_b, &terms.U_b, SwapRole::Bob),
    };
    let sc = SwapScalars::derive(r, &seed.0, &program.0, salt).ok_or_else(|| err!(Crypto, "zero swap scalar"))?;
    if sc.spend_pub() != *own_s || sc.view_pub() != *own_u {
        return Err(err!(Refused, "terms do not carry this party's keys"));
    }
    verify_counterparty(own_role, terms, program, cp_poks)
}
