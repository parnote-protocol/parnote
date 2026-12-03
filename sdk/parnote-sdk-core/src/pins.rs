// SPDX-License-Identifier: MIT OR Apache-2.0
//! Pinned core deployments and the on-chain immutability check
//! (`MIRROR_AND_REGISTRY.md` Section 5.1).
//!
//! The SDK hardcodes the `parnote-pool` program and one pin per swap
//! adapter: program ID, the exact deployed ELF length and its SHA-256, and
//! the adapter's compile-time parameters. Before first use
//! [`Router::verify_pins`] reads each program's `ProgramData` at
//! `"finalized"` from `>= 2` distinct operators and hosts and requires
//! `upgrade_authority_address == None` (`--final`), the pinned ELF hash over
//! `ProgramData[45 .. 45 + elf_len]`, and all-zero bytes after it (the
//! `--max-len` slack). It returns a [`VerifiedPins`] witness; verified
//! `--final` pins are cached for the life of the router. The registry can
//! confirm these pins, never override them. A devnet override exists only
//! behind the `devnet` feature.

use alloc::{collections::BTreeMap, string::String, vec::Vec};

use sha2::{Digest, Sha256};

use crate::{
    error::{Result, err},
    escrow::ix::EscrowDeployment,
    platform::{Clock, HttpTransport},
    pool::PoolAccounts,
    rpc::{
        QuorumLeg, Router,
        quorum::{decode_account, largest_agreeing},
    },
    solana::pubkey::{Pubkey, well_known},
};

/// Length of the `ProgramData` metadata before the ELF.
pub const PROGRAM_DATA_META_LEN: usize = 45;

/// One pinned program: `(program_id, elf_len, elf_sha256)` where
/// `elf_sha256 = SHA256(.so file)` and `elf_len` is the file length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProgramPin {
    pub program_id: Pubkey,
    pub elf_len: u32,
    pub elf_sha256: [u8; 32],
}

/// The deployment parameters of one adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AdapterDeployment {
    /// `parnote-escrow-ed25519`.
    EscrowEd25519(EscrowDeployment),
}

/// The pin of one swap adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdapterPin {
    pub program: ProgramPin,
    pub deployment: AdapterDeployment,
}

/// The pinned deployment set: the pool and a map of adapter pins keyed by
/// adapter id (`"escrow-ed25519"`, later adapters beside it). Opaque: only
/// the SDK's pinned constructors build one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pins {
    pool: ProgramPin,
    adapters: BTreeMap<String, AdapterPin>,
}

/// Registry key names of the pinned programs.
pub const REGISTRY_POOL_NAME: &str = "parnote_pool";
/// Registry key name of an adapter (`escrow-ed25519` -> `parnote_escrow_ed25519`).
pub fn registry_name(adapter_id: &str) -> String {
    let mut s = String::from("parnote_");
    s.push_str(&adapter_id.replace('-', "_"));
    s
}

impl Pins {
    /// Mainnet pins. The Phase 5 deployment fills them; until then this fails
    /// closed so no build can talk to an unpinned program.
    pub fn mainnet() -> Result<Self> {
        Err(err!(Config, "mainnet program IDs and ELF hashes are pinned at the Phase 5 deployment"))
    }

    /// Devnet / test override, compiled only with the `devnet` feature.
    #[cfg(feature = "devnet")]
    pub fn devnet_override(pool: ProgramPin, escrow: ProgramPin, escrow_deployment: EscrowDeployment) -> Result<Self> {
        if escrow_deployment.program_id != escrow.program_id {
            return Err(err!(Config, "escrow deployment and pin disagree"));
        }
        let mut adapters = BTreeMap::new();
        adapters.insert(
            crate::adapters::escrow_ed25519::ADAPTER_ID.into(),
            AdapterPin { program: escrow, deployment: AdapterDeployment::EscrowEd25519(escrow_deployment) },
        );
        Ok(Pins { pool, adapters })
    }

    pub fn pool(&self) -> &ProgramPin {
        &self.pool
    }

    pub fn adapter(&self, adapter_id: &str) -> Option<&AdapterPin> {
        self.adapters.get(adapter_id)
    }

    pub fn adapters(&self) -> impl Iterator<Item = (&String, &AdapterPin)> {
        self.adapters.iter()
    }

    /// The `escrow-ed25519` pin and deployment.
    pub fn escrow_ed25519(&self) -> Result<(&ProgramPin, &EscrowDeployment)> {
        match self.adapters.get(crate::adapters::escrow_ed25519::ADAPTER_ID) {
            Some(AdapterPin { program, deployment: AdapterDeployment::EscrowEd25519(d) }) => Ok((program, d)),
            _ => Err(err!(Config, "no escrow-ed25519 pin")),
        }
    }

    /// Every pinned program with its registry name.
    pub fn named_programs(&self) -> Vec<(String, ProgramPin)> {
        let mut v = alloc::vec![(String::from(REGISTRY_POOL_NAME), self.pool)];
        v.extend(self.adapters.iter().map(|(id, p)| (registry_name(id), p.program)));
        v
    }
}

/// Witness that every pin of a [`Pins`] set was verified on chain. Only
/// [`Router::verify_pins`] builds one; deployments taken from it are the
/// ones the session and maker code should use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPins {
    pins: Pins,
}

impl VerifiedPins {
    pub fn pins(&self) -> &Pins {
        &self.pins
    }

    /// The verified `parnote-pool` accounts for `root_history`.
    pub fn pool_accounts(&self, root_history: Pubkey) -> PoolAccounts {
        PoolAccounts::new(self.pins.pool().program_id, root_history)
    }

    /// The verified `escrow-ed25519` deployment.
    pub fn escrow_deployment(&self) -> Result<EscrowDeployment> {
        self.pins.escrow_ed25519().map(|(_, d)| *d)
    }
}

/// Parsed upgradeable-loader `ProgramData` account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgramData {
    pub slot: u64,
    pub upgrade_authority: Option<Pubkey>,
    /// `SHA256(ProgramData[45 .. 45 + elf_len])`.
    pub elf_sha256: [u8; 32],
}

/// `Program` account (`UpgradeableLoaderState::Program`): `u32 = 2 || programdata[32]`.
pub fn parse_program_account(d: &[u8]) -> Result<Pubkey> {
    if d.len() != 36 || d[..4] != 2u32.to_le_bytes() {
        return Err(err!(Encoding, "not an upgradeable Program account"));
    }
    Ok(Pubkey(d[4..36].try_into().expect("32")))
}

/// `ProgramData`: `u32 = 3 || slot u64 || Option<Pubkey> (1 + 32) || ELF || zero slack`.
/// Hashes exactly `elf_len` ELF bytes (an ELF may legitimately end in zero
/// bytes) and requires every byte after them to be zero.
pub fn parse_program_data(d: &[u8], elf_len: u32) -> Result<ProgramData> {
    if d.len() < PROGRAM_DATA_META_LEN || d[..4] != 3u32.to_le_bytes() {
        return Err(err!(Encoding, "not a ProgramData account"));
    }
    let slot = u64::from_le_bytes(d[4..12].try_into().expect("8"));
    let upgrade_authority = match d[12] {
        0 => None,
        1 => Some(Pubkey(d[13..45].try_into().expect("32"))),
        t => return Err(err!(Encoding, "bad Option tag {t}")),
    };
    let end = PROGRAM_DATA_META_LEN
        .checked_add(elf_len as usize)
        .filter(|e| *e <= d.len())
        .ok_or_else(|| err!(Refused, "ProgramData is shorter than the pinned ELF length"))?;
    if d[end..].iter().any(|b| *b != 0) {
        return Err(err!(Refused, "non-zero bytes after the pinned ELF length"));
    }
    Ok(ProgramData { slot, upgrade_authority, elf_sha256: Sha256::digest(&d[PROGRAM_DATA_META_LEN..end]).into() })
}

impl<T: HttpTransport, C: Clock> Router<T, C> {
    /// Verifies one pinned program on `>= 2` distinct operators and hosts:
    /// owned by the upgradeable loader, `--final`, the pinned ELF length and
    /// hash with zero slack. Uses [`largest_agreeing`] on both steps so a
    /// single hostile leg at index 0 never vetoes and equal-size ties fail
    /// closed. A verified pin is cached (a `--final` program never changes).
    pub async fn verify_program_pin(&self, pin: &ProgramPin) -> Result<()> {
        let mut key = pin.program_id.0.to_vec();
        key.extend_from_slice(&pin.elf_len.to_le_bytes());
        key.extend_from_slice(&pin.elf_sha256);
        if self.pin_verified(&key) {
            return Ok(());
        }
        let loader = well_known::bpf_loader_upgradeable();
        let legs = self.quorum_accounts(&[pin.program_id]).await?;
        let mut step1: Vec<(Option<Pubkey>, i128, &QuorumLeg)> = Vec::new();
        for l in &legs {
            let pd = (|| -> Option<Pubkey> {
                let (data, owner, _) = decode_account(&l.result["value"][0]).ok()??;
                (owner == loader).then_some(())?;
                parse_program_account(&data).ok()
            })();
            step1.push((pd, 0, l));
        }
        let (agreed_pd, _) = largest_agreeing(&step1, 0)?;
        let pd = agreed_pd.ok_or_else(|| err!(Refused, "program account missing"))?;

        type Step2Key = Option<(Option<Pubkey>, [u8; 32])>;
        let legs = self.quorum_accounts(&[pd]).await?;
        let mut step2: Vec<(Step2Key, i128, &QuorumLeg)> = Vec::new();
        for l in &legs {
            let parsed = (|| -> Option<(Option<Pubkey>, [u8; 32])> {
                let (data, owner, _) = decode_account(&l.result["value"][0]).ok()??;
                (owner == loader).then_some(())?;
                let p = parse_program_data(&data, pin.elf_len).ok()?;
                Some((p.upgrade_authority, p.elf_sha256))
            })();
            step2.push((parsed, 0, l));
        }
        let (agreed_data, _) = largest_agreeing(&step2, 0)?;
        match agreed_data {
            Some((None, hash)) if hash == pin.elf_sha256 => {
                self.mark_pin_verified(key);
                Ok(())
            }
            _ => Err(err!(Refused, "program {} is not --final with the pinned ELF on >= 2 operators", pin.program_id)),
        }
    }

    /// Verifies the pool and every adapter pin and returns the witness.
    pub async fn verify_pins(&self, pins: &Pins) -> Result<VerifiedPins> {
        for (_, p) in pins.named_programs() {
            self.verify_program_pin(&p).await?;
        }
        Ok(VerifiedPins { pins: pins.clone() })
    }
}
