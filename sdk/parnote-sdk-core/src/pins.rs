// SPDX-License-Identifier: MIT OR Apache-2.0
//! Pinned core deployments and the on-chain immutability check.
//!
//! The SDK hardcodes the `parnote-pool` and `parnote-escrow-ed25519` program
//! IDs, their deterministic ELF hashes and the escrow's compile-time fee
//! parameters. Before first use it reads each program's `ProgramData` at
//! `"finalized"` from `>= 2` operators and requires
//! `upgrade_authority_address == None` (`--final`) and the pinned ELF hash.
//! The registry can confirm these pins, never override them. A devnet
//! override exists only behind the `devnet` feature.

use sha2::{Digest, Sha256};

use crate::{
    error::{Result, err},
    escrow::ix::EscrowDeployment,
    platform::{Clock, HttpTransport},
    rpc::{Router, quorum::decode_account},
    solana::pubkey::{Pubkey, well_known},
};

/// One pinned program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProgramPin {
    pub program_id: Pubkey,
    /// SHA-256 of the deployed ELF with trailing zero padding removed.
    pub elf_sha256: [u8; 32],
}

/// The pinned deployment set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pins {
    pub pool: ProgramPin,
    pub escrow: ProgramPin,
    pub escrow_deployment: EscrowDeployment,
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
        Ok(Pins { pool, escrow, escrow_deployment })
    }
}

/// Parsed upgradeable-loader `ProgramData` account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgramData {
    pub slot: u64,
    pub upgrade_authority: Option<Pubkey>,
    pub elf_sha256: [u8; 32],
}

/// `Program` account (`UpgradeableLoaderState::Program`): `u32 = 2 || programdata[32]`.
pub fn parse_program_account(d: &[u8]) -> Result<Pubkey> {
    if d.len() != 36 || d[..4] != 2u32.to_le_bytes() {
        return Err(err!(Encoding, "not an upgradeable Program account"));
    }
    Ok(Pubkey(d[4..36].try_into().expect("32")))
}

/// `ProgramData`: `u32 = 3 || slot u64 || Option<Pubkey> (1 + 32) || ELF`.
pub fn parse_program_data(d: &[u8]) -> Result<ProgramData> {
    if d.len() < 45 || d[..4] != 3u32.to_le_bytes() {
        return Err(err!(Encoding, "not a ProgramData account"));
    }
    let slot = u64::from_le_bytes(d[4..12].try_into().expect("8"));
    let upgrade_authority = match d[12] {
        0 => None,
        1 => Some(Pubkey(d[13..45].try_into().expect("32"))),
        t => return Err(err!(Encoding, "bad Option tag {t}")),
    };
    let elf = &d[45..];
    let end = elf.iter().rposition(|b| *b != 0).map(|i| i + 1).unwrap_or(0);
    Ok(ProgramData { slot, upgrade_authority, elf_sha256: Sha256::digest(&elf[..end]).into() })
}

impl<T: HttpTransport, C: Clock> Router<T, C> {
    /// Verifies a pinned program on `>= 2` operators: owned by the
    /// upgradeable loader, `--final` and the pinned ELF hash.
    pub async fn verify_program_pin(&self, pin: &ProgramPin) -> Result<()> {
        let loader = well_known::bpf_loader_upgradeable();
        let legs = self.quorum_accounts(&[pin.program_id]).await?;
        let mut pd_addr: Option<Pubkey> = None;
        for l in &legs {
            let (data, owner, _) =
                decode_account(&l.result["value"][0])?.ok_or_else(|| err!(Refused, "program account missing"))?;
            if owner != loader {
                return Err(err!(Refused, "program not owned by the upgradeable loader"));
            }
            let pd = parse_program_account(&data)?;
            if pd_addr.is_some_and(|p| p != pd) {
                return Err(err!(Quorum, "operators disagree on the ProgramData address"));
            }
            pd_addr = Some(pd);
        }
        let pd_addr = pd_addr.ok_or_else(|| err!(Quorum, "no answer"))?;
        let legs = self.quorum_accounts(&[pd_addr]).await?;
        for l in &legs {
            let (data, owner, _) =
                decode_account(&l.result["value"][0])?.ok_or_else(|| err!(Refused, "ProgramData missing"))?;
            if owner != loader {
                return Err(err!(Refused, "ProgramData not owned by the loader"));
            }
            let p = parse_program_data(&data)?;
            if p.upgrade_authority.is_some() {
                return Err(err!(Refused, "program {} still has an upgrade authority", pin.program_id));
            }
            if p.elf_sha256 != pin.elf_sha256 {
                return Err(err!(Refused, "program {} ELF hash differs from the pin", pin.program_id));
            }
        }
        Ok(())
    }
}
