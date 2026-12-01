// SPDX-License-Identifier: MIT OR Apache-2.0
//! Tx v0 with the frozen global address lookup table, exact serialized sizes and
//! the `CPI_INTERFACE.md` Section 7 row formula.

use std::borrow::Cow;

use litesvm::LiteSVM;
use solana_account::Account;
use solana_address::Address;
use solana_address_lookup_table_interface::state::{AddressLookupTable, LookupTableMeta};
use solana_hash::Hash;
use solana_instruction::Instruction;
use solana_message::{AddressLookupTableAccount, VersionedMessage, v0};
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;

use crate::{
    consts::{FeeBuild, SYSTEM, alt_program_id, kp, pool_id},
    pool,
    svm::signers_for,
};

/// The frozen table of `CPI_INTERFACE.md` Section 7: System program,
/// `parnote-pool` program, `pool_state`, `root_history`, `pool_vault` and
/// `DEPLOYER_FEE_RECIPIENT`.
pub fn frozen_alt_addresses(build: FeeBuild, root_history: &Address) -> Vec<Address> {
    vec![SYSTEM, pool_id(), pool::pool_state(), *root_history, pool::pool_vault(), build.deployer_fee_recipient()]
}

/// Writes an active lookup table holding `addresses` at `table` (extended before slot 1).
pub fn install_alt(svm: &mut LiteSVM, table: Address, addresses: &[Address]) -> AddressLookupTableAccount {
    let data = AddressLookupTable { meta: LookupTableMeta::default(), addresses: Cow::Borrowed(addresses) }
        .serialize_for_tests()
        .expect("serialize ALT");
    let lamports = svm.minimum_balance_for_rent_exemption(data.len());
    svm.set_account(table, Account { lamports, data, owner: alt_program_id(), executable: false, rent_epoch: 0 })
        .expect("set ALT account");
    AddressLookupTableAccount { key: table, addresses: addresses.to_vec() }
}

/// A signed Tx v0 paid by `fee_payer` (seed), signed by every test actor marked signer.
pub fn v0_tx(
    fee_payer: u8,
    ixs: &[Instruction],
    alts: &[AddressLookupTableAccount],
    blockhash: Hash,
) -> VersionedTransaction {
    let payer = kp(fee_payer);
    let msg = v0::Message::try_compile(&payer.pubkey(), ixs, alts, blockhash).expect("compile v0 message");
    let signers = signers_for(ixs, payer);
    VersionedTransaction::try_new(VersionedMessage::V0(msg), &signers).expect("sign v0 transaction")
}

/// Exact wire size of a transaction (the bytes a packet carries).
pub fn wire_size(tx: &VersionedTransaction) -> usize {
    bincode::serialize(tx).expect("serialize transaction").len()
}

/// Shape of a compiled v0 message, for the derivation formula.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    pub signers: usize,
    pub static_keys: usize,
    pub lookups: usize,
    pub tables: usize,
}

pub fn shape(tx: &VersionedTransaction) -> Shape {
    match &tx.message {
        VersionedMessage::V0(m) => Shape {
            signers: m.header.num_required_signatures as usize,
            static_keys: m.account_keys.len(),
            lookups: m.address_table_lookups.iter().map(|l| l.writable_indexes.len() + l.readonly_indexes.len()).sum(),
            tables: m.address_table_lookups.len(),
        },
        VersionedMessage::Legacy(m) => Shape {
            signers: m.header.num_required_signatures as usize,
            static_keys: m.account_keys.len(),
            lookups: 0,
            tables: 0,
        },
        _ => panic!("only legacy and v0 messages are measured"),
    }
}

/// `CPI_INTERFACE.md` Section 7 derivation of a one-instruction row:
/// `1 + 64 * signers + 1 + 3 + 1 + 32 * static_keys + 32 + 1 + (1 + 1 + accounts + 2 + data_len)`
/// `+ 1 + 32 + 2 + lookups` with one table, or `+ 1` with none (an empty table list).
pub fn derived_size(
    signers: usize,
    static_keys: usize,
    accounts: usize,
    data_len: usize,
    lookups: Option<usize>,
) -> usize {
    let base = 1 + 64 * signers + 1 + 3 + 1 + 32 * static_keys + 32 + 1 + (1 + 1 + accounts + 2 + data_len);
    match lookups {
        Some(n) => base + 1 + 32 + 2 + n,
        None => base + 1,
    }
}
