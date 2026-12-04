// SPDX-License-Identifier: AGPL-3.0-or-later
//! `parnote-oracle-services`: curated adapter continuous monitor, strict on-chain
//! memo indexer, anti-wash integer-only aggregator, isolated `oracle-signer`, and
//! keyless read-only `oracle-api`.

pub mod adapters;
pub mod aggregator;
pub mod api;
pub mod indexer;
pub mod signer;
