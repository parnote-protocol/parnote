// SPDX-License-Identifier: AGPL-3.0-or-later
//! `parnote-oracle-services`: curated adapter continuous monitor, strict on-chain
//! memo indexer, anti-wash integer-only aggregator, collector pipeline, isolated
//! stateful `oracle-signer`, and keyless read-only verifying `oracle-api`.

pub mod adapters;
pub mod aggregator;
pub mod api;
pub mod collector;
pub mod indexer;
pub mod rpc_auth;
pub mod signer;
