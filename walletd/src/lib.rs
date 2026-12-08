// SPDX-License-Identifier: AGPL-3.0-or-later
//! # `parnote-walletd`
//!
//! The L3 wallet daemon behind Parnote Studio (`PARNOTE_STUDIO_M2_PLAN.md`).
//! Parnote Studio (L4) builds requests and renders state; walletd holds the
//! keys, owns all swap network traffic and is the only process that can
//! approve a spend, through its own out-of-band confirmer.
//!
//! | Module | Work package |
//! | :--- | :--- |
//! | [`frame`], [`proto`], [`error`] | WP1: length-prefixed JSON framing, wire contract, typed error codes |
//! | [`transport`], `server`, [`paths`] | WP1: `0700`/`0600` Unix socket, peer `uid` checks, Windows pipe design |
//! | [`keystore`], [`receipt`], [`jcs`] | WP1: encrypted keystore, Ed25519-signed `OriginReceipt` |
//! | [`intent`], [`confirmer`], [`daemon`] | WP2: intent lifecycle, out-of-band confirmation, dispatch |
//! | [`tor`], [`quote`], [`nodes`] | WP3: strict fail-closed Tor gate, firm quote re-fetch, node agreement |
//! | [`endpoint`], [`nodes::HttpNodePair`], [`gui_dialog`] | Part 2: onion and Devnet HTTPS-over-Tor endpoints, dual Zephyr daemons, Linux dialog confirmer |
//!
//! Invariants enforced by types and tests:
//!
//! - There is no `swap.confirm` (or any approval) method on the socket; only
//!   [`confirmer`] can create the [`confirmer::OobGesture`] that
//!   [`intent::IntentStore::confirm`] requires.
//! - Every outbound connection goes through the [`tor::NetMonitor`] gate,
//!   which refuses with `E_TOR_DOWN` unless Tor is `READY` and accepts only
//!   onion hosts, plus `https` DNS names through a Tor exit on Devnet with
//!   `--allow-devnet-https-over-tor`. The crate contains no clear-net socket
//!   code.

#![forbid(unsafe_code)]

pub mod clock;
pub mod config;
pub mod confirmer;
pub mod daemon;
pub mod endpoint;
pub mod error;
pub mod frame;
pub mod gui_dialog;
pub mod intent;
pub mod jcs;
pub mod keystore;
pub mod nodes;
pub mod paths;
pub mod proto;
pub mod quote;
pub mod receipt;
#[cfg(unix)]
pub mod server;
pub mod tor;
pub mod transport;

#[cfg(test)]
mod tests;
