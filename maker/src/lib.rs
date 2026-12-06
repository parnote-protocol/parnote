// SPDX-License-Identifier: AGPL-3.0-or-later
//! # `parnote-maker`
//!
//! Headless cross-chain atomic swap maker daemon (`AGPL-3.0-or-later`,
//! `edition = "2024"`) built directly over the audited `parnote-sdk-core` and
//! `parnote-ffi-common` runtime without duplicating protocol or swap-engine
//! logic.

pub mod assets;
pub mod background;
pub mod config;
pub mod engine;
pub mod error;
pub mod http_api;
pub mod jcs;
pub mod lease;
pub mod pow;
pub mod pricing;
pub mod retention;
pub mod risk;
pub mod rpc_auth;
pub mod sponsor;
pub mod step_log;
pub mod wallet_pool;
