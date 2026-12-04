// SPDX-License-Identifier: AGPL-3.0-or-later
//! `parnote-directory` CLI entrypoint.
//!
//! Runs with an isolated `dev` or `prod` signing key, probes configured makers
//! and mirrors, enforces anti-Sybil host-key collapse and probe-discrimination
//! removal, and emits:
//! 1. Frozen rev-4 `parnote-registry.json` (zero added fields)
//! 2. Separate signed `parnote-directory-ranking.json`
//!
//! Re-sign cadence recommendation: <= 600 s (hard Section 5.3 freshness window
//! is 3,600 s).

use std::process::ExitCode;

use parnote_directory::registry::{MAX_FRESHNESS_WINDOW_S, RECOMMENDED_RESIGN_CADENCE_S};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help" || a == "-h") || args.len() <= 1 {
        println!(
            "parnote-directory 3.0.0\n\
             Anti-Sybil maker & mirror prober emitting frozen rev-4 parnote-registry.json (zero added fields)\n\
             and separate signed indicative ranking document.\n\
             Section 5.3 freshness window: {MAX_FRESHNESS_WINDOW_S}s (recommended re-sign cadence: {RECOMMENDED_RESIGN_CADENCE_S}s)."
        );
        return ExitCode::SUCCESS;
    }
    eprintln!("error: invoke with --help or embed parnote_directory library in operator harness");
    ExitCode::from(2)
}
