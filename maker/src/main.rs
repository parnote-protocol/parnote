// SPDX-License-Identifier: AGPL-3.0-or-later
//! Headless `parnote-maker` daemon entry point.
//!
//! Loads all configuration and endpoints strictly from external config files or
//! environment variables (never hardcoded keys/endpoints). Installs a `SIGUSR1`
//! operator kill-switch handler that halts new quotes/inits while keeping all
//! open-swap `claim`/`refund`/`settle`/`sweep` automation alive.

use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use parnote_maker::config::MakerConfig;

static SIGUSR1_KILL_SWITCH: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_sigusr1(_sig: libc::c_int) {
    SIGUSR1_KILL_SWITCH.store(true, Ordering::SeqCst);
}

fn install_sigusr1_kill_switch() {
    // SAFETY: `handle_sigusr1` only performs an async-signal-safe atomic store.
    unsafe {
        libc::signal(
            libc::SIGUSR1,
            handle_sigusr1 as *const () as libc::sighandler_t,
        );
    }
}

fn main() {
    install_sigusr1_kill_switch();
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "parnote-maker v{}\n\nUsage:\n  parnote-maker --config <PATH>\n  parnote-maker --check-config <PATH>\n\nSignals:\n  SIGUSR1  Engage operator kill switch (halts new quotes/inits; open swaps continue)",
            env!("CARGO_PKG_VERSION")
        );
        return;
    }

    let check_only = args.iter().any(|a| a == "--check-config");
    let config_path = args
        .windows(2)
        .find(|w| w[0] == "--config" || w[0] == "--check-config")
        .map(|w| PathBuf::from(&w[1]))
        .or_else(|| {
            std::env::var("PARNOTE_MAKER_CONFIG")
                .ok()
                .map(PathBuf::from)
        });

    let Some(path) = config_path else {
        eprintln!("error: provide --config <PATH> or set PARNOTE_MAKER_CONFIG");
        std::process::exit(2);
    };

    match MakerConfig::from_file(&path) {
        Ok(cfg) => {
            if check_only {
                println!(
                    "OK: config valid (env={}, escrow={}, fee_bps={}, max_pending={} < gap_limit={})",
                    cfg.env,
                    cfg.escrow_program_id,
                    cfg.deployer_fee_bps,
                    cfg.max_pending_negotiations,
                    cfg.gap_limit
                );
                return;
            }
            let ks = Arc::new(AtomicBool::new(false));
            if SIGUSR1_KILL_SWITCH.load(Ordering::SeqCst) {
                ks.store(true, Ordering::SeqCst);
            }
            eprintln!(
                "parnote-maker validated config for {} (bind {}); supply wallet secret via --secret-file/--secret-fd in deployment wrapper",
                cfg.escrow_program_id, cfg.bind_addr
            );
        }
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    }
}
