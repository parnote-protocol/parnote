// SPDX-License-Identifier: AGPL-3.0-or-later
//! Keyless, read-only `oracle-api` HTTP server binary.
//!
//! Holds ZERO private keys. Loads signed snapshot files from a directory and
//! serves `GET /latest`, `GET /snapshot/{seq}`, and `GET /health` with CORS.

use std::{
    fs,
    path::PathBuf,
    process::ExitCode,
    sync::{Arc, RwLock},
    thread,
    time::Duration,
};

use parnote_oracle_services::api::{OracleApiServer, SnapshotStore};
use serde_json::Value;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        eprintln!(
            "usage: oracle-api <bind_addr> <signed_snapshots_dir>\n\
             Keyless read-only HTTP server serving /latest, /snapshot/{{seq}}, and /health with CORS."
        );
        return ExitCode::SUCCESS;
    }
    let bind_addr = args
        .get(1)
        .cloned()
        .unwrap_or_else(|| "127.0.0.1:8090".to_string());
    let snap_dir = args.get(2).map(PathBuf::from);

    let store = Arc::new(RwLock::new(SnapshotStore::new()));
    if let Some(dir) = snap_dir
        && let Ok(entries) = fs::read_dir(&dir)
    {
        for ent in entries.flatten() {
            if let Ok(raw) = fs::read_to_string(ent.path())
                && let Ok(v) = serde_json::from_str::<Value>(&raw)
                && let Some(seq) = v
                    .get("payload")
                    .and_then(|p| p.get("sequence"))
                    .and_then(Value::as_u64)
            {
                store.write().unwrap().publish_signed(seq, raw);
            }
        }
    }

    let _server = match OracleApiServer::start(&bind_addr, Arc::clone(&store)) {
        Ok(s) => {
            eprintln!(
                "oracle-api (keyless read-only) listening at {}",
                s.base_url()
            );
            s
        }
        Err(e) => {
            eprintln!("error starting oracle-api: {e}");
            return ExitCode::from(1);
        }
    };

    loop {
        thread::sleep(Duration::from_secs(60));
    }
}
