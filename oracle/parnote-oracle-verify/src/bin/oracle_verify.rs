// SPDX-License-Identifier: MIT OR Apache-2.0
//! `oracle-verify`: standalone CLI for verifying `parnote-oracle-v1` snapshots
//! and replaying `[window_start_slot, finalized_slot]` across `>= 2` finalized RPCs.

#![forbid(unsafe_code)]

use std::{fs, path::PathBuf, process::ExitCode};

use clap::{Parser, Subcommand, ValueEnum};
use parnote_oracle_verify::{
    claims::ClaimRecord,
    replay::{FinalizedReplayRpc, replay_verify_snapshot},
    snapshot::{OracleEnv, PrevSnapshotState, VerificationPolicy, verify_snapshot_raw},
};
use serde_json::{Value, json};

#[derive(ValueEnum, Clone, Copy, Debug)]
enum EnvArg {
    Dev,
    Prod,
}

impl From<EnvArg> for OracleEnv {
    fn from(v: EnvArg) -> Self {
        match v {
            EnvArg::Dev => OracleEnv::Dev,
            EnvArg::Prod => OracleEnv::Prod,
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "oracle-verify",
    version,
    about = "Independent verifier and 2-RPC replay CLI for parnote-oracle-v1 snapshots"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Verify a signed parnote-oracle-v1 snapshot file offline against pinned root keys.
    VerifySnapshot {
        #[arg(long)]
        snapshot_file: PathBuf,
        #[arg(long, value_enum)]
        env: EnvArg,
        #[arg(long)]
        dev_root_pubkey: String,
        #[arg(long)]
        prod_root_pubkey: String,
        #[arg(long)]
        expected_genesis_hash: String,
        #[arg(long)]
        now_utc: i64,
        #[arg(long)]
        prev_sequence: Option<u64>,
        #[arg(long)]
        prev_payload_sha256: Option<String>,
    },
    /// Replay and verify a snapshot against >= 2 independent finalized JSON-RPC endpoints.
    Replay {
        #[arg(long)]
        snapshot_file: PathBuf,
        #[arg(long, value_enum)]
        env: EnvArg,
        #[arg(long)]
        dev_root_pubkey: String,
        #[arg(long)]
        prod_root_pubkey: String,
        #[arg(long)]
        expected_genesis_hash: String,
        #[arg(long)]
        now_utc: i64,
        /// At least 2 independent finalized RPC or claim-export endpoints.
        #[arg(long = "rpc", required = true)]
        rpcs: Vec<String>,
    },
}

struct HttpJsonReplayRpc {
    url: String,
}

impl FinalizedReplayRpc for HttpJsonReplayRpc {
    fn endpoint_id(&self) -> &str {
        &self.url
    }

    fn fetch_genesis_hash(&self) -> Result<String, String> {
        let resp: Value = ureq::post(&self.url)
            .send_json(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "getGenesisHash",
                "params": []
            }))
            .map_err(|e| format!("RPC {} getGenesisHash error: {e}", self.url))?
            .into_json()
            .map_err(|e| format!("RPC {} JSON parse error: {e}", self.url))?;
        resp.get("result")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .ok_or_else(|| format!("RPC {} missing genesis hash result", self.url))
    }

    fn fetch_finalized_claims(
        &self,
        window_start_slot: u64,
        finalized_slot: u64,
    ) -> Result<Vec<ClaimRecord>, String> {
        let resp: Value = ureq::post(&self.url)
            .send_json(json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "getParnoteFinalizedClaims",
                "params": [window_start_slot, finalized_slot]
            }))
            .map_err(|e| format!("RPC {} claims error: {e}", self.url))?
            .into_json()
            .map_err(|e| format!("RPC {} JSON parse error: {e}", self.url))?;
        let val = resp
            .get("result")
            .cloned()
            .ok_or_else(|| format!("RPC {} missing claims result", self.url))?;
        serde_json::from_value(val).map_err(|e| format!("RPC {} decode claims: {e}", self.url))
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(v) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&v).unwrap_or_else(|_| "{}".into())
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("verification failed: {e}");
            ExitCode::from(1)
        }
    }
}

fn run(cli: Cli) -> Result<Value, String> {
    match cli.cmd {
        Cmd::VerifySnapshot {
            snapshot_file,
            env,
            dev_root_pubkey,
            prod_root_pubkey,
            expected_genesis_hash,
            now_utc,
            prev_sequence,
            prev_payload_sha256,
        } => {
            let raw = fs::read_to_string(&snapshot_file)
                .map_err(|e| format!("read {}: {e}", snapshot_file.display()))?;
            let policy = VerificationPolicy {
                env: env.into(),
                dev_root_pubkey_b58: dev_root_pubkey,
                prod_root_pubkey_b58: prod_root_pubkey,
                expected_cluster_genesis_hash: expected_genesis_hash,
            };
            let prev = match (prev_sequence, prev_payload_sha256) {
                (Some(sequence), Some(payload_sha256_hex)) => Some(PrevSnapshotState {
                    sequence,
                    payload_sha256_hex,
                }),
                (None, None) => None,
                _ => {
                    return Err(
                        "pass both --prev-sequence and --prev-payload-sha256 together".into(),
                    );
                }
            };
            let verified = verify_snapshot_raw(&raw, &policy, prev.as_ref(), now_utc)?;
            Ok(json!({
                "ok": true,
                "env": verified.env.as_str(),
                "sequence": verified.sequence,
                "claims_root_sha256": verified.claims_root_sha256,
                "payload_sha256": verified.payload_sha256_hex,
                "window_start_slot": verified.window_start_slot,
                "finalized_slot": verified.finalized_slot,
            }))
        }
        Cmd::Replay {
            snapshot_file,
            env,
            dev_root_pubkey,
            prod_root_pubkey,
            expected_genesis_hash,
            now_utc,
            rpcs,
        } => {
            let raw = fs::read_to_string(&snapshot_file)
                .map_err(|e| format!("read {}: {e}", snapshot_file.display()))?;
            let policy = VerificationPolicy {
                env: env.into(),
                dev_root_pubkey_b58: dev_root_pubkey,
                prod_root_pubkey_b58: prod_root_pubkey,
                expected_cluster_genesis_hash: expected_genesis_hash.clone(),
            };
            let verified = verify_snapshot_raw(&raw, &policy, None, now_utc)?;
            let clients: Vec<HttpJsonReplayRpc> = rpcs
                .into_iter()
                .map(|url| HttpJsonReplayRpc { url })
                .collect();
            let refs: Vec<&dyn FinalizedReplayRpc> = clients
                .iter()
                .map(|c| c as &dyn FinalizedReplayRpc)
                .collect();
            let report = replay_verify_snapshot(&verified, &refs, &expected_genesis_hash)?;
            Ok(json!(report))
        }
    }
}
