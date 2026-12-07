// SPDX-License-Identifier: MIT OR Apache-2.0
//! `oracle-verify`: standalone CLI for verifying `parnote-oracle-v1` snapshots
//! against compiled-in pinned root keys and replaying `[window_start_slot, finalized_slot]`
//! across `>= 2` distinct-host standard Solana JSON-RPC endpoints (`O-01`, `O-08`).

#![forbid(unsafe_code)]

use std::{fs, io::Read, path::PathBuf, process::ExitCode, time::Duration};

use base64::Engine as _;
use clap::{Parser, Subcommand, ValueEnum};
use parnote_oracle_verify::{
    engine::CuratedAdaptersFile,
    replay::{ReplayContext, RpcSignatureInfo, StandardSolanaRpc, replay_verify_snapshot},
    snapshot::{OracleEnv, PrevSnapshotState, VerificationPolicy, verify_snapshot_raw},
    solana_tx::redact_rpc_url,
};
use serde_json::{Value, json};

const MAX_RPC_BODY_BYTES: u64 = 16 * 1024 * 1024;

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
    about = "Independent verifier and 2-RPC standard Solana replay CLI for parnote-oracle-v1 snapshots"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Verify a signed parnote-oracle-v1 snapshot file offline against compiled-in pinned root keys.
    VerifySnapshot {
        #[arg(long)]
        snapshot_file: PathBuf,
        #[arg(long, value_enum)]
        env: EnvArg,
        /// Current wall-clock UTC seconds.
        #[arg(long)]
        now_utc: i64,
        /// Override compiled-in pinned root pubkey (TESTING ONLY).
        #[arg(long)]
        override_root: Option<String>,
        /// Override compiled-in cluster genesis hash (TESTING ONLY).
        #[arg(long)]
        override_genesis: Option<String>,
        #[arg(long)]
        prev_sequence: Option<u64>,
        #[arg(long)]
        prev_payload_sha256: Option<String>,
    },
    /// Replay and verify a snapshot against >= 2 distinct-host standard finalized Solana RPC endpoints.
    Replay {
        #[arg(long)]
        snapshot_file: PathBuf,
        /// Path to curated `oracle-adapters.json` (SHA-256 verified against snapshot.registry_sha256).
        #[arg(long)]
        adapters_file: PathBuf,
        #[arg(long, value_enum)]
        env: EnvArg,
        /// Current wall-clock UTC seconds.
        #[arg(long)]
        now_utc: i64,
        /// Override compiled-in pinned root pubkey (TESTING ONLY).
        #[arg(long)]
        override_root: Option<String>,
        /// Override compiled-in cluster genesis hash (TESTING ONLY).
        #[arg(long)]
        override_genesis: Option<String>,
        /// Optional preceding signed snapshot file for chain linkage and sticky multi-cycle quarantine state (`N-O1`).
        #[arg(long)]
        prev_snapshot_file: Option<PathBuf>,
        /// At least 2 independent finalized standard Solana JSON-RPC endpoints with distinct host keys.
        #[arg(long = "rpc", required = true)]
        rpcs: Vec<String>,
    },
}

struct HttpSolanaReplayRpc {
    url: String,
    redacted: String,
    bearer: Option<String>,
    agent: ureq::Agent,
}

impl HttpSolanaReplayRpc {
    fn new(raw_url: String) -> Result<Self, String> {
        let trimmed = raw_url.trim();
        let (wire, bearer) = match trimmed.split_once('#') {
            Some((b, f)) => {
                let tok = f.strip_prefix("bearer=").ok_or_else(|| {
                    format!(
                        "RPC URL {}: unsupported URL fragment (only #bearer=<token> is accepted)",
                        redact_rpc_url(b)
                    )
                })?;
                if tok.is_empty() || !tok.bytes().all(|c| c.is_ascii_graphic()) {
                    return Err(format!(
                        "RPC URL {}: #bearer= token must be non-empty visible ASCII",
                        redact_rpc_url(b)
                    ));
                }
                (b.to_string(), Some(tok.to_string()))
            }
            None => (trimmed.to_string(), None),
        };
        let redacted = redact_rpc_url(&wire);
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout_connect(Duration::from_secs(10))
            .timeout_read(Duration::from_secs(30))
            .timeout(Duration::from_secs(45))
            .build();
        Ok(Self {
            url: wire,
            redacted,
            bearer,
            agent,
        })
    }

    fn scrub(&self, msg: &str) -> String {
        let mut out = msg.replace(self.url.as_str(), &self.redacted);
        if let Some(t) = &self.bearer {
            out = out.replace(t.as_str(), "<redacted>");
        }
        out
    }

    fn rpc_call(&self, method: &str, params: Value) -> Result<Value, String> {
        let mut req = self
            .agent
            .post(&self.url)
            .set("content-type", "application/json");
        if let Some(tok) = &self.bearer {
            req = req.set("Authorization", &format!("Bearer {tok}"));
        }
        let resp = req
            .send_json(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": method,
                "params": params,
            }))
            .map_err(|e| match e {
                ureq::Error::Status(code, _) => {
                    format!("RPC {} {method} returned HTTP {code}", self.redacted)
                }
                ureq::Error::Transport(t) => match t.message() {
                    Some(m) => format!(
                        "RPC {} {method} transport error ({}): {}",
                        self.redacted,
                        t.kind(),
                        self.scrub(m)
                    ),
                    None => format!(
                        "RPC {} {method} transport error ({})",
                        self.redacted,
                        t.kind()
                    ),
                },
            })?;
        let mut buf = Vec::new();
        resp.into_reader()
            .take(MAX_RPC_BODY_BYTES)
            .read_to_end(&mut buf)
            .map_err(|e| format!("RPC {} {method} read error: {e}", self.redacted))?;
        let v: Value = serde_json::from_slice(&buf)
            .map_err(|e| format!("RPC {} {method} JSON error: {e}", self.redacted))?;
        if let Some(err) = v.get("error")
            && !err.is_null()
        {
            return Err(format!(
                "RPC {} {method} returned error: {err}",
                self.redacted
            ));
        }
        Ok(v.get("result").cloned().unwrap_or(Value::Null))
    }
}

impl StandardSolanaRpc for HttpSolanaReplayRpc {
    fn endpoint_url(&self) -> &str {
        &self.url
    }

    fn get_genesis_hash(&self) -> Result<String, String> {
        self.rpc_call("getGenesisHash", json!([]))?
            .as_str()
            .map(ToString::to_string)
            .ok_or_else(|| format!("RPC {} getGenesisHash missing string result", self.redacted))
    }

    fn get_blockhash_at_slot(&self, slot: u64) -> Result<String, String> {
        let res = self.rpc_call(
            "getBlock",
            json!([slot, {
                "commitment": "finalized",
                "encoding": "json",
                "transactionDetails": "none",
                "rewards": false,
                "maxSupportedTransactionVersion": 0,
            }]),
        )?;
        res.get("blockhash")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .ok_or_else(|| format!("RPC {} getBlock({slot}) missing blockhash", self.redacted))
    }

    fn get_account_info_raw(&self, pubkey_b58: &str) -> Result<Option<(String, Vec<u8>)>, String> {
        let res = self.rpc_call(
            "getAccountInfo",
            json!([pubkey_b58, { "commitment": "finalized", "encoding": "base64" }]),
        )?;
        let Some(val) = res.get("value").filter(|v| !v.is_null()) else {
            return Ok(None);
        };
        let owner = val
            .get("owner")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("RPC {} getAccountInfo missing owner", self.redacted))?
            .to_string();
        let data_b64 = val
            .get("data")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(Value::as_str)
            .ok_or_else(|| format!("RPC {} getAccountInfo missing base64 data", self.redacted))?;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(data_b64)
            .map_err(|e| format!("RPC {} getAccountInfo base64 decode: {e}", self.redacted))?;
        Ok(Some((owner, raw)))
    }

    fn get_signatures_for_address(
        &self,
        address_b58: &str,
        before: Option<&str>,
        limit: usize,
    ) -> Result<Vec<RpcSignatureInfo>, String> {
        let mut opts = serde_json::Map::new();
        opts.insert("commitment".into(), json!("finalized"));
        opts.insert("limit".into(), json!(limit));
        if let Some(b) = before {
            opts.insert("before".into(), json!(b));
        }
        let res = self.rpc_call(
            "getSignaturesForAddress",
            json!([address_b58, Value::Object(opts)]),
        )?;
        let arr = res
            .as_array()
            .ok_or_else(|| format!("RPC {} getSignaturesForAddress not an array", self.redacted))?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let signature = item
                .get("signature")
                .and_then(Value::as_str)
                .ok_or_else(|| "signature info missing signature".to_string())?
                .to_string();
            let slot = item
                .get("slot")
                .and_then(Value::as_u64)
                .ok_or_else(|| "signature info missing slot".to_string())?;
            let err = item.get("err").filter(|e| !e.is_null()).cloned();
            out.push(RpcSignatureInfo {
                signature,
                slot,
                err,
            });
        }
        Ok(out)
    }

    fn get_transaction_raw(&self, signature: &str) -> Result<Option<Value>, String> {
        let res = self.rpc_call(
            "getTransaction",
            json!([signature, {
                "commitment": "finalized",
                "encoding": "json",
                "maxSupportedTransactionVersion": 0,
            }]),
        )?;
        if res.is_null() {
            Ok(None)
        } else {
            Ok(Some(res))
        }
    }
}

fn build_policy(
    env: OracleEnv,
    override_root: Option<String>,
    override_genesis: Option<String>,
) -> VerificationPolicy {
    let mut policy = VerificationPolicy::pinned(env);
    if let Some(r) = override_root {
        match env {
            OracleEnv::Dev => policy.dev_root_pubkey_b58 = r,
            OracleEnv::Prod => policy.prod_root_pubkey_b58 = r,
        }
    }
    if let Some(g) = override_genesis {
        policy.expected_cluster_genesis_hash = g;
    }
    policy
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
            now_utc,
            override_root,
            override_genesis,
            prev_sequence,
            prev_payload_sha256,
        } => {
            let raw = fs::read_to_string(&snapshot_file)
                .map_err(|e| format!("read {}: {e}", snapshot_file.display()))?;
            let policy = build_policy(env.into(), override_root, override_genesis);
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
                "finalized_blockhash": verified.finalized_blockhash,
            }))
        }
        Cmd::Replay {
            snapshot_file,
            adapters_file,
            env,
            now_utc,
            override_root,
            override_genesis,
            prev_snapshot_file,
            rpcs,
        } => {
            let raw = fs::read_to_string(&snapshot_file)
                .map_err(|e| format!("read {}: {e}", snapshot_file.display()))?;
            let adapters_raw = fs::read_to_string(&adapters_file)
                .map_err(|e| format!("read {}: {e}", adapters_file.display()))?;
            let adapters: CuratedAdaptersFile = serde_json::from_str(&adapters_raw)
                .map_err(|e| format!("parse {}: {e}", adapters_file.display()))?;
            let policy = build_policy(env.into(), override_root, override_genesis);
            let (prev_state, replay_ctx) = if let Some(prev_path) = prev_snapshot_file {
                let prev_raw = fs::read_to_string(&prev_path)
                    .map_err(|e| format!("read {}: {e}", prev_path.display()))?;
                let prev_doc = parnote_oracle_verify::jcs::parse_integer_json(&prev_raw)?;
                let prev_ts = prev_doc
                    .get("payload")
                    .and_then(|p| p.get("timestamp"))
                    .and_then(Value::as_i64)
                    .ok_or_else(|| "prev snapshot missing payload.timestamp".to_string())?;
                let prev_verified = verify_snapshot_raw(&prev_raw, &policy, None, prev_ts)?;
                let ctx = ReplayContext::from_prev_snapshot(&prev_verified, &adapters);
                (
                    Some(PrevSnapshotState {
                        sequence: prev_verified.sequence,
                        payload_sha256_hex: prev_verified.payload_sha256_hex,
                    }),
                    ctx,
                )
            } else {
                (None, ReplayContext::default())
            };
            let verified = verify_snapshot_raw(&raw, &policy, prev_state.as_ref(), now_utc)?;
            let clients: Vec<HttpSolanaReplayRpc> = rpcs
                .into_iter()
                .map(HttpSolanaReplayRpc::new)
                .collect::<Result<_, _>>()?;
            let refs: Vec<&dyn StandardSolanaRpc> = clients
                .iter()
                .map(|c| c as &dyn StandardSolanaRpc)
                .collect();
            let report = replay_verify_snapshot(
                &verified,
                &adapters,
                &refs,
                &policy.expected_cluster_genesis_hash,
                &replay_ctx,
            )?;
            Ok(json!(report))
        }
    }
}
