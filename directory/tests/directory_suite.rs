// SPDX-License-Identifier: AGPL-3.0-or-later
//! Comprehensive `parnote-directory` verification suite (`DR-01`, `D-01..D-06`,
//! `M3-P1-05`, `M3-P2-01`):
//! - 20 Sybil maker keys behind 1 registrable host collapse strictly to 1 host-key slot
//! - Dual deduplication by BOTH `maker_key_b58` AND ALL announcement endpoint host_keys
//! - Proxy endpoint impersonation rejected (`endpoint` must be bound in signed announcement)
//! - Full `MAKER_API.md` Section 4 indicative-quote enforcement + tick-grid membership + spread <= 500 bps + string encoding
//! - Stateless `GET /quote` + anonymous probe anti-discrimination drop (`weight = 0`)
//! - Mirror `/health` aligned to `MAKER_API.md` Section 8, operator-config anti-squatting,
//!   local `latency_ms`/`checked_at`, and `>= 2` distinct-host quorum `PoolState` verification
//! - `64 KiB` HTTP cap, `ttl_s <= 3_600`, expiring-announcement drop, `registry_sha256` in ranking doc
//! - Frozen rev-4 `parnote-registry.json` with ZERO added fields verified by `parnote-sdk-core::verify_registry`
//! - Real `parnote-directory sign` CLI persisting `sequence 1 -> 2 -> 3` across restarts with pinned pubkey check

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Cursor,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};

use ed25519_dalek::{Signer, SigningKey};
use parnote_directory::{
    prober::{
        DirectoryProbeTransport, INDICATIVE_QUOTE_DOMAIN, IndicativeQuotePolicy,
        MAX_RESPONSE_BYTES, MirrorHealthSample, OperatorMirrorConfig, PoolStateRpc,
        QuorumPoolState, UreqDirectoryTransport, fetch_quorum_pool_state, probe_maker,
        probe_mirror, read_body_capped, verify_indicative_quote_strict,
    },
    registry::{
        DirectoryEnv, IsolatedDirectorySigner, read_directory_key_file_strict,
        verify_ranking_document,
    },
};
use parnote_oracle_verify::memo::{snap_ask, snap_bid};
use parnote_sdk_core::{
    consts::LAMPORTS_PER_SOL,
    escrow::AssetChainTag,
    mirror::registry::{MakerAnnouncement, RegistryPolicy, canonical_json, verify_registry},
    pins::ProgramPin,
    pool::pool_state_pda,
    solana::pubkey::Pubkey,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const NOW_UTC: i64 = 1_900_000_000;
const DEVNET_GENESIS: &str = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";

fn temp_dir(prefix: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "parnote_dir_suite_{prefix}_{}_{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

struct MockMakerSpec {
    sk: SigningKey,
    announced_endpoints: Vec<String>,
    expires_at: i64,
    dir_bid_e8: u64,
    dir_ask_e8: u64,
    stateless_bid_e8: u64,
    stateless_ask_e8: u64,
    anon_bid_e8: u64,
    anon_ask_e8: u64,
    anon_fail: bool,
}

struct MockProbeTransport {
    env: String,
    genesis: String,
    escrow_program: Pubkey,
    deployer_fee_bps: u16,
    makers: BTreeMap<String, MockMakerSpec>,
    mirrors: BTreeMap<String, MirrorHealthSample>,
}

impl MockProbeTransport {
    fn sign_quote(&self, sk: &SigningKey, bid_e8: u64, ask_e8: u64) -> Value {
        let payload = json!({
            "ask_e8": ask_e8.to_string(),
            "asset": "zephyr:ZPH",
            "bid_e8": bid_e8.to_string(),
            "cluster_genesis_hash": self.genesis,
            "deployer_fee_bps": self.deployer_fee_bps,
            "domain": "parnote-indicative-quote-v1",
            "env": self.env,
            "escrow_program_id": self.escrow_program.to_base58(),
            "expires_at": NOW_UTC + 60,
            "maker_key": Pubkey(sk.verifying_key().to_bytes()).to_base58(),
            "max_payout_lamports": (20 * LAMPORTS_PER_SOL).to_string(),
            "min_payout_lamports": (LAMPORTS_PER_SOL / 2).to_string(),
            "timestamp": NOW_UTC,
        });
        let jcs = canonical_json(&payload).unwrap();
        let mut msg = INDICATIVE_QUOTE_DOMAIN.to_vec();
        msg.extend_from_slice(jcs.as_bytes());
        let sig = sk.sign(&msg);
        json!({
            "payload": payload,
            "signature": hex::encode(sig.to_bytes()),
        })
    }

    fn stateless_quote(&self, sk: &SigningKey, bid_e8: u64, ask_e8: u64) -> Value {
        json!({
            "ask_e8": ask_e8.to_string(),
            "asset": "zephyr:ZPH",
            "bid_e8": bid_e8.to_string(),
            "deployer_fee_bps": self.deployer_fee_bps,
            "direction": "sol_to_zph",
            "escrow_program_id": self.escrow_program.to_base58(),
            "expires_at": NOW_UTC + 60,
            "maker_key": Pubkey(sk.verifying_key().to_bytes()).to_base58(),
            "payout_amount": LAMPORTS_PER_SOL.to_string(),
            "price_e8": bid_e8.to_string(),
        })
    }

    fn sign_announcement(&self, sk: &SigningKey, endpoints: &[String], expires_at: i64) -> Vec<u8> {
        let ann = MakerAnnouncement {
            maker_key: Pubkey(sk.verifying_key().to_bytes()),
            endpoints: endpoints.to_vec(),
            assets: vec![AssetChainTag::new("zephyr:ZPH").unwrap().0],
            escrow_program_id: self.escrow_program,
            deployer_fee_bps: self.deployer_fee_bps,
            min_payout: LAMPORTS_PER_SOL / 2,
            max_payout: 20 * LAMPORTS_PER_SOL,
            exposure_cap: 100 * LAMPORTS_PER_SOL,
            timelock_profiles: vec![(0, 900, 4_800, 3_600), (1, 1_800, 4_800, 3_600)],
            conf_tiers: vec![(5 * LAMPORTS_PER_SOL, 20)],
            pow_bits: 16,
            sequence: 1,
            expires_at,
        };
        ann.sign(sk).unwrap()
    }
}

impl DirectoryProbeTransport for MockProbeTransport {
    fn get_announcement(&self, endpoint: &str, anonymous: bool) -> Result<Vec<u8>, String> {
        let spec = self
            .makers
            .get(endpoint)
            .ok_or_else(|| format!("unknown maker {endpoint}"))?;
        if anonymous && spec.anon_fail {
            return Err("503 refused anonymous client".into());
        }
        Ok(self.sign_announcement(&spec.sk, &spec.announced_endpoints, spec.expires_at))
    }

    fn get_indicative_quote(&self, endpoint: &str, anonymous: bool) -> Result<Value, String> {
        let spec = self
            .makers
            .get(endpoint)
            .ok_or_else(|| format!("unknown maker {endpoint}"))?;
        if anonymous && spec.anon_fail {
            return Err("503 refused anonymous client".into());
        }
        let (bid, ask) = if anonymous {
            (spec.anon_bid_e8, spec.anon_ask_e8)
        } else {
            (spec.dir_bid_e8, spec.dir_ask_e8)
        };
        Ok(self.sign_quote(&spec.sk, bid, ask))
    }

    fn get_stateless_quote(&self, endpoint: &str, anonymous: bool) -> Result<Value, String> {
        let spec = self
            .makers
            .get(endpoint)
            .ok_or_else(|| format!("unknown maker {endpoint}"))?;
        if anonymous && spec.anon_fail {
            return Err("503 refused anonymous client".into());
        }
        let (bid, ask) = if anonymous {
            (spec.anon_bid_e8, spec.anon_ask_e8)
        } else {
            (spec.stateless_bid_e8, spec.stateless_ask_e8)
        };
        Ok(self.stateless_quote(&spec.sk, bid, ask))
    }

    fn post_dry_run_probe(&self, endpoint: &str, anonymous: bool) -> Result<bool, String> {
        let spec = self
            .makers
            .get(endpoint)
            .ok_or_else(|| format!("unknown maker {endpoint}"))?;
        if anonymous && spec.anon_fail {
            return Ok(false);
        }
        Ok(true)
    }

    fn get_mirror_health(&self, mirror_url: &str) -> Result<MirrorHealthSample, String> {
        self.mirrors
            .get(mirror_url)
            .cloned()
            .ok_or_else(|| format!("unknown mirror {mirror_url}"))
    }
}

fn quote_policy(esc_id: Pubkey) -> IndicativeQuotePolicy {
    IndicativeQuotePolicy {
        expected_env: "dev".into(),
        expected_cluster_genesis_hash: DEVNET_GENESIS.into(),
        expected_escrow_program_id: esc_id,
        expected_deployer_fee_bps: 50,
        now_utc: NOW_UTC,
    }
}

fn build_valid_pool_state_bytes(next_leaf_index: u64, sync_acc: [u8; 32]) -> Vec<u8> {
    // Exact 1,144-byte PoolState layout (`sdk/parnote-sdk-core/src/pool/mod.rs`)
    let mut d = vec![0u8; 1144];
    d[0] = 0x01; // kind = PoolState
    d[1] = 3; // version = 3
    d[16..24].copy_from_slice(&next_leaf_index.to_le_bytes());
    d[1112..1144].copy_from_slice(&sync_acc);
    d
}

#[test]
fn dr_01_sybil_20_makers_collapse_probe_discrimination_drop_and_frozen_rev4_schema() {
    let pool_id = Pubkey([0x11; 32]);
    let esc_id = Pubkey([0x22; 32]);
    let sync_acc = [0xABu8; 32];
    let quorum_pool = QuorumPoolState {
        pool_program_id: pool_id,
        sync_accumulator: sync_acc,
        next_leaf_index: 1_248,
    };

    let t_bid = snap_bid(4_990_000_000).unwrap();
    let t_ask_tight = snap_ask(5_010_000_000).unwrap();
    let t_ask_wider = snap_ask(5_050_000_000).unwrap();
    let t_bad_bid = snap_bid(4_700_000_000).unwrap();
    let t_bad_ask = snap_ask(4_900_000_000).unwrap();

    let mut makers = BTreeMap::new();
    let mut candidate_endpoints = Vec::new();

    // 1. 20 Sybil maker keys all hosted on subdomains of ONE registrable host (`sybil-farm.example.com`)
    for i in 0u8..20 {
        let ep = format!("https://m{i}.sybil-farm.example.com");
        let ask = if i == 0 { t_ask_tight } else { t_ask_wider };
        makers.insert(
            ep.clone(),
            MockMakerSpec {
                sk: SigningKey::from_bytes(&[10 + i; 32]),
                announced_endpoints: vec![ep.clone()],
                expires_at: NOW_UTC + 7_200,
                dir_bid_e8: t_bid,
                dir_ask_e8: ask,
                stateless_bid_e8: t_bid,
                stateless_ask_e8: ask,
                anon_bid_e8: t_bid,
                anon_ask_e8: ask,
                anon_fail: false,
            },
        );
        candidate_endpoints.push(ep);
    }

    // 2. 1 honest independent maker on its own registrable host (`honest-maker.example.org`)
    let honest_ep = "https://api.honest-maker.example.org".to_string();
    makers.insert(
        honest_ep.clone(),
        MockMakerSpec {
            sk: SigningKey::from_bytes(&[0x50; 32]),
            announced_endpoints: vec![honest_ep.clone()],
            expires_at: NOW_UTC + 7_200,
            dir_bid_e8: t_bid,
            dir_ask_e8: t_ask_tight,
            stateless_bid_e8: t_bid,
            stateless_ask_e8: t_ask_tight,
            anon_bid_e8: t_bid,
            anon_ask_e8: t_ask_tight,
            anon_fail: false,
        },
    );
    candidate_endpoints.push(honest_ep);

    // 3. 1 probe-discriminating maker (shows tight quote to directory probe, > 500 bps worse quote to anonymous!)
    let cheater_ep = "https://cheater.bad-maker.example.net".to_string();
    makers.insert(
        cheater_ep.clone(),
        MockMakerSpec {
            sk: SigningKey::from_bytes(&[0x60; 32]),
            announced_endpoints: vec![cheater_ep.clone()],
            expires_at: NOW_UTC + 7_200,
            dir_bid_e8: t_bid,
            dir_ask_e8: t_ask_tight,
            stateless_bid_e8: t_bid,
            stateless_ask_e8: t_ask_tight,
            anon_bid_e8: t_bad_bid,
            anon_ask_e8: t_bad_ask,
            anon_fail: false,
        },
    );
    candidate_endpoints.push(cheater_ep);

    // 4. Mirrors aligned strictly to MAKER_API.md Section 8
    let mut mirrors = BTreeMap::new();
    mirrors.insert(
        "https://mirror1.example.org".into(),
        MirrorHealthSample {
            version: 1,
            slot: 250_000,
            next_leaf_index: 1_248,
            pool_program_id: pool_id.to_base58(),
            sync_accumulator_hex: hex::encode(sync_acc),
            rps_avg_60s: 4,
            rps_cap: 50,
            budget_remaining_pct: 95,
            checked_at: NOW_UTC - 60,
        },
    );
    mirrors.insert(
        "https://mirror-bad.example.net".into(),
        MirrorHealthSample {
            version: 1,
            slot: 250_000,
            next_leaf_index: 1_248,
            pool_program_id: pool_id.to_base58(),
            sync_accumulator_hex: hex::encode([0xFFu8; 32]), // MISMATCH!
            rps_avg_60s: 1,
            rps_cap: 50,
            budget_remaining_pct: 100,
            checked_at: NOW_UTC - 30,
        },
    );

    let transport = MockProbeTransport {
        env: "dev".into(),
        genesis: DEVNET_GENESIS.into(),
        escrow_program: esc_id,
        deployer_fee_bps: 50,
        makers,
        mirrors,
    };
    let qp = quote_policy(esc_id);

    // Probe all 22 makers
    let mut probed_makers = Vec::new();
    for ep in &candidate_endpoints {
        probed_makers.push(probe_maker(&transport, ep, &qp, false).unwrap());
    }
    assert_eq!(probed_makers.len(), 22);

    // Probe mirrors using OperatorMirrorConfig
    let cfg_good = OperatorMirrorConfig {
        id: "m1".into(),
        operator_id: "op-honest".into(),
        kind: "chunks".into(),
        url: "https://mirror1.example.org".into(),
        capabilities: vec![
            "bulk".into(),
            "quorum".into(),
            "gpa".into(),
            "private".into(),
        ],
    };
    let cfg_bad = OperatorMirrorConfig {
        id: "m-bad".into(),
        operator_id: "op-bad".into(),
        kind: "chunks".into(),
        url: "https://mirror-bad.example.net".into(),
        capabilities: vec!["bulk".into()],
    };
    assert!(probe_mirror(&transport, &cfg_bad, &quorum_pool, NOW_UTC, false).is_err());
    let m_good = probe_mirror(&transport, &cfg_good, &quorum_pool, NOW_UTC, false).unwrap();
    assert_eq!(m_good.capabilities, vec!["bulk".to_string()]);
    assert_eq!(m_good.checked_at, NOW_UTC);

    let mut m_stale = m_good.clone();
    m_stale.id = "m-stale".into();
    m_stale.operator_id = "op-stale".into();
    m_stale.url = "https://mirror-stale.example.info".into();
    m_stale.checked_at = NOW_UTC - 4_000; // > 3,600s stale!

    // Build and sign with isolated dev directory signer
    let dev_sk = SigningKey::from_bytes(&[0x91; 32]);
    let prod_sk = SigningKey::from_bytes(&[0x92; 32]);
    let mut signer = IsolatedDirectorySigner::new(DirectoryEnv::Dev, dev_sk);

    let pins = vec![
        (
            "parnote_pool".to_string(),
            ProgramPin {
                program_id: pool_id,
                elf_len: 42_896,
                elf_sha256: [0x11; 32],
            },
        ),
        (
            "parnote_escrow_ed25519".to_string(),
            ProgramPin {
                program_id: esc_id,
                elf_len: 50_640,
                elf_sha256: [0x22; 32],
            },
        ),
    ];

    let out = signer
        .build_and_sign(
            &probed_makers,
            &[m_good, m_stale],
            &pins,
            false,
            NOW_UTC,
            3_600,
        )
        .unwrap();

    // 1. 20 Sybil makers collapsed to 1 slot + 1 honest independent maker = EXACTLY 2 makers!
    assert_eq!(out.collapsed_sybil_count, 19);
    assert_eq!(out.dropped_discriminating_count, 1);
    assert_eq!(out.admitted_makers, 2);
    assert_eq!(out.admitted_mirrors, 1);

    // 2. Verify ZERO added fields in frozen rev-4 parnote-registry.json!
    let top_keys: BTreeSet<String> = out
        .registry_json
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    let expected_top_keys: BTreeSet<String> = [
        "version",
        "sequence",
        "expires_at",
        "pinned",
        "makers",
        "mirrors",
        "external_adapters_enabled",
        "signature",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    assert_eq!(
        top_keys, expected_top_keys,
        "parnote-registry.json MUST match frozen rev-4 schema with ZERO added fields"
    );

    for maker_entry in out.registry_json["makers"].as_array().unwrap() {
        let keys: Vec<&String> = maker_entry.as_object().unwrap().keys().collect();
        assert_eq!(keys, vec!["announcement"]);
    }
    let expected_mirror_keys: BTreeSet<String> = [
        "id",
        "operator_id",
        "kind",
        "url",
        "capabilities",
        "rps_avg_60s",
        "rps_cap",
        "budget_remaining_pct",
        "latency_ms",
        "checked_at",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    for mirror_entry in out.registry_json["mirrors"].as_array().unwrap() {
        let keys: BTreeSet<String> = mirror_entry.as_object().unwrap().keys().cloned().collect();
        assert_eq!(keys, expected_mirror_keys);
    }

    // 3. Verify registry_sha256 in separate ranking doc matches JCS(parnote-registry.json)!
    let expected_reg_sha = hex::encode(Sha256::digest(
        canonical_json(&out.registry_json).unwrap().as_bytes(),
    ));
    assert_eq!(out.registry_sha256, expected_reg_sha);
    assert_eq!(
        out.ranking_json["payload"]["registry_sha256"],
        json!(expected_reg_sha)
    );

    // 4. Directly verify emitted parnote-registry.json with parnote-sdk-core::verify_registry!
    let verified = verify_registry(
        &out.registry_json,
        &signer.pubkey(),
        0,
        NOW_UTC,
        &pins,
        &RegistryPolicy {
            allow_private_urls: false,
        },
    )
    .unwrap();
    assert_eq!(verified.sequence, 1);
    assert_eq!(verified.makers.len(), 2);
    assert_eq!(verified.nodes.len(), 1);
    assert_eq!(verified.confirmed_pins.len(), 2);

    // Prod key MUST fail verifying dev-signed registry & ranking
    let prod_pk = Pubkey(prod_sk.verifying_key().to_bytes());
    assert!(
        verify_registry(
            &out.registry_json,
            &prod_pk,
            0,
            NOW_UTC,
            &pins,
            &RegistryPolicy {
                allow_private_urls: false,
            },
        )
        .is_err()
    );
    verify_ranking_document(&out.ranking_json, &signer.pubkey()).unwrap();
    assert!(verify_ranking_document(&out.ranking_json, &prod_pk).is_err());

    let entries = out.ranking_json["payload"]["entries"].as_array().unwrap();
    let cheater_entry = entries
        .iter()
        .find(|e| e["endpoint"] == "https://cheater.bad-maker.example.net")
        .unwrap();
    assert_eq!(cheater_entry["weight"], json!(0));
    assert!(
        cheater_entry["dropped_reason"]
            .as_str()
            .unwrap()
            .contains("probe discrimination")
    );
}

struct MockPoolRpc {
    url: String,
    accounts: BTreeMap<String, (String, Vec<u8>)>,
}

impl PoolStateRpc for MockPoolRpc {
    fn endpoint_url(&self) -> &str {
        &self.url
    }
    fn get_account_info_raw(&self, pubkey_b58: &str) -> Result<Option<(String, Vec<u8>)>, String> {
        Ok(self.accounts.get(pubkey_b58).cloned())
    }
}

#[test]
fn d01_mirror_squatting_prevention_and_quorum_pool_state() {
    let pool_id = Pubkey([0x31; 32]);
    let pool_pda = pool_state_pda(&pool_id).0.to_base58();
    let sync_acc = [0xCDu8; 32];
    let state_bytes = build_valid_pool_state_bytes(4_096, sync_acc);

    let mut accounts_ok = BTreeMap::new();
    accounts_ok.insert(pool_pda.clone(), (pool_id.to_base58(), state_bytes));

    let rpc_a = MockPoolRpc {
        url: "https://rpc.provider-alpha.example".into(),
        accounts: accounts_ok.clone(),
    };
    let rpc_b = MockPoolRpc {
        url: "https://rpc.provider-beta.org".into(),
        accounts: accounts_ok.clone(),
    };
    let rpc_same_host = MockPoolRpc {
        url: "https://node2.provider-alpha.example".into(),
        accounts: accounts_ok,
    };

    // < 2 RPCs rejected
    assert!(fetch_quorum_pool_state(&[&rpc_a], &pool_id).is_err());
    // Same registrable host_key rejected
    assert!(fetch_quorum_pool_state(&[&rpc_a, &rpc_same_host], &pool_id).is_err());

    // Divergent PoolState rejected
    let mut accounts_div = BTreeMap::new();
    accounts_div.insert(
        pool_pda,
        (
            pool_id.to_base58(),
            build_valid_pool_state_bytes(4_096, [0xEEu8; 32]),
        ),
    );
    let rpc_div = MockPoolRpc {
        url: "https://rpc.provider-gamma.net".into(),
        accounts: accounts_div,
    };
    assert!(fetch_quorum_pool_state(&[&rpc_a, &rpc_div], &pool_id).is_err());

    // Matching 2 distinct-host RPCs succeed!
    let quorum = fetch_quorum_pool_state(&[&rpc_a, &rpc_b], &pool_id).unwrap();
    assert_eq!(quorum.sync_accumulator, sync_acc);
    assert_eq!(quorum.next_leaf_index, 4_096);

    // Mirror squatting prevention: even if raw JSON on the wire tries to inject
    // spoofed `id`, `operator_id`, `url`, or `capabilities`, MirrorHealthSample
    // ignores them and probe_mirror populates identity strictly from OperatorMirrorConfig!
    let spoofed_wire_json = json!({
        "id": "squatted-victim-id",
        "operator_id": "victim-operator",
        "url": "https://victim.example.com",
        "capabilities": ["bulk", "quorum", "private"],
        "version": 1,
        "slot": 300_000,
        "next_leaf_index": 4_096,
        "pool_program_id": pool_id.to_base58(),
        "sync_accumulator_hex": hex::encode(sync_acc),
        "rps_avg_60s": 10,
        "rps_cap": 100,
        "budget_remaining_pct": 88,
        "checked_at": 12345
    });
    let parsed_sample: MirrorHealthSample = serde_json::from_value(spoofed_wire_json).unwrap();

    let mut mirrors = BTreeMap::new();
    mirrors.insert(
        "https://attacker-mirror.example.net".into(),
        parsed_sample.clone(),
    );

    let transport = MockProbeTransport {
        env: "dev".into(),
        genesis: DEVNET_GENESIS.into(),
        escrow_program: Pubkey([0x22; 32]),
        deployer_fee_bps: 50,
        makers: BTreeMap::new(),
        mirrors,
    };
    let op_cfg = OperatorMirrorConfig {
        id: "configured-m9".into(),
        operator_id: "configured-op-9".into(),
        kind: "chunks".into(),
        url: "https://attacker-mirror.example.net".into(),
        capabilities: vec!["bulk".into(), "quorum".into()],
    };
    let probed = probe_mirror(&transport, &op_cfg, &quorum, NOW_UTC, false).unwrap();
    assert_eq!(probed.id, "configured-m9");
    assert_eq!(probed.operator_id, "configured-op-9");
    assert_eq!(probed.url, "https://attacker-mirror.example.net");
    assert_eq!(probed.capabilities, vec!["bulk".to_string()]);
    assert_eq!(probed.checked_at, NOW_UTC);

    // Bad version / wrong next_leaf_index / wrong pool_program_id MUST be rejected!
    for mutate in [
        Box::new(|s: &mut MirrorHealthSample| s.version = 2)
            as Box<dyn Fn(&mut MirrorHealthSample)>,
        Box::new(|s: &mut MirrorHealthSample| s.next_leaf_index = 4_094),
        Box::new(|s: &mut MirrorHealthSample| s.pool_program_id = Pubkey([0x99; 32]).to_base58()),
    ] {
        let mut bad = parsed_sample.clone();
        mutate(&mut bad);
        let mut m = BTreeMap::new();
        m.insert(op_cfg.url.clone(), bad);
        let tr = MockProbeTransport {
            env: "dev".into(),
            genesis: DEVNET_GENESIS.into(),
            escrow_program: Pubkey([0x22; 32]),
            deployer_fee_bps: 50,
            makers: BTreeMap::new(),
            mirrors: m,
        };
        assert!(probe_mirror(&tr, &op_cfg, &quorum, NOW_UTC, false).is_err());
    }
}

#[test]
fn d02_d03_strict_indicative_quote_checks_and_proxy_maker_duplication_rejection() {
    let esc_id = Pubkey([0x22; 32]);
    let qp = quote_policy(esc_id);
    let sk = SigningKey::from_bytes(&[0x71; 32]);
    let mk = Pubkey(sk.verifying_key().to_bytes());
    let t_bid = snap_bid(4_990_000_000).unwrap();
    let t_ask = snap_ask(5_010_000_000).unwrap();

    let sign_custom = |payload: Value| -> Value {
        let jcs = canonical_json(&payload).unwrap();
        let mut msg = INDICATIVE_QUOTE_DOMAIN.to_vec();
        msg.extend_from_slice(jcs.as_bytes());
        let sig = sk.sign(&msg);
        json!({ "payload": payload, "signature": hex::encode(sig.to_bytes()) })
    };

    let valid_payload = json!({
        "ask_e8": t_ask.to_string(),
        "asset": "zephyr:ZPH",
        "bid_e8": t_bid.to_string(),
        "cluster_genesis_hash": DEVNET_GENESIS,
        "deployer_fee_bps": 50,
        "domain": "parnote-indicative-quote-v1",
        "env": "dev",
        "escrow_program_id": esc_id.to_base58(),
        "expires_at": NOW_UTC + 60,
        "maker_key": mk.to_base58(),
        "timestamp": NOW_UTC,
    });
    assert!(verify_indicative_quote_strict(&sign_custom(valid_payload.clone()), &mk, &qp).is_ok());

    // Reject EVERY MAKER_API.md violation!
    type QuoteMutator = Box<dyn Fn(&mut Value)>;
    let bad_mutations: Vec<QuoteMutator> = vec![
        Box::new(move |v| v["bid_e8"] = json!(t_bid)), // JSON number instead of string
        Box::new(move |v| v["bid_e8"] = json!((t_bid + 1).to_string())), // off-tick price
        Box::new(|v| v["ask_e8"] = json!(snap_ask(5_600_000_000).unwrap().to_string())), // > 500 bps spread
        Box::new(|v| v["expires_at"] = json!(NOW_UTC)),                                  // expired
        Box::new(|v| v["domain"] = json!("wrong-domain")),
        Box::new(|v| v["version"] = json!(2)),
        Box::new(|v| v["env"] = json!("prod")),
        Box::new(|v| {
            v["cluster_genesis_hash"] = json!("WrongGenesis1111111111111111111111111111111")
        }),
        Box::new(|v| v["escrow_program_id"] = json!(Pubkey([0x99; 32]).to_base58())),
        Box::new(|v| v["deployer_fee_bps"] = json!(25)),
        Box::new(|v| v["asset"] = json!("monero:XMR")),
        Box::new(|v| v["maker_key"] = json!(Pubkey([0x88; 32]).to_base58())),
    ];
    for mutate in bad_mutations {
        let mut p = valid_payload.clone();
        mutate(&mut p);
        assert!(
            verify_indicative_quote_strict(&sign_custom(p.clone()), &mk, &qp).is_err(),
            "indicative quote mutation MUST be rejected: {p}"
        );
    }

    // D-03: Proxy endpoint impersonation MUST be rejected by probe_maker!
    let real_ep = "https://maker.honest-domain.example.org".to_string();
    let proxy_ep = "https://proxy.attacker-domain.example.net".to_string();
    let second_ep_same_maker = "https://backup.second-domain.example.com".to_string();

    let mut makers = BTreeMap::new();
    // Attacker proxies honest maker's announcement (which only lists real_ep) at proxy_ep!
    makers.insert(
        proxy_ep.clone(),
        MockMakerSpec {
            sk: sk.clone(),
            announced_endpoints: vec![real_ep.clone()],
            expires_at: NOW_UTC + 7_200,
            dir_bid_e8: t_bid,
            dir_ask_e8: t_ask,
            stateless_bid_e8: t_bid,
            stateless_ask_e8: t_ask,
            anon_bid_e8: t_bid,
            anon_ask_e8: t_ask,
            anon_fail: false,
        },
    );
    // Multi-endpoint honest maker announcing BOTH real_ep and second_ep_same_maker under SAME maker_key!
    for ep in [&real_ep, &second_ep_same_maker] {
        makers.insert(
            ep.clone(),
            MockMakerSpec {
                sk: sk.clone(),
                announced_endpoints: vec![real_ep.clone(), second_ep_same_maker.clone()],
                expires_at: NOW_UTC + 7_200,
                dir_bid_e8: t_bid,
                dir_ask_e8: t_ask,
                stateless_bid_e8: t_bid,
                stateless_ask_e8: t_ask,
                anon_bid_e8: t_bid,
                anon_ask_e8: t_ask,
                anon_fail: false,
            },
        );
    }
    // Second distinct maker key whose announcement shares `second-domain.example.com`!
    let shared_host_ep = "https://sub.second-domain.example.com".to_string();
    makers.insert(
        shared_host_ep.clone(),
        MockMakerSpec {
            sk: SigningKey::from_bytes(&[0x72; 32]),
            announced_endpoints: vec![shared_host_ep.clone()],
            expires_at: NOW_UTC + 7_200,
            dir_bid_e8: t_bid,
            dir_ask_e8: snap_ask(5_050_000_000).unwrap(),
            stateless_bid_e8: t_bid,
            stateless_ask_e8: snap_ask(5_050_000_000).unwrap(),
            anon_bid_e8: t_bid,
            anon_ask_e8: snap_ask(5_050_000_000).unwrap(),
            anon_fail: false,
        },
    );
    // Maker showing tight indicative quote but wide stateless /quote -> probe_discriminating!
    let stateless_cheater_ep = "https://stateless-cheat.example.io".to_string();
    makers.insert(
        stateless_cheater_ep.clone(),
        MockMakerSpec {
            sk: SigningKey::from_bytes(&[0x73; 32]),
            announced_endpoints: vec![stateless_cheater_ep.clone()],
            expires_at: NOW_UTC + 7_200,
            dir_bid_e8: t_bid,
            dir_ask_e8: t_ask,
            stateless_bid_e8: snap_bid(4_700_000_000).unwrap(),
            stateless_ask_e8: snap_ask(4_900_000_000).unwrap(),
            anon_bid_e8: t_bid,
            anon_ask_e8: t_ask,
            anon_fail: false,
        },
    );

    let tr = MockProbeTransport {
        env: "dev".into(),
        genesis: DEVNET_GENESIS.into(),
        escrow_program: esc_id,
        deployer_fee_bps: 50,
        makers,
        mirrors: BTreeMap::new(),
    };

    // Proxy endpoint MUST fail probe_maker!
    assert!(
        probe_maker(&tr, &proxy_ep, &qp, false).is_err(),
        "proxy endpoint absent from signed announcement.endpoints MUST be rejected"
    );

    let pm1 = probe_maker(&tr, &real_ep, &qp, false).unwrap();
    let pm2 = probe_maker(&tr, &second_ep_same_maker, &qp, false).unwrap();
    let pm3 = probe_maker(&tr, &shared_host_ep, &qp, false).unwrap();
    let pm4 = probe_maker(&tr, &stateless_cheater_ep, &qp, false).unwrap();
    assert!(pm4.probe_discriminating);

    let mut signer =
        IsolatedDirectorySigner::new(DirectoryEnv::Dev, SigningKey::from_bytes(&[0x91; 32]));
    let out = signer
        .build_and_sign(&[pm1, pm2, pm3, pm4], &[], &[], false, NOW_UTC, 600)
        .unwrap();
    // pm1 admitted; pm2 collapsed (duplicate maker_key_b58 + host); pm3 collapsed (shared host in pm1.endpoints); pm4 dropped!
    assert_eq!(out.admitted_makers, 1);
    assert_eq!(out.collapsed_sybil_count, 2);
    assert_eq!(out.dropped_discriminating_count, 1);
}

#[test]
fn d04_d05_d06_response_cap_ttl_clamp_expiring_drop_and_cli_persisted_sequence() {
    // 1. Hard 64 KiB response cap rejects oversized bodies!
    let ok_buf = vec![b'a'; MAX_RESPONSE_BYTES];
    assert_eq!(
        read_body_capped(Cursor::new(&ok_buf), MAX_RESPONSE_BYTES)
            .unwrap()
            .len(),
        MAX_RESPONSE_BYTES
    );
    let oversized = vec![b'a'; MAX_RESPONSE_BYTES + 1];
    assert!(read_body_capped(Cursor::new(&oversized), MAX_RESPONSE_BYTES).is_err());

    // 2. --anon-proxy accepts HTTP, HTTPS, SOCKS5, SOCKS5H and rejects unsupported schemes!
    assert!(UreqDirectoryTransport::new(Some("socks5h://127.0.0.1:9050"), true).is_ok());
    assert!(UreqDirectoryTransport::new(Some("http://127.0.0.1:8080"), true).is_ok());
    assert!(UreqDirectoryTransport::new(Some("ftp://127.0.0.1:21"), false).is_err());

    // 3. ttl_s clamp & announcement expiring before registry dropped!
    let esc_id = Pubkey([0x22; 32]);
    let pool_id = Pubkey([0x11; 32]);
    let qp = quote_policy(esc_id);
    let t_bid = snap_bid(4_990_000_000).unwrap();
    let t_ask = snap_ask(5_010_000_000).unwrap();
    let expiring_ep = "https://expiring.example.org".to_string();
    let long_ep = "https://longlived.example.net".to_string();
    let mut makers = BTreeMap::new();
    makers.insert(
        expiring_ep.clone(),
        MockMakerSpec {
            sk: SigningKey::from_bytes(&[0x81; 32]),
            announced_endpoints: vec![expiring_ep.clone()],
            expires_at: NOW_UTC + 300, // expires BEFORE registry ttl_s = 600!
            dir_bid_e8: t_bid,
            dir_ask_e8: t_ask,
            stateless_bid_e8: t_bid,
            stateless_ask_e8: t_ask,
            anon_bid_e8: t_bid,
            anon_ask_e8: t_ask,
            anon_fail: false,
        },
    );
    makers.insert(
        long_ep.clone(),
        MockMakerSpec {
            sk: SigningKey::from_bytes(&[0x82; 32]),
            announced_endpoints: vec![long_ep.clone()],
            expires_at: NOW_UTC + 7_200,
            dir_bid_e8: t_bid,
            dir_ask_e8: t_ask,
            stateless_bid_e8: t_bid,
            stateless_ask_e8: t_ask,
            anon_bid_e8: t_bid,
            anon_ask_e8: t_ask,
            anon_fail: false,
        },
    );
    let tr = MockProbeTransport {
        env: "dev".into(),
        genesis: DEVNET_GENESIS.into(),
        escrow_program: esc_id,
        deployer_fee_bps: 50,
        makers,
        mirrors: BTreeMap::new(),
    };
    let pm_exp = probe_maker(&tr, &expiring_ep, &qp, false).unwrap();
    let pm_long = probe_maker(&tr, &long_ep, &qp, false).unwrap();

    let mut mem_signer =
        IsolatedDirectorySigner::new(DirectoryEnv::Dev, SigningKey::from_bytes(&[0x91; 32]));
    assert!(
        mem_signer
            .build_and_sign(
                &[pm_exp.clone(), pm_long.clone()],
                &[],
                &[],
                false,
                NOW_UTC,
                3_601
            )
            .is_err(),
        "ttl_s > 3_600 MUST be rejected"
    );
    assert!(
        mem_signer
            .build_and_sign(
                &[pm_exp.clone(), pm_long.clone()],
                &[],
                &[],
                false,
                NOW_UTC,
                0
            )
            .is_err()
    );
    let out = mem_signer
        .build_and_sign(
            &[pm_exp.clone(), pm_long.clone()],
            &[],
            &[],
            false,
            NOW_UTC,
            600,
        )
        .unwrap();
    assert_eq!(out.admitted_makers, 1);
    assert_eq!(out.dropped_expiring_count, 1);

    // 4. Real `parnote-directory sign` CLI persistence (`sequence 1 -> 2 -> 3` across restarts) + 0600 + pinned pubkey!
    let dir = temp_dir("cli_persist");
    let key_path = dir.join("dir.key");
    let state_path = dir.join("dir.state.json");
    let cfg_path = dir.join("config.json");
    let probed_path = dir.join("probed.json");
    let out_reg = dir.join("parnote-registry.json");
    let out_rank = dir.join("parnote-directory-ranking.json");

    let dir_sk = SigningKey::from_bytes(&[0x95; 32]);
    let dir_pk = Pubkey(dir_sk.verifying_key().to_bytes());
    let wrong_pk = Pubkey(
        SigningKey::from_bytes(&[0x96; 32])
            .verifying_key()
            .to_bytes(),
    );

    // 0644 key file MUST be rejected!
    fs::write(&key_path, hex::encode(dir_sk.to_bytes())).unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(read_directory_key_file_strict(&key_path).is_err());
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

    let cfg_json = json!({
        "cluster_genesis_hash": DEVNET_GENESIS,
        "pool_program_id": pool_id.to_base58(),
        "escrow_program_id": esc_id.to_base58(),
        "deployer_fee_bps": 50,
        "external_adapters_enabled": false,
        "rpc_urls": ["https://rpc1.example.org", "https://rpc2.example.net"],
        "maker_endpoints": [],
        "mirrors": [],
        "pinned_programs": [
            {
                "name": "parnote_pool",
                "program_id": pool_id.to_base58(),
                "elf_len": 42896,
                "elf_sha256": hex::encode([0x11u8; 32])
            },
            {
                "name": "parnote_escrow_ed25519",
                "program_id": esc_id.to_base58(),
                "elf_len": 50640,
                "elf_sha256": hex::encode([0x22u8; 32])
            }
        ]
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&cfg_json).unwrap()).unwrap();
    let probed_bundle = json!({
        "probed_at": NOW_UTC,
        "makers": [pm_long],
        "mirrors": [],
    });
    fs::write(
        &probed_path,
        serde_json::to_string_pretty(&probed_bundle).unwrap(),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_parnote-directory");

    // Refuses missing state without --init-genesis!
    let fail_no_init = Command::new(bin)
        .args([
            "sign",
            "--env",
            "dev",
            "--config",
            cfg_path.to_str().unwrap(),
            "--probed-file",
            probed_path.to_str().unwrap(),
            "--key-file",
            key_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--out-registry",
            out_reg.to_str().unwrap(),
            "--out-ranking",
            out_rank.to_str().unwrap(),
            "--expected-pubkey",
            &dir_pk.to_base58(),
            "--now-utc",
            &NOW_UTC.to_string(),
        ])
        .output()
        .unwrap();
    assert!(!fail_no_init.status.success());

    // Refuses mismatched --expected-pubkey!
    let fail_wrong_pk = Command::new(bin)
        .args([
            "sign",
            "--env",
            "dev",
            "--config",
            cfg_path.to_str().unwrap(),
            "--probed-file",
            probed_path.to_str().unwrap(),
            "--key-file",
            key_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--out-registry",
            out_reg.to_str().unwrap(),
            "--out-ranking",
            out_rank.to_str().unwrap(),
            "--expected-pubkey",
            &wrong_pk.to_base58(),
            "--init-genesis",
            "--now-utc",
            &NOW_UTC.to_string(),
        ])
        .output()
        .unwrap();
    assert!(!fail_wrong_pk.status.success());

    // Sequence 1 -> 2 -> 3 across 3 separate process invocations!
    for expected_seq in 1u64..=3 {
        let mut cmd = Command::new(bin);
        cmd.args([
            "sign",
            "--env",
            "dev",
            "--config",
            cfg_path.to_str().unwrap(),
            "--probed-file",
            probed_path.to_str().unwrap(),
            "--key-file",
            key_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--out-registry",
            out_reg.to_str().unwrap(),
            "--out-ranking",
            out_rank.to_str().unwrap(),
            "--expected-pubkey",
            &dir_pk.to_base58(),
            "--ttl-s",
            "600",
            "--now-utc",
            &NOW_UTC.to_string(),
        ]);
        if expected_seq == 1 {
            cmd.arg("--init-genesis");
        }
        let res = cmd.output().unwrap();
        assert!(
            res.status.success(),
            "parnote-directory sign seq {expected_seq} failed: {}",
            String::from_utf8_lossy(&res.stderr)
        );
        let reg_val: Value = serde_json::from_str(&fs::read_to_string(&out_reg).unwrap()).unwrap();
        let rank_val: Value =
            serde_json::from_str(&fs::read_to_string(&out_rank).unwrap()).unwrap();
        assert_eq!(reg_val["sequence"], json!(expected_seq));
        assert_eq!(rank_val["payload"]["sequence"], json!(expected_seq));

        let reg_sha = hex::encode(Sha256::digest(canonical_json(&reg_val).unwrap().as_bytes()));
        assert_eq!(rank_val["payload"]["registry_sha256"], json!(reg_sha));
        verify_ranking_document(&rank_val, &dir_pk).unwrap();
    }

    let _ = fs::remove_dir_all(&dir);
}
