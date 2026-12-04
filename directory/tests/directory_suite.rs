// SPDX-License-Identifier: AGPL-3.0-or-later
//! `DR-01` directory verification suite:
//! - 20 Sybil maker keys behind 1 registrable host collapse strictly to 1 host-key slot
//! - Probe-discriminating maker is detected and dropped (`weight = 0`, excluded from registry)
//! - Mirror `sync_accumulator` parity against on-chain `PoolState` enforced
//! - Emitted `parnote-registry.json` matches frozen `MIRROR_AND_REGISTRY.md` rev 4
//!   with ZERO added fields and verifies directly with `parnote_sdk_core::mirror::registry::verify_registry`
//! - Separate signed indicative ranking document verified with separate dev/prod keys

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signer, SigningKey};
use parnote_directory::{
    prober::{
        DirectoryProbeTransport, INDICATIVE_QUOTE_DOMAIN, MirrorHealthSample, probe_maker,
        probe_mirror,
    },
    registry::{DirectoryEnv, IsolatedDirectorySigner, verify_ranking_document},
};
use parnote_sdk_core::{
    consts::LAMPORTS_PER_SOL,
    escrow::AssetChainTag,
    mirror::registry::{MakerAnnouncement, RegistryPolicy, canonical_json, verify_registry},
    pins::ProgramPin,
    solana::pubkey::Pubkey,
};
use serde_json::{Value, json};

const NOW_UTC: i64 = 1_900_000_000;

struct MockMakerSpec {
    sk: SigningKey,
    endpoint: String,
    dir_bid_e8: u64,
    dir_ask_e8: u64,
    anon_bid_e8: u64,
    anon_ask_e8: u64,
    anon_fail: bool,
}

struct MockProbeTransport {
    escrow_program: Pubkey,
    deployer_fee_bps: u16,
    makers: BTreeMap<String, MockMakerSpec>,
    mirrors: BTreeMap<String, MirrorHealthSample>,
}

impl MockProbeTransport {
    fn sign_quote(&self, sk: &SigningKey, bid_e8: u64, ask_e8: u64) -> Value {
        let payload = json!({
            "asset": "zephyr:ZPH",
            "ask_e8": ask_e8.to_string(),
            "bid_e8": bid_e8.to_string(),
            "maker_pubkey": Pubkey(sk.verifying_key().to_bytes()).to_base58(),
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

    fn sign_announcement(&self, sk: &SigningKey, endpoint: &str) -> Vec<u8> {
        let ann = MakerAnnouncement {
            maker_key: Pubkey(sk.verifying_key().to_bytes()),
            endpoints: vec![endpoint.to_string()],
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
            expires_at: NOW_UTC + 3_600,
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
        Ok(self.sign_announcement(&spec.sk, &spec.endpoint))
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

#[test]
fn dr_01_sybil_20_makers_collapse_probe_discrimination_drop_and_frozen_rev4_schema() {
    let pool_id = Pubkey([0x11; 32]);
    let esc_id = Pubkey([0x22; 32]);
    let sync_acc = [0xABu8; 32];

    let mut makers = BTreeMap::new();
    let mut candidate_endpoints = Vec::new();

    // 1. 20 Sybil maker keys all hosted on subdomains of ONE registrable host (`sybil-farm.example.com`)
    for i in 0u8..20 {
        let ep = format!("https://m{i}.sybil-farm.example.com");
        makers.insert(
            ep.clone(),
            MockMakerSpec {
                sk: SigningKey::from_bytes(&[10 + i; 32]),
                endpoint: ep.clone(),
                dir_bid_e8: 4_990_000_000,
                dir_ask_e8: 5_010_000_000 + (i as u64) * 100_000,
                anon_bid_e8: 4_990_000_000,
                anon_ask_e8: 5_010_000_000 + (i as u64) * 100_000,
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
            endpoint: honest_ep.clone(),
            dir_bid_e8: 4_995_000_000,
            dir_ask_e8: 5_005_000_000,
            anon_bid_e8: 4_995_000_000,
            anon_ask_e8: 5_005_000_000,
            anon_fail: false,
        },
    );
    candidate_endpoints.push(honest_ep);

    // 3. 1 probe-discriminating maker (shows tight quote to directory probe, 500 bps worse quote to anonymous!)
    let cheater_ep = "https://cheater.bad-maker.example.net".to_string();
    makers.insert(
        cheater_ep.clone(),
        MockMakerSpec {
            sk: SigningKey::from_bytes(&[0x60; 32]),
            endpoint: cheater_ep.clone(),
            dir_bid_e8: 5_000_000_000,
            dir_ask_e8: 5_005_000_000,
            anon_bid_e8: 4_700_000_000, // 600 bps worse for anonymous clients!
            anon_ask_e8: 5_300_000_000,
            anon_fail: false,
        },
    );
    candidate_endpoints.push(cheater_ep);

    // 4. Mirrors: 1 honest matching sync_accumulator (with forbidden caps stripped) + 1 mismatched + 1 stale (> 3,600s)
    let mut mirrors = BTreeMap::new();
    mirrors.insert(
        "https://mirror1.example.org".into(),
        MirrorHealthSample {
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
            rps_avg_60s: 4,
            rps_cap: 50,
            budget_remaining_pct: 95,
            latency_ms: 45,
            checked_at: NOW_UTC - 60,
            sync_accumulator_hex: hex::encode(sync_acc),
        },
    );
    mirrors.insert(
        "https://mirror-bad.example.net".into(),
        MirrorHealthSample {
            id: "m-bad".into(),
            operator_id: "op-bad".into(),
            kind: "chunks".into(),
            url: "https://mirror-bad.example.net".into(),
            capabilities: vec!["bulk".into()],
            rps_avg_60s: 1,
            rps_cap: 50,
            budget_remaining_pct: 100,
            latency_ms: 10,
            checked_at: NOW_UTC - 30,
            sync_accumulator_hex: hex::encode([0xFFu8; 32]), // MISMATCH!
        },
    );
    mirrors.insert(
        "https://mirror-stale.example.info".into(),
        MirrorHealthSample {
            id: "m-stale".into(),
            operator_id: "op-stale".into(),
            kind: "chunks".into(),
            url: "https://mirror-stale.example.info".into(),
            capabilities: vec!["bulk".into()],
            rps_avg_60s: 1,
            rps_cap: 50,
            budget_remaining_pct: 100,
            latency_ms: 10,
            checked_at: NOW_UTC - 4_000, // > 3,600 s stale!
            sync_accumulator_hex: hex::encode(sync_acc),
        },
    );

    let transport = MockProbeTransport {
        escrow_program: esc_id,
        deployer_fee_bps: 50,
        makers,
        mirrors,
    };

    // Probe all 22 makers
    let mut probed_makers = Vec::new();
    for ep in &candidate_endpoints {
        probed_makers.push(probe_maker(&transport, ep, &esc_id, 50, NOW_UTC, false).unwrap());
    }
    assert_eq!(probed_makers.len(), 22);

    // Probe all 3 mirrors (bad sync_accumulator rejected immediately by probe_mirror!)
    assert!(
        probe_mirror(
            &transport,
            "https://mirror-bad.example.net",
            &sync_acc,
            false
        )
        .is_err()
    );
    let m_good = probe_mirror(&transport, "https://mirror1.example.org", &sync_acc, false).unwrap();
    assert_eq!(m_good.capabilities, vec!["bulk".to_string()]);
    let m_stale = probe_mirror(
        &transport,
        "https://mirror-stale.example.info",
        &sync_acc,
        false,
    )
    .unwrap();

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
    // Stale (> 3,600s) mirror dropped; only 1 fresh verified mirror admitted!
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

    // 3. Directly verify emitted parnote-registry.json with parnote-sdk-core::verify_registry!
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

    // Prod key MUST fail verifying dev-signed registry (separate dev/prod keys)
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

    // 4. Verify separate signed indicative ranking document!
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
