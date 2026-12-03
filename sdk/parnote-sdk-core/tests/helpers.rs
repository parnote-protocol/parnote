// SPDX-License-Identifier: MIT OR Apache-2.0
//! Fee disclosure (ADR-003), unsigned transaction assembly for external
//! signers, the private submission path, cancel and early-close helpers,
//! program pinning (`--final`, ELF hash) and note scanning.

mod common;

use std::cell::RefCell;

use common::*;
use parnote_sdk_core::{
    escrow::{self, AssetChainTag, SwapTerms, ix::EscrowDeployment},
    keys::WalletRoot,
    note::{self, encryption},
    pins::{parse_program_account, parse_program_data},
    platform::{HttpResponse, HttpTransport, ManualClock, TransportError, block_on},
    rpc::{Caps, Endpoint, Router, RouterConfig},
    solana::{
        Pubkey,
        build::{TxParams, for_simulation, unsigned},
        pubkey::well_known,
    },
    swap::rules::lock_provably_dead,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn terms() -> SwapTerms {
    SwapTerms {
        asset_chain_tag: AssetChainTag::new(AssetChainTag::ZEPHYR_ZPH).unwrap(),
        alice_refund_auth: Pubkey([1; 32]),
        bob_claim_auth: Pubkey([2; 32]),
        S_a: [3; 32],
        S_b: [4; 32],
        U_a: [5; 32],
        U_b: [6; 32],
        alice_salt: [7; 16],
        bob_salt: [8; 16],
        zeph_height_hint: 1,
        payout_amount: 2_000_000_000,
        claim_stipend: 3_000_000,
        target_amount: 1,
        t0: 10,
        t_ready_deadline: 20,
        t2: 30,
        claim_window: 1_800,
        target_min_conf: 30,
    }
}

#[test]
fn fee_disclosure_shows_the_compile_time_bps() {
    let t = terms();
    for (bps, fee) in [(0u16, 0u64), (5, 1_000_000), (200, 40_000_000)] {
        let rcpt = if bps == 0 { Pubkey([0; 32]) } else { Pubkey([9; 32]) };
        let d = EscrowDeployment::new(Pubkey([0x78; 32]), bps, rcpt).unwrap();
        let f = escrow::fee_disclosure(&d, &t).unwrap();
        assert_eq!((f.deployer_fee_bps, f.deployer_fee), (bps, fee));
        assert_eq!(f.vault_required, t.payout_amount + fee + t.claim_stipend);
    }
    assert!(escrow::close_failure_is_missing_cosignature(Some(0x600E)));
    assert!(!escrow::close_failure_is_missing_cosignature(Some(0x600D)));
}

#[test]
fn cancel_needs_a_deep_conflicting_spend() {
    assert!(!lock_provably_dead(None, 30));
    assert!(!lock_provably_dead(Some(29), 30));
    assert!(lock_provably_dead(Some(30), 30));
    assert!(!lock_provably_dead(Some(9), 5), "never below 10");
    assert!(lock_provably_dead(Some(10), 5));
}

#[test]
fn unsigned_transactions_for_external_signers() {
    let d = EscrowDeployment::new(Pubkey([0x78; 32]), 0, Pubkey([0; 32])).unwrap();
    let t = terms();
    let a = t.addresses(&d.program_id);
    let wallet = ed25519_dalek::SigningKey::from_bytes(&[0x21; 32]);
    let payer = Pubkey(wallet.verifying_key().to_bytes());
    let ix = escrow::ix::open_swap_public(&d, &payer, &t, &a);
    let p =
        TxParams { fee_payer: payer, recent_blockhash: [3; 32], cu_limit: 32_065, unit_price: 1_000, tables: vec![] };
    let mut tx = unsigned(std::slice::from_ref(&ix), &p).unwrap();
    // First instruction: explicit SetComputeUnitLimit; never the implicit 200k / 1.4M.
    let first = &tx.message.instructions[0];
    assert_eq!(tx.message.static_keys[first.program_id_index as usize], well_known::compute_budget());
    assert_eq!(first.data, [vec![0x02], 32_065u32.to_le_bytes().to_vec()].concat());
    assert_eq!(tx.message.signers(), &[payer], "only the external wallet signs");
    use ed25519_dalek::Signer;
    let sig = wallet.sign(&tx.message.serialize()).to_bytes();
    tx.attach_signature(&payer, sig).unwrap();
    assert!(tx.is_fully_signed());
    let sim = for_simulation(&[ix], &p).unwrap();
    assert_eq!(sim.message.instructions[0].data[1..5], 1_400_000u32.to_le_bytes(), "simulation twin only");
    assert_eq!(sim.message.instructions.len(), 2, "no unit price in the simulation twin");
}

struct Net {
    log: RefCell<Vec<String>>,
}

impl HttpTransport for &Net {
    async fn post(&self, url: &str, _body: &[u8]) -> Result<HttpResponse, TransportError> {
        self.log.borrow_mut().push(url.into());
        Ok(HttpResponse {
            status: 200,
            retry_after_s: None,
            body: serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": 1, "result": format!("sig-from-{url}")})).unwrap(),
        })
    }
}

#[test]
fn open_swap_public_goes_through_the_private_path_first() {
    let net = Net { log: RefCell::new(vec![]) };
    let ep = |url: &str, tags: &[&str]| Endpoint {
        url: url.into(),
        wss_url: None,
        operator_id: url.into(),
        caps: Caps::parse(tags).unwrap(),
        rps_cap: 10,
        daily_budget: None,
        monthly_budget: None,
    };
    let r = Router::new(
        &net,
        ManualClock::new(0),
        vec![ep("https://public.example", &[]), ep("https://private.example", &["private"])],
        RouterConfig::default(),
    )
    .unwrap();
    let tx = parnote_sdk_core::solana::Transaction::unsigned(
        parnote_sdk_core::solana::Message::compile_legacy(&Pubkey([1; 32]), &[], [0; 32]).unwrap(),
    );
    assert_eq!(block_on(r.send_private_first(&tx)).unwrap(), "sig-from-https://private.example");
    assert_eq!(net.log.borrow().as_slice(), ["https://private.example"]);
}

#[test]
fn program_pins_parse_final_programs() {
    let pd = Pubkey([0x44; 32]);
    let mut prog = 2u32.to_le_bytes().to_vec();
    prog.extend_from_slice(&pd.0);
    assert_eq!(parse_program_account(&prog).unwrap(), pd);
    assert!(parse_program_account(&prog[..35]).is_err());
    let elf = b"\x7fELF fake program bytes".to_vec();
    let mut data = 3u32.to_le_bytes().to_vec();
    data.extend_from_slice(&7u64.to_le_bytes());
    data.push(0); // upgrade_authority = None (--final)
    data.extend_from_slice(&[0u8; 32]);
    data.extend_from_slice(&elf);
    data.extend_from_slice(&[0u8; 100]); // allocation padding
    let p = parse_program_data(&data).unwrap();
    assert_eq!(p.upgrade_authority, None);
    assert_eq!(p.elf_sha256, <[u8; 32]>::from(Sha256::digest(&elf)), "hash of the ELF without trailing padding");
    data[12] = 1;
    assert!(parse_program_data(&data).unwrap().upgrade_authority.is_some(), "an upgradeable program is detected");
    assert!(parnote_sdk_core::pins::Pins::mainnet().is_err(), "unpinned mainnet fails closed");
}

#[test]
fn wallet_scans_its_notes_over_the_key_gap() {
    let root = WalletRoot::from_bytes([0x13; 64]);
    let vs = root.note_view_secret();
    let vp = encryption::view_public(&vs);
    let keys: Vec<(u32, [u8; 32])> = (0..20).map(|j| (j, note::owner_pk(&root.pool_sk(j).unwrap()).unwrap())).collect();
    let mut rng = TestRng::new("scan");
    let blind = [0x01; 32];
    let cm = note::commitment(5, &keys[17].1, &blind).unwrap();
    let ct = encryption::encrypt(&mut rng, &vp, 5, &blind).unwrap();
    let n = note::scan_output(&vs, &keys, &cm, &ct, 42).unwrap();
    assert_eq!((n.key_index, n.leaf_index, n.opening.amount), (17, 42, 5));
    assert!(note::scan_output(&vs, &keys[..17], &cm, &ct, 42).is_none(), "outside the gap window");
    assert!(note::scan_output(&WalletRoot::from_bytes([0x14; 64]).note_view_secret(), &keys, &cm, &ct, 42).is_none());
    let _: Value = json!(null);
}

#[cfg(feature = "native")]
#[test]
fn file_wal_survives_reopen_and_drops_a_torn_tail() {
    use parnote_sdk_core::{
        platform::{WalStorage, native::FileWal},
        swap::{SwapWal, WalRecord},
    };
    let dir = std::env::temp_dir().join(format!("parnote-wal-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("swap.wal");
    let _ = std::fs::remove_file(&path);
    let mut rng = TestRng::new("file-wal");
    let (key, id) = ([5u8; 32], [6u8; 32]);
    {
        let (mut w, recs) = SwapWal::open(FileWal::open(&path).unwrap(), key, id).unwrap();
        assert!(recs.is_empty());
        w.append(&WalRecord::LocalAborted, &mut rng).unwrap();
        w.append(&WalRecord::CloseCosigned, &mut rng).unwrap();
    }
    // A torn append (crash mid-write) leaves a partial frame at the end.
    let mut f = FileWal::open(&path).unwrap();
    f.append(&[0x40, 0, 0, 0, 1, 2, 3]).unwrap();
    f.sync().unwrap();
    let (_, recs) = SwapWal::open(FileWal::open(&path).unwrap(), key, id).unwrap();
    assert_eq!(recs, vec![WalRecord::LocalAborted, WalRecord::CloseCosigned]);
    // The torn tail was truncated durably; a wrong key fails closed.
    assert!(SwapWal::open(FileWal::open(&path).unwrap(), [9u8; 32], id).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}
