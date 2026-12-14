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
        integrator_id: 0,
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
    async fn post(&self, url: &str, body: &[u8]) -> Result<HttpResponse, TransportError> {
        self.log.borrow_mut().push(url.into());
        // Echo the transaction's own signature (an honest endpoint).
        let req: Value = serde_json::from_slice(body).unwrap();
        let wire = parnote_sdk_core::rpc::quorum::base64_decode(req["params"][0].as_str().unwrap()).unwrap();
        let sig = parnote_sdk_core::solana::message::decode_transaction(&wire).unwrap().signatures[0];
        Ok(HttpResponse {
            status: 200,
            retry_after_s: None,
            body: serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": 1, "result": bs58::encode(sig).into_string()}))
                .unwrap(),
        })
    }
}

#[test]
fn open_swap_public_goes_through_the_private_path_first() {
    let net = Net { log: RefCell::new(vec![]) };
    let ep = |url: &str, tags: &[&str]| Endpoint::new(url, url, Caps::parse(tags).unwrap(), 10);
    let r = Router::new(
        &net,
        ManualClock::new(0),
        vec![ep("https://public.example", &[]), ep("https://private.example", &["private"])],
        RouterConfig::default(),
    )
    .unwrap();
    let mut tx = parnote_sdk_core::solana::Transaction::unsigned(
        parnote_sdk_core::solana::Message::compile_legacy(&Pubkey([1; 32]), &[], [0; 32]).unwrap(),
    );
    tx.signatures[0] = [7; 64];
    assert_eq!(block_on(r.send_private_first(&tx)).unwrap(), bs58::encode([7u8; 64]).into_string());
    assert_eq!(net.log.borrow().as_slice(), ["https://private.example"]);
}

#[test]
fn program_pins_parse_final_programs() {
    let pd = Pubkey([0x44; 32]);
    let mut prog = 2u32.to_le_bytes().to_vec();
    prog.extend_from_slice(&pd.0);
    assert_eq!(parse_program_account(&prog).unwrap(), pd);
    assert!(parse_program_account(&prog[..35]).is_err());
    // C-P1-1: an ELF64 file ends with its section header table, whose last
    // fields are zero bytes. The pin covers exactly `elf_len` bytes.
    let mut elf = b"\x7fELF\x02\x01\x01 section header table".to_vec();
    elf.extend_from_slice(&[0u8; 24]);
    let program_data = |elf: &[u8], slack: usize, authority: u8| {
        let mut d = 3u32.to_le_bytes().to_vec();
        d.extend_from_slice(&7u64.to_le_bytes());
        d.push(authority);
        d.extend_from_slice(&[0u8; 32]);
        d.extend_from_slice(elf);
        d.extend_from_slice(&vec![0u8; slack]); // --max-len slack
        d
    };
    let data = program_data(&elf, 100, 0);
    let p = parse_program_data(&data, elf.len() as u32).unwrap();
    assert_eq!(p.upgrade_authority, None);
    assert_eq!(
        p.elf_sha256,
        <[u8; 32]>::from(Sha256::digest(&elf)),
        "SHA256 of the whole .so file, trailing zeros included"
    );
    assert!(parse_program_data(&program_data(&elf, 100, 1), elf.len() as u32).unwrap().upgrade_authority.is_some());
    // Non-zero bytes after the pinned length, or a shorter account, are refused.
    let mut dirty = data.clone();
    *dirty.last_mut().unwrap() = 1;
    assert!(parse_program_data(&dirty, elf.len() as u32).is_err(), "hidden bytes in the slack");
    assert!(parse_program_data(&data, data.len() as u32).is_err(), "ELF longer than the account");
    // The real Gate 2 pool ELF (when built) ends in zero bytes and still matches its file hash.
    let real = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../chains/solana/target/deploy/parnote_pool_program.so");
    if let Ok(so) = std::fs::read(&real) {
        assert_eq!(so.last(), Some(&0u8), "real SBF ELF ends in zero bytes");
        let p = parse_program_data(&program_data(&so, 4_096, 0), so.len() as u32).unwrap();
        assert_eq!(p.elf_sha256, <[u8; 32]>::from(Sha256::digest(&so)), "real SBF ELF hash matches file bytes");
        assert_eq!(
            parnote_sdk_core::hex::encode(&p.elf_sha256),
            "ac4a73c429f0a5a34fc9cc1ee5bce8846e783f7c76de79abdb8d69828ecd5c73"
        );
    }
    assert!(parnote_sdk_core::pins::Pins::mainnet().is_err(), "unpinned mainnet fails closed");
}

#[test]
fn wallet_scans_its_notes_over_the_key_gap() {
    let root = WalletRoot::from_bytes([0x13; 64]);
    let vs = root.note_view_secret();
    let vp = encryption::view_public(&vs);
    let keys: Vec<(u32, [u8; 32])> = (0..20).map(|j| (j, note::owner_pk(&root.pool_sk(j).unwrap()).unwrap())).collect();
    // Burned index: found, never credited (F-P1-11).
    let mut burned = parnote_sdk_core::note::burned::BurnedKeys::new();
    burned.burn(17);
    let mut rng = TestRng::new("scan");
    let blind = [0x01; 32];
    let cm = note::commitment(5, &keys[17].1, &blind).unwrap();
    let ct = encryption::encrypt(&mut rng, &vp, 5, &blind).unwrap();
    let n = note::scan_output(&vs, &keys, &cm, &ct, 42).unwrap();
    assert_eq!((n.key_index, n.leaf_index, n.opening.amount), (17, 42, 5));
    let checked = note::scan_output_checked(&vs, &keys, &cm, &ct, 42, &burned).unwrap();
    assert_eq!(
        checked.safety,
        parnote_sdk_core::note::burned::NoteSafety::BurnedUnsafe,
        "a burned index is never credited"
    );
    assert!(burned.check_issue(17).is_err() && burned.check_issue(18).is_ok());
    assert!(parnote_sdk_core::note::address::ShieldedAddress::issue(keys[17].1, 17, vp, &burned).is_err());
    assert_eq!(parnote_sdk_core::note::burned::BurnedKeys::from_bytes(&burned.to_bytes()).unwrap(), burned);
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
    type W = SwapWal<FileWal, WalRecord>;
    {
        let (mut w, recs) = W::open(FileWal::open(&path).unwrap(), key, id).unwrap();
        assert!(recs.is_empty());
        w.append(&WalRecord::LocalAborted, &mut rng).unwrap();
        w.append(&WalRecord::CloseCosigned, &mut rng).unwrap();
        // F-P2-09: a second process cannot open the same WAL while it is held.
        assert!(FileWal::open(&path).is_err(), "exclusive lock");
        assert!(!format!("{w:?}").contains("0505"), "Debug redacts the WAL key");
    }
    // A torn append (crash mid-write) leaves a partial frame at the end.
    {
        let mut f = FileWal::open(&path).unwrap();
        f.append(&[0x40, 0, 0, 0, 1, 2, 3]).unwrap();
        f.sync().unwrap();
    }
    let (_, recs) = W::open(FileWal::open(&path).unwrap(), key, id).unwrap();
    assert_eq!(recs, vec![WalRecord::LocalAborted, WalRecord::CloseCosigned]);
    // The torn tail was truncated durably; a wrong key fails closed.
    assert!(W::open(FileWal::open(&path).unwrap(), [9u8; 32], id).is_err());
    // F-P1-05: a restored (rolled back) copy of the log is detected through the head file.
    let snapshot = std::fs::read(&path).unwrap();
    {
        let (mut w, _) = W::open(FileWal::open(&path).unwrap(), key, id).unwrap();
        w.append(&WalRecord::LocalAborted, &mut rng).unwrap();
    }
    std::fs::write(&path, &snapshot).unwrap();
    assert!(W::open(FileWal::open(&path).unwrap(), key, id).is_err(), "rollback below the committed head fails closed");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// C-P1-3 / F-P1-05 / F-P2-09: WAL integrity on `MemWal`.
#[test]
fn wal_rejects_mid_file_corruption_rollback_and_oversized_records() {
    use parnote_sdk_core::{
        platform::MemWal,
        swap::{SwapWal, WalRecord},
        wal::MAX_FRAME,
    };
    type W = SwapWal<MemWal, WalRecord>;
    let mut rng = TestRng::new("wal-integrity");
    let (key, id) = ([5u8; 32], [6u8; 32]);
    let (mut w, _) = W::open(MemWal::with_head(), key, id).unwrap();
    for _ in 0..4 {
        w.append(&WalRecord::LocalAborted, &mut rng).unwrap();
    }
    let good = w.storage().clone();
    // A length prefix above MAX_FRAME in the middle of the log is corruption,
    // never a torn tail: every later frame is kept and the open fails closed.
    let first_len = u32::from_le_bytes(good.durable[..4].try_into().unwrap()) as usize;
    let mut m = good.clone();
    m.durable[4 + first_len..4 + first_len + 4].copy_from_slice(&0x0100_0000u32.to_le_bytes());
    let before = m.durable.len();
    assert!(W::open(m.clone(), key, id).is_err(), "len > MAX_FRAME mid-file fails closed");
    assert_eq!(m.durable.len(), before, "nothing truncated");
    // A zero-filled tail (power loss after a size update) is dropped.
    let mut z = good.clone();
    z.durable.extend_from_slice(&[0u8; 300]);
    let (_, recs) = W::open(z, key, id).unwrap();
    assert_eq!(recs.len(), 4);
    // Rollback: the head commits 5 frames; a log cut at a frame boundary fails closed.
    let mut cut = good.clone();
    let mut i = 0usize;
    for _ in 0..3 {
        let l = u32::from_le_bytes(cut.durable[i..i + 4].try_into().unwrap()) as usize;
        i += 4 + l;
    }
    cut.durable.truncate(i);
    assert!(W::open(cut, key, id).is_err(), "truncated below the committed head");
    // A forged head (MAC) fails closed.
    let mut forged = good.clone();
    forged.head.as_mut().unwrap()[0] ^= 1;
    assert!(W::open(forged, key, id).is_err());
    // An oversized record is refused before anything is written.
    let (mut w2, _) = W::open(MemWal::with_head(), key, id).unwrap();
    let huge = WalRecord::Recovered { reason: "x".repeat(MAX_FRAME) };
    assert!(w2.append(&huge, &mut rng).is_err());
    assert!(w2.storage().durable.is_empty());
    // Another swap's or adapter's log is refused by its header.
    assert!(W::open(good.clone(), key, [7u8; 32]).is_err());
    // R2-N-P2-04: deleting the `.head` commitment on a non-empty WAL (`seq > 1`) fails closed.
    let mut no_head = good.clone();
    no_head.head = None;
    assert!(W::open(no_head, key, id).is_err(), "missing .head on non-empty WAL fails closed");
    // R2-F-P1-03: base64 `TargetLockBuilt` with multi-input `tx_metadata` > 64 KiB fits within MAX_FRAME (512 KiB).
    let (mut w_big, _) = W::open(MemWal::with_head(), key, id).unwrap();
    let big_meta = vec![0xABu8; 100 * 1024];
    let big_rec = WalRecord::TargetLockBuilt {
        tx_hash: "biglock".into(),
        tx_metadata_b64: parnote_sdk_core::rpc::quorum::base64_encode(&big_meta).into(),
    };
    w_big.append(&big_rec, &mut rng).unwrap();
    let (_, recs) = W::open(w_big.storage().clone(), key, id).unwrap();
    assert_eq!(recs, vec![big_rec]);
}

/// R2-C-P2-4 / R2-N-P2-04: a `sync()` or `write_head()` failure rolls back
/// the partial append and poisons the in-memory `SwapWal` handle so a retry
/// cannot append duplicate sequence frames and corrupt the WAL.
#[test]
fn wal_append_rolls_back_and_poisons_on_sync_or_head_failure() {
    use parnote_sdk_core::{
        Error,
        platform::WalStorage,
        swap::{SwapWal, WalRecord},
    };
    #[derive(Clone, Debug, Default)]
    struct FaultWal {
        data: Vec<u8>,
        head: Option<Vec<u8>>,
        fail_sync: bool,
        fail_head: bool,
    }
    impl WalStorage for FaultWal {
        fn append(&mut self, bytes: &[u8]) -> parnote_sdk_core::Result<()> {
            self.data.extend_from_slice(bytes);
            Ok(())
        }
        fn sync(&mut self) -> parnote_sdk_core::Result<()> {
            if self.fail_sync {
                return Err(Error::Wal("injected ENOSPC".into()));
            }
            Ok(())
        }
        fn read_all(&self) -> parnote_sdk_core::Result<Vec<u8>> {
            Ok(self.data.clone())
        }
        fn truncate_to(&mut self, len: usize) -> parnote_sdk_core::Result<()> {
            self.data.truncate(len);
            Ok(())
        }
        fn supports_head(&self) -> bool {
            true
        }
        fn read_head(&self) -> parnote_sdk_core::Result<Option<Vec<u8>>> {
            Ok(self.head.clone())
        }
        fn write_head(&mut self, head: &[u8]) -> parnote_sdk_core::Result<()> {
            if self.fail_head {
                return Err(Error::Wal("injected head I/O error".into()));
            }
            self.head = Some(head.to_vec());
            Ok(())
        }
    }
    type W = SwapWal<FaultWal, WalRecord>;
    let mut rng = TestRng::new("fault-wal");
    let (key, id) = ([5u8; 32], [6u8; 32]);
    let (mut w, _) = W::open(FaultWal::default(), key, id).unwrap();
    w.append(&WalRecord::LocalAborted, &mut rng).unwrap();
    let len_after_one = w.storage().data.len();

    // Inject sync failure: rolls back bytes to `good_len` and poisons the handle.
    w.storage_mut().fail_sync = true;
    assert!(w.append(&WalRecord::CloseCosigned, &mut rng).is_err());
    assert_eq!(w.storage().data.len(), len_after_one, "failed sync rolled back to good_len");
    w.storage_mut().fail_sync = false;
    assert!(w.append(&WalRecord::CloseCosigned, &mut rng).is_err(), "poisoned handle refuses retry");
    // Reopening from storage succeeds cleanly with the first durable record intact.
    let (mut w2, recs) = W::open(w.storage().clone(), key, id).unwrap();
    assert_eq!(recs, vec![WalRecord::LocalAborted]);

    // Inject head write failure: poisons the handle; reopen reconciles the 1-frame-ahead WAL.
    w2.storage_mut().fail_head = true;
    assert!(w2.append(&WalRecord::CloseCosigned, &mut rng).is_err());
    w2.storage_mut().fail_head = false;
    assert!(w2.append(&WalRecord::LocalAborted, &mut rng).is_err(), "poisoned after head failure");
    let (_, recs2) = W::open(w2.storage().clone(), key, id).unwrap();
    assert_eq!(recs2, vec![WalRecord::LocalAborted, WalRecord::CloseCosigned]);

    // R3-F-I-01: `SwapWal::create` commits the header frame and `.head` (`count = 1`)
    // upfront so a crash between `fsync` and `write_head` on the very first record
    // append leaves an openable WAL (`seq = 2 <= count + 1`).
    let mut w_first = W::create(FaultWal::default(), key, id, &mut rng).unwrap();
    assert!(w_first.storage().head.is_some(), "header .head committed at create time");
    w_first.storage_mut().fail_head = true;
    assert!(w_first.append(&WalRecord::LocalAborted, &mut rng).is_err());
    let mut disk = w_first.storage().clone();
    disk.fail_head = false;
    let (_, recs_first) = W::open(disk, key, id).unwrap();
    assert_eq!(recs_first, vec![WalRecord::LocalAborted], "first record recovered cleanly after .head crash");

    // P32-F-I-02: `SwapWal::create` adopts an existing header-only WAL matching
    // the same `swap_id` (crash between header commit and writing `Negotiated`),
    // while refusing a non-empty WAL or a different `swap_id`.
    let hdr_only = W::create(FaultWal::default(), key, id, &mut rng).unwrap();
    let disk_hdr = hdr_only.storage().clone();
    let mut adopted = W::create(disk_hdr.clone(), key, id, &mut rng).unwrap();
    assert!(adopted.is_empty());
    adopted.append(&WalRecord::LocalAborted, &mut rng).unwrap();
    // Different swap_id must refuse header-only adoption.
    assert!(W::create(disk_hdr, key, [0x99u8; 32], &mut rng).is_err());
    // Non-empty WAL (>= 1 record) must still be refused by create.
    assert!(W::create(adopted.storage().clone(), key, id, &mut rng).is_err());
}

/// R2-N-P2-04: `FileWal::open_with_head_path` stores the head commitment in an
/// independent path so restoring a backup of the WAL directory alone is caught.
#[cfg(feature = "native")]
#[test]
fn file_wal_separate_head_path_catches_directory_restore() {
    use parnote_sdk_core::{
        platform::native::FileWal,
        swap::{SwapWal, WalRecord},
    };
    let dir = std::env::temp_dir().join(format!("parnote-wal-sep-head-{}", std::process::id()));
    let head_dir = std::env::temp_dir().join(format!("parnote-wal-keychain-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&head_dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::create_dir_all(&head_dir).unwrap();
    let wal_path = dir.join("swap.wal");
    let head_path = head_dir.join("swap.head");
    let mut rng = TestRng::new("sep-head");
    let (key, id) = ([5u8; 32], [6u8; 32]);
    type W = SwapWal<FileWal, WalRecord>;
    {
        let (mut w, _) = W::open(FileWal::open_with_head_path(&wal_path, &head_path).unwrap(), key, id).unwrap();
        w.append(&WalRecord::LocalAborted, &mut rng).unwrap();
    }
    let backup = std::fs::read(&wal_path).unwrap();
    {
        let (mut w, _) = W::open(FileWal::open_with_head_path(&wal_path, &head_path).unwrap(), key, id).unwrap();
        w.append(&WalRecord::CloseCosigned, &mut rng).unwrap();
    }
    // Restoring the WAL directory alone leaves the separate head ahead -> rollback caught!
    std::fs::write(&wal_path, &backup).unwrap();
    assert!(W::open(FileWal::open_with_head_path(&wal_path, &head_path).unwrap(), key, id).is_err());
    // Deleting the head file on a non-empty WAL also fails closed.
    std::fs::remove_file(&head_path).unwrap();
    assert!(W::open(FileWal::open_with_head_path(&wal_path, &head_path).unwrap(), key, id).is_err());

    // Carbon S2 L-01 / Fable S2 L-4: same wal_path and head_path must fail closed,
    // and missing .head even on a 1-frame (header-only) WAL must fail closed.
    assert!(
        FileWal::open_with_head_path(&wal_path, &wal_path).is_err(),
        "FileWal must refuse identical wal_path and head_path"
    );
    let wal_h1 = dir.join("header_only.wal");
    let head_h1 = head_dir.join("header_only.head");
    {
        let _w = W::create(FileWal::open_with_head_path(&wal_h1, &head_h1).unwrap(), key, id, &mut rng).unwrap();
    }
    std::fs::remove_file(&head_h1).unwrap();
    assert!(
        W::open(FileWal::open_with_head_path(&wal_h1, &head_h1).unwrap(), key, id).is_err(),
        "missing .head on seq == 1 header-only WAL must fail closed"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&wal_h1).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "WAL file must be created with 0o600 permissions");
    }

    std::fs::remove_dir_all(&dir).unwrap();
    std::fs::remove_dir_all(&head_dir).unwrap();
}

/// Carbon S2 M-04 & Fable S2 L-5: `CircuitBreaker` caps hostile `Retry-After`
/// at `max_cooldown_ms` and uses saturating timestamp arithmetic.
#[test]
fn carbon_s2_m04_circuit_breaker_caps_retry_after_and_saturates() {
    use parnote_sdk_core::rpc::limits::{BreakerState, CircuitBreaker, TokenBucket};

    let mut cb = CircuitBreaker::default();
    cb.on_rate_limited(1_000, Some(86_400));
    match cb.state {
        BreakerState::Open { until_ms } => {
            assert_eq!(
                until_ms,
                1_000 + cb.max_cooldown_ms,
                "Retry-After: 86400s must be strictly capped at max_cooldown_ms"
            );
        }
        other => panic!("expected BreakerState::Open, got {other:?}"),
    }
    // Saturating addition near u64::MAX must never panic.
    let mut cb2 = CircuitBreaker::default();
    cb2.on_rate_limited(u64::MAX - 5, Some(86_400));
    assert_eq!(cb2.state, BreakerState::Open { until_ms: u64::MAX });

    // TokenBucket clamps huge rps_cap and never overflows on huge dt.
    let mut tb = TokenBucket::for_rps_cap(u32::MAX, 0);
    assert!(tb.try_take(u64::MAX));
}

/// Carbon S2 H-03 & Fable S2 L-2: `UreqTransport::new` disables HTTP redirects
/// and blocks loopback/private IPs via `PublicIpResolver`.
#[cfg(feature = "native")]
#[test]
fn carbon_s2_h03_ureq_transport_blocks_private_and_redirects() {
    use parnote_sdk_core::platform::{
        HttpTransport, TransportError, block_on,
        native::{PublicIpResolver, UreqTransport},
    };
    use std::{
        io::{Read, Write},
        net::TcpListener,
        time::Duration,
    };
    use ureq::Resolver;

    // 1. PublicIpResolver rejects loopback when allow_private == false.
    let r_pub = PublicIpResolver { allow_private: false };
    assert!(r_pub.resolve("127.0.0.1:80").is_err(), "127.0.0.1 must be rejected");
    assert!(r_pub.resolve("localhost:80").is_err(), "localhost must be rejected");

    // 2. UreqTransport::new (allow_private = false) refuses loopback connection directly.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let t_strict = UreqTransport::new(Duration::from_secs(2));
    let url = format!("http://127.0.0.1:{port}/rpc?api-key=TOPSECRET");
    let err = block_on(t_strict.post(&url, b"{}")).unwrap_err();
    match err {
        TransportError::Connect(msg) => {
            assert!(!msg.contains("TOPSECRET"), "error must scrub query API keys: {msg}");
        }
        other => panic!("expected Connect error, got {other:?}"),
    }

    // 3. Even with allow_private = true, HTTP 302 redirect is NOT followed (returns 302 directly).
    let handle = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf);
            let resp = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/evil\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    let t_priv = UreqTransport::with_timeout(Duration::from_secs(2), true);
    let resp = block_on(t_priv.post(&url, b"{}")).unwrap();
    assert_eq!(resp.status, 302, "redirects(0) must return 302 without following Location");
    let _ = handle.join();
}

/// R2-N-P2-10: `VerifiedPins`-gated constructors bind `EscrowDeployment`,
/// `PoolAccounts`, `SessionParams`, and `SwapSession::create_verified` to the
/// on-chain verified pins.
#[cfg(feature = "devnet")]
#[test]
fn verified_pins_gate_deployment_pool_and_session() {
    use parnote_sdk_core::{
        pins::{Pins, ProgramPin},
        platform::MemWal,
        pool::PoolAccounts,
        rpc::quorum::base64_encode,
        swap::{Role, SessionParams, SwapSession},
    };
    let pool_id = Pubkey([0x11; 32]);
    let pool_pd = Pubkey([0x12; 32]);
    let esc_id = Pubkey([0x21; 32]);
    let esc_pd = Pubkey([0x22; 32]);
    let pool_elf = b"\x7fELF pool bytes\0\0\0\0".to_vec();
    let esc_elf = b"\x7fELF escrow bytes\0\0".to_vec();
    let make_prog = |pd: &Pubkey| {
        let mut d = 2u32.to_le_bytes().to_vec();
        d.extend_from_slice(&pd.0);
        d
    };
    let make_pd = |elf: &[u8]| {
        let mut d = 3u32.to_le_bytes().to_vec();
        d.extend_from_slice(&100u64.to_le_bytes());
        d.push(0); // --final
        d.extend_from_slice(&[0u8; 32]);
        d.extend_from_slice(elf);
        d.extend_from_slice(&[0u8; 32]);
        d
    };
    struct PinNet {
        accts: std::collections::BTreeMap<Pubkey, Vec<u8>>,
    }
    impl HttpTransport for &PinNet {
        async fn post(&self, _url: &str, body: &[u8]) -> Result<HttpResponse, TransportError> {
            let v: Value = serde_json::from_slice(body).unwrap();
            let k = Pubkey::from_base58(v["params"][0][0].as_str().unwrap()).unwrap();
            let loader = well_known::bpf_loader_upgradeable().to_base58();
            let val = self
                .accts
                .get(&k)
                .map(|d| json!({"data": [base64_encode(d), "base64"], "owner": loader, "lamports": 1_000_000}))
                .unwrap_or(Value::Null);
            Ok(HttpResponse {
                status: 200,
                retry_after_s: None,
                body: serde_json::to_vec(
                    &json!({"jsonrpc": "2.0", "id": 1, "result": {"context": {"slot": 100}, "value": [val]}}),
                )
                .unwrap(),
            })
        }
    }
    let mut accts = std::collections::BTreeMap::new();
    accts.insert(pool_id, make_prog(&pool_pd));
    accts.insert(pool_pd, make_pd(&pool_elf));
    accts.insert(esc_id, make_prog(&esc_pd));
    accts.insert(esc_pd, make_pd(&esc_elf));
    let net = PinNet { accts };
    let router = Router::new(
        &net,
        ManualClock::new(0),
        vec![
            Endpoint::new("https://a.op1.example", "op1", Caps::parse(&["quorum"]).unwrap(), 100),
            Endpoint::new("https://b.op2.example2", "op2", Caps::parse(&["quorum"]).unwrap(), 100),
        ],
        RouterConfig::default(),
    )
    .unwrap();
    let pool_pin = ProgramPin {
        program_id: pool_id,
        elf_len: pool_elf.len() as u32,
        elf_sha256: Sha256::digest(&pool_elf).into(),
    };
    let esc_pin =
        ProgramPin { program_id: esc_id, elf_len: esc_elf.len() as u32, elf_sha256: Sha256::digest(&esc_elf).into() };
    let esc_dep = EscrowDeployment::new(esc_id, 0, Pubkey([0; 32])).unwrap();
    let pins = Pins::devnet_override(pool_pin, esc_pin, esc_dep).unwrap();
    let verified = block_on(router.verify_pins(&pins)).unwrap();
    assert_eq!(EscrowDeployment::from_verified(&verified).unwrap(), esc_dep);
    assert_eq!(PoolAccounts::from_verified(&verified, Pubkey([9; 32])).program_id, pool_id);
    let params =
        SessionParams::from_verified(&verified, "dest".into(), Pubkey([3; 32]), escrow::T0Profile::Standard).unwrap();
    assert_eq!(params.deployment, esc_dep);
    // Mismatched deployment is refused by `create_verified`.
    let mut wrong = params.clone();
    wrong.deployment = EscrowDeployment::new(Pubkey([0x99; 32]), 0, Pubkey([0; 32])).unwrap();
    let root = WalletRoot::from_bytes([0x44; 64]);
    let mut rng = TestRng::new("verified-session");
    assert!(
        SwapSession::create_verified(
            MemWal::default(),
            *root.wal_key(),
            Role::Bob,
            terms(),
            0,
            None,
            &root.swap_seed(),
            &verified,
            &wrong,
            &mut rng
        )
        .is_err()
    );
}
