// SPDX-License-Identifier: MIT OR Apache-2.0
//! Phase 3.5 additions used by the web wallet: off-chain envelope detection
//! (`MIRROR_AND_REGISTRY.md` Section 8.1), the quorum diversity count
//! (Section 5.4) and the funding transfer instruction.

use ed25519_dalek::{Signer, SigningKey};
use parnote_sdk_core::{
    keys::external::{
        DerivationSignatureKind, Network, classify_derivation_signature, derivation_message,
        offchain_envelope_candidates,
    },
    rpc::max_diverse_legs,
    solana::{build::system_transfer_ix, pubkey::Pubkey},
};

fn key(b: u8) -> (SigningKey, Pubkey) {
    let sk = SigningKey::from_bytes(&[b; 32]);
    let pk = Pubkey(sk.verifying_key().to_bytes());
    (sk, pk)
}

#[test]
fn envelope_detection_distinguishes_raw_envelope_and_invalid() {
    let (sk, wallet) = key(1);
    let pool = Pubkey([9; 32]);
    let msg = derivation_message(&wallet, Network::Devnet, &pool);
    let raw = sk.sign(&msg).to_bytes();
    assert_eq!(classify_derivation_signature(&wallet, &raw, Network::Devnet, &pool), DerivationSignatureKind::Raw);
    for env in offchain_envelope_candidates(&msg, &wallet) {
        let s = sk.sign(&env).to_bytes();
        assert_eq!(
            classify_derivation_signature(&wallet, &s, Network::Devnet, &pool),
            DerivationSignatureKind::OffchainEnvelope
        );
        // Bound to the network: the same envelope signature is invalid for mainnet.
        assert_eq!(
            classify_derivation_signature(&wallet, &s, Network::MainnetBeta, &pool),
            DerivationSignatureKind::Invalid
        );
    }
    let (_, other) = key(2);
    assert_eq!(classify_derivation_signature(&other, &raw, Network::Devnet, &pool), DerivationSignatureKind::Invalid);
    // Legacy header layout: domain, version 0, format, u16 length, message.
    let env = &offchain_envelope_candidates(&msg, &wallet)[2];
    assert_eq!(env[16], 0);
    assert_eq!(env[17], 1);
    assert_eq!(u16::from_le_bytes([env[18], env[19]]) as usize, msg.len());
}

#[test]
fn max_diverse_legs_needs_distinct_operators_and_hosts() {
    let l = |o: &str, u: &str| (o.to_string(), u.to_string());
    assert_eq!(max_diverse_legs(&[]).unwrap(), 0);
    assert_eq!(max_diverse_legs(&[l("a", "https://x.example.org")]).unwrap(), 1);
    assert_eq!(max_diverse_legs(&[l("a", "https://x.example.org"), l("b", "https://y.example.org")]).unwrap(), 1);
    assert_eq!(max_diverse_legs(&[l("a", "https://x.example.org"), l("b", "https://x.other.net")]).unwrap(), 2);
    assert_eq!(max_diverse_legs(&[l("a", "https://x.example.org"), l("a", "https://x.other.net")]).unwrap(), 1);
    // Augmenting path beats greedy pairing.
    assert_eq!(
        max_diverse_legs(&[l("a", "https://one.org"), l("a", "https://two.org"), l("b", "https://one.org")]).unwrap(),
        2
    );
    // Shared hosting suffixes keep one more label (distinct owners).
    assert_eq!(max_diverse_legs(&[l("a", "https://p.workers.dev"), l("b", "https://q.workers.dev")]).unwrap(), 2);
    assert!(max_diverse_legs(&[l("a", "ftp://x.org")]).is_err());
}

#[test]
fn system_transfer_instruction_layout_and_refusals() {
    let (_, from) = key(3);
    let (_, to) = key(4);
    let ix = system_transfer_ix(&from, &to, 1_500).unwrap();
    assert_eq!(ix.program_id, Pubkey([0; 32]));
    assert_eq!(ix.data[..4], 2u32.to_le_bytes());
    assert_eq!(ix.data[4..], 1_500u64.to_le_bytes());
    assert_eq!(ix.accounts.len(), 2);
    assert!(system_transfer_ix(&from, &to, 0).is_err());
    assert!(system_transfer_ix(&from, &from, 1).is_err());
}
