// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `parnote-escrow-secp256k1` adapter (`ESCROW_SECP256K1.md`, v2.3
//! pre-freeze draft): Taproot Key-Handover swaps between native `SOL` and
//! Bitcoin or Litecoin. Off chain only; byte-identical to the on-chain crate.
//!
//! | Module | Content | Spec |
//! | :--- | :--- | :--- |
//! | [`terms`] | `SwapTermsSecp256k1` (316 B), `terms_hash`, PDAs, open guards | 3, 4, 6.1 |
//! | [`state`] | `EscrowStateFull` (448 B) and `EscrowStateSettled` (312 B) strict codecs | 5 |
//! | [`ix`] | the 12 instruction builders | 6 |
//! | [`curve`] | points, BIP340, BIP327 `KeyAgg`, Tapleaf, tweak, `d_Q`, PoK | 4, 8, 8.2, 8.6 |
//! | [`bech32`] | BIP173 / BIP350 segwit addresses | 8.7 |
//! | [`btc`] | transactions, BIP341 sighash, key-path and CLTV sweeps | 8.7 |
//! | [`derive`] | seed-only derivation of `u_a`, `u_b`, `bob_refund_sk` (roles 5, 6) | 8.2 |
//! | [`rules`] | Section 8.1 / 8.3 / 8.4 signing guards and the WAL schema | 8.1, 8.3, 8.4 |
//! | [`recovery`] | seed-only recovery engine | 8.5 |

pub mod bech32;
pub mod btc;
pub mod curve;
pub mod derive;
pub mod ix;
pub mod recovery;
pub mod rules;
pub mod state;
pub mod terms;

use crate::error::{Result, err};

/// The adapter identifier bound into WAL headers and key derivation.
pub const ADAPTER_ID: &str = "escrow-secp256k1";

/// Key-derivation roles of this adapter (`MIRROR_AND_REGISTRY.md` Section 8.2
/// reserved them; `ESCROW_SECP256K1.md` Section 8.2 assigns them):
/// `5` = `alice_refund_auth` and `u_a`, `6` = `bob_claim_auth`, `u_b` and `bob_refund_sk`.
pub const KEY_ROLES: [u32; 2] = [ROLE_ALICE, ROLE_BOB];
pub const ROLE_ALICE: u32 = 5;
pub const ROLE_BOB: u32 = 6;

/// The target chain of a network row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TargetChain {
    Bitcoin,
    Litecoin,
}

impl TargetChain {
    /// Nominal block interval in seconds (MTP lag is about 6 intervals).
    pub fn block_interval_s(&self) -> u32 {
        match self {
            TargetChain::Bitcoin => 600,
            TargetChain::Litecoin => 150,
        }
    }

    /// SDK and maker claim-window floor (Section 3: `>= 1_800` s LTC, `>= 3_600` s BTC).
    pub fn claim_window_floor_s(&self) -> u32 {
        match self {
            TargetChain::Bitcoin => 3_600,
            TargetChain::Litecoin => 1_800,
        }
    }
}

/// One row of the Section 8.7 network table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TargetNetwork {
    pub chain_tag: &'static str,
    pub network: &'static str,
    /// Genesis block hash in `getblockhash 0` display order (the `target_network_id` bytes).
    pub target_network_id: [u8; 32],
    pub hrp: &'static str,
    pub chain: TargetChain,
    pub mainnet: bool,
    /// Whether this SDK release opens new swaps on the row. Mainnet rows stay
    /// disabled until the adapter is frozen and audited; recovery and exits
    /// never depend on this flag.
    pub enabled: bool,
}

const fn hex_nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("lowercase hex"),
    }
}

const fn h32(s: &str) -> [u8; 32] {
    let b = s.as_bytes();
    assert!(b.len() == 64);
    let mut o = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        o[i] = (hex_nibble(b[2 * i]) << 4) | hex_nibble(b[2 * i + 1]);
        i += 1;
    }
    o
}

const fn row(
    chain_tag: &'static str,
    network: &'static str,
    genesis: &str,
    hrp: &'static str,
    chain: TargetChain,
    mainnet: bool,
) -> TargetNetwork {
    TargetNetwork { chain_tag, network, target_network_id: h32(genesis), hrp, chain, mainnet, enabled: !mainnet }
}

/// The Section 8.7 network table.
pub const NETWORKS: &[TargetNetwork] = &[
    row(
        "bitcoin:BTC",
        "mainnet",
        "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
        "bc",
        TargetChain::Bitcoin,
        true,
    ),
    row(
        "bitcoin:tBTC",
        "testnet3",
        "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943",
        "tb",
        TargetChain::Bitcoin,
        false,
    ),
    row(
        "bitcoin:tBTC",
        "testnet4",
        "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043",
        "tb",
        TargetChain::Bitcoin,
        false,
    ),
    row(
        "bitcoin:tBTC",
        "regtest",
        "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206",
        "bcrt",
        TargetChain::Bitcoin,
        false,
    ),
    row(
        "bitcoin:sBTC",
        "signet",
        "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6",
        "tb",
        TargetChain::Bitcoin,
        false,
    ),
    row(
        "litecoin:LTC",
        "mainnet",
        "12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2",
        "ltc",
        TargetChain::Litecoin,
        true,
    ),
    row(
        "litecoin:tLTC",
        "testnet4",
        "4966625a4b2851d9fdee139e56211a0d88575f59ed816ff5e6a63deb4e3e29a0",
        "tltc",
        TargetChain::Litecoin,
        false,
    ),
    row(
        "litecoin:tLTC",
        "regtest",
        "530827f38f93b43ed12af0b3ad25a288dc02ed74d6d7857862df51fc56c416f9",
        "rltc",
        TargetChain::Litecoin,
        false,
    ),
];

/// The supported row for an `(asset_chain_tag, target_network_id)` pair, for
/// recovery and exits. An unknown pair aborts: the SDK never guesses a chain.
pub fn network_for(chain_tag: &str, target_network_id: &[u8; 32]) -> Result<&'static TargetNetwork> {
    NETWORKS
        .iter()
        .find(|n| n.chain_tag == chain_tag && n.target_network_id == *target_network_id)
        .ok_or_else(|| err!(Refused, "unsupported secp256k1 target network for {chain_tag}"))
}

/// The row for new risk entry: refuses rows this release does not enable (mainnet).
pub fn enabled_network_for(chain_tag: &str, target_network_id: &[u8; 32]) -> Result<&'static TargetNetwork> {
    let n = network_for(chain_tag, target_network_id)?;
    if !n.enabled {
        return Err(err!(Refused, "{chain_tag} {} is not enabled in this SDK release", n.network));
    }
    Ok(n)
}

impl crate::adapters::AdapterId for rules::SecpWalRecord {
    const ADAPTER_ID: &'static str = ADAPTER_ID;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_table_is_unique_and_gated() {
        for (i, a) in NETWORKS.iter().enumerate() {
            for b in &NETWORKS[i + 1..] {
                assert_ne!(a.target_network_id, b.target_network_id);
            }
            assert_eq!(a.enabled, !a.mainnet);
            assert!(a.chain_tag.starts_with(match a.chain {
                TargetChain::Bitcoin => "bitcoin:",
                TargetChain::Litecoin => "litecoin:",
            }));
        }
        let btc_main = NETWORKS[0].target_network_id;
        assert!(network_for("bitcoin:BTC", &btc_main).is_ok());
        assert!(enabled_network_for("bitcoin:BTC", &btc_main).is_err());
        assert!(network_for("bitcoin:tBTC", &btc_main).is_err(), "tag and network must agree");
        assert!(enabled_network_for("litecoin:tLTC", &NETWORKS[6].target_network_id).is_ok());
    }
}
