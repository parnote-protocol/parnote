# Parnote EVM Contracts

The Parnote v2.3 EVM foundation for Ethereum L1 and Base L2: the shielded pools, the secp256k1 swap escrows, the maker bond and the LUSD redemption adapter. Immutable contracts, no owner, no admin, no pause, no proxy.

- **License:** `MIT OR Apache-2.0` ([`LICENSE-MIT`](LICENSE-MIT), [`LICENSE-APACHE`](LICENSE-APACHE)); see [`../../LICENSING.md`](../../LICENSING.md).
- **Specifications:** [`../../spec/evm/`](../../spec/evm/) (`01` pool, `02` secp256k1 escrow, `03` bond, `05` LUSD redeem adapter; `04` Ed25519 escrow is a later task).
- **Circuit:** `circuits/transact.circom`, unchanged. One verifying key serves Solana, Ethereum L1 and Base L2 (`vkSha256() = 0x7af6dfd8df92c86e90214759290486dafa0b74d67aae6290eca0f3cfb401c791`, equal to the 960 bytes embedded in the Solana pool).
- **Status:** pre-freeze, `DEVNET_TEST_ONLY` verifying key and `DEVNET_TEST_ONLY` deployer-fee recipient. Not deployed anywhere.

## 1. Contracts

| Contract | Path | Chains | Fee |
| :--- | :--- | :--- | :--- |
| `ParnotePool` (`P[ETH]`) | `src/pool/ParnotePool.sol` | L1, Base | `0 bps` |
| `ParnotePoolLUSD` (`P[LUSD]`) | `src/pool/ParnotePoolLUSD.sol` | L1 only | `0 bps` |
| `ParnoteEscrowSecp256k1` | `src/escrow/ParnoteEscrowSecp256k1.sol` | L1, Base | `5 bps` on `Claimed` |
| `ParnoteEscrowSecp256k1LUSD` | `src/escrow/ParnoteEscrowSecp256k1LUSD.sol` | L1 only | `5 bps` on `Claimed` |
| `ParnoteBond` | `src/bond/ParnoteBond.sol` | L1, Base | `0 bps` |
| `ParnoteRedeemAdapter` | `src/adapters/ParnoteRedeemAdapter.sol` | L1 only | `0 bps` |

Shared cores: `src/pool/PoolCore.sol` (tree, root ring, nullifiers, Groth16, `ext_hash`, TVL cap, lock) and `src/escrow/EscrowCoreSecp256k1.sol` (terms, `terms_hash`, state machine, `mulBaseEq`, fee accrual, lock). The leaves only move value. Production code has no external dependency; `src/lib/TokenLib.sol` holds the narrow ERC-20 helpers with exact return-data checks.

Generated sources (do not edit by hand; `node tools/gen_sources.mjs` regenerates them from `circuits/`):

- `src/crypto/PoseidonBN254.sol`: circomlib Poseidon(2) in the sparse partial-round form with lazy reduction;
- `src/crypto/MerkleZeros.sol`: `ZEROS[1..31]` as one 992-byte table and `ZEROS[32]`;
- `src/crypto/VerifyingKey.sol`: the verifying key in EIP-197 order;
- `test/utils/PoseidonRef.sol`: the plain-round reference used by the differential tests.

## 2. Build Settings

`foundry.toml` pins `solc 0.8.28`, `evm_version = "cancun"`, `via_ir = true`, the optimizer (`200` runs), `bytecode_hash = "none"` and `cbor_metadata = false`. Runtime code is therefore independent of source formatting and comments, and the shared contracts have identical runtime code on chain ids `1`, `11155111`, `8453` and `84532` (`test/deploy/Create2Identity.t.sol`).

## 3. Commands

```sh
cd chains/evm
bash scripts/install_deps.sh         # forge-std v1.18.0 at a pinned commit (test-only) into lib/
bash scripts/check_evm.sh            # every gate
forge test                           # all suites
forge build --sizes --skip test --skip script
forge snapshot                       # .gas-snapshot; the gas suite also writes snapshots/evm.json
python3 -I scripts/scan_forbidden.py # forbidden keywords (source) and opcodes (runtime code)
PARNOTE_COUNT_HITS=1 FOUNDRY_INVARIANT_RUNS=128 FOUNDRY_INVARIANT_DEPTH=50 forge test --match-contract ParnoteInvariants -vv
L2_MEDUSA=1 bash scripts/fuzz_l2_negative_control.sh # 5 injected bugs; Foundry and Medusa must catch all 5
medusa fuzz --config medusa.json --workers 4 --timeout 60 # Medusa smoke (needs crytic-compile; GCP: --workers 24)
```

The Stage B stateful differential fuzzer lives in `test/invariant/`: `ReferenceModel.sol` (independent shadow model), `ParnoteInvariantHandler.sol` (bounded actions over all ten contracts with step-by-step differential checks), `ParnoteInvariants.t.sol` (Foundry `StdInvariant`) and `MedusaHarness.sol` (Medusa `property_*` entry point). See `reports/TASK33_EVM_STATEFUL_FUZZ_REPORT.md`.

`scripts/check_evm.sh BASE_REF` additionally requires `git diff BASE_REF -- chains/solana/ circuits/ sdk/ maker/ walletd/ tests/` to be empty.

## 4. Real-Proof Fixtures

`test/fixtures/*.json` hold real Groth16 proofs made with the `DEVNET_TEST_ONLY` proving key for fixed test addresses, timestamps and chain id `31337`. Regenerate with `node tools/gen_fixtures.mjs` after `circuits/scripts/build.sh`; it needs `snarkjs 0.7.x` on the global npm path and the proving key at `../.cache/ptau/transact_DEVNET_TEST_ONLY.zkey` relative to the repository root (override with `PARNOTE_ZKEY`). The vector files `spec/vectors/evm_escrow_secp_v1_vectors.json` and `spec/vectors/evm_abi_v1.json` come from `tools/gen_vectors.mjs` and `tools/gen_abi_vectors.sh`.

## 5. Deployment

`script/DeployDeterministic.s.sol` deploys through the deterministic deployment proxy `0x4e59b44847b379578588920cA78FbF26c0B4956C` with the salts of the specifications (`SHA256("parnote-evm-pool-v1")`, `SHA256("parnote-evm-escrow-secp-v1")`, `SHA256("parnote-evm-bond-v1")`, and for the L1-only LUSD set `SHA256("parnote-evm-pool-lusd-v1")`, `SHA256("parnote-evm-escrow-secp-lusd-v1")`, `SHA256("parnote-evm-redeem-adapter-v1")`). It refuses the LUSD set outside chain ids `1` and `11155111`. No live deployment is part of this phase.

Before any freeze, the maintainer replaces `DEPLOYER_FEE_RECIPIENT` in `src/config/DeployerFeeConfig.sol` and the `DEVNET_TEST_ONLY` verifying key with the public-ceremony key. Both change the pinned addresses and runtime code hashes.
