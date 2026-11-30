# Formal Gate: Picus, SMT Obligations, Circomspect

This directory holds the under-constraint and statement-soundness gate for `transact.circom` (`PROTOCOL_POOL.md` Section 13).

| Path | Contents |
| :--- | :--- |
| `run_picus.sh` | Driver. It compiles every target with `circom --O0 --r1cs --sym`, generates and runs the SMT obligations, then runs Picus with `cvc5` and `z3` |
| `harness/` | One Picus target per template, plus I/O-polarity harnesses for the templates without Circom outputs |
| `smt/gen_smt.mjs` | Writes SMT-LIB obligations from the compiled R1CS and symbol files (dependency-free) |
| `smt/run_smt.mjs` | Runs them: every goal must be `unsat`, every sanity twin `sat` |
| `circomspect_gate.mjs`, `circomspect_reviewed.tsv` | Circomspect gate with a reviewed-warning allowlist (also run by `scripts/ci.sh`) |
| `test_mutations.sh` | Anti-vacuity gate: 16 injected circuit bugs, each of which must make its expected checks fail |

```sh
bash picus/run_picus.sh              # full gate
bash picus/run_picus.sh --quick      # skip the four transact_io Picus runs and the 256 Transact Merkle steps
bash picus/test_mutations.sh         # control run plus 16 mutations (jobs 1, 8G cap per solver call)
bash picus/test_mutations.sh --only T07   # rerun one mutation; other saved logs are kept
node picus/circomspect_gate.mjs
```

Requirements: Racket, a Picus checkout (`PICUS_HOME`, default `/opt/dev/picus/Picus`), `cvc5` with finite-field support (`CVC5_BIN`), `z3` (`Z3_BIN`), `circom 2.2.3`, Node.js `>= 20`. Outputs go to `build/picus/` and `build/mutations/` and are never committed.

**Resource guards.**
- `SOLVER_MEM_MAX` (for example `8G`; `test_mutations.sh` sets `8G`) runs every single Picus run and SMT solver call in its own `systemd-run --user --scope -p MemoryMax=... -p MemorySwapMax=${SOLVER_SWAP_MAX:-2G}`, so a runaway solver kills only itself. Without a working `systemd-run --user` (for example in CI), runs are uncapped, and the driver says so.
- `PICUS_WALL_TIMEOUT` (default 600 s, `0` disables) bounds each Picus run; a run that ignores the signal is killed 10 s later.
- Counts are pinned. The driver requires exactly one result row per Picus target (28 rows, 27 gating; 24 with `--quick`), and the SMT generator and runner require exactly 327 obligations and 688 solver checks (71 and 176 with `--quick`). A missing row or obligation fails the gate.
- Each `transact_io` Picus run executes alone, whatever `--jobs` is, because a single run can peak near 14 GiB.
- A timeout or cap kill is never `safe`, and never counts as an expected mutation detector.

## 1. Picus Targets

Picus proves that the target signals are uniquely determined by the Picus inputs. Weak mode targets the Circom outputs. Strong mode (`--strong`) targets every wire.

| Target | Picus inputs | Picus outputs | Modes |
| :--- | :--- | :--- | :--- |
| `poseidon2`, `poseidon4` | `inputs[]` | `out` | strong |
| `num2bits64`, `num2bits32` | `in` | `out[]` | strong |
| `merkle32` | `leaf`, `path_elements[32]`, `path_bits[32]` | `root` | strong |
| `input_note_and_nullifier` | all note inputs | `nf` | strong |
| `outputs_or_terminal_exit` | output-note inputs, `is_terminal_exit` | `cm_0`, `cm_1` | strong |
| `ext_hash_quadratic_pin` | `ext_hash` | `extHashSquare` | strong |
| `distinct_nullifiers` | `nf_0`, `nf_1` | none (`inv_nf_diff` is internal) | strong only |
| `amounts_and_conservation_io` | `packed_amounts`, `in_0`, `in_1`, `out_0` | `public_in`, `public_out`, `fee`, `out_1` | weak, strong |
| `amounts_unpack_io` | `packed_amounts` | `public_in`, `public_out`, `fee` | weak |
| `transact_io` | 7 public inputs plus the free private witness | `public_in`, `public_out`, `fee`, `out_1` | weak, strong |

**Anti-vacuous I/O polarity.** `AmountsAndConservation`, `DistinctNullifiers` and `Transact(32)` have no Circom outputs, so weak mode on them would have an empty target set and be vacuously safe.
- The `*_io` harnesses make the public statement signals Picus inputs. The semantic signals become Picus outputs that carry only an unconstrained `<--` hint, so all their constraints come from the template under test.
- `distinct_nullifiers` runs in strong mode only.
- The direction that needs Poseidon injectivity (public `nf_i`, `cm_j` to witness) is proven by the SMT obligations below.

**Compositional precondition.** `transact_io` strong mode runs with Picus precondition `[["unique", W]]`, where `W` is the wire index of `main.t.distinct.inv_nf_diff` read from the symbol file. This is sound because `inv_nf_diff` is internal to `DistinctNullifiers`, whose inputs are Picus inputs of `transact_io`, and `distinct_nullifiers` is strongly safe on its own. Picus propagates every other wire of the composed circuit by itself. It cannot redo that single field-inverse query inside the full `2 x 19,467`-row system within 30 minutes.

`z3` has no finite-field theory. Its `distinct_nullifiers` run is informational, since the field inverse needs primality reasoning, and S4 covers it with `cvc5`.

## 2. SMT Obligations

Every obligation is a goal file (negated property, must be `unsat`). Each obligation also has a sanity twin: the same system without the goal, which must be `sat`, so that no `unsat` comes from an inconsistent encoding. Sanity runs on `cvc5`; a single model is enough.

| ID | Theory | Solvers | Property |
| :--- | :--- | :--- | :--- |
| `s1` | `QF_FF` | cvc5 | `x * (x - 1) = 0` implies `x in {0, 1}` (justifies the boolean rows in the integer encodings) |
| `s2a` | `QF_LIA` | cvc5, z3 | all 7 amounts lie in `[0, 2^64)` as integers |
| `s2b` | `QF_LIA` | cvc5, z3 | `packed_amounts = public_in + public_out * 2^64 + fee * 2^128` exactly over Z |
| `s2c` | `QF_LIA` | cvc5, z3 | conservation `in_0 + in_1 + public_in = out_0 + out_1 + public_out + fee` exactly over Z |
| `s3`, `s3b`, `s3c` | `QF_LIA` / `QF_UFLIA` | cvc5, z3 | `leaf_index < 2^32` in `Num2Bits(32)`, `InputNoteAndNullifier(32)` and both inputs of `Transact(32)` |
| `s4` | `QF_FF` | cvc5 | `DistinctNullifiers` is unsatisfiable when `nf_0 = nf_1` |
| `s5a` | `QF_UFLIA` | cvc5, z3 | `(cm_0, cm_1, is_terminal_exit)` determine `out_j` (and `pk_out_j`, `blind_out_j` when not exiting) |
| `s5b` | `QF_UFLIA` | cvc5, z3 | `(root, nf, is_dummy)` determine `amount`, plus `dummy_nonce` (dummy) or `sk`, `blind_in`, `leaf_index` and all 32 path elements (real) |
| `s5c` | `QF_UFLIA` | cvc5, z3 | `Transact(32)`, all 8 flag cases: the 7 public inputs determine every amount, every real-note opening and path, every dummy nonce and every non-exit output opening |
| `s5d`, `s5e`, `s5f` | `QF_UFLIA` | cvc5, z3 | cross-flag: the public statement determines the flag case itself (`is_terminal_exit` from `cm_j`; `is_dummy` from `nf`; all three flags of `Transact(32)`), under the two ground assumptions of precondition 4 below |
| `s6a` to `s6e` | `QF_UFLIA` | cvc5, z3 | statement rules: terminal exit zeroes outputs and commitments; otherwise `cm_j` is the Poseidon commitment of `(out_j, pk_out_j, blind_out_j)`; a dummy has `amount = 0` and the dummy nullifier; a real input is in the tree under `root` and uses the real nullifier |
| `s7a` to `s7c` | `QF_FF` | cvc5 | the R1CS forces `is_dummy_0`, `is_dummy_1` and `is_terminal_exit` into `{0, 1}` |
| `s8` | `QF_UFLIA` | cvc5, z3 | Merkle child order of Section 9 at every level (`bit = 0`: node left; `bit = 1`: node right) |
| `s9a` to `s9c` | `QF_UFLIA` | cvc5, z3 | statement completeness per template: `owner_pk = Poseidon(2)([DOMAIN_PK, sk])`, `cm_in = Poseidon(4)([DOMAIN_CM, amount, owner_pk, blind_in])`, and every remaining `DOMAIN_*` first input (`nfReal`, `nfDummy`, `raw0`, `raw1`) |
| `s9d` | `QF_UFLIA` | cvc5, z3 | `leaf_index = sum_k 2^k * merkle.path_bits[k]` exactly over Z |
| `s9e` to `s9g` | `QF_UFLIA` | cvc5, z3 | `Transact(32)` composition: 104 wiring equalities (note amounts, `sk`, `root`, `nf_i`, output and `raw_j` amounts, `cm_j`, amounts ports, pin), both note openings and all `DOMAIN_*` inputs inside the composition, and `in_i`, `out_j` and the four commitment amount slots in `[0, 2^64)` |

**Encoding.** In `QF_LIA` and `QF_UFLIA`, each wire is an integer in `[0, r)`. Each R1CS row is read modulo `r`, either as a plain equation (when the row's interval only allows a zero multiple of `r`) or as `sum = r * k` with a bounded integer `k`. A row that is affine in one boolean wire becomes a two-branch disjunction. Everything else is either dropped (only rows on the explicitly allowed signals `inv_nf_diff` and `extHashSquare`) or makes generation fail. Dropping rows is sound for every obligation here, because it only enlarges the solution set.

**Handoff preconditions** (`CIRCUIT_CONSTRAINTS.md` Section 7):

1. *Poseidon as an uninterpreted injective function.*
   - In `s5`, `s6` and `s8`, each `Poseidon(n)` instance loses its internal rows. The generator checks that exactly the standalone row count is dropped.
   - The instance becomes `out = P_n(inputs)` with inverse axioms `I_n_k(P_n(inputs)) = inputs[k]`.
   - Functionality is the Picus result on `poseidon2` and `poseidon4`. Injectivity is the collision-resistance assumption.
2. *Boolean Merkle path bits.*
   - `MerkleRoot` uniqueness does not need them (Picus `merkle32`).
   - Binding does: `s8` and `s5b` take the bits from `Num2Bits(32)` inside `InputNoteAndNullifier(32)`. Their boolean rows are kept, booleanity propagates over the wiring equalities, and Picus `num2bits32` plus `s3b` close the argument.
3. *64-bit amounts at composition.*
   - `s2a` to `s2c` are on `AmountsAndConservation`.
   - In `s5c` and `s6e`, the range rows are replaced by the contract `(public_in, public_out, fee) = U_k(packed_amounts)`, which is the Picus result on `amounts_unpack_io`.

4. *Cross-flag preconditions.*
   - `s5a` to `s5c` fix the same flag values in both witness copies, so on their own they only show uniqueness within one flag case.
   - `s5d` to `s5f` leave the flags free in both copies and prove that two witnesses of one public statement cannot disagree on a flag. They need two cryptographic assumptions beyond single-arity injectivity, asserted only on the ground Poseidon applications of the two copies:
     - cross-arity claw-freeness: a real nullifier `Poseidon(4)(...)` never equals a dummy nullifier `Poseidon(2)(...)`;
     - zero-preimage resistance: an output commitment `Poseidon(4)([DOMAIN_CM, ...])` is never `0`, the terminal-exit value of `cm_j`.
   - Their sanity twins keep the assumptions, which shows that the assumptions are consistent with the system. Without the assumptions each goal is `sat`.

**Merkle induction.** The real-input path obligations are split by level so they stay tractable.
- The base case is `node[32] = root`.
- Step `k` assumes `node[k + 1]` is equal in both copies and proves that `node[k]` and `path_elements[k]` are equal.
- Every step runs on the same full abstracted system.

## 3. Mutation Gate

`test_mutations.sh` first checks that an unmutated copy passes every layer. It then injects 16 bugs:
- booleanity removed;
- a 64-bit range check removed;
- the `packed_amounts` constraint removed;
- `nf_0 != nf_1` removed;
- the terminal zero-output removed;
- the terminal `cm_1` mux removed;
- the `ext_hash` pin removed;
- the `is_dummy` booleanity removed;
- the dummy zero-amount removed;
- `dummy_nonce` zeroed;
- `sk` zeroed;
- the Merkle selector broken;
- the root check removed;
- the leaf index widened to 33 bits;
- `owner_pk` derived from `blind_in` instead of `sk`;
- the second input note opened with `in_0` instead of `in_1`.

Each must make its listed primary detectors fail with a genuine result: a Picus `UNSAFE`, an SMT `sat`, Circomspect, or `vk-check` against the committed key. For the pin mutation, the detector is the R1CS-level check that `ext_hash` has its exact quadratic-pin constraint (tag `vk-check-public-usage`). For the last two, which no uniqueness check sees, the detectors are the statement-completeness goals `s9a`, `s9f` and `s9e`.

A full run starts from an empty `build/mutations/`. `--only ID` clears only `build/mutations/ID` and appends to `summary.log`.

The regenerated-key layer is informational. `snarkjs groth16 setup` appends one padding row per public input, so `vk.ic[7]` stays non-zero even when `ext_hash` occurs in no circuit constraint. Picus timeouts and memory-cap kills are tagged `picus-nonsafe:`, and SMT timeouts `smt-nonanswer:`. They fail the gate but never satisfy an expected detector. Per-mutation logs go to `build/mutations/`.
