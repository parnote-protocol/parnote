--------------------------- MODULE escrow_two_chain ---------------------------
(***************************************************************************)
(* SPDX-License-Identifier: CC0-1.0                                        *)
(*                                                                         *)
(* Parnote v3 two-chain atomic swap model (Gate 0).                        *)
(*                                                                         *)
(* Solana: parnote-escrow-ed25519 state machine (ESCROW_ED25519.md).       *)
(* Zephyr: Bob's lock tx (mempool, confirmations, reorg below K), a        *)
(* reused view-only wallet2 whose confirmation count can go stale across   *)
(* a reorg, and daemon /get_transactions facts.                            *)
(* Actors: honest or malicious Alice (SOL locker, holds s_a) and Bob       *)
(* (ZPH locker, holds s_b), chosen nondeterministically; a same-block      *)
(* (Jito) front-runner that sees every broadcast secret immediately; one   *)
(* crash per honest party followed by seed-only recovery from EscrowState. *)
(*                                                                         *)
(* Time is discrete. One tick stands for 300 s. With the default config:   *)
(* MIN_CLAIM_WINDOW = MIN_REFUND_WINDOW = 4 ticks (1,200 s), SDK claim     *)
(* cutoff = 2 ticks (600 s), SDK refund cutoff = 3 ticks (900 s), SDK      *)
(* refund start delay = 1 tick (60 s rounded up), blockhash lifetime = 1   *)
(* tick (about 90 s rounded up).                                           *)
(*                                                                         *)
(* Mutation switches (all FALSE in escrow_two_chain.cfg) re-introduce a    *)
(* known-bad design so TLC demonstrates the corresponding counterexample.  *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS
    T0, TReady, ClaimWin, MinRefund,      \* open_swap parameters (ticks after open_ts = 0)
    K,                                    \* required daemon confirmations
    Expiry,                               \* recent_blockhash lifetime
    ClaimCutoff, RefundCutoff, RefundStart, \* SDK signing cutoffs
    DurableNonce,                         \* mutation: txs never expire (durable nonce)
    OverlapWindows,                       \* mutation: claim valid until T2 (unbounded claim)
    StaleWalletView,                      \* mutation: trust reused wallet2 confirmations
    NoRetention                           \* mutation: EscrowState closed at settle

ASSUME T0 >= 1 /\ T0 <= TReady /\ ClaimWin >= 1 /\ MinRefund >= 1 /\ K >= 1 /\ Expiry >= 1

T2   == TReady + ClaimWin + MinRefund     \* tightest t2 accepted by open_swap
TMax == T2 + 1
Min(a, b) == IF a < b THEN a ELSE b

Statuses == {"Open", "Ready", "Claimed", "Refunded", "Punished", "Cancelled"}
Live     == {"Open", "Ready"}

VARIABLES
    now,
    aliceHonest, bobHonest,
    esc, tcd, revealed, stateAlive,
    sol,                      \* "Vault", "Alice", "Bob"
    pubSa, pubSb,             \* secret visible to the world (mempool, failed tx, chain)
    aTx, aUntil, bTx, bUntil, \* pending transactions and their last landing tick
    zLock, zValid, zConf, wConf,
    zph,                      \* "BobWallet", "Split", "Alice", "Bob"
    aUp, bUp, aCrashed, bCrashed,
    aKeys, bKeys,             \* own secret derivable (seed + salt from EscrowState)
    aKnowSb, bKnowSa          \* honest party has learned the counterparty secret

vars == <<now, aliceHonest, bobHonest, esc, tcd, revealed, stateAlive, sol, pubSa, pubSb,
          aTx, aUntil, bTx, bUntil, zLock, zValid, zConf, wConf, zph,
          aUp, bUp, aCrashed, bCrashed, aKeys, bKeys, aKnowSb, bKnowSa>>

TypeOK ==
    /\ now \in 0..TMax
    /\ aliceHonest \in BOOLEAN /\ bobHonest \in BOOLEAN
    /\ esc \in Statuses /\ tcd \in 0..TMax /\ revealed \in {"none", "sa", "sb"}
    /\ stateAlive \in BOOLEAN /\ sol \in {"Vault", "Alice", "Bob"}
    /\ pubSa \in BOOLEAN /\ pubSb \in BOOLEAN
    /\ aTx \in {"none", "setready", "refund"} /\ bTx \in {"none", "claim", "punish"}
    /\ aUntil \in 0..TMax /\ bUntil \in 0..TMax
    /\ zLock \in {"none", "pool", "chain"} /\ zValid \in BOOLEAN
    /\ zConf \in 0..K /\ wConf \in 0..K
    /\ zph \in {"BobWallet", "Split", "Alice", "Bob"}
    /\ aUp \in BOOLEAN /\ bUp \in BOOLEAN /\ aCrashed \in BOOLEAN /\ bCrashed \in BOOLEAN
    /\ aKeys \in BOOLEAN /\ bKeys \in BOOLEAN /\ aKnowSb \in BOOLEAN /\ bKnowSa \in BOOLEAN

Init ==
    /\ now = 0
    /\ aliceHonest \in BOOLEAN /\ bobHonest \in BOOLEAN /\ (aliceHonest \/ bobHonest)
    /\ esc = "Open" /\ tcd = 0 /\ revealed = "none" /\ stateAlive = TRUE
    /\ sol = "Vault" /\ pubSa = FALSE /\ pubSb = FALSE
    /\ aTx = "none" /\ aUntil = 0 /\ bTx = "none" /\ bUntil = 0
    /\ zLock = "none" /\ zValid = FALSE /\ zConf = 0 /\ wConf = 0 /\ zph = "BobWallet"
    /\ aUp = TRUE /\ bUp = TRUE /\ aCrashed = FALSE /\ bCrashed = FALSE
    /\ aKeys = TRUE /\ bKeys = TRUE /\ aKnowSb = FALSE /\ bKnowSa = FALSE

(***************************************************************************)
(* On-chain predicates (ESCROW_ED25519.md Section 6).                      *)
(***************************************************************************)
CanSetReady == esc = "Open" /\ now <= TReady
CanClaim    == esc = "Ready" /\ (IF OverlapWindows THEN now < T2 ELSE now < tcd)
CanRefund   == \/ (esc = "Open" /\ T0 <= now /\ now < T2)
               \/ (esc = "Ready" /\ tcd <= now /\ now < T2)
CanPunish   == esc \in Live /\ now >= T2
CanCancel   == esc \in Live /\ now < T2

Until == IF DurableNonce THEN TMax ELSE Min(now + Expiry, TMax)

\* Alice's lock verifier: full predicate (asset "ZPH", unlock_time 0, unique output, ...)
\* plus confirmations from daemon facts (spec) or from a reused wallet2 (mutation).
LockVerified ==
    /\ zValid
    /\ IF StaleWalletView THEN wConf >= K ELSE (zLock = "chain" /\ zConf >= K)

AliceKnowsSb == IF aliceHonest THEN aKnowSb ELSE pubSb
BobKnowsSa   == IF bobHonest THEN bKnowSa ELSE pubSa
AliceActive  == ~aliceHonest \/ aUp
BobActive    == ~bobHonest \/ bUp

(***************************************************************************)
(* Alice                                                                   *)
(***************************************************************************)
AliceMaySetReady ==
    IF aliceHonest THEN CanSetReady /\ LockVerified ELSE TRUE
AliceMayRefund ==
    IF aliceHonest
    THEN \/ (esc = "Open" /\ T0 <= now /\ now + RefundCutoff <= T2)
         \/ (esc = "Ready" /\ tcd + RefundStart <= now /\ now + RefundCutoff <= T2)
    ELSE TRUE

AliceSignSetReady ==
    /\ AliceActive /\ aTx = "none" /\ esc = "Open" /\ AliceMaySetReady
    /\ aTx' = "setready" /\ aUntil' = Until
    /\ UNCHANGED <<now, aliceHonest, bobHonest, esc, tcd, revealed, stateAlive, sol, pubSa, pubSb,
                   bTx, bUntil, zLock, zValid, zConf, wConf, zph, aUp, bUp, aCrashed, bCrashed,
                   aKeys, bKeys, aKnowSb, bKnowSa>>

\* Broadcasting refund(s_a) publishes s_a immediately (mempool / Jito searchers).
AliceSignRefund ==
    /\ AliceActive /\ aTx = "none" /\ esc \in Live /\ AliceMayRefund
    /\ (aliceHonest => aKeys)
    /\ aTx' = "refund" /\ aUntil' = Until /\ pubSa' = TRUE
    /\ UNCHANGED <<now, aliceHonest, bobHonest, esc, tcd, revealed, stateAlive, sol, pubSb,
                   bTx, bUntil, zLock, zValid, zConf, wConf, zph, aUp, bUp, aCrashed, bCrashed,
                   aKeys, bKeys, aKnowSb, bKnowSa>>

\* Landing does not need Alice's device. A failed tx changes nothing (but s_a is already public).
LandAlice ==
    /\ aTx # "none" /\ now <= aUntil
    /\ IF aTx = "setready" /\ CanSetReady
       THEN esc' = "Ready" /\ tcd' = Min(now + ClaimWin, TMax) /\ UNCHANGED revealed
       ELSE IF aTx = "refund" /\ CanRefund
            THEN esc' = "Refunded" /\ revealed' = "sa" /\ UNCHANGED tcd
            ELSE UNCHANGED <<esc, tcd, revealed>>
    /\ aTx' = "none" /\ aUntil' = 0
    /\ UNCHANGED <<now, aliceHonest, bobHonest, stateAlive, sol, pubSa, pubSb, bTx, bUntil,
                   zLock, zValid, zConf, wConf, zph, aUp, bUp, aCrashed, bCrashed,
                   aKeys, bKeys, aKnowSb, bKnowSa>>

ExpireAlice ==
    /\ aTx # "none" /\ now > aUntil
    /\ aTx' = "none" /\ aUntil' = 0
    /\ UNCHANGED <<now, aliceHonest, bobHonest, esc, tcd, revealed, stateAlive, sol, pubSa, pubSb,
                   bTx, bUntil, zLock, zValid, zConf, wConf, zph, aUp, bUp, aCrashed, bCrashed,
                   aKeys, bKeys, aKnowSb, bKnowSa>>

AliceObserve ==
    /\ aliceHonest /\ aUp /\ pubSb /\ ~aKnowSb
    /\ aKnowSb' = TRUE
    /\ UNCHANGED <<now, aliceHonest, bobHonest, esc, tcd, revealed, stateAlive, sol, pubSa, pubSb,
                   aTx, aUntil, bTx, bUntil, zLock, zValid, zConf, wConf, zph, aUp, bUp,
                   aCrashed, bCrashed, aKeys, bKeys, bKnowSa>>

\* Sweep the split output with s = s_a + s_b and the View-ECDH key v.
AliceSweep ==
    /\ AliceActive /\ (aliceHonest => aKeys) /\ AliceKnowsSb
    /\ zph = "Split" /\ zLock = "chain"
    /\ zph' = "Alice"
    /\ UNCHANGED <<now, aliceHonest, bobHonest, esc, tcd, revealed, stateAlive, sol, pubSa, pubSb,
                   aTx, aUntil, bTx, bUntil, zLock, zValid, zConf, wConf, aUp, bUp,
                   aCrashed, bCrashed, aKeys, bKeys, aKnowSb, bKnowSa>>

(***************************************************************************)
(* Bob                                                                     *)
(***************************************************************************)
BobMayClaim ==
    IF bobHonest THEN esc = "Ready" /\ now + ClaimCutoff <= tcd /\ zLock = "chain" /\ zValid
    ELSE TRUE
BobMayPunish ==
    IF bobHonest THEN esc \in Live /\ now >= T2 ELSE TRUE

BobSignClaim ==
    /\ BobActive /\ bTx = "none" /\ esc \in Live /\ BobMayClaim /\ (bobHonest => bKeys)
    /\ bTx' = "claim" /\ bUntil' = Until /\ pubSb' = TRUE
    /\ UNCHANGED <<now, aliceHonest, bobHonest, esc, tcd, revealed, stateAlive, sol, pubSa,
                   aTx, aUntil, zLock, zValid, zConf, wConf, zph, aUp, bUp, aCrashed, bCrashed,
                   aKeys, bKeys, aKnowSb, bKnowSa>>

BobSignPunish ==
    /\ BobActive /\ bTx = "none" /\ esc \in Live /\ BobMayPunish
    /\ bTx' = "punish" /\ bUntil' = Until
    /\ UNCHANGED <<now, aliceHonest, bobHonest, esc, tcd, revealed, stateAlive, sol, pubSa, pubSb,
                   aTx, aUntil, zLock, zValid, zConf, wConf, zph, aUp, bUp, aCrashed, bCrashed,
                   aKeys, bKeys, aKnowSb, bKnowSa>>

LandBob ==
    /\ bTx # "none" /\ now <= bUntil
    /\ IF bTx = "claim" /\ CanClaim
       THEN esc' = "Claimed" /\ revealed' = "sb"
       ELSE IF bTx = "punish" /\ CanPunish
            THEN esc' = "Punished" /\ UNCHANGED revealed
            ELSE UNCHANGED <<esc, revealed>>
    /\ bTx' = "none" /\ bUntil' = 0
    /\ UNCHANGED <<now, aliceHonest, bobHonest, tcd, stateAlive, sol, pubSa, pubSb, aTx, aUntil,
                   zLock, zValid, zConf, wConf, zph, aUp, bUp, aCrashed, bCrashed,
                   aKeys, bKeys, aKnowSb, bKnowSa>>

ExpireBob ==
    /\ bTx # "none" /\ now > bUntil
    /\ bTx' = "none" /\ bUntil' = 0
    /\ UNCHANGED <<now, aliceHonest, bobHonest, esc, tcd, revealed, stateAlive, sol, pubSa, pubSb,
                   aTx, aUntil, zLock, zValid, zConf, wConf, zph, aUp, bUp, aCrashed, bCrashed,
                   aKeys, bKeys, aKnowSb, bKnowSa>>

BobObserve ==
    /\ bobHonest /\ bUp /\ pubSa /\ ~bKnowSa
    /\ bKnowSa' = TRUE
    /\ UNCHANGED <<now, aliceHonest, bobHonest, esc, tcd, revealed, stateAlive, sol, pubSa, pubSb,
                   aTx, aUntil, bTx, bUntil, zLock, zValid, zConf, wConf, zph, aUp, bUp,
                   aCrashed, bCrashed, aKeys, bKeys, aKnowSb>>

\* Honest Bob locks a fully valid output once, only while Open and before T0.
\* Malicious Bob may lock at any time, with an invalid output (wrong asset, unlock_time, split).
BobLock ==
    /\ BobActive /\ zLock = "none" /\ zph = "BobWallet"
    /\ IF bobHonest
       THEN esc = "Open" /\ now < T0 /\ wConf = 0 /\ zValid' = TRUE
       ELSE zValid' \in BOOLEAN
    /\ zLock' = "pool" /\ zph' = "Split" /\ zConf' = 0
    /\ UNCHANGED <<now, aliceHonest, bobHonest, esc, tcd, revealed, stateAlive, sol, pubSa, pubSb,
                   aTx, aUntil, bTx, bUntil, wConf, aUp, bUp, aCrashed, bCrashed,
                   aKeys, bKeys, aKnowSb, bKnowSa>>

\* A new Zephyr block. A reused wallet2 keeps counting from its stored block height
\* even after the lock tx left the chain (KS2 Neg-7).
ZMine ==
    /\ (zLock # "none" \/ wConf > 0)
    /\ zLock' = IF zLock = "none" THEN "none" ELSE "chain"
    /\ zConf' = IF zLock = "none" THEN 0 ELSE Min(zConf + 1, K)
    /\ wConf' = Min(wConf + 1, K)
    /\ UNCHANGED <<now, aliceHonest, bobHonest, esc, tcd, revealed, stateAlive, sol, pubSa, pubSb,
                   aTx, aUntil, bTx, bUntil, zValid, zph, aUp, bUp, aCrashed, bCrashed,
                   aKeys, bKeys, aKnowSb, bKnowSa>>

\* Malicious Bob double-spends his lock before K confirmations (reorg depth < K by assumption A3).
BobReorg ==
    /\ ~bobHonest /\ zLock \in {"pool", "chain"} /\ zConf < K /\ zph = "Split"
    /\ zLock' = "none" /\ zConf' = 0 /\ zph' = "BobWallet"
    /\ UNCHANGED <<now, aliceHonest, bobHonest, esc, tcd, revealed, stateAlive, sol, pubSa, pubSb,
                   aTx, aUntil, bTx, bUntil, zValid, wConf, aUp, bUp, aCrashed, bCrashed,
                   aKeys, bKeys, aKnowSb, bKnowSa>>

BobSweepBack ==
    /\ BobActive /\ (bobHonest => bKeys) /\ BobKnowsSa
    /\ zph = "Split" /\ zLock = "chain"
    /\ zph' = "Bob"
    /\ UNCHANGED <<now, aliceHonest, bobHonest, esc, tcd, revealed, stateAlive, sol, pubSa, pubSb,
                   aTx, aUntil, bTx, bUntil, zLock, zValid, zConf, wConf, aUp, bUp,
                   aCrashed, bCrashed, aKeys, bKeys, aKnowSb, bKnowSa>>

(***************************************************************************)
(* Joint and settlement actions                                            *)
(***************************************************************************)
\* cancel_mutual carries no secret. Honest Bob co-signs only if no lock output exists.
CancelMutual ==
    /\ AliceActive /\ BobActive /\ CanCancel /\ aTx = "none" /\ bTx = "none"
    /\ (bobHonest => (zLock = "none" /\ zph = "BobWallet"))
    /\ esc' = "Cancelled"
    /\ UNCHANGED <<now, aliceHonest, bobHonest, tcd, revealed, stateAlive, sol, pubSa, pubSb,
                   aTx, aUntil, bTx, bUntil, zLock, zValid, zConf, wConf, zph, aUp, bUp,
                   aCrashed, bCrashed, aKeys, bKeys, aKnowSb, bKnowSa>>

Winner == IF esc \in {"Claimed", "Punished"} THEN "Bob" ELSE "Alice"

\* settle_public / settle_to_pool: deadline-free; needs only the winner's seed-derived auth key.
Settle ==
    /\ esc \notin Live /\ sol = "Vault"
    /\ IF Winner = "Alice" THEN AliceActive ELSE BobActive
    /\ sol' = Winner
    /\ stateAlive' = IF NoRetention THEN FALSE ELSE stateAlive
    /\ UNCHANGED <<now, aliceHonest, bobHonest, esc, tcd, revealed, pubSa, pubSb,
                   aTx, aUntil, bTx, bUntil, zLock, zValid, zConf, wConf, zph, aUp, bUp,
                   aCrashed, bCrashed, aKeys, bKeys, aKnowSb, bKnowSa>>

(***************************************************************************)
(* Crash and seed-only recovery (at most one crash per honest party)       *)
(***************************************************************************)
AliceCrash ==
    /\ aliceHonest /\ aUp /\ ~aCrashed
    /\ aUp' = FALSE /\ aCrashed' = TRUE /\ aKeys' = FALSE /\ aKnowSb' = FALSE
    /\ UNCHANGED <<now, aliceHonest, bobHonest, esc, tcd, revealed, stateAlive, sol, pubSa, pubSb,
                   aTx, aUntil, bTx, bUntil, zLock, zValid, zConf, wConf, zph, bUp, bCrashed,
                   bKeys, bKnowSa>>

\* Recovery reads (alice_salt, U_b, zeph_height_hint, revealed_scalar) from EscrowState.
AliceRecover ==
    /\ aliceHonest /\ ~aUp
    /\ aUp' = TRUE /\ aKeys' = stateAlive /\ aKnowSb' = (stateAlive /\ revealed = "sb")
    /\ UNCHANGED <<now, aliceHonest, bobHonest, esc, tcd, revealed, stateAlive, sol, pubSa, pubSb,
                   aTx, aUntil, bTx, bUntil, zLock, zValid, zConf, wConf, zph, bUp, aCrashed,
                   bCrashed, bKeys, bKnowSa>>

BobCrash ==
    /\ bobHonest /\ bUp /\ ~bCrashed
    /\ bUp' = FALSE /\ bCrashed' = TRUE /\ bKeys' = FALSE /\ bKnowSa' = FALSE
    /\ UNCHANGED <<now, aliceHonest, bobHonest, esc, tcd, revealed, stateAlive, sol, pubSa, pubSb,
                   aTx, aUntil, bTx, bUntil, zLock, zValid, zConf, wConf, zph, aUp, aCrashed,
                   aKeys, aKnowSb>>

BobRecover ==
    /\ bobHonest /\ ~bUp
    /\ bUp' = TRUE /\ bKeys' = stateAlive /\ bKnowSa' = (stateAlive /\ revealed = "sa")
    /\ UNCHANGED <<now, aliceHonest, bobHonest, esc, tcd, revealed, stateAlive, sol, pubSa, pubSb,
                   aTx, aUntil, bTx, bUntil, zLock, zValid, zConf, wConf, zph, aUp, aCrashed,
                   bCrashed, aKeys, aKnowSb>>

(***************************************************************************)
(* Time. Assumptions encoded as guards on Tick:                            *)
(* A1 an honest broadcast tx is included before its blockhash expires (no  *)
(*    censorship of an in-window tx); with DurableNonce it never expires,  *)
(*    so it can be withheld and landed late (the attack the rule prevents).*)
(* A2 an honest crashed Alice is back up by her last refund-signing tick.  *)
(* A4 honest Alice follows the SDK: she signs refund no later than         *)
(*    t2 - RefundCutoff when the swap is still Open or Ready.              *)
(***************************************************************************)
A1 == /\ ~(aliceHonest /\ aTx # "none" /\ aUntil = now)
      /\ ~(bobHonest /\ bTx # "none" /\ bUntil = now)
A2 == ~(aliceHonest /\ ~aUp /\ now + RefundCutoff >= T2)
A4 == ~(aliceHonest /\ aUp /\ aTx = "none" /\ esc \in Live /\ now + RefundCutoff = T2
         /\ (esc = "Open" \/ tcd + RefundStart <= now))

Tick ==
    /\ now < TMax /\ A1 /\ A2 /\ A4
    /\ now' = now + 1
    /\ UNCHANGED <<aliceHonest, bobHonest, esc, tcd, revealed, stateAlive, sol, pubSa, pubSb,
                   aTx, aUntil, bTx, bUntil, zLock, zValid, zConf, wConf, zph, aUp, bUp,
                   aCrashed, bCrashed, aKeys, bKeys, aKnowSb, bKnowSa>>

Next ==
    \/ Tick
    \/ AliceSignSetReady \/ AliceSignRefund \/ LandAlice \/ ExpireAlice \/ AliceObserve \/ AliceSweep
    \/ BobSignClaim \/ BobSignPunish \/ LandBob \/ ExpireBob \/ BobObserve \/ BobLock \/ BobSweepBack
    \/ ZMine \/ BobReorg \/ CancelMutual \/ Settle
    \/ AliceCrash \/ AliceRecover \/ BobCrash \/ BobRecover

\* Honest progress only; malicious actions get no fairness.
HonestAlice(A) == aliceHonest /\ A
HonestBob(B)   == bobHonest /\ B

Fairness ==
    /\ WF_vars(Tick) /\ WF_vars(LandAlice) /\ WF_vars(LandBob) /\ WF_vars(ZMine)
    /\ WF_vars(HonestAlice(AliceSignRefund)) /\ WF_vars(HonestAlice(AliceObserve))
    /\ WF_vars(HonestAlice(AliceSweep)) /\ WF_vars(AliceRecover)
    /\ WF_vars(HonestBob(BobSignPunish)) /\ WF_vars(HonestBob(BobObserve))
    /\ WF_vars(HonestBob(BobSweepBack)) /\ WF_vars(BobRecover)
    /\ WF_vars(Settle /\ ((Winner = "Alice" /\ aliceHonest) \/ (Winner = "Bob" /\ bobHonest)))

Spec == Init /\ [][Next]_vars /\ Fairness

(***************************************************************************)
(* Properties                                                              *)
(***************************************************************************)
BobHoldsZph   == zph \in {"BobWallet", "Bob"}
AliceHoldsZph == zph = "Alice"

\* 1. No double theft: no interleaving lets the counterparty of an honest party end with both.
NoDoubleTheft ==
    /\ aliceHonest => ~(sol = "Bob" /\ BobHoldsZph)
    /\ bobHonest   => ~(sol = "Alice" /\ AliceHoldsZph)

\* On-chain window disjointness (the Jito front-run precondition never holds).
WindowsDisjoint ==
    /\ ~(CanClaim /\ CanRefund)
    /\ ~(CanRefund /\ CanPunish)
    /\ ~(CanClaim /\ CanPunish)

\* Non-empty Ready refund window for the honest SDK (signing window [tcd + start, t2 - cutoff]).
RefundWindowNonEmpty == esc = "Ready" => tcd + RefundStart + RefundCutoff <= T2

\* The revealed scalar is written once and never changes kind.
RevealedConsistent ==
    /\ revealed = "sa" => esc = "Refunded"
    /\ revealed = "sb" => esc = "Claimed"

SafetyInv == TypeOK /\ NoDoubleTheft /\ WindowsDisjoint /\ RefundWindowNonEmpty /\ RevealedConsistent

\* 2. No ransom deadlock: every honest party always ends holding one side of the swap.
\* 3. Crash and seed recovery: the same holds with a crash at any point (Init allows one per party).
AliceExits == aliceHonest => <>[](sol = "Alice" \/ AliceHoldsZph)
BobExits   == bobHonest   => <>[](sol = "Bob" \/ BobHoldsZph)

=============================================================================
