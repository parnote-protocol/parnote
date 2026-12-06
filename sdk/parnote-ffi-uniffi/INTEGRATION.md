# Parnote Android (Kotlin/Java) and iOS (Swift) Integration Guide

`parnote-ffi-uniffi` exposes `parnote-ffi-common` and `parnote-sdk-core` (`MIT OR Apache-2.0`, with Mozilla `uniffi*` crates linked under `MPL-2.0`; see `LICENSING.md`) through UniFFI with zero duplicated protocol logic. Every cryptographic check, quorum rule, pin verification, encrypted WAL invariant, and swap state transition executes inside `parnote-sdk-core`.

## 1. Building `libparnote_ffi_uniffi.so` and Bindings

Configure standard Android NDK r27+ toolchain environment variables for `aarch64-linux-android`:

```bash
cd sdk
export ANDROID_NDK_HOME=/path/to/android-ndk
TOOLCHAIN="${ANDROID_NDK_HOME}/toolchains/llvm/prebuilt/linux-x86_64/bin"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="${TOOLCHAIN}/aarch64-linux-android24-clang"
export CC_aarch64_linux_android="${TOOLCHAIN}/aarch64-linux-android24-clang"
export AR_aarch64_linux_android="${TOOLCHAIN}/llvm-ar"

# Build Android ARM64 shared library:
cargo build -p parnote-ffi-uniffi --release --target aarch64-linux-android

# Optional native witnesscalc prover (pass dashed CC_aarch64-linux-android):
env "CC_aarch64-linux-android=${CC_aarch64_linux_android}" \
  cargo build -p parnote-ffi-uniffi --release --target aarch64-linux-android --features witnesscalc

# Generate Kotlin and Swift bindings from the compiled host cdylib:
cargo build -p parnote-ffi-uniffi --release
cargo run -p parnote-ffi-uniffi --features cli --bin uniffi-bindgen -- \
  generate --library target/release/libparnote_ffi_uniffi.so \
  --language kotlin --out-dir target/bindings/kotlin
cargo run -p parnote-ffi-uniffi --features cli --bin uniffi-bindgen -- \
  generate --library target/release/libparnote_ffi_uniffi.so \
  --language swift --out-dir target/bindings/swift
```

Place `libparnote_ffi_uniffi.so` under `app/src/main/jniLibs/arm64-v8a/` and copy the generated `parnote_ffi_uniffi.kt` into your Kotlin source tree (with `net.java.dev.jna:jna:5.14.0@aar`). Note that default builds omit `witnesscalc` (so `buildTransactDeposit`, `buildTransactTransfer`, and `buildTransactWithdraw` return `ParnoteError.Prover` unless compiled with `--features witnesscalc`).

## 2. Wiring the 7 `CryptoNoteChainWalletCallback` Methods (Kotlin)

An Android wallet backed by a native `wallet2` JNI wrapper only needs to implement the 7 methods of `CryptoNoteChainWalletCallback` (plus optional `CryptoNoteChainWalletTwoPhaseCallback` for two-phase `get_tx_metadata` / `relay_tx` locks and `R3-C-I-1` recovery).

Do **not** reimplement `ESCROW_ED25519.md` Section 9.5 or Section 10.2 lock validation in Kotlin or Swift. Validate the split address with `checkSplitAddress(...)` and delegate lock verification to `evaluateLockVerdictDual(...)` using **two independently operated target-chain daemons** (cross-checking `/get_transactions` and `get_block_header_by_height` for identical tx facts, non-orphan matching block hashes, confirmation/depth skew `<= 5`, conservative minimum confirmations, `boundTxHash` / `boundOutputKey`, and a RingCT v2 `rct_signatures.ecdhInfo` wire consistency check alongside the normative trusted-daemon / dual-daemon verification).

Only call single-daemon `evaluateLockVerdict(...)` when the wallet syncs exclusively from a single trusted user-operated local daemon (never for untrusted remote mobile nodes):

```kotlin
import uniffi.parnote_ffi_uniffi.*

class NativeWallet2Adapter(
    private val w2: Wallet2Jni,
    private val daemonA: DaemonHttpClient,
    private val daemonB: DaemonHttpClient,
) : CryptoNoteChainWalletCallback {
    override fun getChainTip(): ULong = minOf(daemonA.height(), daemonB.height()).toULong()
    override fun isChainPaused(): Boolean = daemonA.isPaused() || daemonB.isPaused()
    override fun getReceiveAddress(): String = w2.primaryAddress()
    override fun estimateFee(amount: ULong): ULong = w2.estimateFee(amount.toLong()).toULong()
    override fun sendToSplitAddress(split: FfiSplitAddress, assetType: String, amount: ULong): FfiLockReceipt {
        // Send exactly `assetType` (source_asset == destination_asset), never a
        // default asset; refuse an asset this wallet does not serve.
        require(assetType in w2.servedAssets()) { "unserved lock asset $assetType" }
        return w2.transferSingleOutput(split.address, assetType, amount.toLong())
            .let { FfiLockReceipt(it.txHash, it.fee.toULong()) }
    }

    override fun checkLockOutput(req: FfiLockCheckRequest): FfiLockVerdict {
        // Section 9.5: verify (S, V) matches viewKeyHex before scanning.
        checkSplitAddress(req.split, req.viewKeyHex, spendKeyHex = null)
        // Fetch incoming transfers from the view wallet (synced against a trusted
        // daemon) and raw /get_transactions + get_block_header_by_height JSON
        // from TWO independent daemons.
        val incomingJson = w2.incomingTransfersJson(req.split.address, req.viewKeyHex, req.zephHeightHint.toLong())
        val txHashes = extractTxHashes(incomingJson)
        val txsRespA = daemonA.getTransactionsJson(txHashes, decodeAsJson = true)
        val txsRespB = daemonB.getTransactionsJson(txHashes, decodeAsJson = true)
        val minedHeights = extractMinedHeights(txsRespA)
        val headersA = daemonA.getBlockHeadersByHeightJsonArray(minedHeights)
        val headersB = daemonB.getBlockHeadersByHeightJsonArray(minedHeights)
        // Section 10.2 + P32-F-P1-01 dual-daemon verification + R3-F-P2-03
        // RingCT v2 ecdhInfo wire consistency check inside parnote-sdk-core.
        return evaluateLockVerdictDual(
            incomingTransfersJson = incomingJson,
            daemonATxsResponseJson = txsRespA,
            daemonBTxsResponseJson = txsRespB,
            daemonABlockHeadersJson = headersA,
            daemonBBlockHeadersJson = headersB,
            split = req.split,
            viewKeyHex = req.viewKeyHex,
            assetType = req.assetType,
            targetAmount = req.targetAmount,
            targetMinConf = req.targetMinConf,
            boundTxHash = req.boundTxHash,
            boundOutputKey = req.boundOutputKey,
        )
    }

    override fun sweepSplitOutput(req: FfiSweepRequest): FfiSweepReceipt {
        checkSplitAddress(req.split, req.viewKeyHex, spendKeyHex = req.spendKeyHex)
        return w2.sweepEphemeral(
            req.split.address, req.spendKeyHex, req.viewKeyHex,
            req.assetType, req.restoreHeight.toLong(), req.destination,
        )
    }
}
```

**Lock Asset Binding Duty:** `sendToSplitAddress(split, assetType, amount)`, `CryptoNoteChainWalletTwoPhaseCallback.buildSplitLock(split, assetType, amount)`, and `ownOutgoingToSplit(split, assetType)` receive the swap's exact wire asset (`"ZPH"`, `"ZSD"`, `"ZRS"` or `"ZYS"`), derived by the SDK from the WAL-authenticated swap terms. The host MUST build and send the lock in exactly `assetType` (`source_asset == destination_asset == assetType`), MUST refuse an asset it does not serve, and `ownOutgoingToSplit` MUST report only an outgoing transfer of `assetType` (ignore a transfer of any other asset to the same split address). The same value is available as `session.wireAsset()` / `session.assetChainTag()` for display.

**Callback Non-Reentrancy Rule:** Host callbacks (`CryptoNoteChainWalletCallback`, `WalHeadStore`, `BurnedKeysStore`, `KeyAllocatorStore`, `FeePayerCallback`, `HttpTransportCallback`, `MonotonicClockCallback`) may safely read cached session metadata (`session.swapIdHex()`, `session.stateAddress()`, `session.vaultAddress()`, `session.deployerFeeBps()`), but **must never** call back into `ParnoteClient` router methods (`syncWallet`, `routerStats`, `publicSolBalance`, etc.) or non-cached `ParnoteSwapSession` methods (`step`, `isRecovered`, `hasFullTerms`, etc.) re-entrantly. Re-entrant calls fail fast with `ParnoteError.Refused`. Unexpected foreign exceptions thrown by callbacks are converted to `ParnoteError.Other` and do not poison the session mutex.

**Custom `HttpTransportCallback` Security Duties:** When `httpTransport = null`, the SDK uses its built-in pure-Rust `ureq` + `rustls` (`ring`) transport enforcing `.redirects(0)`, public-IP DNS-rebinding checks (blocking private IPv4/IPv6, local-use NAT64 `64:ff9b:1::/48`, 6to4, and IPv4-mapped/compatible private addresses, while validating the embedded IPv4 target inside RFC 6052 well-known NAT64 `64:ff9b::/96` for iOS IPv6-only cellular DNS64), strict timeouts, and a 32 MiB body cap. If you supply a custom `HttpTransportCallback`, your host implementation is responsible for enforcing TLS certificate validation, disabling HTTP redirects, blocking non-public IP addresses on DNS resolution (unless `allowPrivateUrls = true`), enforcing request timeouts, and capping response body sizes.

**`FeePayerCallback` Trust Boundary:** `FeePayerCallback.signFeePayer` receives the full transaction message, which for `claim(s_b)` and `refund(s_a)` contains the revealed swap secret scalar after `SECRET_BROADCAST` is durable. Any `FeePayerCallback` MUST be user-controlled (for example, a separate user-owned funded Solana keypair or hardware signer), never an untrusted third-party remote relayer.

## 3. Separated WAL `.head`, Durable `BurnedKeys`, and Persistent `KeyIndexAllocator`

In production builds (`not(feature = "devnet")`):

1. **WAL Anti-Rollback Head (`headPath` vs `headStore`):** Store WAL files under `context.noBackupFilesDir` (never under cloud-backed `context.filesDir`), and supply **either** a separate `headPath` **or** `headStore` (Android Keystore / `EncryptedSharedPreferences` / iOS Keychain excluded from backups), **never both**. Passing both is rejected with `ParnoteError.Config` so `headPath` is never silently left unwritten. Only invoke `WalHeadStore.deleteHead(swapIdHex)` **after** deleting the corresponding `.wal` file of a finalized/closed swap (never while a live `.wal` file still exists).
2. **Durable `BurnedKeys` (`burnedKeysPath` vs `burnedKeysStore`):** Configure either `FfiClientConfig.burnedKeysPath` (under `noBackupFilesDir`) or pass a `BurnedKeysStore` callback to `ParnoteClient.newMainnet(...)` (never both). Generating an Origin Receipt runs a fresh `Verified::Head` tail sync and atomically persists `BurnedKeys` before returning, failing closed in production if no durable store is configured.
3. **Durable `KeyIndexAllocator` (`keyAllocatorPath` vs `keyAllocatorStore`):** Configure either `FfiClientConfig.keyAllocatorPath` (under `noBackupFilesDir`) or pass a `KeyAllocatorStore` callback (never both; mandatory in production). The SDK persists Alice and Bob swap key allocations atomically across restarts, enforces allocator reservations in `openSwapSession` / `resumeSwapSession`, and automatically records on-chain evidence during `step()` whenever the quorum observes a relevant swap account (skipping `(Bob, Unfunded)` so cancelled `close_unfunded` negotiations can recycle Bob's index). **Never** call `markSwapKeyAbandoned(role, keyIndex)` while a `.wal` file or an in-flight opening transaction still exists for that key.
4. **Cooperative Sliced Wallet Sync (`syncWallet(..., maxSignaturesPerSlice)`):** `syncWallet(untilSignature, viewAccounts, maxSignaturesPerSlice)` defaults `maxSignaturesPerSlice` to `32` and replays the complete unsynced pool tail cooperatively across slices without truncating the backlog before `PoolState.sync_accumulator` verification, releasing the router worker between slices so `RouterPriority::High` swap `step()` calls preempt immediately.

```kotlin
class KeystoreHeadStore(private val prefs: SharedPreferences) : WalHeadStore {
    override fun readHead(swapIdHex: String): ByteArray? =
        prefs.getString("wal_head_$swapIdHex", null)?.let { Base64.decode(it, Base64.NO_WRAP) }

    override fun writeHead(swapIdHex: String, head: ByteArray) {
        val ok = prefs.edit()
            .putString("wal_head_$swapIdHex", Base64.encodeToString(head, Base64.NO_WRAP))
            .commit()
        if (!ok) {
            throw ParnoteException.Wal("failed to commit WAL head to SharedPreferences")
        }
    }

    override fun deleteHead(swapIdHex: String) {
        val ok = prefs.edit().remove("wal_head_$swapIdHex").commit()
        if (!ok) {
            throw ParnoteException.Wal("failed to delete WAL head from SharedPreferences")
        }
    }
}
```

## 4. End-to-End Swap Loop, Agreed-Terms Binding, and Error Handling

Configure at least two distinct quorum operators (supporting optional `Authorization: Bearer` tokens for scoped gateways). For shielded swaps (`opening = FfiOpeningKind.CREATE_SWAP_SHIELDED` or `settleShielded = true`), `forbidMainAccountLinkage` defaults to `true`: the SDK pays fees from `bob_claim_auth` / `alice_refund_auth` when funded or delegates to an optional user-controlled `FeePayerCallback`, and never falls back to `solana_main_account`.

Note that `probeWssSubscription(...)` only probes whether a pure-Rust TLS WebSocket handshake succeeds; it does **not** hold a live push stream, so hosts must continue polling on a timer.

**Additional Runtime Rules:**
- **`CheckedTermsToken` lifetime:** `checkAgreedTerms(...)` signs the returned `FfiCheckedTermsToken` with a per-`ParnoteClient` ephemeral key. After a process restart (or creating a new `ParnoteClient`), re-obtain a fresh token via `checkAgreedTerms(...)` before calling `openSwapSession(...)` (already-opened swaps are reopened via `resumeSwapSession(...)`).
- **External signing (`markSignedExternal`):** `markSignedExternal` inspects static message account keys only (v0 Address Lookup Tables are not resolved), so externally signed transactions recorded through `markSignedExternal` must include the escrow program and `EscrowState` account in static keys.

```kotlin
val noBackupDir = context.noBackupFilesDir.absolutePath
val config = FfiClientConfig(
    endpoints = listOf(
        FfiEndpointConfig("https://sol-dev.parnote.org", "wss://sol-dev.parnote.org", "parnote-dev", listOf("quorum", "bulk", "gpa", "wss"), 20u, null, null, bearerToken = devnetToken),
        FfiEndpointConfig("https://api.devnet.solana.com", null, "solana-labs", listOf("quorum", "bulk", "gpa"), 10u, null, null, bearerToken = null),
    ),
    registryUrl = null, registrySignerPubkey = null, safetyAllowRegistry = false,
    allowPrivateUrls = false, httpTimeoutMs = 15_000uL, rentTtlMs = 600_000uL, maxCacheEntries = 4096u,
    burnedKeysPath = "$noBackupDir/burned_keys.bin",
    keyAllocatorPath = "$noBackupDir/key_allocator.json",
)
// Production builds use ParnoteClient.newMainnet(...); Devnet soak builds enable feature `devnet`.
val client = ParnoteClient.newDevnet(
    mnemonic, "", null, config, devnetPins,
    clock = null, httpTransport = null, burnedKeysStore = null, keyAllocatorStore = null,
)
val fee = client.deployerFeeDisclosure(terms.payoutAmount) // Display DEPLOYER_FEE_BPS before signing.
val keyIndex = client.allocateSwapKeyIndex(FfiRole.BOB)
// Mandatory pre-signing validation: verifies profile floors, own keys, and
// counterparty PoK proofs using router quorum clocks, returning a signed token
// required by openSwapSession(...).
val checkedToken = client.checkAgreedTerms(
    ownRole = FfiRole.BOB,
    terms = terms,
    counterpartyPoks = counterpartyPoks,
    t0Profile = FfiT0Profile.STANDARD,
    targetTip = walletAdapter.getChainTip(),
)
val session = client.openSwapSession(
    FfiCreateSwapParams(
        role = FfiRole.BOB, terms = terms, keyIndex = keyIndex, opening = null,
        t0Profile = FfiT0Profile.STANDARD, targetDestination = walletAdapter.getReceiveAddress(),
        settleDestination = client.walletPublicSolanaAddress(),
        walPath = "$noBackupDir/swap_${swapId}.wal",
        headPath = null, // Supply EITHER headStore OR headPath, never both.
        settleShielded = false,
        forbidMainAccountLinkage = null,
        checkedTermsToken = checkedToken,
    ),
    headStore = KeystoreHeadStore(encryptedPrefs),
    feePayer = null,
)
while (true) {
    val step = try {
        session.step(walletAdapter, twoPhase = null)
    } catch (e: ParnoteException) {
        // Transient RPC/wallet callback errors leave the session intact; log
        // and retry after backoff. Only if a fatal WAL error occurs should the
        // host drop `session` and reopen via `resumeSwapSession(...)`.
        logTransientSwapError(e)
        delay(4_000)
        continue
    }
    when (val action = step.action) {
        is FfiSwapAction.Done -> {
            // Note: on `BobNeverLocked`, only treat as final after confirming a
            // healthy target-chain lock check observed no outgoing lock.
            break
        }
        is FfiSwapAction.NeedsUser -> {
            // NEVER auto-confirm NeedsUser! Pause the loop, show action.reason
            // alongside device UTC and cluster RPC timestamps, and only call
            // session.confirmUser(...) after explicit interactive user approval.
            val approved = promptUserClockRiskDialog(action.reason)
            if (approved) {
                session.confirmUser(FfiUserConfirmation.REFUND_FROM_READY_WITHOUT_FULL_TIMER)
            } else {
                break
            }
        }
        else -> delay(4_000)
    }
}
```

## 5. Android and iOS (Swift) Sleep-Inclusive Monotonic Clock

`ParnoteClient` creates one persistent `SharedFfiClock` for the entire lifetime of the client and shares it across the router and every swap session.

- **Linux / Android (`clock = null`):** `SharedFfiClock` automatically combines `Instant::elapsed()` with Linux/Android `/proc/uptime` boot time (`CLOCK_BOOTTIME`), so monotonic timers keep advancing during Android Doze / kernel suspend.
- **iOS / macOS:** Pass a fallible `MonotonicClockCallback` backed by **`clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)`** or **`mach_continuous_time()`** so monotonic timers keep advancing across iOS device sleep. **NEVER** use `CLOCK_UPTIME_RAW` (or `mach_absolute_time()`), because `CLOCK_UPTIME_RAW` pauses while the device is asleep and can delay Alice's automatic `Ready` refund timer until past `t2 - 900`.

## 6. Seed-Only Recovery (`R3-C-I-1` Bob Helper)

Check `plan.ownSpendOk` before restoring a live session and surface `FfiRecoveryPlan.Failed` to the user rather than ignoring it:

```kotlin
val found = client.scanSeedOnlyRecovery(walletAdapter.getReceiveAddress(), gapLimit = 20u)
for (swap in found) {
    when (val plan = swap.plan) {
        is FfiRecoveryPlan.Sweep -> walletAdapter.sweepSplitOutput(plan.request)
        is FfiRecoveryPlan.Live -> {
            if (!plan.ownSpendOk) {
                reportKeyMismatchWarning(swap.stateAddress)
                continue
            }
            val session = client.recoverSwapSession(
                FfiRecoverSwapParams(
                    found = swap, candidateAmounts = emptyList(), maxConf = 200u,
                    targetDestination = walletAdapter.getReceiveAddress(),
                    settleDestination = client.walletPublicSolanaAddress(),
                    t0Profile = FfiT0Profile.STANDARD,
                    walPath = walPath, headPath = null,
                    settleShielded = false, forbidMainAccountLinkage = null,
                ),
                headStore = headStore, wallet = walletAdapter, twoPhase = twoPhaseAdapter, feePayer = null,
            )
            // If Bob's wallet reported the split transfer amount, session.hasFullTerms() is true.
        }
        is FfiRecoveryPlan.Failed -> reportRecoveryError(swap.stateAddress, plan.reason)
        else -> Unit
    }
}
```

## 7. Single-Seed Backup and Recovery Export (ADR-004)

An Android Zephyr wallet backed by `wallet2` can derive a full deterministic Parnote and Solana wallet from its canonical 32-byte private spend key (`spendKey32`, which must be a canonical non-zero Ed25519 scalar `< L` for `"ZPH"` and `"XMR"`), so users only need to back up their existing Zephyr seed (whether 25-word CryptoNote or 16-word Polyseed):

```kotlin
import uniffi.parnote_ffi_uniffi.*

// Derive the one-way 24-word English BIP-39 mnemonic from wallet2's canonical 32-byte private spend key.
val spendKey32: ByteArray = w2.secretSpendKeyBytes()
val parnoteMnemonic: String = try {
    deriveParnoteMnemonicFromExternal(chainTag = "ZPH", externalSecret32 = spendKey32)
} finally {
    spendKey32.fill(0)
}

// Initialize ParnoteClient with the derived mnemonic and empty BIP-39 passphrase.
// Its public SOL account uses standard m/44'/501'/0'/0' (compatible with Phantom, Solflare, and Backpack).
val client = ParnoteClient.newMainnet(
    mnemonic = parnoteMnemonic,
    passphrase = "",
    rootBytes = null,
    config = config,
    clock = null,
    httpTransport = null,
    burnedKeysStore = null,
    keyAllocatorStore = null,
)
```

For external Solana wallets (`signMessage`), perform the first-setup determinism check by signing twice and calling `deriveExternalSignerRootChecked(walletPubkey, network, poolProgramId, sig1, sig2, passphrase, allowSignatureOnly)`.

Expose a one-click **Export Parnote / SOL 24-word recovery phrase** action in wallet security settings (behind biometric or PIN authentication) that re-derives and displays `parnoteMnemonic`. Because `HMAC-SHA512` is strictly one-way, importing that 24-word phrase into Phantom, Solflare, Backpack, or the Parnote Web Wallet restores all SOL, shielded pool notes, and swap recovery keys with zero lock-in while revealing nothing about the underlying Zephyr spend key.

Conversely, a Parnote-native wallet backed by a 24-word BIP-39 mnemonic can deterministically derive a standalone target-chain wallet seed (`client.deriveTargetWalletSeed("BTC")`) or a canonical CryptoNote private spend key (`client.deriveCryptonoteSpendKey("ZPH")` / `"XMR"`, reduced modulo `L` via `sc_reduce32`). Both directions are intentionally non-cyclical.
