# Parnote Android (Kotlin/Java) and iOS (Swift) Integration Guide

`parnote-ffi-uniffi` exposes `parnote-ffi-common` and `parnote-sdk-core` (`MIT OR Apache-2.0`) through UniFFI with zero duplicated protocol logic. Every cryptographic check, quorum rule, pin verification, encrypted WAL invariant, and swap state transition executes inside `parnote-sdk-core`.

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

Place `libparnote_ffi_uniffi.so` under `app/src/main/jniLibs/arm64-v8a/` and copy the generated `parnote_ffi_uniffi.kt` into your Kotlin source tree (with `net.java.dev.jna:jna:5.14.0@aar`).

## 2. Wiring the 7 `CryptoNoteChainWalletCallback` Methods (Kotlin)

An Android wallet backed by a native `wallet2` JNI wrapper only needs to implement the 7 methods of `CryptoNoteChainWalletCallback` (plus optional `CryptoNoteChainWalletTwoPhaseCallback` for two-phase `get_tx_metadata` / `relay_tx` locks and `R3-C-I-1` recovery).

Do **not** reimplement `ESCROW_ED25519.md` Section 9.5 or Section 10.2 lock validation in Kotlin or Swift. Instead, validate the split address with `checkSplitAddress(...)` and delegate full lock verification (including `req.boundTxHash` / `req.boundOutputKey`, dual-daemon `as_json` checks, and `R3-F-P2-03` RingCT v2 encrypted wire amount decryption) directly to `evaluateLockVerdict(...)`:

```kotlin
import uniffi.parnote_ffi_uniffi.*

class NativeWallet2Adapter(private val w2: Wallet2Jni) : CryptoNoteChainWalletCallback {
    override fun getChainTip(): ULong = w2.daemonHeight().toULong()
    override fun isChainPaused(): Boolean = w2.isConversionOrDaemonPaused()
    override fun getReceiveAddress(): String = w2.primaryAddress()
    override fun estimateFee(amount: ULong): ULong = w2.estimateFee(amount.toLong()).toULong()
    override fun sendToSplitAddress(split: FfiSplitAddress, amount: ULong) =
        w2.transferSingleOutput(split.address, amount.toLong()).let { FfiLockReceipt(it.txHash, it.fee.toULong()) }

    override fun checkLockOutput(req: FfiLockCheckRequest): FfiLockVerdict {
        // Section 9.5: verify (S, V) matches viewKeyHex before scanning.
        checkSplitAddress(req.split, req.viewKeyHex, spendKeyHex = null)
        // Fetch incoming transfers from the view wallet (synced against a trusted
        // user-operated daemon) and matching raw daemon transactions (`as_json`).
        val incomingJson = w2.incomingTransfersJson(req.split.address, req.viewKeyHex, req.zephHeightHint.toLong())
        val daemonTxsJson = w2.daemonTransactionsJson(incomingJson)
        // Section 10.2 + R3-F-P2-03: delegate lock predicate, boundTxHash /
        // boundOutputKey binding, and RingCT v2 amount decryption to parnote-sdk-core.
        return evaluateLockVerdict(
            incomingTransfersJson = incomingJson,
            daemonTxsJson = daemonTxsJson,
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

**Callback Non-Reentrancy Rule:** Host callbacks (`CryptoNoteChainWalletCallback`, `WalHeadStore`, `BurnedKeysStore`, `FeePayerCallback`, `HttpTransportCallback`, `MonotonicClockCallback`) may safely read cached session metadata (`session.swapIdHex()`, `session.stateAddress()`, `session.vaultAddress()`, `session.deployerFeeBps()`), but **must never** call back into `ParnoteClient` router methods (`syncWallet`, `routerStats`, `publicSolBalance`, etc.) or `session.step()` re-entrantly. Re-entrant router calls fail fast with `ParnoteError.Refused`.

## 3. Separated WAL `.head` and Durable `BurnedKeys` Storage

In production builds (`not(feature = "devnet")`):

1. **WAL Anti-Rollback Head (`headPath` vs `headStore`):** `walPath` is mandatory, and you must supply **either** `headPath` (for example under `context.noBackupFilesDir`) **or** `headStore` (Android Keystore / `EncryptedSharedPreferences` / iOS Keychain excluded from backups), **never both**. Passing both is rejected with `ParnoteError.Config` so `headPath` is never silently left unwritten.
2. **Durable `BurnedKeys` (`burnedKeysPath` vs `burnedKeysStore`):** Configure either `FfiClientConfig.burnedKeysPath` (file path) or pass a `BurnedKeysStore` callback to `ParnoteClient.newMainnet(...)` (never both). Generating an Origin Receipt atomically persists `BurnedKeys` before returning and fails closed in production if no durable store is configured.

```kotlin
class KeystoreHeadStore(private val prefs: SharedPreferences) : WalHeadStore {
    override fun readHead(swapIdHex: String): ByteArray? =
        prefs.getString("wal_head_$swapIdHex", null)?.let { Base64.decode(it, Base64.NO_WRAP) }
    override fun writeHead(swapIdHex: String, head: ByteArray) {
        prefs.edit().putString("wal_head_$swapIdHex", Base64.encodeToString(head, Base64.NO_WRAP)).commit()
    }
}
```

## 4. End-to-End Swap Loop, Shielded Isolation, and `NeedsUser` Prompting

Configure at least two distinct quorum operators (supporting optional `Authorization: Bearer` tokens for scoped gateways). For shielded swaps (`opening = FfiOpeningKind.CREATE_SWAP_SHIELDED` or `settleShielded = true`), `forbidMainAccountLinkage` defaults to `true`: the SDK pays fees from `bob_claim_auth` / `alice_refund_auth` when funded or delegates to an optional `FeePayerCallback`, and never falls back to `solana_main_account`.

Note that `probeWssSubscription(...)` only probes whether a pure-Rust TLS WebSocket handshake succeeds; it does **not** hold a live push stream, so hosts must continue polling on a timer.

```kotlin
val config = FfiClientConfig(
    endpoints = listOf(
        FfiEndpointConfig("https://sol-dev.parnote.org", "wss://sol-dev.parnote.org", "parnote-dev", listOf("quorum", "bulk", "gpa", "wss"), 20u, null, null, bearerToken = devnetToken),
        FfiEndpointConfig("https://api.devnet.solana.com", null, "solana-labs", listOf("quorum", "bulk", "gpa"), 10u, null, null, bearerToken = null),
    ),
    registryUrl = null, registrySignerPubkey = null, safetyAllowRegistry = false,
    allowPrivateUrls = false, httpTimeoutMs = 15_000uL, rentTtlMs = 600_000uL, maxCacheEntries = 4096u,
    burnedKeysPath = "${context.filesDir}/burned_keys.bin",
)
// Production builds use ParnoteClient.newMainnet(...); Devnet soak builds enable feature `devnet`.
val client = ParnoteClient.newDevnet(mnemonic, "", null, config, devnetPins, null, null, burnedKeysStore = null)
val fee = client.deployerFeeDisclosure(terms.payoutAmount) // Display DEPLOYER_FEE_BPS before signing.
val keyIndex = client.allocateSwapKeyIndex(FfiRole.BOB)
val session = client.openSwapSession(
    FfiCreateSwapParams(
        role = FfiRole.BOB, terms = terms, keyIndex = keyIndex, opening = null,
        t0Profile = FfiT0Profile.STANDARD, targetDestination = walletAdapter.getReceiveAddress(),
        settleDestination = client.walletPublicSolanaAddress(),
        walPath = "${context.filesDir}/swap_${swapId}.wal",
        headPath = null, // Supply EITHER headStore OR headPath, never both.
        settleShielded = false,
        forbidMainAccountLinkage = null,
    ),
    headStore = KeystoreHeadStore(encryptedPrefs),
    feePayer = null,
)
while (true) {
    val step = session.step(walletAdapter, twoPhase = null)
    when (val action = step.action) {
        is FfiSwapAction.Done -> break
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

## 5. iOS (Swift) Boot-Time Monotonic Clock

`ParnoteClient` creates one persistent `SharedFfiClock` for the entire lifetime of the client and shares it across the router and every swap session. On iOS and macOS, pass a `MonotonicClockCallback` backed by `CLOCK_UPTIME_RAW` (or `clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)`) to `ParnoteClient.newMainnet(...)` / `newDevnet(...)` so timers keep advancing across device sleep.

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

An Android Zephyr wallet backed by `wallet2` can derive a full deterministic Parnote and Solana wallet from its canonical 32-byte private spend key (`spendKey32`), so users only need to back up their existing Zephyr seed (whether 25-word CryptoNote or 16-word Polyseed):

```kotlin
import uniffi.parnote_ffi_uniffi.*

// Derive the one-way 24-word English BIP-39 mnemonic from wallet2's 32-byte private spend key.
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
)
```

For external Solana wallets (`signMessage`), perform the first-setup determinism check by signing twice and calling `deriveExternalSignerRootChecked(walletPubkey, network, poolProgramId, sig1, sig2, passphrase, allowSignatureOnly)`.

Expose a one-click **Export Parnote / SOL 24-word recovery phrase** action in wallet security settings (behind biometric or PIN authentication) that re-derives and displays `parnoteMnemonic`. Because `HMAC-SHA512` is strictly one-way, importing that 24-word phrase into Phantom, Solflare, Backpack, or the Parnote Web Wallet restores all SOL, shielded pool notes, and swap recovery keys with zero lock-in while revealing nothing about the underlying Zephyr spend key.

Conversely, a Parnote-native wallet backed by a 24-word BIP-39 mnemonic can deterministically derive a standalone target-chain wallet seed (`client.deriveTargetWalletSeed("BTC")`) or a canonical CryptoNote private spend key (`client.deriveCryptonoteSpendKey("ZPH")` / `"XMR"`, reduced modulo `L` via `sc_reduce32`). Both directions are intentionally non-cyclical.
