# Parnote Android (Kotlin/Java) and iOS (Swift) Integration Guide

`parnote-ffi-uniffi` exposes `parnote-sdk-core` (`MIT OR Apache-2.0`) through UniFFI with zero duplicated protocol logic. Every cryptographic check, quorum rule, pin verification, encrypted WAL invariant, and swap state transition executes inside `parnote-sdk-core`.

## 1. Building `libparnote_ffi_uniffi.so` and Bindings

```bash
cd sdk
# Build Android ARM64 shared library (requires Android NDK r30 env.sh):
source <workrepo>/phases/phase1-circuit/mobile-bench/scripts/env.sh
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

An Android wallet backed by a native `wallet2` JNI wrapper only needs to implement the 7 methods of `CryptoNoteChainWalletCallback` (plus optional `CryptoNoteChainWalletTwoPhaseCallback` for two-phase `get_tx_metadata` / `relay_tx` locks and `R3-C-I-1` recovery):

```kotlin
import uniffi.parnote_ffi_uniffi.*

class NativeWallet2Adapter(private val w2: Wallet2Jni) : CryptoNoteChainWalletCallback {
    override fun getChainTip(): ULong = w2.daemonHeight().toULong()
    override fun isChainPaused(): Boolean = w2.isConversionOrDaemonPaused()
    override fun getReceiveAddress(): String = w2.primaryAddress()
    override fun estimateFee(amount: ULong): ULong = w2.estimateFee(amount.toLong()).toULong()
    override fun sendToSplitAddress(split: FfiSplitAddress, amount: ULong) =
        w2.transferSingleOutput(split.address, amount.toLong()).let { FfiLockReceipt(it.txHash, it.fee.toULong()) }
    override fun checkLockOutput(req: FfiLockCheckRequest): FfiLockVerdict =
        w2.verifySplitOutput(req.split.address, req.viewKeyHex, req.assetType, req.targetAmount.toLong(), req.targetMinConf, req.zephHeightHint.toLong())
    override fun sweepSplitOutput(req: FfiSweepRequest): FfiSweepReceipt =
        w2.sweepEphemeral(req.split.address, req.spendKeyHex, req.viewKeyHex, req.assetType, req.restoreHeight.toLong(), req.destination)
}
```

## 3. Separated WAL `.head` Anti-Rollback Storage

Store the encrypted WAL log in app files and place the MAC-ed `.head` commitment in Android Keystore / `EncryptedSharedPreferences` via `WalHeadStore` (or in `context.noBackupFilesDir` via `headPath`), so full-directory device backups cannot roll back a swap WAL:

```kotlin
class KeystoreHeadStore(private val prefs: SharedPreferences) : WalHeadStore {
    override fun readHead(swapIdHex: String): ByteArray? =
        prefs.getString("wal_head_$swapIdHex", null)?.let { Base64.decode(it, Base64.NO_WRAP) }
    override fun writeHead(swapIdHex: String, head: ByteArray) {
        prefs.edit().putString("wal_head_$swapIdHex", Base64.encodeToString(head, Base64.NO_WRAP)).commit()
    }
}
```

## 4. End-to-End Devnet Swap in Under 30 Lines of Kotlin

For Devnet soak testing, fund the wallet address from `https://faucet.parnote.org` and configure at least two distinct quorum operators (supporting optional `Authorization: Bearer` tokens for scoped gateways such as `https://sol-dev.parnote.org`):

```kotlin
val config = FfiClientConfig(
    endpoints = listOf(
        FfiEndpointConfig("https://sol-dev.parnote.org", "wss://sol-dev.parnote.org", "parnote-dev", listOf("quorum", "bulk", "gpa", "wss"), 20u, null, null, bearerToken = devnetToken),
        FfiEndpointConfig("https://api.devnet.solana.com", null, "solana-labs", listOf("quorum", "bulk", "gpa"), 10u, null, null, bearerToken = null),
    ),
    registryUrl = null, registrySignerPubkey = null, safetyAllowRegistry = false,
    allowPrivateUrls = false, httpTimeoutMs = 15_000uL, rentTtlMs = 600_000uL, maxCacheEntries = 4096u,
)
// Production builds use ParnoteClient.newMainnet(...); Devnet soak builds enable feature `devnet`.
val client = ParnoteClient.newDevnet(mnemonic, "", null, config, devnetPins, null, null)
val fee = client.deployerFeeDisclosure(terms.payoutAmount) // Display DEPLOYER_FEE_BPS before signing.
val session = client.openSwapSession(
    FfiCreateSwapParams(
        role = FfiRole.BOB, terms = terms, keyIndex = 0u, opening = null,
        t0Profile = FfiT0Profile.STANDARD, targetDestination = walletAdapter.getReceiveAddress(),
        settleDestination = client.walletPublicSolanaAddress(),
        walPath = "${context.filesDir}/swap_${swapId}.wal", headPath = "${context.noBackupFilesDir}/swap_${swapId}.head",
    ),
    headStore = KeystoreHeadStore(encryptedPrefs),
)
while (true) {
    val step = session.step(walletAdapter, twoPhase = null)
    if (step.action is FfiSwapAction.Done) break
    if (step.action is FfiSwapAction.NeedsUser) session.confirmUser(FfiUserConfirmation.REFUND_FROM_READY_WITHOUT_FULL_TIMER)
    delay(4_000)
}
```

## 5. iOS (Swift) Boot-Time Monotonic Clock

On Linux and Android, `SystemClock` reads `/proc/uptime` automatically so Section 6.4 item 2 timers keep advancing during device sleep. On iOS and macOS, pass a `MonotonicClockCallback` backed by `CLOCK_UPTIME_RAW` (or `clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)`) to `ParnoteClient.newMainnet(...)` / `newDevnet(...)`.

## 6. Seed-Only Recovery (`R3-C-I-1` Bob Helper)

```kotlin
val found = client.scanSeedOnlyRecovery(walletAdapter.getReceiveAddress(), gapLimit = 20u)
for (swap in found) {
    when (val plan = swap.plan) {
        is FfiRecoveryPlan.Sweep -> walletAdapter.sweepSplitOutput(plan.request)
        is FfiRecoveryPlan.Live -> {
            val session = client.recoverSwapSession(
                FfiRecoverSwapParams(swap, candidateAmounts = emptyList(), maxConf = 200u,
                    targetDestination = walletAdapter.getReceiveAddress(),
                    settleDestination = client.walletPublicSolanaAddress(),
                    t0Profile = FfiT0Profile.STANDARD, walPath = walPath, headPath = headPath),
                headStore, walletAdapter, twoPhaseAdapter,
            )
            // If Bob's wallet reported the split transfer amount, session.hasFullTerms() is true.
        }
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
)
```

Expose a one-click **Export Parnote / SOL 24-word recovery phrase** action in wallet security settings (behind biometric or PIN authentication) that re-derives and displays `parnoteMnemonic`. Because `HMAC-SHA512` is strictly one-way, importing that 24-word phrase into Phantom, Solflare, Backpack, or the Parnote Web Wallet restores all SOL, shielded pool notes, and swap recovery keys with zero lock-in while revealing nothing about the underlying Zephyr spend key.

Conversely, a Parnote-native wallet backed by a 24-word BIP-39 mnemonic can deterministically derive a standalone target-chain wallet seed (`client.deriveTargetWalletSeed("BTC")`) or a canonical CryptoNote private spend key (`client.deriveCryptonoteSpendKey("ZPH")` / `"XMR"`, reduced modulo `L` via `sc_reduce32`). Both directions are intentionally non-cyclical.
