// SPDX-License-Identifier: AGPL-3.0-or-later
//! Risk controls, kill switch, fee-reserve invariant, direction-specific
//! anti-griefing caps, and item 9 `15m` mempool watchdog (`MK-06`, `MK-08`,
//! `MK-10`, `MK-11`, `MK-14`).

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use parnote_sdk_core::{consts::LAMPORTS_PER_SOL, escrow::deployer_fee};

use serde::{Deserialize, Serialize};

use crate::{
    config::{MEMPOOL_WATCHDOG_S, MakerConfig},
    error::{HttpErrorCode, MakerError, OperatorAlert, Result},
    pricing::SwapDirection,
};

/// Conservative default EscrowState rent buffer included in `sol_required` (`~0.004 SOL`).
pub const DEFAULT_STATE_RENT_BUFFER_LAMPORTS: u64 = 4_000_000;
/// Hard ceiling on tracked griefing identities/buckets (`Fable S3 M5`).
pub const MAX_GRIEF_ENTRIES: usize = 16_384;

/// Process-wide async-signal-safe `SIGUSR1` kill-switch latch polled directly
/// by [`RiskController::is_kill_switched`] (`M2-P1-01`).
pub static GLOBAL_SIGUSR1_KILL_SWITCH: AtomicBool = AtomicBool::new(false);

/// Resets `GLOBAL_SIGUSR1_KILL_SWITCH` (primarily for isolated test harnesses).
pub fn reset_sigusr1_kill_switch() {
    GLOBAL_SIGUSR1_KILL_SWITCH.store(false, Ordering::SeqCst);
}

#[derive(Clone, Debug, Default)]
pub struct InventorySnapshot {
    pub sol_available_lamports: u64,
    /// SOL lamports already committed/reserved across pending, unreflected active,
    /// and pending-recovery `ZphToSol` swaps plus outstanding sponsored rent
    /// (`Carbon S3 H-3`, `Carbon S3 M-2`, `SVC-D-06`).
    pub sol_reserved_lamports: u64,
    /// True once real SOL balance has been observed (prevents false-latch reserve pause at boot, `R2-M2-P2-05`).
    pub sol_balance_observed: bool,
    /// Real unlocked target-asset balances (atomic units) keyed by
    /// `asset_chain_tag` (Phase 3.5b). An absent key means the balance of that
    /// asset has not been observed yet, and `SolToZph` for it fails closed
    /// (`R2-M2-P1-01`).
    pub target_available_atomic: BTreeMap<String, u64>,
    /// Target amounts promised by pending (not yet confirmed) `SolToZph`
    /// negotiations, keyed by `asset_chain_tag`.
    pub target_reserved_atomic: BTreeMap<String, u64>,
    pub sub_60_conf_exposure_lamports: u64,
    pub locked_sol_zph_to_sol_lamports: u64,
    pub open_swaps: u32,
}

#[derive(Clone, Debug)]
struct MempoolTrack {
    first_seen_utc: i64,
    identity: String,
    payout_lamports: u64,
    alerted: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct GriefingAccount {
    pub strikes: u32,
    pub cooldown_until_utc: i64,
    #[serde(default)]
    pub active_sol_to_zph_lamports: u64,
}

/// Centralized risk, fee-reserve, kill-switch, and item 9 watchdog state.
#[derive(Debug)]
pub struct RiskController {
    kill_switch: Arc<AtomicBool>,
    /// Self-clearing automatic intake pause (e.g., low fee reserve), strictly separate
    /// from the manual operator kill switch (`R2-M2-P2-05`).
    pub auto_paused: bool,
    pub auto_pause_reason: Option<String>,
    pub chain_paused: bool,
    pub dual_daemon_diverged: bool,
    pub daily_window_start_utc: i64,
    pub daily_sol_to_zph_notional: u64,
    pub daily_zph_to_sol_notional: u64,
    pub daily_non_urgent_fees_spent: u64,
    griefing: BTreeMap<String, GriefingAccount>,
    mempool_watch: BTreeMap<String, MempoolTrack>,
    pub alerts: Vec<OperatorAlert>,
}

impl RiskController {
    pub fn new(kill_switch: Arc<AtomicBool>) -> Self {
        RiskController {
            kill_switch,
            auto_paused: false,
            auto_pause_reason: None,
            chain_paused: false,
            dual_daemon_diverged: false,
            daily_window_start_utc: 0,
            daily_sol_to_zph_notional: 0,
            daily_zph_to_sol_notional: 0,
            daily_non_urgent_fees_spent: 0,
            griefing: BTreeMap::new(),
            mempool_watch: BTreeMap::new(),
            alerts: Vec::new(),
        }
    }

    pub fn kill_switch_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.kill_switch)
    }

    pub fn is_kill_switched(&self) -> bool {
        self.kill_switch.load(Ordering::SeqCst) || GLOBAL_SIGUSR1_KILL_SWITCH.load(Ordering::SeqCst)
    }

    /// Deduplicates identical alerts before recording (`M2-P2-11`).
    pub fn push_alert(&mut self, alert: OperatorAlert) {
        if !self.alerts.contains(&alert) {
            if self.alerts.len() >= 1_024 {
                self.alerts.remove(0);
            }
            self.alerts.push(alert);
        }
    }

    pub fn drain_alerts(&mut self) -> Vec<OperatorAlert> {
        std::mem::take(&mut self.alerts)
    }

    pub fn engage_kill_switch(&mut self, reason: impl Into<String>) {
        self.kill_switch.store(true, Ordering::SeqCst);
        self.push_alert(OperatorAlert::KillSwitchEngaged {
            reason: reason.into(),
        });
    }

    /// Clears both the operator kill switch (including `SIGUSR1`) and any
    /// automatic intake pause (`R2-M2-P2-05`, authenticated `/admin/resume`).
    pub fn clear_kill_switch(&mut self) {
        self.kill_switch.store(false, Ordering::SeqCst);
        GLOBAL_SIGUSR1_KILL_SWITCH.store(false, Ordering::SeqCst);
        self.auto_paused = false;
        self.auto_pause_reason = None;
    }

    /// Engages a self-clearing automatic intake pause without permanently
    /// latching the operator kill switch (`R2-M2-P2-05`).
    pub fn engage_auto_pause(&mut self, reason: impl Into<String>) {
        let msg = reason.into();
        if !self.auto_paused {
            self.push_alert(OperatorAlert::AutoPauseEngaged {
                reason: msg.clone(),
            });
        }
        self.auto_paused = true;
        self.auto_pause_reason = Some(msg);
    }

    /// Clears automatic intake pause once the triggering condition (e.g., live SOL reserve) recovers.
    pub fn clear_auto_pause(&mut self) {
        self.auto_paused = false;
        self.auto_pause_reason = None;
    }

    /// True if new swap intake is halted for ANY reason (operator kill switch,
    /// self-clearing auto pause, chain pause, or dual-daemon divergence).
    pub fn is_intake_paused(&self) -> bool {
        self.is_kill_switched()
            || self.auto_paused
            || self.chain_paused
            || self.dual_daemon_diverged
    }

    pub fn set_chain_paused(&mut self, paused: bool) {
        self.chain_paused = paused;
    }

    pub fn record_dual_daemon_divergence(&mut self, reason: impl Into<String>) {
        self.dual_daemon_diverged = true;
        self.push_alert(OperatorAlert::DualDaemonDivergence {
            reason: reason.into(),
        });
    }

    pub fn clear_dual_daemon_divergence(&mut self) {
        self.dual_daemon_diverged = false;
    }

    fn roll_daily(&mut self, now_utc: i64) {
        if now_utc.saturating_sub(self.daily_window_start_utc) >= 86_400 {
            self.daily_window_start_utc = now_utc;
            self.daily_sol_to_zph_notional = 0;
            self.daily_zph_to_sol_notional = 0;
            self.daily_non_urgent_fees_spent = 0;
        }
    }

    /// Required SOL fee reserve invariant:
    /// `fee_reserve_lamports >= open_swaps * F_urgent_max + open_swaps * settle_costs`.
    pub fn required_fee_reserve_lamports(&self, cfg: &MakerConfig, open_swaps: u32) -> u64 {
        let per_swap = cfg
            .urgent_fee_max_lamports
            .saturating_add(cfg.settle_cost_reserve_lamports);
        (open_swaps as u64).saturating_mul(per_swap)
    }

    /// Checks whether the live SOL balance currently satisfies the fee-reserve
    /// invariant for `open_swaps` (used continuously during background ticks).
    pub fn live_fee_reserve_healthy(&self, cfg: &MakerConfig, inv: &InventorySnapshot) -> bool {
        let needed = self.required_fee_reserve_lamports(cfg, inv.open_swaps);
        inv.sol_available_lamports
            .saturating_sub(inv.sol_reserved_lamports)
            >= needed
    }

    /// Checks whether a new quote/init/confirm is allowed under kill-switch,
    /// pause, inventory floors, reorg exposure cap, direction caps, fee-reserve
    /// invariant (including `deployer_fee + state_rent`), and per-identity cooldowns.
    ///
    /// NOTE: Open-swap `claim`/`refund`/`settle`/`sweep` NEVER call this gate
    /// and continue operating even when kill-switched or paused.
    #[allow(clippy::too_many_arguments)]
    pub fn check_new_swap(
        &mut self,
        cfg: &MakerConfig,
        inv: &InventorySnapshot,
        asset: &str,
        direction: SwapDirection,
        payout_lamports: u64,
        target_amount_atomic: u64,
        identity: &str,
        now_utc: i64,
    ) -> Result<()> {
        self.roll_daily(now_utc);

        if self.is_kill_switched() {
            return Err(MakerError::http(
                HttpErrorCode::Paused,
                "maker kill switch active; open swaps continue",
            ));
        }
        if self.auto_paused {
            return Err(MakerError::http(
                HttpErrorCode::Paused,
                "maker intake auto-paused pending reserve recovery; open swaps continue",
            ));
        }
        if self.chain_paused {
            return Err(MakerError::http(
                HttpErrorCode::Paused,
                "target chain is paused or unsynchronized",
            ));
        }
        if self.dual_daemon_diverged {
            return Err(MakerError::http(
                HttpErrorCode::Paused,
                "dual target-chain daemons diverged",
            ));
        }
        if inv.open_swaps >= cfg.max_open_swaps {
            return Err(MakerError::http(
                HttpErrorCode::CapacityExhausted,
                "max_open_swaps reached",
            ));
        }

        // Per-identity cooldown (escalating cooldowns on griefing/abandoned swaps)
        if let Some(acc) = self.griefing.get(identity)
            && now_utc < acc.cooldown_until_utc
        {
            let retry = (acc.cooldown_until_utc - now_utc).max(1) as u64;
            return Err(MakerError::rate_limited(
                "identity in anti-griefing cooldown",
                retry,
            ));
        }

        // Aggregate sub-60-conf reorg exposure cap (<= 15 SOL default)
        let conf_for_swap = cfg.confirmations_for(payout_lamports);
        let added_reorg = if direction == SwapDirection::ZphToSol && conf_for_swap < 60 {
            payout_lamports
        } else {
            0
        };
        let new_reorg_exp = inv
            .sub_60_conf_exposure_lamports
            .saturating_add(added_reorg);
        if new_reorg_exp > cfg.exposure_cap_lamports {
            return Err(MakerError::http(
                HttpErrorCode::CapacityExhausted,
                format!(
                    "sub-60-conf reorg exposure {new_reorg_exp} exceeds cap {}",
                    cfg.exposure_cap_lamports
                ),
            ));
        }

        // SOL fee-reserve invariant for open_swaps + 1 (including deployer_fee + state_rent + prior reservations!)
        let needed_reserve =
            self.required_fee_reserve_lamports(cfg, inv.open_swaps.saturating_add(1));
        let df = deployer_fee(payout_lamports, cfg.deployer_fee_bps).unwrap_or(0);
        let sol_required = match direction {
            SwapDirection::ZphToSol => payout_lamports
                .saturating_add(df)
                .saturating_add(cfg.claim_stipend_lamports)
                .saturating_add(DEFAULT_STATE_RENT_BUFFER_LAMPORTS),
            SwapDirection::SolToZph => 0,
        };
        let free_sol = inv
            .sol_available_lamports
            .saturating_sub(inv.sol_reserved_lamports);
        let post_sol = free_sol.saturating_sub(sol_required);
        let sol_floor = needed_reserve
            .saturating_add(cfg.sol_hot_floor_lamports.max(cfg.min_sol_reserve_lamports));
        if post_sol < sol_floor {
            return Err(MakerError::http(
                HttpErrorCode::CapacityExhausted,
                "SOL balance would breach fee-reserve invariant or hot-wallet floor",
            ));
        }

        match direction {
            SwapDirection::ZphToSol => {
                // Separate ZPH -> SOL free-option caps (`max_locked_sol` + daily notional)
                let new_locked = inv
                    .locked_sol_zph_to_sol_lamports
                    .saturating_add(payout_lamports);
                if new_locked > cfg.max_locked_sol_lamports {
                    return Err(MakerError::http(
                        HttpErrorCode::CapacityExhausted,
                        format!(
                            "ZPH->SOL max_locked_sol cap reached ({new_locked} > {})",
                            cfg.max_locked_sol_lamports
                        ),
                    ));
                }
                if self
                    .daily_zph_to_sol_notional
                    .saturating_add(payout_lamports)
                    > cfg.daily_notional_cap_lamports
                {
                    return Err(MakerError::http(
                        HttpErrorCode::CapacityExhausted,
                        "ZPH->SOL daily notional cap reached",
                    ));
                }
            }
            SwapDirection::SolToZph => {
                // Fail closed until the real unlocked balance of THIS asset is
                // observed (`R2-M2-P1-01`, per asset since Phase 3.5b).
                let Some(available) = inv.target_available_atomic.get(asset).copied() else {
                    return Err(MakerError::http(
                        HttpErrorCode::CapacityExhausted,
                        format!(
                            "unlocked {asset} balance not yet observed; failing closed on SolToZph"
                        ),
                    ));
                };
                // Per-asset hot-wallet floor, after the target amounts already
                // promised by pending negotiations of the same asset.
                let reserved = inv.target_reserved_atomic.get(asset).copied().unwrap_or(0);
                if available
                    .saturating_sub(reserved)
                    .saturating_sub(target_amount_atomic)
                    < cfg.hot_floor_for(asset)
                    || available.saturating_sub(reserved) < target_amount_atomic
                {
                    return Err(MakerError::http(
                        HttpErrorCode::CapacityExhausted,
                        format!("{asset} hot-wallet floor would be breached"),
                    ));
                }
                if self
                    .daily_sol_to_zph_notional
                    .saturating_add(payout_lamports)
                    > cfg.daily_notional_cap_lamports
                {
                    return Err(MakerError::http(
                        HttpErrorCode::CapacityExhausted,
                        "SOL->ZPH daily notional cap reached",
                    ));
                }
                let per_id_active = self
                    .griefing
                    .get(identity)
                    .map(|g| g.active_sol_to_zph_lamports)
                    .unwrap_or(0);
                if per_id_active.saturating_add(payout_lamports)
                    > cfg.max_payout_lamports.saturating_mul(2)
                {
                    return Err(MakerError::http(
                        HttpErrorCode::CapacityExhausted,
                        "SOL->ZPH per-identity aggregate lock-grief cap reached",
                    ));
                }
            }
        }
        Ok(())
    }

    fn ensure_grief_capacity(&mut self, identity: &str, now_utc: i64) {
        if self.griefing.contains_key(identity) || self.griefing.len() < MAX_GRIEF_ENTRIES {
            return;
        }
        // First evict inactive entries whose cooldown has expired.
        self.griefing
            .retain(|_, g| g.active_sol_to_zph_lamports > 0 || now_utc < g.cooldown_until_utc);
        // If still at cap, evict the inactive entry with the oldest cooldown.
        if self.griefing.len() >= MAX_GRIEF_ENTRIES
            && let Some(oldest) = self
                .griefing
                .iter()
                .filter(|(_, g)| g.active_sol_to_zph_lamports == 0)
                .min_by_key(|(_, g)| g.cooldown_until_utc)
                .map(|(k, _)| k.clone())
        {
            self.griefing.remove(&oldest);
        }
    }

    /// Records notional upon swap acceptance.
    pub fn record_swap_accepted(
        &mut self,
        direction: SwapDirection,
        payout_lamports: u64,
        identity: &str,
        now_utc: i64,
    ) {
        self.roll_daily(now_utc);
        match direction {
            SwapDirection::ZphToSol => {
                self.daily_zph_to_sol_notional = self
                    .daily_zph_to_sol_notional
                    .saturating_add(payout_lamports);
            }
            SwapDirection::SolToZph => {
                self.daily_sol_to_zph_notional = self
                    .daily_sol_to_zph_notional
                    .saturating_add(payout_lamports);
                self.ensure_grief_capacity(identity, now_utc);
                let g = self.griefing.entry(identity.to_string()).or_default();
                g.active_sol_to_zph_lamports =
                    g.active_sol_to_zph_lamports.saturating_add(payout_lamports);
            }
        }
    }

    pub fn release_sol_to_zph_identity(&mut self, identity: &str, payout_lamports: u64) {
        if let Some(g) = self.griefing.get_mut(identity) {
            g.active_sol_to_zph_lamports =
                g.active_sol_to_zph_lamports.saturating_sub(payout_lamports);
        }
    }

    /// Charges `strikes_to_add` griefing strikes (1 for abandoned / `NeverOpened` /
    /// invalid PoK, 2 for item 9 15-minute mempool stall, 3 for `BobNeverLocked`)
    /// and applies escalating cooldown (`60s * 2^strikes`, capped at `3600s`).
    pub fn charge_griefing(&mut self, identity: &str, strikes_to_add: u32, now_utc: i64) {
        self.ensure_grief_capacity(identity, now_utc);
        let g = self.griefing.entry(identity.to_string()).or_default();
        g.strikes = g.strikes.saturating_add(strikes_to_add);
        let shift = g.strikes.min(6);
        let cooldown = (60i64 << shift).min(3_600);
        g.cooldown_until_utc = now_utc.saturating_add(cooldown);
    }

    pub fn strikes_for(&self, identity: &str) -> u32 {
        self.griefing.get(identity).map(|g| g.strikes).unwrap_or(0)
    }

    pub fn griefing_len(&self) -> usize {
        self.griefing.len()
    }

    /// Exports griefing state for atomic on-disk persistence (`Fable S3 L3`).
    pub fn export_griefing(&self) -> BTreeMap<String, GriefingAccount> {
        self.griefing
            .iter()
            .filter(|(_, g)| g.strikes > 0)
            .map(|(k, g)| {
                (
                    k.clone(),
                    GriefingAccount {
                        strikes: g.strikes,
                        cooldown_until_utc: g.cooldown_until_utc,
                        active_sol_to_zph_lamports: 0,
                    },
                )
            })
            .collect()
    }

    /// Restores persisted griefing state across daemon restarts (`Fable S3 L3`).
    pub fn import_griefing(&mut self, loaded: BTreeMap<String, GriefingAccount>, now_utc: i64) {
        for (k, mut v) in loaded {
            if v.strikes == 0 {
                continue;
            }
            v.active_sol_to_zph_lamports = 0;
            self.ensure_grief_capacity(&k, now_utc);
            self.griefing.insert(k, v);
        }
    }

    /// Non-urgent fee budget check. Secret-carrying retries (`claim` / `refund`
    /// once `SECRET_BROADCAST` is durable) ALWAYS bypass daily fee budgets!
    pub fn approve_fee_spend(
        &mut self,
        cfg: &MakerConfig,
        fee_lamports: u64,
        secret_broadcast_durable: bool,
        now_utc: i64,
    ) -> bool {
        self.roll_daily(now_utc);
        if secret_broadcast_durable {
            return true;
        }
        if self
            .daily_non_urgent_fees_spent
            .saturating_add(fee_lamports)
            > cfg.daily_fee_budget_lamports
        {
            return false;
        }
        self.daily_non_urgent_fees_spent = self
            .daily_non_urgent_fees_spent
            .saturating_add(fee_lamports);
        true
    }

    /// Item 9 `15m` (`900 s`) mempool watchdog (`MK-10`):
    ///
    /// Tracks a taker lock visible in mempool without mining. Once unmined for
    /// `>= 900 s`, triggers `double_spend_seen` re-check, emits
    /// `OperatorAlert::MempoolStall`, charges double griefing budget (`+2`),
    /// and returns `true` (swap MUST remain counted in `max_locked_sol` until
    /// `t_ready_deadline + refund` and MUST NEVER auto-refund while item 9
    /// applies).
    pub fn observe_mempool_lock(
        &mut self,
        swap_id_hex: &str,
        identity: &str,
        payout_lamports: u64,
        now_utc: i64,
        double_spend_seen: bool,
    ) -> bool {
        let entry = self
            .mempool_watch
            .entry(swap_id_hex.to_string())
            .or_insert(MempoolTrack {
                first_seen_utc: now_utc,
                identity: identity.to_string(),
                payout_lamports,
                alerted: false,
            });
        let elapsed = now_utc.saturating_sub(entry.first_seen_utc);
        if elapsed >= MEMPOOL_WATCHDOG_S && !entry.alerted {
            entry.alerted = true;
            let id_owned = entry.identity.clone();
            self.push_alert(OperatorAlert::MempoolStall {
                swap_id_hex: swap_id_hex.to_string(),
                elapsed_s: elapsed,
                double_spend_seen,
            });
            self.charge_griefing(&id_owned, 2, now_utc);
            return true;
        }
        entry.alerted
    }

    /// Total SOL currently held in mempool-stalled swaps NOT already counted in
    /// `counted_swap_ids` (prevents double-counting active swaps while keeping
    /// unrefunded stalled locks counted).
    pub fn mempool_watched_locked_sol_excluding(&self, counted_swap_ids: &BTreeSet<String>) -> u64 {
        self.mempool_watch
            .iter()
            .filter(|(k, _)| !counted_swap_ids.contains(*k))
            .fold(0u64, |acc, (_, t)| acc.saturating_add(t.payout_lamports))
    }

    /// Total SOL currently held in mempool-stalled swaps.
    pub fn mempool_watched_locked_sol(&self) -> u64 {
        self.mempool_watch
            .values()
            .fold(0u64, |acc, t| acc.saturating_add(t.payout_lamports))
    }

    pub fn clear_mempool_watch(&mut self, swap_id_hex: &str) {
        self.mempool_watch.remove(swap_id_hex);
    }
}

/// Computes bounded monotonic priority fee for urgent/secret retries
/// (`payout_amount * 2%` ceiling, `0.05 SOL` hard cap), delegating to
/// `parnote_sdk_core::solana::compute_budget::PriorityFeePolicy::deadline_aware`.
pub fn urgent_fee_cap(payout_lamports: u64, secs_left: Option<i64>, attempt: u32) -> u64 {
    let policy = parnote_sdk_core::solana::compute_budget::PriorityFeePolicy::deadline_aware(
        payout_lamports,
        secs_left,
        attempt,
    );
    policy.max_total_lamports.min(LAMPORTS_PER_SOL / 20)
}
