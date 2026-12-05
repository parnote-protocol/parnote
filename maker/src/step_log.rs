// SPDX-License-Identifier: AGPL-3.0-or-later
//! Structured per-swap step decision log (`G3-F19`).
//!
//! Every maker step ends in a decision (`wait` with the engine's reason, an
//! escrow transaction, a lock, a sweep, `done`). Before `G3-F19` the maker
//! logged none of them, so a maker that silently waited instead of locking
//! ZPH could not be diagnosed. [`StepDiag`] turns each step into one
//! `key=value` line and emits it only when the decision (or the set of failed
//! wallet calls behind it) changes, or every [`STEP_LOG_REPEAT_S`] seconds
//! while it stays the same, so a maker stepping every 500 ms does not flood
//! its log.
//!
//! Lines never carry secrets: wallet errors are reduced to the failing method
//! and the error text, stripped of control characters, with every run of 64
//! or more hex digits (scalars, keys, transaction blobs) replaced by
//! `<hex>`, and truncated.

use parnote_ffi_common::types::CommonSwapAction;

/// While a decision stays the same, it is re-logged at this interval.
pub const STEP_LOG_REPEAT_S: i64 = 60;
/// Maximum characters kept from one wallet error.
const MAX_ERROR_CHARS: usize = 240;
/// Maximum wallet errors reported for one step.
const MAX_ERRORS_PER_STEP: usize = 4;

/// One step's inputs to the decision log.
#[derive(Clone, Debug)]
pub struct StepRecord<'a> {
    pub swap_id_hex: &'a str,
    /// `"bob"` or `"alice"` (the maker's role in the swap).
    pub role: &'a str,
    pub action: &'a CommonSwapAction,
    /// Failed wallet calls of this step (`method: error`), already sanitized.
    pub wallet_errors: &'a [String],
    pub step_ms: u128,
    pub now_utc: i64,
}

/// Per-swap de-duplication state.
#[derive(Debug, Default)]
pub struct StepDiag {
    last_key: Option<String>,
    last_emit_utc: i64,
}

impl StepDiag {
    /// Returns the log line for this step, or `None` when the same decision
    /// was already logged less than [`STEP_LOG_REPEAT_S`] seconds ago.
    pub fn observe(&mut self, r: &StepRecord<'_>) -> Option<String> {
        let (decision, reason) = describe_action(r.action);
        let failed: Vec<&str> = r
            .wallet_errors
            .iter()
            .map(|e| e.split(':').next().unwrap_or(""))
            .collect();
        let key = format!("{decision}|{reason}|{}", failed.join(","));
        let changed = self.last_key.as_deref() != Some(key.as_str());
        if !changed && r.now_utc.saturating_sub(self.last_emit_utc) < STEP_LOG_REPEAT_S {
            return None;
        }
        self.last_key = Some(key);
        self.last_emit_utc = r.now_utc;
        let short = r.swap_id_hex.get(..16).unwrap_or(r.swap_id_hex);
        let mut line = format!("swap_step swap={short} role={} decision={decision}", r.role);
        if !reason.is_empty() {
            line.push_str(&format!(" reason=\"{}\"", quote_safe(&reason)));
        }
        if failed.is_empty() {
            line.push_str(" wallet=ok");
        } else {
            let joined = r
                .wallet_errors
                .iter()
                .map(|e| quote_safe(e))
                .collect::<Vec<_>>()
                .join("; ");
            line.push_str(&format!(" wallet=error wallet_errors=\"{joined}\""));
        }
        line.push_str(&format!(
            " step_ms={} repeat={}",
            r.step_ms,
            if changed { "no" } else { "yes" }
        ));
        Some(line)
    }
}

/// `(decision, reason)` of one engine action, in log vocabulary.
pub fn describe_action(a: &CommonSwapAction) -> (String, String) {
    match a {
        CommonSwapAction::Wait { reason } => ("wait".into(), reason.clone()),
        CommonSwapAction::NeedsUser { reason } => ("needs_user".into(), reason.clone()),
        CommonSwapAction::Escrow { kind } => ("escrow".into(), format!("{kind:?}")),
        CommonSwapAction::Rebroadcast { kind, tx_count } => {
            ("rebroadcast".into(), format!("{kind:?} x{tx_count}"))
        }
        CommonSwapAction::Lock => ("lock".into(), String::new()),
        CommonSwapAction::RelayLock => ("relay_lock".into(), String::new()),
        CommonSwapAction::ReconcileLock => ("reconcile_lock".into(), String::new()),
        CommonSwapAction::Sweep => ("sweep".into(), String::new()),
        CommonSwapAction::Done { outcome } => ("done".into(), format!("{outcome:?}")),
        CommonSwapAction::Unknown { detail } => ("unknown".into(), detail.clone()),
    }
}

/// `method: error` for the decision log, without secrets (see module docs).
pub fn sanitize_wallet_error(method: &str, err: &str) -> String {
    let mut out = String::with_capacity(err.len().min(MAX_ERROR_CHARS) + method.len() + 2);
    out.push_str(method);
    out.push_str(": ");
    let chars: Vec<char> = err
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let mut i = 0;
    let mut kept = 0;
    while i < chars.len() && kept < MAX_ERROR_CHARS {
        let run = chars[i..]
            .iter()
            .take_while(|c| c.is_ascii_hexdigit())
            .count();
        if run >= 64 {
            out.push_str("<hex>");
            kept += 5;
            i += run;
            continue;
        }
        let take = run.max(1);
        for c in &chars[i..(i + take).min(chars.len())] {
            out.push(*c);
            kept += 1;
        }
        i += take;
    }
    if i < chars.len() {
        out.push_str("...");
    }
    out
}

/// Pushes a sanitized wallet error into a per-step list (bounded).
pub fn push_wallet_error(list: &mut Vec<String>, method: &str, err: &str) {
    if list.len() < MAX_ERRORS_PER_STEP {
        list.push(sanitize_wallet_error(method, err));
    }
}

fn quote_safe(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "'")
}

#[cfg(test)]
mod tests {
    use super::*;
    use parnote_ffi_common::types::CommonEscrowIxKind;

    fn rec<'a>(action: &'a CommonSwapAction, errs: &'a [String], now_utc: i64) -> StepRecord<'a> {
        StepRecord {
            swap_id_hex: "b25a0e1b1fa5ae2c6197f163b7da101a46da64487805c23bf0cc9e808bc645be",
            role: "bob",
            action,
            wallet_errors: errs,
            step_ms: 1_234,
            now_utc,
        }
    }

    #[test]
    fn logs_changes_and_repeats_once_a_minute() {
        let mut d = StepDiag::default();
        let wait = CommonSwapAction::Wait {
            reason: "lock window closed; waiting for refund or t2".into(),
        };
        let errs = vec![sanitize_wallet_error(
            "check_lock_output",
            "wallet: generate_from_keys: {\"code\":-1}",
        )];
        let l = d.observe(&rec(&wait, &errs, 1_000)).expect("first line");
        assert_eq!(
            l,
            "swap_step swap=b25a0e1b1fa5ae2c role=bob decision=wait reason=\"lock window closed; waiting for refund or t2\" \
             wallet=error wallet_errors=\"check_lock_output: wallet: generate_from_keys: {'code':-1}\" step_ms=1234 repeat=no"
        );
        assert!(
            d.observe(&rec(&wait, &errs, 1_030)).is_none(),
            "same decision inside 60 s"
        );
        let l = d
            .observe(&rec(&wait, &errs, 1_060))
            .expect("repeat after 60 s");
        assert!(l.ends_with("repeat=yes"), "{l}");
        // The wallet recovering is a change even with the same reason.
        let l = d
            .observe(&rec(&wait, &[], 1_061))
            .expect("wallet recovered");
        assert!(l.contains("wallet=ok") && l.ends_with("repeat=no"), "{l}");
        let l = d
            .observe(&rec(&CommonSwapAction::Lock, &[], 1_062))
            .expect("lock");
        assert!(l.contains("decision=lock wallet=ok"), "{l}");
        let esc = CommonSwapAction::Escrow {
            kind: CommonEscrowIxKind::Claim,
        };
        let l = d.observe(&rec(&esc, &[], 1_063)).expect("claim");
        assert!(l.contains("decision=escrow reason=\"Claim\""), "{l}");
    }

    #[test]
    fn wallet_errors_never_carry_key_material_or_control_chars() {
        let scalar = "ab".repeat(32);
        let e = sanitize_wallet_error(
            "sweep_split_output",
            &format!("bad key {scalar}\n\x1b[31m and blob {}", "f".repeat(4_000)),
        );
        assert!(!e.contains(&scalar), "{e}");
        assert!(!e.contains('\n') && !e.contains('\x1b'), "{e}");
        assert_eq!(e.matches("<hex>").count(), 2, "{e}");
        assert!(e.starts_with("sweep_split_output: bad key <hex>"), "{e}");
        // Short hex (heights, codes, tx-hash prefixes) stays readable.
        let e = sanitize_wallet_error("check_lock_output", "height 529570138 deadbeef");
        assert_eq!(e, "check_lock_output: height 529570138 deadbeef");
        let long = "x".repeat(1_000);
        let e = sanitize_wallet_error("m", &long);
        assert!(
            e.len() <= MAX_ERROR_CHARS + 8 && e.ends_with("..."),
            "{}",
            e.len()
        );
        let mut list = Vec::new();
        for _ in 0..10 {
            push_wallet_error(&mut list, "m", "e");
        }
        assert_eq!(list.len(), MAX_ERRORS_PER_STEP);
    }
}
