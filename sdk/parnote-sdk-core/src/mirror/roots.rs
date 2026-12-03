// SPDX-License-Identifier: MIT OR Apache-2.0
//! Root selection for proofs (`MIRROR_AND_REGISTRY.md` Section 4.4).
//!
//! A `RootHistory` entry is overwritten in place by later inserts in the same
//! slot (`PROTOCOL_POOL.md` Section 10), so a proof against the root of a slot
//! that is still being produced can fail with `UnknownRoot` (Gate 2 audit
//! Section 6 item 2). The SDK proves only against roots read at
//! `"finalized"`: every finalized slot is complete, so its root never changes
//! again and stays addressable at the same index until the ring wraps.

use crate::{
    consts::{ROOT_HISTORY_BYTES, ROOT_HISTORY_LEN},
    error::{Result, err},
    pool::PoolState,
};

/// Picks `(root, root_index)` for a local tree whose root is `local_root`,
/// given `PoolState` and (optionally) the whole `RootHistory` account, both
/// read at `"finalized"` in one `getMultipleAccounts` call.
pub fn select_root(local_root: &[u8; 32], state: &PoolState, history: Option<&[u8]>) -> Result<([u8; 32], u16)> {
    if *local_root == [0u8; 32] {
        return Err(err!(Refused, "zero root"));
    }
    if state.current_root == *local_root {
        return Ok((*local_root, state.root_head));
    }
    let h = history.ok_or_else(|| err!(NotYet, "local tree root is not the finalized current root"))?;
    if h.len() != ROOT_HISTORY_BYTES {
        return Err(err!(Rpc, "RootHistory must be 131,072 bytes"));
    }
    // Newest first, walking back from the head.
    for k in 0..ROOT_HISTORY_LEN {
        let i = (state.root_head as usize + ROOT_HISTORY_LEN - k) % ROOT_HISTORY_LEN;
        if &h[32 * i..32 * i + 32] == local_root {
            return Ok((*local_root, i as u16));
        }
    }
    Err(err!(NotYet, "local root is not in the finalized RootHistory (sync further)"))
}
