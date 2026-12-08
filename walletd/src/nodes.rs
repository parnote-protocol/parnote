// SPDX-License-Identifier: AGPL-3.0-or-later
//! Node A / Node B agreement check (`E_NODES_DIVERGED`).
//!
//! walletd decides on the Zephyr leg only when its two independent nodes
//! agree. Rule, applied in this order:
//!
//! 1. Both observed at the same height with different top hashes: diverged
//!    (`same_height_different_top`).
//! 2. Heights further apart than `max_node_height_skew`: diverged
//!    (`height_skew`).
//!
//! No node pair configured is also `E_NODES_DIVERGED` (`unconfigured`): with
//! nothing to compare, walletd fails closed.

use parnote_sdk_core::hex;
use serde_json::{Value, json};

use crate::error::{ErrorCode, WireError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeObs {
    pub height: u64,
    pub top_hash: [u8; 32],
}

impl NodeObs {
    pub fn to_json(&self) -> Value {
        json!({"height": self.height, "top_hash": hex::encode(&self.top_hash)})
    }
}

/// Source of the two nodes' tips.
pub trait NodePair: Send + Sync + core::fmt::Debug {
    fn observe(&self) -> Result<(NodeObs, NodeObs), WireError>;
}

/// The default until the Part 2 node backend is wired: always fails closed.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnconfiguredNodes;

impl NodePair for UnconfiguredNodes {
    fn observe(&self) -> Result<(NodeObs, NodeObs), WireError> {
        Err(WireError::new(ErrorCode::NodesDiverged).with("reason", "unconfigured"))
    }
}

/// Applies the agreement rule.
pub fn check_agreement(a: &NodeObs, b: &NodeObs, max_skew: u64) -> Result<(), WireError> {
    let diverged = |reason: &str| {
        WireError::new(ErrorCode::NodesDiverged)
            .with("reason", reason)
            .with("node_a", a.to_json())
            .with("node_b", b.to_json())
            .with("max_height_skew", max_skew)
    };
    if a.height == b.height && a.top_hash != b.top_hash {
        return Err(diverged("same_height_different_top"));
    }
    if a.height.abs_diff(b.height) > max_skew {
        return Err(diverged("height_skew"));
    }
    Ok(())
}

#[cfg(test)]
pub mod mock {
    use super::*;
    use std::sync::Mutex;

    #[derive(Debug)]
    pub struct FixedNodes(pub Mutex<Result<(NodeObs, NodeObs), WireError>>);

    impl FixedNodes {
        pub fn agreeing(h: u64) -> Self {
            let n = NodeObs { height: h, top_hash: [7; 32] };
            FixedNodes(Mutex::new(Ok((n, n))))
        }

        pub fn set(&self, a: NodeObs, b: NodeObs) {
            *self.0.lock().unwrap() = Ok((a, b));
        }
    }

    impl NodePair for FixedNodes {
        fn observe(&self) -> Result<(NodeObs, NodeObs), WireError> {
            self.0.lock().unwrap().clone()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(h: u64, t: u8) -> NodeObs {
        NodeObs { height: h, top_hash: [t; 32] }
    }

    #[test]
    fn agreement_rule() {
        assert!(check_agreement(&n(100, 1), &n(100, 1), 2).is_ok());
        assert!(check_agreement(&n(100, 1), &n(102, 9), 2).is_ok());
        let e = check_agreement(&n(100, 1), &n(100, 2), 2).unwrap_err();
        assert_eq!(
            (e.code, e.detail["reason"].as_str()),
            (ErrorCode::NodesDiverged, Some("same_height_different_top"))
        );
        let e = check_agreement(&n(100, 1), &n(103, 1), 2).unwrap_err();
        assert_eq!(e.detail["reason"], "height_skew");
        let e = check_agreement(&n(u64::MAX, 1), &n(0, 1), 2).unwrap_err();
        assert_eq!(e.detail["reason"], "height_skew");
    }

    #[test]
    fn unconfigured_fails_closed() {
        let e = UnconfiguredNodes.observe().unwrap_err();
        assert_eq!((e.code, e.detail["reason"].as_str()), (ErrorCode::NodesDiverged, Some("unconfigured")));
    }
}
