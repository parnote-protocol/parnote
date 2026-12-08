// SPDX-License-Identifier: AGPL-3.0-or-later
//! Node A / Node B agreement check (`E_NODES_DIVERGED`).
//!
//! walletd decides on the Zephyr leg only when its two independent nodes
//! agree. Rule, applied in this order ([`verify_agreement`]):
//!
//! 0. A node at height `0` or with an all-zero top hash has no chain to
//!    agree on: diverged (`zero_height`, `zero_top_hash`), even when both
//!    report the same.
//! 1. Both observed at the same height with different top hashes: diverged
//!    (`same_height_different_top`).
//! 2. Heights further apart than `max_node_height_skew`: diverged
//!    (`height_skew`).
//! 3. Heights that differ within the skew: both nodes are asked for the
//!    block hash at the common height (`min(hA, hB) - 1`, the lower node's
//!    top block). The two hashes must be present, non-zero and equal, and
//!    equal to the lower node's top hash; otherwise diverged
//!    (`common_hash_unavailable`, `common_hash_empty`,
//!    `common_hash_mismatch`, `lower_tip_reorganized`, `no_common_height`).
//!    Two nodes one block apart on different forks are therefore refused,
//!    never taken as agreeing.
//!
//! No node pair configured is also `E_NODES_DIVERGED` (`unconfigured`): with
//! nothing to compare, walletd fails closed.
//!
//! [`HttpNodePair`] reads both daemons' `GET /get_info` through the Tor gate
//! (onion endpoints, or HTTPS over Tor on Devnet). Tor not `READY` is
//! `E_TOR_DOWN`; a node that cannot be reached or answers badly while Tor is
//! `READY` is `E_NODE_UNREACHABLE` (`node` `a` or `b`). Only a genuine
//! disagreement is `E_NODES_DIVERGED`.

use std::io::Write;
use std::sync::Arc;

use parnote_sdk_core::hex;
use serde_json::{Value, json};

use crate::endpoint::{self, Endpoint};
use crate::error::{ErrorCode, WireError};
use crate::tor::{NetError, NetMonitor};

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

/// Node A or Node B.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NodeId {
    A,
    B,
}

impl NodeId {
    pub const fn tag(self) -> &'static str {
        match self {
            NodeId::A => "a",
            NodeId::B => "b",
        }
    }
}

/// Source of the two nodes' tips and their block hashes.
pub trait NodePair: Send + Sync + core::fmt::Debug {
    fn observe(&self) -> Result<(NodeObs, NodeObs), WireError>;

    /// The hash of the block at index `height` on `node`. The default has
    /// no way to ask and fails closed.
    fn block_hash(&self, node: NodeId, height: u64) -> Result<[u8; 32], WireError> {
        let _ = height;
        Err(WireError::new(ErrorCode::NodesDiverged).with("reason", "common_hash_unavailable").with("node", node.tag()))
    }
}

/// The default until the Part 2 node backend is wired: always fails closed.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnconfiguredNodes;

impl NodePair for UnconfiguredNodes {
    fn observe(&self) -> Result<(NodeObs, NodeObs), WireError> {
        Err(WireError::new(ErrorCode::NodesDiverged).with("reason", "unconfigured"))
    }
}

/// Wall-clock budget of one node request (connect, write and read).
pub const NODE_REQUEST_DEADLINE: std::time::Duration = std::time::Duration::from_secs(60);

/// Largest `get_info` response read (headers plus body).
pub const MAX_NODE_RESPONSE: usize = 64 * 1024;

/// Node A and Node B over HTTP(S) through the Tor gate.
#[derive(Debug)]
pub struct HttpNodePair {
    net: Arc<NetMonitor>,
    a: Endpoint,
    b: Endpoint,
}

impl HttpNodePair {
    /// `a` and `b` come from [`crate::config::Policy::node_endpoints`].
    pub fn new(net: Arc<NetMonitor>, a: Endpoint, b: Endpoint) -> Self {
        HttpNodePair { net, a, b }
    }

    /// One request to `ep`, the raw response bounded in size and in
    /// wall-clock time ([`NODE_REQUEST_DEADLINE`]).
    fn exchange(&self, ep: &Endpoint, tag: &'static str, request: &[u8]) -> Result<Vec<u8>, WireError> {
        let deadline = std::time::Instant::now() + NODE_REQUEST_DEADLINE;
        let unreachable = |r: &str| WireError::new(ErrorCode::NodeUnreachable).with("node", tag).with("reason", r);
        let io_failure = |stage: &str| match self.net.require_ready() {
            Err(e) => e,
            Ok(()) => unreachable(&format!("{stage}_failed")),
        };
        let mut s = self.net.connect_endpoint(ep).map_err(|e| match e {
            NetError::Refused(w) => w,
            NetError::Unreachable(r) => unreachable(&r),
        })?;
        s.write_all(request).map_err(|_| io_failure("write"))?;
        s.flush().map_err(|_| io_failure("write"))?;
        let buf = crate::http::read_bounded(&mut s, MAX_NODE_RESPONSE, deadline).map_err(|e| match e {
            crate::http::ReadLimit::TooLarge => unreachable("response_too_large"),
            crate::http::ReadLimit::Deadline => unreachable("deadline_exceeded"),
            crate::http::ReadLimit::Io => io_failure("read"),
        })?;
        Ok(buf)
    }

    fn fetch(&self, ep: &Endpoint, tag: &'static str) -> Result<NodeObs, WireError> {
        let buf = self.exchange(ep, tag, &endpoint::get_request(ep, "/get_info"))?;
        parse_get_info(&buf).map_err(|(reason, status)| status_err(tag, reason, status))
    }

    fn endpoint_of(&self, node: NodeId) -> &Endpoint {
        match node {
            NodeId::A => &self.a,
            NodeId::B => &self.b,
        }
    }
}

fn status_err(tag: &'static str, reason: &str, status: Option<u16>) -> WireError {
    let e = WireError::new(ErrorCode::NodeUnreachable).with("node", tag).with("reason", reason);
    match status {
        Some(c) => e.with("http_status", c as u64),
        None => e,
    }
}

/// The `get_block_header_by_height` JSON-RPC body.
pub fn block_header_request(height: u64) -> Vec<u8> {
    json!({"jsonrpc": "2.0", "id": "0", "method": "get_block_header_by_height", "params": {"height": height}})
        .to_string()
        .into_bytes()
}

/// Parses a raw `get_block_header_by_height` answer: `result.block_header`
/// with `height` equal to the one asked and a 64 hex character `hash`.
pub fn parse_block_header(raw: &[u8], height: u64) -> Result<[u8; 32], (&'static str, Option<u16>)> {
    let (code, body) = endpoint::split_response(raw).map_err(|r| (r, None))?;
    if code != 200 {
        return Err(("http_status", Some(code)));
    }
    let text = core::str::from_utf8(body).map_err(|_| ("body_not_utf8", None))?;
    let v = crate::frame::parse_strict(text).map_err(|_| ("body_not_strict_json", None))?;
    let h = v.get("result").and_then(|r| r.get("block_header")).ok_or(("no_block_header", None))?;
    if h.get("height").and_then(crate::frame::as_u64) != Some(height) {
        return Err(("block_header_height_mismatch", None));
    }
    let hash = h.get("hash").and_then(Value::as_str).ok_or(("bad_block_hash", None))?;
    if hash.len() != 64 {
        return Err(("bad_block_hash", None));
    }
    hex::decode_n(&hash.to_ascii_lowercase()).map_err(|_| ("bad_block_hash", None))
}

/// Parses a raw `get_info` HTTP response: `height` (`u64`) and
/// `top_block_hash` (64 hex characters), at the top level or inside a
/// JSON-RPC style `result` object. The error is a reason token plus the HTTP
/// status when it was not `200`.
pub fn parse_get_info(raw: &[u8]) -> Result<NodeObs, (&'static str, Option<u16>)> {
    let (code, body) = endpoint::split_response(raw).map_err(|r| (r, None))?;
    if code != 200 {
        return Err(("http_status", Some(code)));
    }
    parse_get_info_body(body).map_err(|r| (r, None))
}

/// Parses a `get_info` body (HTTP `200` already checked).
pub fn parse_get_info_body(body: &[u8]) -> Result<NodeObs, &'static str> {
    let text = core::str::from_utf8(body).map_err(|_| "body_not_utf8")?;
    let v = crate::frame::parse_strict(text).map_err(|_| "body_not_strict_json")?;
    let obj = match v.get("result") {
        Some(r) if r.is_object() => r,
        _ => &v,
    };
    let height = obj.get("height").and_then(crate::frame::as_u64).ok_or("bad_height")?;
    let hash = obj.get("top_block_hash").and_then(Value::as_str).ok_or("bad_top_block_hash")?;
    if hash.len() != 64 {
        return Err("bad_top_block_hash");
    }
    let top_hash: [u8; 32] = hex::decode_n(&hash.to_ascii_lowercase()).map_err(|_| "bad_top_block_hash")?;
    Ok(NodeObs { height, top_hash })
}

impl NodePair for HttpNodePair {
    fn block_hash(&self, node: NodeId, height: u64) -> Result<[u8; 32], WireError> {
        let ep = self.endpoint_of(node);
        let buf = self.exchange(
            ep,
            node.tag(),
            &endpoint::post_json_request(ep, "/json_rpc", &block_header_request(height)),
        )?;
        parse_block_header(&buf, height).map_err(|(reason, status)| status_err(node.tag(), reason, status))
    }

    fn observe(&self) -> Result<(NodeObs, NodeObs), WireError> {
        let (ra, rb) = std::thread::scope(|sc| {
            let ha = sc.spawn(|| self.fetch(&self.a, "a"));
            let rb = self.fetch(&self.b, "b");
            let ra = ha
                .join()
                .unwrap_or_else(|_| Err(WireError::new(ErrorCode::Internal).with("reason", "node_fetch_panicked")));
            (ra, rb)
        });
        // Fixed precedence: Tor down first, then Node A, then Node B.
        for r in [&ra, &rb] {
            if let Err(e) = r
                && e.code == ErrorCode::TorDown
            {
                return Err(e.clone());
            }
        }
        Ok((ra?, rb?))
    }
}

fn diverged(a: &NodeObs, b: &NodeObs, max_skew: u64, reason: &str) -> WireError {
    WireError::new(ErrorCode::NodesDiverged)
        .with("reason", reason)
        .with("node_a", a.to_json())
        .with("node_b", b.to_json())
        .with("max_height_skew", max_skew)
}

/// Rules 1 and 2 of the module docs, on the two tips alone. Two tips at
/// different heights pass here but are not yet known to agree: use
/// [`verify_agreement`] before deciding.
pub fn check_agreement(a: &NodeObs, b: &NodeObs, max_skew: u64) -> Result<(), WireError> {
    if a.height == 0 || b.height == 0 {
        return Err(diverged(a, b, max_skew, "zero_height"));
    }
    if a.top_hash == [0u8; 32] || b.top_hash == [0u8; 32] {
        return Err(diverged(a, b, max_skew, "zero_top_hash"));
    }
    if a.height == b.height && a.top_hash != b.top_hash {
        return Err(diverged(a, b, max_skew, "same_height_different_top"));
    }
    if a.height.abs_diff(b.height) > max_skew {
        return Err(diverged(a, b, max_skew, "height_skew"));
    }
    Ok(())
}

/// The full agreement rule (module docs, rules 1 to 3). A pair at different
/// heights is asked for both block hashes at the common height; anything
/// short of two equal, non-zero hashes matching the lower node's top fails
/// closed. `E_TOR_DOWN` and `E_NODE_UNREACHABLE` pass through.
pub fn verify_agreement(pair: &dyn NodePair, a: &NodeObs, b: &NodeObs, max_skew: u64) -> Result<(), WireError> {
    check_agreement(a, b, max_skew)?;
    if a.height == b.height {
        return Ok(());
    }
    let (lower_id, lower) = if a.height < b.height { (NodeId::A, a) } else { (NodeId::B, b) };
    let Some(index) = lower.height.checked_sub(1) else {
        return Err(diverged(a, b, max_skew, "no_common_height"));
    };
    let fetch = |n: NodeId| -> Result<[u8; 32], WireError> {
        pair.block_hash(n, index).map_err(|e| match e.code {
            ErrorCode::TorDown | ErrorCode::NodeUnreachable => e,
            _ => diverged(a, b, max_skew, "common_hash_unavailable").with("node", n.tag()),
        })
    };
    let ha = fetch(NodeId::A)?;
    let hb = fetch(NodeId::B)?;
    let with_hashes = |e: WireError| {
        e.with("common_height", index).with("common_hash_a", hex::encode(&ha)).with("common_hash_b", hex::encode(&hb))
    };
    if ha == [0u8; 32] || hb == [0u8; 32] {
        return Err(with_hashes(diverged(a, b, max_skew, "common_hash_empty")));
    }
    if ha != hb {
        return Err(with_hashes(diverged(a, b, max_skew, "common_hash_mismatch")));
    }
    let lower_hash = if lower_id == NodeId::A { ha } else { hb };
    if lower_hash != lower.top_hash {
        return Err(with_hashes(diverged(a, b, max_skew, "lower_tip_reorganized")));
    }
    Ok(())
}

#[cfg(test)]
pub mod mock {
    use super::*;
    use std::sync::Mutex;

    #[derive(Debug)]
    pub struct FixedNodes(
        pub Mutex<Result<(NodeObs, NodeObs), WireError>>,
        /// Block hashes by node and index; a missing entry is unavailable.
        pub Mutex<std::collections::BTreeMap<(NodeId, u64), [u8; 32]>>,
    );

    impl FixedNodes {
        pub fn agreeing(h: u64) -> Self {
            let n = NodeObs { height: h, top_hash: [7; 32] };
            FixedNodes(Mutex::new(Ok((n, n))), Mutex::new(Default::default()))
        }

        pub fn set(&self, a: NodeObs, b: NodeObs) {
            *self.0.lock().unwrap() = Ok((a, b));
        }

        pub fn set_hash(&self, n: NodeId, height: u64, h: [u8; 32]) {
            self.1.lock().unwrap().insert((n, height), h);
        }
    }

    impl NodePair for FixedNodes {
        fn observe(&self) -> Result<(NodeObs, NodeObs), WireError> {
            self.0.lock().unwrap().clone()
        }

        fn block_hash(&self, node: NodeId, height: u64) -> Result<[u8; 32], WireError> {
            self.1.lock().unwrap().get(&(node, height)).copied().ok_or_else(|| {
                WireError::new(ErrorCode::NodesDiverged).with("reason", "mock_no_hash").with("node", node.tag())
            })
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
    fn one_block_apart_on_different_forks_is_diverged() {
        use mock::FixedNodes;
        // Node A at N = 100 (top block index 99, hash 0x11), Node B at N+1 =
        // 101 on another fork: its block 99 is 0x22, its top is 0x33.
        let p = FixedNodes::agreeing(0);
        let a = n(100, 0x11);
        let b = n(101, 0x33);
        p.set_hash(NodeId::A, 99, [0x11; 32]);
        p.set_hash(NodeId::B, 99, [0x22; 32]);
        // The tip-only rule cannot see the fork; the full rule refuses it.
        assert!(check_agreement(&a, &b, 2).is_ok());
        let e = verify_agreement(&p, &a, &b, 2).unwrap_err();
        assert_eq!((e.code, e.detail["reason"].as_str()), (ErrorCode::NodesDiverged, Some("common_hash_mismatch")));
        assert_eq!(e.detail["common_height"], 99);
        // Same chain: B's block 99 is A's top: agreement.
        p.set_hash(NodeId::B, 99, [0x11; 32]);
        verify_agreement(&p, &a, &b, 2).unwrap();
        // Symmetric when B is the lower node.
        p.set_hash(NodeId::A, 99, [0x11; 32]);
        verify_agreement(&p, &n(101, 0x44), &n(100, 0x11), 2).unwrap();
        // A hash that cannot be obtained fails closed.
        let q = FixedNodes::agreeing(0);
        q.set_hash(NodeId::A, 99, [0x11; 32]);
        let e = verify_agreement(&q, &a, &b, 2).unwrap_err();
        assert_eq!(
            (e.detail["reason"].as_str(), e.detail["node"].as_str()),
            (Some("common_hash_unavailable"), Some("b"))
        );
        // An empty (all-zero) hash fails closed, even when both agree on it.
        q.set_hash(NodeId::A, 99, [0; 32]);
        q.set_hash(NodeId::B, 99, [0; 32]);
        assert_eq!(verify_agreement(&q, &n(100, 0x11), &b, 2).unwrap_err().detail["reason"], "common_hash_empty");
        // The lower node reorganized between its tip and its header.
        q.set_hash(NodeId::A, 99, [0x55; 32]);
        q.set_hash(NodeId::B, 99, [0x55; 32]);
        assert_eq!(verify_agreement(&q, &a, &b, 2).unwrap_err().detail["reason"], "lower_tip_reorganized");
        // No common block below height 1.
        // A node at height 0 is refused before any common-height lookup.
        assert_eq!(verify_agreement(&q, &n(0, 1), &n(1, 1), 2).unwrap_err().detail["reason"], "zero_height");
        // The default NodePair cannot ask: fails closed.
        assert_eq!(
            verify_agreement(&UnconfiguredNodes, &a, &b, 2).unwrap_err().detail["reason"],
            "common_hash_unavailable"
        );
        // Equal heights need no extra request.
        verify_agreement(&UnconfiguredNodes, &n(100, 9), &n(100, 9), 2).unwrap();
    }

    #[test]
    fn block_header_parsing_is_strict() {
        let ok = |body: &str| format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes();
        let good = format!(
            r#"{{"jsonrpc":"2.0","id":"0","result":{{"block_header":{{"height":99,"hash":"{}"}}}}}}"#,
            "Ab".repeat(32)
        );
        assert_eq!(parse_block_header(&ok(&good), 99).unwrap(), [0xab; 32]);
        assert_eq!(parse_block_header(&ok(&good), 98).unwrap_err().0, "block_header_height_mismatch");
        assert_eq!(parse_block_header(&ok(r#"{"result":{}}"#), 99).unwrap_err().0, "no_block_header");
        let short = r#"{"result":{"block_header":{"height":99,"hash":"ab"}}}"#;
        assert_eq!(parse_block_header(&ok(short), 99).unwrap_err().0, "bad_block_hash");
        let req = String::from_utf8(block_header_request(99)).unwrap();
        assert!(req.contains("get_block_header_by_height") && req.contains("\"height\":99"));
    }

    #[test]
    fn zero_heights_and_zero_hashes_never_agree() {
        // Equal but empty observations are not agreement.
        for (x, y, why) in [
            (n(0, 7), n(0, 7), "zero_height"),
            (n(0, 7), n(1, 7), "zero_height"),
            (n(100, 0), n(100, 0), "zero_top_hash"),
            (n(100, 7), n(101, 0), "zero_top_hash"),
        ] {
            let e = check_agreement(&x, &y, 2).unwrap_err();
            assert_eq!((e.code, e.detail["reason"].as_str()), (ErrorCode::NodesDiverged, Some(why)));
            assert_eq!(verify_agreement(&UnconfiguredNodes, &x, &y, 2).unwrap_err().detail["reason"], why);
        }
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
        let e = check_agreement(&n(u64::MAX, 1), &n(1, 1), 2).unwrap_err();
        assert_eq!(e.detail["reason"], "height_skew");
    }

    mod http {
        use super::super::*;
        use crate::clock::ManualClock;
        use crate::tor::mock::{MockTor, RecordingTls};
        use crate::tor::{NetPolicy, RawStatus};

        const ONION_A: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";

        fn reply(body: &str) -> Vec<u8> {
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
        }

        fn info(h: u64, t: char) -> Vec<u8> {
            reply(&format!(r#"{{"height":{h},"top_block_hash":"{}","status":"OK"}}"#, t.to_string().repeat(64)))
        }

        fn pair(policy: NetPolicy) -> (Arc<MockTor>, HttpNodePair) {
            let t = Arc::new(MockTor::default());
            let net = NetMonitor::with_policy(
                Some(t.clone()),
                Arc::new(ManualClock::new(1)),
                policy,
                Arc::new(RecordingTls::default()),
            );
            net.start();
            let a = Endpoint::parse_url("https://zph-dev.parnote.org", true).unwrap();
            let b = Endpoint::parse_url(&format!("http://{ONION_A}:18081"), false).unwrap();
            (t, HttpNodePair::new(net, a, b))
        }

        #[test]
        fn agreement_divergence_and_reachability() {
            let (t, p) = pair(NetPolicy::DevnetHttpsOverTor);
            // Tor down: E_TOR_DOWN, zero connects.
            assert_eq!(p.observe().unwrap_err().code, ErrorCode::TorDown);
            assert_eq!(t.connect_count(), 0);
            t.report(RawStatus::Ready);

            t.by_host.lock().unwrap().insert("zph-dev.parnote.org".into(), info(500, 'a'));
            // JSON-RPC wrapper on Node B.
            t.by_host.lock().unwrap().insert(
                ONION_A.into(),
                reply(&format!(
                    r#"{{"jsonrpc":"2.0","id":"0","result":{{"height":501,"top_block_hash":"{}"}}}}"#,
                    "B".repeat(64)
                )),
            );
            let (a, b) = p.observe().unwrap();
            assert_eq!((a.height, b.height, b.top_hash), (500, 501, [0xbb; 32]));
            check_agreement(&a, &b, 2).unwrap();
            assert_eq!(t.connect_count(), 2);

            // Same height, different top: diverged.
            t.by_host.lock().unwrap().insert(ONION_A.into(), info(500, 'c'));
            let (a, b) = p.observe().unwrap();
            assert_eq!(check_agreement(&a, &b, 2).unwrap_err().detail["reason"], "same_height_different_top");

            // Node B down while Tor is READY: E_NODE_UNREACHABLE, not divergence.
            t.fail_hosts.lock().unwrap().insert(ONION_A.into());
            let e = p.observe().unwrap_err();
            assert_eq!((e.code, e.detail["node"].as_str()), (ErrorCode::NodeUnreachable, Some("b")));
            t.fail_hosts.lock().unwrap().clear();

            // Node A answers badly.
            t.by_host.lock().unwrap().insert("zph-dev.parnote.org".into(), reply(r#"{"height":"x"}"#));
            let e = p.observe().unwrap_err();
            assert_eq!(
                (e.code, e.detail["node"].as_str(), e.detail["reason"].as_str()),
                (ErrorCode::NodeUnreachable, Some("a"), Some("bad_height"))
            );
            t.by_host
                .lock()
                .unwrap()
                .insert("zph-dev.parnote.org".into(), b"HTTP/1.1 502 Bad\r\nContent-Length: 0\r\n\r\n".to_vec());
            let e = p.observe().unwrap_err();
            assert_eq!(
                (e.detail["reason"].as_str(), e.detail["http_status"].as_u64()),
                (Some("http_status"), Some(502))
            );
        }

        #[test]
        fn https_node_is_refused_without_the_devnet_flag() {
            let (t, p) = pair(NetPolicy::OnionOnly);
            t.report(RawStatus::Ready);
            t.by_host.lock().unwrap().insert(ONION_A.into(), info(500, 'a'));
            let e = p.observe().unwrap_err();
            assert_eq!((e.code, e.detail["reason"].as_str()), (ErrorCode::Bounds, Some("clearnet_https_not_allowed")));
            // Only the onion node was contacted.
            assert_eq!(t.targets.lock().unwrap().clone(), vec![(ONION_A.to_owned(), 18081)]);
        }

        #[test]
        fn get_info_parsing_is_strict() {
            assert!(parse_get_info(&info(1, 'f')).is_ok());
            assert_eq!(
                parse_get_info(&reply(r#"{"height":1,"top_block_hash":"ab"}"#)).unwrap_err().0,
                "bad_top_block_hash"
            );
            assert_eq!(parse_get_info(&reply(r#"{"height":1.5}"#)).unwrap_err().0, "body_not_strict_json");
            assert_eq!(parse_get_info(&reply(r#"{"height":1,"height":2}"#)).unwrap_err().0, "body_not_strict_json");
            assert_eq!(
                parse_get_info(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap_err().0,
                "unsupported_transfer_encoding"
            );
        }
    }

    #[test]
    fn unconfigured_fails_closed() {
        let e = UnconfiguredNodes.observe().unwrap_err();
        assert_eq!((e.code, e.detail["reason"].as_str()), (ErrorCode::NodesDiverged, Some("unconfigured")));
    }
}
