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
//!
//! [`HttpNodePair`] reads both daemons' `GET /get_info` through the Tor gate
//! (onion endpoints, or HTTPS over Tor on Devnet). Tor not `READY` is
//! `E_TOR_DOWN`; a node that cannot be reached or answers badly while Tor is
//! `READY` is `E_NODE_UNREACHABLE` (`node` `a` or `b`). Only a genuine
//! disagreement is `E_NODES_DIVERGED`.

use std::io::{Read, Write};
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

    fn fetch(&self, ep: &Endpoint, tag: &'static str) -> Result<NodeObs, WireError> {
        let unreachable = |r: &str| WireError::new(ErrorCode::NodeUnreachable).with("node", tag).with("reason", r);
        let io_failure = |stage: &str| match self.net.require_ready() {
            Err(e) => e,
            Ok(()) => unreachable(&format!("{stage}_failed")),
        };
        let mut s = self.net.connect_endpoint(ep).map_err(|e| match e {
            NetError::Refused(w) => w,
            NetError::Unreachable(r) => unreachable(&r),
        })?;
        s.write_all(&endpoint::get_request(ep, "/get_info")).map_err(|_| io_failure("write"))?;
        s.flush().map_err(|_| io_failure("write"))?;
        let mut buf = Vec::new();
        s.take(MAX_NODE_RESPONSE as u64 + 1).read_to_end(&mut buf).map_err(|_| io_failure("read"))?;
        if buf.len() > MAX_NODE_RESPONSE {
            return Err(unreachable("response_too_large"));
        }
        parse_get_info(&buf).map_err(|(reason, status)| {
            let e = unreachable(reason);
            match status {
                Some(c) => e.with("http_status", c as u64),
                None => e,
            }
        })
    }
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
