// SPDX-License-Identifier: AGPL-3.0-or-later
//! Read-only network views for Parnote Studio, fetched by walletd through
//! the Tor gate so Studio itself opens no connection to any Zephyr node,
//! mirror or maker:
//!
//! - `telemetry.nodes`: Node A and Node B `get_info` (height, top hash, the
//!   agreement rule of [`crate::nodes::check_agreement`]) and the pool
//!   mirror's `GET /health`;
//! - `maker.market`: a maker's `GET /announcement` and `GET
//!   /quote/indicative` bodies, strict JSON, relayed for display.
//!
//! Tor not `READY` is `E_TOR_DOWN` before any connection. A fresh node
//! observation is taken at most once per [`MIN_INTERVAL_MS`]; inside that
//! window the same observation is returned with `cached: true` and its
//! original `observed_at_ms` (explicit, never silent).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use crate::clock::Clock;
use crate::endpoint::Endpoint;
use crate::error::{ErrorCode, WireError};
use crate::http::{HttpClient, HttpError};
use crate::nodes::{NodeObs, check_agreement, parse_get_info_body};

/// Smallest interval between two fresh node observations.
pub const MIN_INTERVAL_MS: u64 = 2_000;
/// Largest maker body relayed.
pub const MAX_MARKET_BODY: usize = 16 * 1024;

/// What `telemetry.nodes` and `maker.market` need.
#[derive(Debug)]
pub struct Telemetry {
    http: Arc<HttpClient>,
    clock: Arc<dyn Clock>,
    nodes: Option<(Endpoint, Endpoint)>,
    mirror: Option<String>,
    /// Maker key to API base URL.
    makers: BTreeMap<String, String>,
    default_maker: Option<String>,
    served_assets: Vec<String>,
    max_skew: u64,
    cache: Mutex<Option<Value>>,
}

fn err_obj(code: ErrorCode, reason: &str, http_status: Option<u16>) -> Value {
    json!({"code": code.as_str(), "reason": reason, "http_status": http_status})
}

impl Telemetry {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        http: Arc<HttpClient>,
        clock: Arc<dyn Clock>,
        nodes: Option<(Endpoint, Endpoint)>,
        mirror: Option<String>,
        makers: BTreeMap<String, String>,
        default_maker: Option<String>,
        served_assets: Vec<String>,
        max_skew: u64,
    ) -> Self {
        Telemetry {
            http,
            clock,
            nodes,
            mirror,
            makers,
            default_maker,
            served_assets,
            max_skew,
            cache: Mutex::new(None),
        }
    }

    fn tor_down(&self) -> Result<(), WireError> {
        self.http.net().require_ready()
    }

    /// One node: `Ok` or the per-node error object; `Err` only for Tor down.
    fn node(&self, ep: &Endpoint) -> Result<Result<NodeObs, Value>, WireError> {
        match self.http.get(&format!("{}/get_info", ep.url())) {
            Ok(r) if r.status != 200 => Ok(Err(err_obj(ErrorCode::NodeUnreachable, "http_status", Some(r.status)))),
            Ok(r) => Ok(parse_get_info_body(&r.body).map_err(|e| err_obj(ErrorCode::NodeUnreachable, e, None))),
            Err(HttpError::Refused(w)) if w.code == ErrorCode::TorDown => Err(w),
            Err(HttpError::Refused(w)) => {
                Ok(Err(err_obj(w.code, w.detail.get("reason").and_then(Value::as_str).unwrap_or("refused"), None)))
            }
            Err(HttpError::Unreachable(r)) => Ok(Err(err_obj(ErrorCode::NodeUnreachable, &r, None))),
        }
    }

    fn mirror_health(&self, base: &str) -> Result<Value, WireError> {
        let bad = |reason: &str, s: Option<u16>| {
            json!({"url": base, "ok": false, "slot": null, "next_leaf_index": null,
                   "error": err_obj(ErrorCode::NodeUnreachable, reason, s)})
        };
        let r = match self.http.get(&format!("{}/health", base.trim_end_matches('/'))) {
            Ok(r) => r,
            Err(HttpError::Refused(w)) if w.code == ErrorCode::TorDown => return Err(w),
            Err(e) => return Ok(bad(&e.reason(), None)),
        };
        if r.status != 200 {
            return Ok(bad("http_status", Some(r.status)));
        }
        let Ok(text) = core::str::from_utf8(&r.body) else { return Ok(bad("body_not_utf8", None)) };
        let Ok(v) = crate::frame::parse_strict(text) else { return Ok(bad("body_not_strict_json", None)) };
        let slot = v.get("slot").and_then(crate::frame::as_u64);
        let leaf = v.get("next_leaf_index").and_then(crate::frame::as_u64);
        match (v.get("version").and_then(crate::frame::as_u64), slot, leaf) {
            (Some(1), Some(s), Some(l)) => {
                Ok(json!({"url": base, "ok": true, "slot": s, "next_leaf_index": l, "error": null}))
            }
            _ => Ok(bad("health_schema", None)),
        }
    }

    /// `telemetry.nodes`.
    pub fn nodes(&self) -> Result<Value, WireError> {
        self.tor_down()?;
        let (a, b) = self
            .nodes
            .clone()
            .ok_or_else(|| WireError::new(ErrorCode::NodesDiverged).with("reason", "unconfigured"))?;
        let now = self.clock.now_ms();
        {
            let g = self.cache.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(c) = g.as_ref()
                && now.saturating_sub(c["observed_at_ms"].as_u64().unwrap_or(0)) < MIN_INTERVAL_MS
            {
                let mut v = c.clone();
                v["cached"] = json!(true);
                return Ok(v);
            }
        }
        let (ra, rb, rm) = std::thread::scope(|sc| {
            let ha = sc.spawn(|| self.node(&a));
            let hm = sc.spawn(|| self.mirror.as_deref().map(|m| self.mirror_health(m)));
            let rb = self.node(&b);
            let panicked = || WireError::new(ErrorCode::Internal).with("reason", "telemetry_panicked");
            (ha.join().unwrap_or_else(|_| Err(panicked())), rb, hm.join().unwrap_or_else(|_| Some(Err(panicked()))))
        });
        let ra = ra?;
        let rb = rb?;
        let mirror = match rm {
            None => Value::Null,
            Some(r) => r?,
        };
        // Tor may have dropped during the round trips.
        self.tor_down()?;
        let view = |ep: &Endpoint, r: &Result<NodeObs, Value>| match r {
            Ok(n) => json!({"url": ep.url(), "ok": true, "height": n.height,
                             "top_hash": parnote_sdk_core::hex::encode(&n.top_hash), "error": null}),
            Err(e) => json!({"url": ep.url(), "ok": false, "height": null, "top_hash": null, "error": e}),
        };
        let (agreement, reason) = match (&ra, &rb) {
            (Ok(x), Ok(y)) => match check_agreement(x, y, self.max_skew) {
                // Tips at different heights are not known to share a chain
                // until the common-height hashes are compared (the swap
                // path's `nodes::verify_agreement`): never shown as agree.
                Ok(()) if x.height != y.height => ("unverified", json!("heights_differ")),
                Ok(()) => ("agree", Value::Null),
                Err(e) => ("diverged", e.detail.get("reason").cloned().unwrap_or(Value::Null)),
            },
            _ => ("unknown", json!("node_unavailable")),
        };
        let v = json!({
            "tor": self.http.net().snapshot().state.as_str(),
            "observed_at_ms": now,
            "cached": false,
            "min_interval_ms": MIN_INTERVAL_MS,
            "max_height_skew": self.max_skew,
            "agreement": agreement,
            "agreement_reason": reason,
            "node_a": view(&a, &ra),
            "node_b": view(&b, &rb),
            "mirror": mirror,
        });
        *self.cache.lock().unwrap_or_else(|p| p.into_inner()) = Some(v.clone());
        Ok(v)
    }

    fn market_body(&self, url: &str) -> Result<(Value, Value), WireError> {
        let r = match self.http.get(url) {
            Ok(r) => r,
            Err(HttpError::Refused(w)) if w.code == ErrorCode::TorDown => return Err(w),
            Err(e) => return Ok((Value::Null, err_obj(ErrorCode::MakerUnreachable, &e.reason(), None))),
        };
        if r.status != 200 {
            let code = if r.status == 503 { ErrorCode::QuoteStale } else { ErrorCode::MakerUnreachable };
            return Ok((Value::Null, err_obj(code, "http_status", Some(r.status))));
        }
        if r.body.len() > MAX_MARKET_BODY {
            return Ok((Value::Null, err_obj(ErrorCode::MakerUnreachable, "body_too_large", None)));
        }
        let parsed = core::str::from_utf8(&r.body).ok().and_then(|t| crate::frame::parse_strict(t).ok());
        match parsed {
            Some(v) if v.is_object() => Ok((v, Value::Null)),
            _ => Ok((Value::Null, err_obj(ErrorCode::MakerUnreachable, "body_not_strict_json", None))),
        }
    }

    /// `maker.market`.
    pub fn market(&self, maker_id: Option<String>, asset: Option<String>) -> Result<Value, WireError> {
        let maker = match maker_id {
            Some(m) => m,
            None => self
                .default_maker
                .clone()
                .ok_or_else(|| WireError::bounds("maker_id", "no_default_maker", Value::Null))?,
        };
        let base =
            self.makers.get(&maker).ok_or_else(|| WireError::bounds("maker_id", "unknown_maker", Value::Null))?;
        let asset = asset.unwrap_or_else(|| "zephyr:ZPH".into());
        if !self.served_assets.contains(&asset) {
            return Err(WireError::bounds("asset", "not_served", json!(self.served_assets)));
        }
        self.tor_down()?;
        let (ann, ann_err) = self.market_body(&format!("{base}/announcement"))?;
        let (ind, ind_err) =
            self.market_body(&format!("{base}/quote/indicative?asset={}", asset.replace(':', "%3A")))?;
        Ok(json!({
            "maker_id": maker,
            "asset": asset,
            "observed_at_ms": self.clock.now_ms(),
            "announcement": ann,
            "announcement_error": ann_err,
            "indicative": ind,
            "indicative_error": ind_err,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;
    use crate::tor::mock::{MockTor, RecordingTls};
    use crate::tor::{NetMonitor, NetPolicy, RawStatus};

    fn reply(body: &str) -> Vec<u8> {
        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
    }

    fn info(h: u64, c: char) -> Vec<u8> {
        reply(&format!(r#"{{"height":{h},"top_block_hash":"{}"}}"#, c.to_string().repeat(64)))
    }

    pub const MAKER: &str = "Fy3ebqc8XAYfUe1q5X9ah29aE5rst7KMCjQrYBX3cJBU";

    fn setup() -> (Arc<MockTor>, Arc<ManualClock>, Telemetry) {
        let t = Arc::new(MockTor::default());
        let clock = Arc::new(ManualClock::new(1_000_000));
        let net = NetMonitor::with_policy(
            Some(t.clone()),
            clock.clone(),
            NetPolicy::DevnetHttpsOverTor,
            Arc::new(RecordingTls::default()),
        );
        net.start();
        let a = Endpoint::parse_url("https://zph-dev.parnote.org", true).unwrap();
        let b = Endpoint::parse_url("https://zph-dev-b.parnote.org", true).unwrap();
        let mut makers = BTreeMap::new();
        makers.insert(MAKER.to_owned(), "https://maker-api-dev.parnote.org".to_owned());
        let tm = Telemetry::new(
            HttpClient::new(net),
            clock.clone(),
            Some((a, b)),
            Some("https://mirror-dev.parnote.org".into()),
            makers,
            Some(MAKER.into()),
            vec!["zephyr:ZPH".into(), "zephyr:ZSD".into()],
            2,
        );
        (t, clock, tm)
    }

    #[test]
    fn tor_down_is_refused_with_zero_connects() {
        let (t, _c, tm) = setup();
        assert_eq!(tm.nodes().unwrap_err().code, ErrorCode::TorDown);
        assert_eq!(tm.market(None, None).unwrap_err().code, ErrorCode::TorDown);
        assert_eq!(t.connect_count(), 0);
    }

    #[test]
    fn nodes_agreement_failure_and_cache_window() {
        let (t, clock, tm) = setup();
        t.report(RawStatus::Ready);
        t.by_host.lock().unwrap().insert("zph-dev.parnote.org".into(), info(500, 'a'));
        t.by_host.lock().unwrap().insert("zph-dev-b.parnote.org".into(), info(501, 'b'));
        t.by_host.lock().unwrap().insert(
            "mirror-dev.parnote.org".into(),
            reply(r#"{"version":1,"slot":250000,"next_leaf_index":1248,"checked_at":1}"#),
        );
        let v = tm.nodes().unwrap();
        // One block apart: not known to share a chain, never "agree".
        assert_eq!((v["agreement"].as_str(), v["cached"].as_bool()), (Some("unverified"), Some(false)));
        assert_eq!(v["agreement_reason"], "heights_differ");
        assert_eq!((v["node_a"]["height"].as_u64(), v["node_b"]["height"].as_u64()), (Some(500), Some(501)));
        assert_eq!(v["mirror"]["slot"], 250000);
        assert_eq!(t.connect_count(), 3);
        // Inside the window: same observation, no traffic.
        clock.advance(1_999);
        let c = tm.nodes().unwrap();
        assert_eq!((c["cached"].as_bool(), c["observed_at_ms"].as_u64()), (Some(true), v["observed_at_ms"].as_u64()));
        assert_eq!(t.connect_count(), 3);
        // Node B fails: unknown agreement, per-node error object.
        clock.advance(1);
        t.fail_hosts.lock().unwrap().insert("zph-dev-b.parnote.org".into());
        let v = tm.nodes().unwrap();
        assert_eq!((v["agreement"].as_str(), v["node_b"]["ok"].as_bool()), (Some("unknown"), Some(false)));
        assert_eq!(v["node_b"]["error"]["code"], "E_NODE_UNREACHABLE");
        assert_eq!(v["node_a"]["ok"], true);
        // Divergence.
        clock.advance(MIN_INTERVAL_MS);
        t.fail_hosts.lock().unwrap().clear();
        t.by_host.lock().unwrap().insert("zph-dev-b.parnote.org".into(), info(500, 'c'));
        let v = tm.nodes().unwrap();
        assert_eq!(
            (v["agreement"].as_str(), v["agreement_reason"].as_str()),
            (Some("diverged"), Some("same_height_different_top"))
        );
    }

    #[test]
    fn unconfigured_nodes_fail_closed() {
        let (t, clock, _) = setup();
        t.report(RawStatus::Ready);
        let net = NetMonitor::new(Some(t.clone()), clock.clone());
        net.start();
        t.report(RawStatus::Ready);
        let tm = Telemetry::new(HttpClient::new(net), clock, None, None, BTreeMap::new(), None, vec![], 2);
        let e = tm.nodes().unwrap_err();
        assert_eq!((e.code, e.detail["reason"].as_str()), (ErrorCode::NodesDiverged, Some("unconfigured")));
        assert_eq!(tm.market(None, None).unwrap_err().detail["reason"], "no_default_maker");
    }

    #[test]
    fn market_relays_strict_bodies_and_maps_errors() {
        let (t, _c, tm) = setup();
        t.report(RawStatus::Ready);
        t.by_host.lock().unwrap().insert(
            "maker-api-dev.parnote.org".into(),
            reply(r#"{"payload":{"asset":"zephyr:ZPH","bid_e8":"4966224481"},"signature":"00"}"#),
        );
        let v = tm.market(None, Some("zephyr:ZSD".into())).unwrap();
        assert_eq!((v["maker_id"].as_str(), v["asset"].as_str()), (Some(MAKER), Some("zephyr:ZSD")));
        assert_eq!(v["indicative"]["payload"]["bid_e8"], "4966224481");
        let w = String::from_utf8(t.written.lock().unwrap()[1].clone()).unwrap();
        assert!(w.starts_with("GET /quote/indicative?asset=zephyr%3AZSD HTTP/1.1\r\n"), "{w}");
        assert_eq!(tm.market(None, Some("zephyr:XMR".into())).unwrap_err().code, ErrorCode::Bounds);
        assert_eq!(tm.market(Some("x".into()), None).unwrap_err().detail["reason"], "unknown_maker");
        t.by_host
            .lock()
            .unwrap()
            .insert("maker-api-dev.parnote.org".into(), b"HTTP/1.1 503 Busy\r\nContent-Length: 2\r\n\r\n{}".to_vec());
        let v = tm.market(None, None).unwrap();
        assert_eq!((v["indicative"].is_null(), v["indicative_error"]["code"].as_str()), (true, Some("E_QUOTE_STALE")));
        t.by_host.lock().unwrap().insert("maker-api-dev.parnote.org".into(), reply(r#"{"spot":1.5}"#));
        assert_eq!(tm.market(None, None).unwrap()["announcement_error"]["reason"], "body_not_strict_json");
    }
}
