// SPDX-License-Identifier: AGPL-3.0-or-later
//! Live `arti` smoke test (network, ignored by default). Run explicitly:
//!
//! ```sh
//! cargo test --test live_tor -- --ignored --nocapture
//! ```
//!
//! Bootstraps the embedded `arti` client from empty state and cache
//! directories, waits for the strict fail-closed gate to reach `READY`, then
//! fetches `https://maker-api-dev.parnote.org/health` and
//! `https://zph-dev.parnote.org/get_info` through walletd's own HTTP client:
//! TLS 1.2 or 1.3 (rustls, web PKI roots) over a Tor stream, the name
//! resolved by the exit relay. It also proves there is no local fallback:
//! both URLs route to the Tor gate, and the same requests through a gate
//! without a transport fail with `E_TOR_DOWN` before any connection.

#![cfg(feature = "tor-arti")]

use std::sync::Arc;
use std::time::{Duration, Instant};

use parnote_walletd::clock::{Clock, SystemClock};
use parnote_walletd::error::ErrorCode;
use parnote_walletd::http::{HttpClient, HttpError, Target};
use parnote_walletd::nodes::parse_get_info_body;
use parnote_walletd::tor::arti::ArtiTransport;
use parnote_walletd::tor::{NetMonitor, NetPolicy, RustlsWrap, TorState, TorTransport};

const MAKER_HEALTH: &str = "https://maker-api-dev.parnote.org/health";
const NODE_INFO: &str = "https://zph-dev.parnote.org/get_info";
const BOOTSTRAP_LIMIT: Duration = Duration::from_secs(300);

#[test]
#[ignore = "needs the live Tor network; run with --ignored"]
fn arti_bootstraps_and_reaches_devnet_https_endpoints_over_tor_only() {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);

    // No transport: the gate refuses before any connection, so there is no
    // path that could fall back to a direct connection.
    let none = HttpClient::new(NetMonitor::with_policy(
        None,
        clock.clone(),
        NetPolicy::DevnetHttpsOverTor,
        Arc::new(RustlsWrap),
    ));
    for url in [MAKER_HEALTH, NODE_INFO] {
        assert!(matches!(none.route(url).unwrap().target, Target::Tor(_)), "{url} routes to the Tor gate");
        match none.get(url) {
            Err(HttpError::Refused(w)) => assert_eq!(w.code, ErrorCode::TorDown, "{url}"),
            other => panic!("{url}: expected E_TOR_DOWN without a transport, got {other:?}"),
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let (state, cache) = (dir.path().join("state"), dir.path().join("cache"));
    for d in [&state, &cache] {
        std::fs::create_dir_all(d).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
    let arti: Arc<dyn TorTransport> = Arc::new(ArtiTransport::new(state, cache).unwrap());
    let net = NetMonitor::with_policy(Some(arti), clock, NetPolicy::DevnetHttpsOverTor, Arc::new(RustlsWrap));
    let http = HttpClient::new(net.clone());
    // Before READY: refused, zero connections.
    assert!(matches!(http.get(NODE_INFO), Err(HttpError::Refused(ref w)) if w.code == ErrorCode::TorDown));

    let t0 = Instant::now();
    net.start();
    while net.snapshot().state != TorState::Ready {
        assert!(
            t0.elapsed() < BOOTSTRAP_LIMIT,
            "arti did not bootstrap within {BOOTSTRAP_LIMIT:?}: {:?}",
            net.snapshot()
        );
        std::thread::sleep(Duration::from_millis(250));
    }
    eprintln!("arti READY after {:.1} s: {}", t0.elapsed().as_secs_f64(), net.snapshot().to_json());

    let r = http.get(MAKER_HEALTH).unwrap_or_else(|e| panic!("{MAKER_HEALTH}: {e:?}"));
    eprintln!("{MAKER_HEALTH}: HTTP {} ({} bytes): {}", r.status, r.body.len(), String::from_utf8_lossy(&r.body));
    assert_eq!(r.status, 200, "{MAKER_HEALTH}");

    let r = http.get(NODE_INFO).unwrap_or_else(|e| panic!("{NODE_INFO}: {e:?}"));
    assert_eq!(r.status, 200, "{NODE_INFO}");
    let obs = parse_get_info_body(&r.body).unwrap_or_else(|e| panic!("{NODE_INFO}: {e}"));
    eprintln!("{NODE_INFO}: HTTP 200, height {}, top {}", obs.height, parnote_sdk_core::hex::encode(&obs.top_hash));
    assert!(obs.height > 0);
    assert_eq!(net.snapshot().state, TorState::Ready);
    assert!(http.request_count() >= 2);
}
