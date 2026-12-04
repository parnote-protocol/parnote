// SPDX-License-Identifier: AGPL-3.0-or-later
//! Header-delivered Bearer authentication for configured Solana JSON-RPC URLs
//! (`C-P1-01`), plus the in-process `--rpc-file` reader (`C-P2-05`).
//!
//! A configured RPC URL may end with the fragment `#bearer=<token>`. The
//! fragment is parsed once, stripped from the wire URL (fragments are never
//! sent), and the token is delivered only as an `Authorization: Bearer <token>`
//! request header. Tokens therefore never appear in the HTTP request line,
//! upstream access logs, `argv`, error strings, or debug output. Error strings
//! name an endpoint only as `scheme://host[:port]/<redacted>`, which also hides
//! path and query API keys of URLs that do not use the fragment form.
//!
//! This module is intentionally self-contained (no shared crate exists across
//! the `maker`, `directory`, `oracle/services`, and `client` workspaces) and is
//! kept byte-identical across those workspaces apart from crate-specific tests.

use std::path::Path;

use zeroize::Zeroizing;

/// The only URL fragment form accepted on a configured RPC URL.
pub const BEARER_FRAGMENT_PREFIX: &str = "bearer=";

/// A parsed RPC endpoint: wire URL (fragment stripped), redacted display form,
/// and an optional zeroized Bearer token.
#[derive(Clone)]
pub struct RpcEndpoint {
    wire_url: String,
    redacted: String,
    bearer: Option<Zeroizing<String>>,
}

impl core::fmt::Debug for RpcEndpoint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RpcEndpoint")
            .field("url", &self.redacted)
            .field("bearer", &self.bearer.is_some())
            .finish()
    }
}

impl RpcEndpoint {
    /// Parses a configured RPC URL. A fragment, if present, must be exactly
    /// `bearer=<token>` with a non-empty token of visible ASCII (no whitespace).
    /// Errors never echo the token or the raw URL.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let raw = raw.trim();
        let (base, fragment) = match raw.split_once('#') {
            Some((b, f)) => (b, Some(f)),
            None => (raw, None),
        };
        let redacted = redact_url(base);
        if base.is_empty() || !base.contains("://") {
            return Err(format!("RPC URL {redacted}: not an absolute URL"));
        }
        if base.bytes().any(|b| !b.is_ascii_graphic()) {
            return Err(format!(
                "RPC URL {redacted}: whitespace or non-ASCII characters are not allowed"
            ));
        }
        let bearer = match fragment {
            None => None,
            Some(f) => {
                let tok = f.strip_prefix(BEARER_FRAGMENT_PREFIX).ok_or_else(|| {
                    format!(
                        "RPC URL {redacted}: unsupported URL fragment (only #bearer=<token> is accepted)"
                    )
                })?;
                if tok.is_empty() || !tok.bytes().all(|b| b.is_ascii_graphic()) {
                    return Err(format!(
                        "RPC URL {redacted}: #bearer= token must be non-empty visible ASCII without whitespace"
                    ));
                }
                Some(Zeroizing::new(tok.to_string()))
            }
        };
        Ok(Self {
            wire_url: base.to_string(),
            redacted,
            bearer,
        })
    }

    /// The URL actually sent on the wire (never carries the fragment).
    pub fn wire_url(&self) -> &str {
        &self.wire_url
    }

    /// `scheme://host[:port]/<redacted>`: the only form allowed in errors and logs.
    pub fn redacted(&self) -> &str {
        &self.redacted
    }

    /// True iff a `#bearer=` token was configured.
    pub fn has_bearer(&self) -> bool {
        self.bearer.is_some()
    }

    /// The configured `#bearer=` token, for handing to an SDK transport that
    /// itself sends it only as an `Authorization: Bearer` header.
    pub fn bearer_token(&self) -> Option<&str> {
        self.bearer.as_ref().map(|t| t.as_str())
    }

    /// `Authorization` header value (`Bearer <token>`), if a token is configured.
    pub fn authorization_header(&self) -> Option<Zeroizing<String>> {
        self.bearer
            .as_ref()
            .map(|t| Zeroizing::new(format!("Bearer {}", t.as_str())))
    }

    /// Attaches `Authorization: Bearer <token>` to a `ureq` request when configured.
    pub fn authorize(&self, req: ureq::Request) -> ureq::Request {
        match self.authorization_header() {
            Some(h) => req.set("Authorization", &h),
            None => req,
        }
    }

    /// Builds a `POST` request to the wire URL with Bearer auth attached.
    pub fn post(&self, agent: &ureq::Agent) -> ureq::Request {
        self.authorize(agent.post(&self.wire_url))
    }

    /// Credential-free description of a `ureq` error.
    pub fn describe_error(&self, e: &ureq::Error) -> String {
        match e {
            ureq::Error::Status(code, _) => format!("{} returned HTTP {code}", self.redacted),
            ureq::Error::Transport(t) => match t.message() {
                Some(m) => format!(
                    "{}: transport error ({}): {}",
                    self.redacted,
                    t.kind(),
                    self.scrub(m)
                ),
                None => format!("{}: transport error ({})", self.redacted, t.kind()),
            },
        }
    }

    /// Replaces any occurrence of the token or the wire URL with redacted text.
    pub fn scrub(&self, msg: &str) -> String {
        let mut out = msg.replace(self.wire_url.as_str(), &self.redacted);
        if let Some(t) = &self.bearer {
            out = out.replace(t.as_str(), "<redacted>");
        }
        out
    }
}

/// Reduces a URL to `scheme://host[:port]/<redacted>` (userinfo, path, query,
/// and fragment removed) for error strings and logs.
pub fn redact_url(raw: &str) -> String {
    let Some((scheme, rest)) = raw.trim().split_once("://") else {
        return "<redacted-url>".into();
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    if scheme.is_empty()
        || hostport.is_empty()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.')
    {
        return "<redacted-url>".into();
    }
    format!("{}://{}/<redacted>", scheme.to_ascii_lowercase(), hostport)
}

/// Reads one RPC URL per line from `path` in-process (so secret URLs never
/// appear in `argv`), skipping blank lines and `#` comment lines. Every entry
/// must parse as an [`RpcEndpoint`]. Errors name only the path and line number,
/// never the file contents.
pub fn read_rpc_file(path: &Path) -> Result<Vec<String>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("--rpc-file {}: read failed ({})", path.display(), e.kind()))?;
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if RpcEndpoint::parse(l).is_err() {
            return Err(format!(
                "--rpc-file {} line {}: invalid RPC URL entry (expected one URL per line, optional #bearer=<token>)",
                path.display(),
                idx + 1
            ));
        }
        out.push(l.to_string());
    }
    if out.is_empty() {
        return Err(format!(
            "--rpc-file {}: contains no RPC URLs",
            path.display()
        ));
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread::JoinHandle,
    };

    /// One-shot HTTP server on 127.0.0.1 returning `(base_url, handle)`; the
    /// handle yields the raw request head (request line plus headers).
    pub fn serve_once(status: u16, body: &'static str) -> (String, JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let h = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().expect("accept");
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = s.read(&mut chunk).expect("read");
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..pos]).to_string();
                    let clen = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())?
                        })
                        .unwrap_or(0);
                    while buf.len() < pos + 4 + clen {
                        let n = s.read(&mut chunk).expect("read body");
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    let resp = format!(
                        "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    s.write_all(resp.as_bytes()).expect("write");
                    return head;
                }
            }
            String::from_utf8_lossy(&buf).to_string()
        });
        (format!("http://127.0.0.1:{port}"), h)
    }

    /// A 127.0.0.1 URL with nothing listening (bind then drop).
    pub fn closed_port_url() -> String {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = l.local_addr().expect("addr").port();
        drop(l);
        format!("http://127.0.0.1:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::{test_support::*, *};

    #[test]
    fn bearer_fragment_is_stripped_and_sent_as_header() {
        let (base, h) = serve_once(200, r#"{"jsonrpc":"2.0","id":1,"result":1}"#);
        let ep = RpcEndpoint::parse(&format!("{base}/a#bearer=secret-tok")).expect("parse");
        assert_eq!(ep.wire_url(), format!("{base}/a"));
        assert!(ep.has_bearer());
        assert!(!format!("{ep:?}").contains("secret-tok"));
        let agent = ureq::AgentBuilder::new().build();
        ep.post(&agent).send_string("{}").expect("post");
        let head = h.join().expect("join");
        let request_line = head.lines().next().unwrap_or_default();
        assert_eq!(request_line, "POST /a HTTP/1.1");
        assert!(!request_line.contains("secret-tok"));
        assert!(!request_line.contains('#'));
        assert!(
            head.lines()
                .any(|l| l.eq_ignore_ascii_case("authorization: Bearer secret-tok"))
        );
    }

    #[test]
    fn no_fragment_sends_no_authorization() {
        let (base, h) = serve_once(200, "{}");
        let ep = RpcEndpoint::parse(&format!("{base}/b")).expect("parse");
        assert!(!ep.has_bearer());
        let agent = ureq::AgentBuilder::new().build();
        ep.post(&agent).send_string("{}").expect("post");
        let head = h.join().expect("join");
        assert!(!head.to_ascii_lowercase().contains("authorization:"));
    }

    #[test]
    fn errors_never_leak_token_or_raw_url() {
        let agent = ureq::AgentBuilder::new().build();
        // HTTP error response.
        let (base, h) = serve_once(403, "{}");
        let ep = RpcEndpoint::parse(&format!("{base}/a?k=v#bearer=secret-tok")).expect("parse");
        let err = ep.post(&agent).send_string("{}").expect_err("403");
        let msg = ep.describe_error(&err);
        h.join().expect("join");
        assert!(msg.contains("403"), "{msg}");
        assert!(!msg.contains("secret-tok") && !msg.contains("k=v"), "{msg}");
        // Connection refused.
        let ep = RpcEndpoint::parse(&format!("{}/a#bearer=secret-tok", closed_port_url()))
            .expect("parse");
        let err = ep.post(&agent).send_string("{}").expect_err("refused");
        let msg = ep.describe_error(&err);
        assert!(!msg.contains("secret-tok") && !msg.contains("/a"), "{msg}");
    }

    #[test]
    fn malformed_fragments_rejected_without_echo() {
        for raw in [
            "https://h.example/a#token=secret-tok",
            "https://h.example/a#bearer=",
            "https://h.example/a#bearer=secret tok",
            "https://h.example/a#Bearer=secret-tok",
        ] {
            let e = RpcEndpoint::parse(raw).expect_err(raw);
            assert!(!e.contains("secret") && !e.contains("/a"), "{e}");
        }
        assert!(RpcEndpoint::parse("not a url").is_err());
    }

    #[test]
    fn redact_url_forms() {
        assert_eq!(
            redact_url("https://user:pw@sol.example:8443/a?api-key=x#bearer=y"),
            "https://sol.example:8443/<redacted>"
        );
        assert_eq!(
            redact_url("HTTPS://h.example"),
            "https://h.example/<redacted>"
        );
        assert_eq!(redact_url("garbage"), "<redacted-url>");
    }

    #[test]
    fn rpc_file_skips_comments_and_never_echoes_contents() {
        let dir = std::env::temp_dir().join(format!("parnote-rpcfile-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let ok = dir.join("ok");
        std::fs::write(
            &ok,
            "# comment\n\n  https://a.example/a#bearer=secret-tok  \nhttps://b.example\n",
        )
        .expect("write");
        assert_eq!(
            read_rpc_file(&ok).expect("read"),
            vec!["https://a.example/a#bearer=secret-tok", "https://b.example"]
        );
        let bad = dir.join("bad");
        std::fs::write(&bad, "op https://a.example/a#bearer=secret-tok\n").expect("write");
        let e = read_rpc_file(&bad).expect_err("bad");
        assert!(e.contains("line 1") && !e.contains("secret-tok"), "{e}");
        let empty = dir.join("empty");
        std::fs::write(&empty, "# only comments\n").expect("write");
        assert!(read_rpc_file(&empty).is_err());
        assert!(read_rpc_file(&dir.join("missing")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
