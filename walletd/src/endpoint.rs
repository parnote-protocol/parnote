// SPDX-License-Identifier: AGPL-3.0-or-later
//! Outbound endpoints and the minimal HTTP/1.1 client walletd speaks over
//! the Tor gate.
//!
//! An [`Endpoint`] is one of two things, and nothing else:
//!
//! - `http://<56 base32>.onion[:port]`: plaintext HTTP to a v3 onion
//!   service. The onion circuit is end to end encrypted and authenticated by
//!   the address itself. Always allowed (Devnet and Mainnet).
//! - `https://<dns name>[:port]`: TLS to a public DNS name, through a Tor
//!   exit. Allowed only on Devnet with `--allow-devnet-https-over-tor`. The
//!   name is resolved by the exit relay (no local DNS), and IP literals,
//!   `localhost` and single-label names are refused.
//!
//! Plaintext HTTP to a clear-net name, and any form of direct connection,
//! cannot be expressed.

use serde_json::Value;

use crate::tor::is_v3_onion;

/// The transport security of an [`Endpoint`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    /// Plaintext HTTP to a v3 onion service.
    OnionHttp,
    /// TLS to a DNS name through a Tor exit (Devnet only).
    Https,
}

/// A validated outbound endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub scheme: Scheme,
    /// Lowercase host: a v3 onion address or a DNS name.
    pub host: String,
    pub port: u16,
}

/// Default port of `https` endpoints.
pub const HTTPS_PORT: u16 = 443;
/// Default port of onion `http` endpoints.
pub const HTTP_PORT: u16 = 80;

impl Endpoint {
    /// An onion endpoint (plaintext HTTP inside the onion circuit).
    pub fn onion(host: &str, port: u16) -> Result<Self, String> {
        let host = host.to_ascii_lowercase();
        if !is_v3_onion(&host) {
            return Err(format!("{host} is not a v3 onion address"));
        }
        if port == 0 {
            return Err("port must be non-zero".into());
        }
        Ok(Endpoint { scheme: Scheme::OnionHttp, host, port })
    }

    /// An `https` endpoint to a DNS name. `allow_https` is the Devnet flag.
    pub fn https(host: &str, port: u16, allow_https: bool) -> Result<Self, String> {
        if !allow_https {
            return Err(format!(
                "https://{host} needs --allow-devnet-https-over-tor (Devnet only); Mainnet endpoints must be v3 onion services"
            ));
        }
        let host = host.to_ascii_lowercase();
        if !is_dns_hostname(&host) {
            return Err(format!(
                "{host} is not a public DNS name (IP literals, localhost and single labels are refused)"
            ));
        }
        if port == 0 {
            return Err("port must be non-zero".into());
        }
        Ok(Endpoint { scheme: Scheme::Https, host, port })
    }

    /// A configured host: a v3 onion is plaintext HTTP, anything else must be
    /// an allowed `https` DNS name. Port `0` means the scheme's default.
    pub fn from_host(host: &str, port: u16, allow_https: bool) -> Result<Self, String> {
        if is_v3_onion(&host.to_ascii_lowercase()) {
            Endpoint::onion(host, if port == 0 { HTTP_PORT } else { port })
        } else {
            Endpoint::https(host, if port == 0 { HTTPS_PORT } else { port }, allow_https)
        }
    }

    /// Parses `http://<onion>[:port][/]` or `https://<dns>[:port][/]`. Paths,
    /// queries, fragments and user info are refused.
    pub fn parse_url(url: &str, allow_https: bool) -> Result<Self, String> {
        let (scheme, rest) = if let Some(r) = url.strip_prefix("http://") {
            (Scheme::OnionHttp, r)
        } else if let Some(r) = url.strip_prefix("https://") {
            (Scheme::Https, r)
        } else {
            return Err(format!("{url}: scheme must be http:// (onion) or https:// (Devnet DNS name)"));
        };
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        if authority.is_empty() || authority.contains(['/', '?', '#', '@', '[', ']']) {
            return Err(format!("{url}: only scheme://host[:port] is accepted"));
        }
        let (host, port) = match authority.split_once(':') {
            Some((h, p)) => {
                let port: u16 = match p.parse() {
                    Ok(n) if p.bytes().all(|b| b.is_ascii_digit()) => n,
                    _ => return Err(format!("{url}: bad port")),
                };
                (h, port)
            }
            None => (authority, if scheme == Scheme::Https { HTTPS_PORT } else { HTTP_PORT }),
        };
        match scheme {
            Scheme::OnionHttp => {
                Endpoint::onion(host, port).map_err(|e| format!("{url}: {e} (http:// is for onion services only)"))
            }
            Scheme::Https => {
                if is_v3_onion(&host.to_ascii_lowercase()) {
                    return Err(format!("{url}: use http:// for onion services"));
                }
                Endpoint::https(host, port, allow_https).map_err(|e| format!("{url}: {e}"))
            }
        }
    }

    /// The `Host` header value.
    pub fn host_header(&self) -> String {
        let default = match self.scheme {
            Scheme::OnionHttp => HTTP_PORT,
            Scheme::Https => HTTPS_PORT,
        };
        if self.port == default { self.host.clone() } else { format!("{}:{}", self.host, self.port) }
    }

    /// The URL form, for logs and `hello`.
    pub fn url(&self) -> String {
        match self.scheme {
            Scheme::OnionHttp => format!("http://{}", self.host_header()),
            Scheme::Https => format!("https://{}", self.host_header()),
        }
    }

    pub fn to_json(&self) -> Value {
        Value::String(self.url())
    }
}

/// A public DNS name: lowercase LDH labels of 1 to 63 bytes, at least two
/// labels, at most 253 bytes, an alphabetic top-level label (so no IPv4
/// literal passes), and not `localhost`, `*.localhost` or `*.onion`.
pub fn is_dns_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for l in &labels {
        if l.is_empty() || l.len() > 63 || l.starts_with('-') || l.ends_with('-') {
            return false;
        }
        if !l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
            return false;
        }
    }
    let tld = labels[labels.len() - 1];
    if !tld.bytes().all(|b| b.is_ascii_lowercase()) || tld.len() < 2 {
        return false;
    }
    !matches!(tld, "localhost" | "onion" | "local" | "internal")
}

/// The bytes of a `GET` request (`Connection: close`).
pub fn get_request(ep: &Endpoint, path_and_query: &str) -> Vec<u8> {
    format!(
        "GET {path_and_query} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nUser-Agent: parnote-walletd\r\nConnection: close\r\n\r\n",
        ep.host_header()
    )
    .into_bytes()
}

/// `POST path` with a JSON body.
pub fn post_json_request(ep: &Endpoint, path: &str, body: &[u8]) -> Vec<u8> {
    let mut r = format!(
        "POST {path} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nContent-Type: application/json\r\nUser-Agent: parnote-walletd\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        ep.host_header(),
        body.len()
    )
    .into_bytes();
    r.extend_from_slice(body);
    r
}

/// Splits a raw HTTP/1.1 response into its status code and body. The error
/// is a stable reason token. Chunked transfer encoding and duplicate
/// `Content-Length` headers are refused.
pub fn split_response(raw: &[u8]) -> Result<(u16, &[u8]), &'static str> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("no_header_end")?;
    let head = core::str::from_utf8(&raw[..split]).map_err(|_| "bad_header")?;
    let body = &raw[split + 4..];
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or("");
    let mut parts = status.splitn(3, ' ');
    let (ver, code) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    if ver != "HTTP/1.1" && ver != "HTTP/1.0" {
        return Err("bad_status_line");
    }
    let code: u16 = code.parse().map_err(|_| "bad_status_line")?;
    let mut content_length: Option<usize> = None;
    for l in lines {
        let (k, v) = l.split_once(':').ok_or("bad_header")?;
        let k = k.trim().to_ascii_lowercase();
        let v = v.trim();
        if k == "transfer-encoding" {
            return Err("unsupported_transfer_encoding");
        }
        if k == "content-length" {
            if content_length.is_some() {
                return Err("duplicate_content_length");
            }
            content_length = Some(v.parse().map_err(|_| "bad_content_length")?);
        }
    }
    let body = match content_length {
        Some(n) if n <= body.len() => &body[..n],
        Some(_) => return Err("truncated_body"),
        None => body,
    };
    Ok((code, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONION: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";

    #[test]
    fn url_parsing_is_strict() {
        let e = Endpoint::parse_url(&format!("http://{ONION}"), false).unwrap();
        assert_eq!((e.scheme, e.port), (Scheme::OnionHttp, 80));
        let e = Endpoint::parse_url(&format!("http://{ONION}:18081/"), false).unwrap();
        assert_eq!((e.port, e.host_header()), (18081, format!("{ONION}:18081")));
        let e = Endpoint::parse_url("https://zph-dev.parnote.org", true).unwrap();
        assert_eq!((e.scheme, e.port, e.url()), (Scheme::Https, 443, "https://zph-dev.parnote.org".into()));
        assert!(Endpoint::parse_url("HTTPS://x.org", true).unwrap_err().contains("scheme"));
        // https needs the Devnet flag.
        assert!(Endpoint::parse_url("https://zph-dev.parnote.org", false).is_err());
        // Plaintext to a clear-net name is not expressible.
        assert!(Endpoint::parse_url("http://zph-dev.parnote.org", true).is_err());
        for bad in [
            "https://127.0.0.1",
            "https://[::1]",
            "https://localhost",
            "https://dev.localhost",
            "https://intranet",
            "https://a.org/path",
            "https://u@a.org",
            "https://a.org:0",
            "https://a.org:99999",
            "https://a.org:+1",
            "https://-a.org",
            "https://a.123",
            &format!("https://{ONION}"),
            "ftp://a.org",
        ] {
            assert!(Endpoint::parse_url(bad, true).is_err(), "{bad}");
        }
    }

    #[test]
    fn from_host_picks_the_scheme_from_the_host() {
        assert_eq!(Endpoint::from_host(ONION, 0, false).unwrap().scheme, Scheme::OnionHttp);
        let e = Endpoint::from_host("Maker-API-Dev.parnote.org", 0, true).unwrap();
        assert_eq!((e.scheme, e.host.as_str(), e.port), (Scheme::Https, "maker-api-dev.parnote.org", 443));
        assert!(Endpoint::from_host("maker-api-dev.parnote.org", 443, false).is_err());
    }

    #[test]
    fn response_splitting() {
        let (c, b) = split_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}xx").unwrap();
        assert_eq!((c, b), (200, &b"{}"[..]));
        assert_eq!(split_response(b"HTTP/1.1 200 OK\r\n"), Err("no_header_end"));
        assert_eq!(
            split_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"),
            Err("unsupported_transfer_encoding")
        );
        assert_eq!(
            split_response(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\ncontent-length: 1\r\n\r\nx"),
            Err("duplicate_content_length")
        );
        assert_eq!(split_response(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nx"), Err("truncated_body"));
        assert_eq!(split_response(b"SPDY 200 OK\r\n\r\n"), Err("bad_status_line"));
    }

    #[test]
    fn get_request_bytes() {
        let e = Endpoint::parse_url("https://zph-dev.parnote.org", true).unwrap();
        let r = String::from_utf8(get_request(&e, "/get_info")).unwrap();
        assert!(r.starts_with("GET /get_info HTTP/1.1\r\nHost: zph-dev.parnote.org\r\n"));
        assert!(r.ends_with("Connection: close\r\n\r\n"));
    }
}
