// SPDX-License-Identifier: AGPL-3.0-or-later
// The HTTP security headers of the web wallet: one definition used by the
// deployment snippet (deploy/headers.conf, generated) and the test server.
//
// The page itself never talks to the network beyond its own origin
// (`connect-src 'self'`). The wallet Worker does: default HTTPS services and
// user-added HTTPS/WSS RPC endpoints, so its own response carries
// `connect-src 'self' https: wss:` (no `http:`: plain-HTTP daemons are
// refused). Exfiltration is prevented by `script-src 'self'` with Trusted
// Types and SRI, not by enumerating hosts the user may add.

export const PAGE_CSP = [
  "default-src 'none'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "worker-src 'self'",
  "style-src 'self'",
  "font-src 'self'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "manifest-src 'none'",
  "frame-ancestors 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "require-trusted-types-for 'script'",
].join("; ");

export function workerCsp(extraConnect = []) {
  return [
    "default-src 'none'",
    "script-src 'self' 'wasm-unsafe-eval'",
    `connect-src 'self' https: wss:${extraConnect.length ? ` ${extraConnect.join(" ")}` : ""}`,
    "base-uri 'none'",
    "form-action 'none'",
    "require-trusted-types-for 'script'",
  ].join("; ");
}

export const COMMON_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "X-Robots-Tag": "noindex, nofollow",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=()",
  "Cross-Origin-Resource-Policy": "same-origin",
  // No COOP/COEP: the single-threaded prover needs no cross-origin isolation,
  // and `same-origin` COOP would break Wallet Standard popups.
};
