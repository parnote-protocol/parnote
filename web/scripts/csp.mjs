// SPDX-License-Identifier: AGPL-3.0-or-later
// The HTTP security headers of the web wallet: one definition used by the
// deployment snippet (deploy/headers.conf, generated) and the test server.
//
// The page itself never talks to the network beyond its own origin
// (`connect-src 'self'`). The wallet Worker and the Zephyr library's worker
// (its child) do: default HTTPS services and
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

/** The signed manifest and its signature are data, never a document. */
/** The served path of the Zephyr library's worker script (scripts/zephyr-ts.mjs). */
export const ZEPHYR_WORKER_PATH = "/zephyr/zephyr.worker.js";

export const MANIFEST_CSP = "default-src 'none'; frame-ancestors 'none'";

export const HSTS = "max-age=63072000; includeSubDomains";

export const COMMON_HEADERS = {
  "Strict-Transport-Security": HSTS,
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "X-Robots-Tag": "noindex, nofollow",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=()",
  "Cross-Origin-Resource-Policy": "same-origin",
  // No COOP/COEP: the single-threaded prover needs no cross-origin isolation,
  // and `same-origin` COOP would break Wallet Standard popups.
};

/** Every file type the wallet ships, with its exact media type. Under
 *  `nosniff` a wrong type breaks the page, so the nginx include carries this
 *  complete map (a `types {}` block replaces nginx's inherited map) and a
 *  test checks it against every file in `dist/`. */
export const MIME_TYPES = {
  html: "text/html",
  css: "text/css",
  js: "text/javascript",
  wasm: "application/wasm",
  woff2: "font/woff2",
  svg: "image/svg+xml",
  json: "application/json",
  sig: "text/plain",
  txt: "text/plain",
  ark: "application/octet-stream",
};

/** Text types served with `charset=utf-8`. */
export const CHARSET_TYPES = ["text/html", "text/css", "text/javascript", "text/plain", "application/json", "image/svg+xml"];

export function contentType(ext) {
  const t = MIME_TYPES[ext] || "application/octet-stream";
  return CHARSET_TYPES.includes(t) ? `${t}; charset=utf-8` : t;
}

export const IMMUTABLE = "public, max-age=31536000, immutable";
export const REVALIDATE = "no-cache";
/** The `?v=` value the build gives every versioned asset URL. */
export const VERSION_ARG = /^[0-9a-f]{16}$/;

/** Per-path CSP and caching (the same decisions as deploy/headers.conf):
 *  `immutable` only for versioned URLs (`?v=<16 hex>`), everything else is
 *  revalidated. */
export function routeHeaders(pathname, searchParams, extraConnect = []) {
  const versioned = VERSION_ARG.test(searchParams.get("v") || "");
  if (pathname === "/worker.js") return { csp: workerCsp(extraConnect), cache: versioned ? IMMUTABLE : REVALIDATE };
  // The pinned Zephyr library's own worker (a child of the wallet Worker):
  // it talks to the Zephyr daemon, so it gets the Worker policy.
  if (pathname === ZEPHYR_WORKER_PATH) return { csp: workerCsp(extraConnect), cache: versioned ? IMMUTABLE : REVALIDATE };
  if (/^\/(index\.html)?$/.test(pathname)) return { csp: PAGE_CSP, cache: REVALIDATE };
  if (/^\/manifest\.(json|sig)$/.test(pathname)) return { csp: MANIFEST_CSP, cache: REVALIDATE };
  return { csp: PAGE_CSP, cache: versioned ? IMMUTABLE : REVALIDATE };
}
