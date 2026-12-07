// SPDX-License-Identifier: AGPL-3.0-or-later
// deploy/headers.conf, parsed strictly (node --test): the committed file is
// exactly the generated one; its `types {}` block maps every file type in
// dist/ to the right media type (a `types {}` block replaces nginx's
// inherited map, so a missing entry would be served as octet-stream and
// broken under nosniff); every location sends CSP, HSTS, nosniff and the
// other common headers with `always`; the manifest location has its own
// CSP; and only versioned URLs (`?v=<16 hex>`) are immutable.
// tests/unit/nginx.test.mjs checks the same file in a real nginx.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { extname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { headersConf } from "../../scripts/headers.mjs";
import { COMMON_HEADERS, HSTS, IMMUTABLE, MANIFEST_CSP, MIME_TYPES, PAGE_CSP, REVALIDATE, routeHeaders, workerCsp } from "../../scripts/csp.mjs";

const root = fileURLToPath(new URL("../..", import.meta.url));

/** A strict tokenizer and block parser for nginx configuration syntax. */
export function parseNginx(text) {
  const tokens = [];
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    if (/\s/.test(c)) i++;
    else if (c === "#") while (i < text.length && text[i] !== "\n") i++;
    else if (c === "{" || c === "}" || c === ";") tokens.push(text[i++]);
    else if (c === '"' || c === "'") {
      let j = i + 1;
      let s = "";
      while (j < text.length && text[j] !== c) {
        if (text[j] === "\\") j++;
        s += text[j++];
      }
      if (j >= text.length) throw new Error("unterminated string");
      tokens.push({ q: s });
      i = j + 1;
    } else {
      let j = i;
      while (j < text.length && !/[\s{};]/.test(text[j])) j++;
      tokens.push({ w: text.slice(i, j) });
      i = j;
    }
  }
  let p = 0;
  const val = (t) => (typeof t === "object" ? (t.q !== undefined ? t.q : t.w) : null);
  function block(depth) {
    const out = [];
    for (;;) {
      if (p >= tokens.length) {
        if (depth) throw new Error("unclosed block");
        return out;
      }
      if (tokens[p] === "}") {
        if (!depth) throw new Error("unbalanced }");
        p++;
        return out;
      }
      const name = val(tokens[p++]);
      if (name === null) throw new Error(`unexpected ${tokens[p - 1]}`);
      const args = [];
      while (p < tokens.length && typeof tokens[p] === "object") args.push(val(tokens[p++]));
      if (tokens[p] === ";") {
        p++;
        out.push({ name, args });
      } else if (tokens[p] === "{") {
        p++;
        out.push({ name, args, block: block(depth + 1) });
      } else throw new Error(`directive ${name} not terminated`);
    }
  }
  return block(0);
}

const conf = parseNginx(headersConf());
const locations = conf.filter((d) => d.name === "location");
const loc = (args) => locations.find((l) => l.args.join(" ") === args);
const headersOf = (l) => Object.fromEntries(l.block.filter((d) => d.name === "add_header").map((d) => [d.args[0], d.args.slice(1)]));

function distFiles(dir) {
  if (!existsSync(dir)) return [];
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    return statSync(p).isDirectory() ? distFiles(p) : [p];
  });
}

test("deploy/headers.conf is exactly the generated file and parses strictly", () => {
  assert.equal(readFileSync(join(root, "deploy/headers.conf"), "utf8"), headersConf());
  assert.deepEqual(locations.map((l) => l.args.join(" ")), ["= /worker.js", "= /zephyr/zephyr.worker.js", "~ ^/(index\\.html)?$", "~ ^/manifest\\.(json|sig)$", "/"]);
});

test("types {} maps every shipped file type exactly (no MIME wipeout)", () => {
  const types = conf.filter((d) => d.name === "types");
  assert.equal(types.length, 1, "exactly one types block");
  const map = {};
  for (const d of types[0].block) for (const ext of d.args) map[ext] = d.name;
  assert.deepEqual(map, MIME_TYPES);
  assert.equal(map.html, "text/html");
  assert.equal(map.css, "text/css");
  assert.equal(map.js, "text/javascript");
  assert.equal(map.wasm, "application/wasm");
  assert.equal(map.woff2, "font/woff2");
  assert.equal(map.svg, "image/svg+xml");
  assert.equal(map.json, "application/json");
  assert.equal(conf.find((d) => d.name === "default_type").args[0], "application/octet-stream");
  // Every file the builds ship has an explicit, non-octet-stream type
  // (except the binary proving key).
  for (const dir of ["dist", "dist-e2e"]) {
    for (const f of distFiles(join(root, dir))) {
      const ext = extname(f).slice(1);
      assert.ok(map[ext], `${dir}: ${f} has no media type`);
      if (ext !== "ark") assert.notEqual(map[ext], "application/octet-stream", f);
    }
  }
});

test("every location sends CSP, HSTS, nosniff and the common headers with always", () => {
  for (const l of locations) {
    const h = headersOf(l);
    for (const [k, v] of Object.entries(COMMON_HEADERS)) assert.deepEqual(h[k], [v, "always"], `${l.args.join(" ")}: ${k}`);
    assert.deepEqual(h["Strict-Transport-Security"], [HSTS, "always"]);
    assert.equal(HSTS, "max-age=63072000; includeSubDomains");
    assert.deepEqual(h["X-Content-Type-Options"], ["nosniff", "always"]);
    assert.ok(h["Content-Security-Policy"] && h["Content-Security-Policy"][1] === "always", `${l.args.join(" ")}: CSP`);
    assert.ok(h["Cache-Control"], `${l.args.join(" ")}: Cache-Control`);
  }
  assert.equal(headersOf(loc("= /worker.js"))["Content-Security-Policy"][0], workerCsp());
  assert.equal(headersOf(loc("= /zephyr/zephyr.worker.js"))["Content-Security-Policy"][0], workerCsp());
  assert.deepEqual(headersOf(loc("= /zephyr/zephyr.worker.js"))["Cache-Control"], ["$parnote_cache"]);
  assert.equal(headersOf(loc("~ ^/(index\\.html)?$"))["Content-Security-Policy"][0], PAGE_CSP);
  assert.equal(headersOf(loc("~ ^/manifest\\.(json|sig)$"))["Content-Security-Policy"][0], MANIFEST_CSP);
  assert.equal(MANIFEST_CSP, "default-src 'none'; frame-ancestors 'none'");
  assert.equal(headersOf(loc("/"))["Content-Security-Policy"][0], PAGE_CSP);
});

test("immutable only for versioned URLs; HTML and manifest always revalidate", () => {
  const set = conf.filter((d) => d.name === "set");
  assert.deepEqual(set[0].args, ["$parnote_cache", REVALIDATE]);
  const iff = conf.find((d) => d.name === "if");
  assert.deepEqual(iff.args, ["($arg_v", "~", "^[0-9a-f]{16}$", ")"]);
  assert.deepEqual(iff.block, [{ name: "set", args: ["$parnote_cache", IMMUTABLE] }]);
  // R2-N1: the variable (possibly immutable) Cache-Control has no `always`,
  // so nginx sends it only on 2xx / 3xx and never caches an error page as
  // immutable; the fixed `no-cache` may go on every answer.
  assert.deepEqual(headersOf(loc("= /worker.js"))["Cache-Control"], ["$parnote_cache"]);
  assert.deepEqual(headersOf(loc("/"))["Cache-Control"], ["$parnote_cache"]);
  assert.deepEqual(headersOf(loc("~ ^/(index\\.html)?$"))["Cache-Control"], [REVALIDATE, "always"]);
  assert.deepEqual(headersOf(loc("~ ^/manifest\\.(json|sig)$"))["Cache-Control"], [REVALIDATE, "always"]);
  // No location-level `if`, no immutable literal inside a location.
  for (const l of locations) {
    assert.ok(!l.block.some((d) => d.name === "if"));
    assert.ok(!JSON.stringify(l.block).includes("immutable"));
  }
  // The test server makes the same decisions (shared scripts/csp.mjs).
  const q = (s) => new URLSearchParams(s);
  assert.equal(routeHeaders("/app.js", q("v=0123456789abcdef")).cache, IMMUTABLE);
  assert.equal(routeHeaders("/app.js", q("")).cache, REVALIDATE);
  assert.equal(routeHeaders("/app.js", q("v=1")).cache, REVALIDATE);
  assert.equal(routeHeaders("/worker.js", q("")).cache, REVALIDATE);
  assert.equal(routeHeaders("/zephyr/zephyr.worker.js", q("v=0123456789abcdef")).csp, workerCsp());
  assert.equal(routeHeaders("/zephyr/zephyr.worker.js", q("v=0123456789abcdef")).cache, IMMUTABLE);
  assert.equal(routeHeaders("/zephyr/zephyr.wasm", q("")).csp, PAGE_CSP);
  assert.equal(routeHeaders("/manifest.sig", q("v=0123456789abcdef")).csp, MANIFEST_CSP);
  assert.equal(routeHeaders("/", q("v=0123456789abcdef")).cache, REVALIDATE);
});
