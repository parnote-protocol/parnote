// SPDX-License-Identifier: AGPL-3.0-or-later
// deploy/headers.conf in a real nginx (node --test): `nginx -t` passes with
// no warning, and every file of dist/ is served with its exact media type
// and the CSP / HSTS / nosniff / caching headers the wallet needs.
//
// Runs when `podman` and an nginx image are available locally
// (PARNOTE_NGINX_IMAGE, default docker.io/library/nginx:1.28-alpine) and
// dist/ is built; skipped otherwise (tests/unit/headers.test.mjs still
// checks the file strictly).
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, cpSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { extname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { HSTS, IMMUTABLE, MANIFEST_CSP, PAGE_CSP, REVALIDATE, workerCsp } from "../../scripts/csp.mjs";

const root = fileURLToPath(new URL("../..", import.meta.url));
const IMAGE = process.env.PARNOTE_NGINX_IMAGE || "docker.io/library/nginx:1.28-alpine";
const dist = join(root, "dist");

function available() {
  if (!existsSync(join(dist, "manifest.json"))) return "dist/ is not built";
  const p = spawnSync("podman", ["image", "exists", IMAGE]);
  if (p.error) return "podman is not installed";
  if (p.status !== 0) return `nginx image ${IMAGE} is not available locally`;
  return null;
}
const skip = available();

const EXPECT = {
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

function files(dir) {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    return statSync(p).isDirectory() ? files(p) : [p];
  });
}

test("headers.conf in a real nginx: clean config test, exact media types and headers", { skip: skip || false, timeout: 120_000 }, async () => {
  const work = mkdtempSync(join(tmpdir(), "parnote-nginx-"));
  const port = 18000 + Math.floor(Math.random() * 1000);
  const name = `parnote-nginx-test-${process.pid}`;
  // A world-readable copy: nginx's worker user must read the files whatever
  // the build host's umask was (deployments set their own modes).
  const site = join(work, "site");
  cpSync(dist, site, { recursive: true });
  for (const p of [site, ...files(site)]) chmodSync(p, statSync(p).isDirectory() ? 0o755 : 0o644);
  for (const d of readdirSync(site, { recursive: true }).map((n) => join(site, n)).filter((p) => statSync(p).isDirectory())) chmodSync(d, 0o755);
  chmodSync(work, 0o755);
  writeFileSync(join(work, "headers.conf"), readFileSync(join(root, "deploy/headers.conf")), { mode: 0o644 });
  writeFileSync(
    join(work, "default.conf"),
    "server {\n    listen 8080;\n    server_name _;\n    root /srv/parnote-wallet;\n    include /etc/nginx/parnote/headers.conf;\n}\n",
    { mode: 0o644 },
  );
  const mounts = [
    "-v",
    `${join(work, "default.conf")}:/etc/nginx/conf.d/default.conf:ro,Z`,
    "-v",
    `${join(work, "headers.conf")}:/etc/nginx/parnote/headers.conf:ro,Z`,
    "-v",
    `${site}:/srv/parnote-wallet:ro,Z`,
  ];
  try {
    const t = spawnSync("podman", ["run", "--rm", ...mounts, "--entrypoint", "nginx", IMAGE, "-t"], { encoding: "utf8" });
    assert.equal(t.status, 0, t.stderr);
    assert.match(t.stderr, /syntax is ok/);
    assert.doesNotMatch(t.stderr, /\[(warn|emerg|alert|crit|error)\]/, t.stderr);

    execFileSync("podman", ["run", "-d", "--rm", "--name", name, "-p", `127.0.0.1:${port}:8080`, ...mounts, IMAGE], { stdio: "ignore" });
    const base = `http://127.0.0.1:${port}`;
    for (let i = 0; i < 50; i++) {
      try {
        await fetch(`${base}/manifest.json`);
        break;
      } catch (_) {
        await new Promise((r) => setTimeout(r, 200));
      }
    }
    const manifest = JSON.parse(readFileSync(join(dist, "manifest.json"), "utf8"));
    const get = async (path) => {
      const r = await fetch(`${base}${path}`, { method: path.endsWith(".ark") ? "HEAD" : "GET" });
      if (r.body) await r.arrayBuffer();
      return r;
    };
    const common = (r, path) => {
      assert.equal(r.status, 200, path);
      assert.equal(r.headers.get("strict-transport-security"), HSTS, `${path}: HSTS`);
      assert.equal(r.headers.get("x-content-type-options"), "nosniff", `${path}: nosniff`);
      assert.equal(r.headers.get("referrer-policy"), "no-referrer");
      assert.equal(r.headers.get("cross-origin-resource-policy"), "same-origin");
      assert.ok(r.headers.get("content-security-policy"), `${path}: CSP`);
    };

    // Every shipped file, versioned as the build references it.
    for (const abs of files(dist)) {
      const rel = relative(dist, abs).split("\\").join("/");
      const ext = extname(rel).slice(1);
      const v = manifest.files[rel] ? manifest.files[rel].sha256.slice(0, 16) : null;
      const path = v && !/^(index\.html|manifest\.(json|sig))$/.test(rel) ? `/${rel}?v=${v}` : `/${rel}`;
      const r = await get(path);
      common(r, path);
      const ct = r.headers.get("content-type") || "";
      assert.equal(ct.split(";")[0].trim(), EXPECT[ext], `${path}: content-type ${ct}`);
      if (["html", "css", "js", "json", "svg", "sig", "txt"].includes(ext)) assert.match(ct, /charset=utf-8/, `${path}: charset`);
    }

    // Route-specific CSP and caching.
    const page = await get("/");
    assert.equal(page.headers.get("content-type").split(";")[0], "text/html");
    assert.equal(page.headers.get("content-security-policy"), PAGE_CSP);
    assert.equal(page.headers.get("cache-control"), REVALIDATE);
    const w = manifest.files["worker.js"].sha256.slice(0, 16);
    const worker = await get(`/worker.js?v=${w}`);
    assert.equal(worker.headers.get("content-security-policy"), workerCsp());
    assert.equal(worker.headers.get("cache-control"), IMMUTABLE);
    assert.equal((await get("/worker.js")).headers.get("cache-control"), REVALIDATE);
    for (const m of ["/manifest.json", "/manifest.sig"]) {
      const r = await get(m);
      assert.equal(r.headers.get("content-security-policy"), MANIFEST_CSP, m);
      assert.equal(r.headers.get("cache-control"), REVALIDATE, m);
    }
    const css = manifest.files["styles.css"].sha256.slice(0, 16);
    assert.equal((await get(`/styles.css?v=${css}`)).headers.get("cache-control"), IMMUTABLE);
    assert.equal((await get("/styles.css")).headers.get("cache-control"), REVALIDATE, "unversioned: revalidated");
    assert.equal((await get("/styles.css?v=x")).headers.get("cache-control"), REVALIDATE, "malformed version: revalidated");
    assert.equal((await get("/favicon.svg")).headers.get("cache-control"), REVALIDATE);
    const missing = await fetch(`${base}/no-such-file.html`);
    assert.equal(missing.status, 404);
    assert.equal(missing.headers.get("strict-transport-security"), HSTS, "always: also on errors");
    // R2-N1: a 404 for a versioned URL is never cached as immutable.
    for (const p of ["/missing.js?v=0123456789abcdef", "/worker.js.missing?v=0123456789abcdef", "/lib/missing.js?v=0123456789abcdef"]) {
      const r = await fetch(`${base}${p}`);
      await r.arrayBuffer();
      assert.equal(r.status, 404, p);
      assert.doesNotMatch(r.headers.get("cache-control") || "", /immutable/, `${p}: ${r.headers.get("cache-control")}`);
      assert.equal(r.headers.get("x-content-type-options"), "nosniff", p);
    }
  } finally {
    spawnSync("podman", ["rm", "-f", name], { stdio: "ignore" });
    rmSync(work, { recursive: true, force: true });
  }
});
