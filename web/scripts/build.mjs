// SPDX-License-Identifier: AGPL-3.0-or-later
// Deterministic static build of the Parnote web wallet.
//
//   node scripts/build.mjs --pkg build/pkg --pk <transact_pk.ark> --out dist \
//        [--zephyr-ts <tgz>] [--sign-key <ed25519 pkcs8 pem>]
//
// - copies src/, the wasm-bindgen package, circuits/build/transact_js/
//   transact.wasm and the proving key into dist/;
// - stages the pinned browser Zephyr wallet library (scripts/zephyr-ts.mjs:
//   tarball and every shipped file checked against their SHA-256 pins, fail
//   closed) under zephyr/; the Worker loads it lazily, never at boot;
// - gives every asset an immutable `?v=<sha256 prefix>` URL and SRI
//   (`sha384`) on every script and stylesheet, including the Worker script
//   and its imports (pre-verified by the page) and the `.wasm` (fetched with
//   SRI by the Worker);
// - writes manifest.json (sorted keys, no timestamps: the same inputs give
//   byte-identical output) and, with --sign-key, manifest.sig: Ed25519 over
//   "parnote-web-manifest-v1\0" || manifest.json. The key must be the one
//   the `.wasm` pins for its feature set (profile.rs): the Devnet key for a
//   published build ("none"), the ephemeral test key for "e2e-local";
//   anything else is refused;
// - prints the build id (SHA-256 of the canonical file list) and the
//   manifest SHA-256.

import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { writeHeadersConf } from "./headers.mjs";
import { ZEPHYR_TS, extractPinned, tarballPath } from "./zephyr-ts.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const args = Object.fromEntries(
  process.argv.slice(2).reduce((acc, a, i, arr) => (a.startsWith("--") ? [...acc, [a.slice(2), arr[i + 1]]] : acc), []),
);
const pkg = args.pkg || join(root, "build/pkg");
const pk = args.pk || (process.env.PARNOTE_PROVER_ARTIFACTS && join(process.env.PARNOTE_PROVER_ARTIFACTS, "transact_pk.ark"));
const out = args.out || join(root, "dist");
const circuit = join(root, "../circuits/build/transact_js/transact.wasm");
const PK_PIN = "fff5cc9b068d2a30549a0a412abc56ec42ab12707dd41e7b16fd84d599f35b75";

const sha256 = (b) => createHash("sha256").update(b).digest("hex");
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function b58(bytes) {
  let n = BigInt(`0x${Buffer.from(bytes).toString("hex") || "0"}`);
  let s = "";
  while (n > 0n) {
    s = B58[Number(n % 58n)] + s;
    n /= 58n;
  }
  for (const x of bytes) {
    if (x !== 0) break;
    s = `1${s}`;
  }
  return s;
}
const sri = (b) => `sha384-${createHash("sha384").update(b).digest("base64")}`;
const v = (b) => sha256(b).slice(0, 16);

if (!pk || !existsSync(pk)) throw new Error("the proving key is required: --pk <transact_pk.ark> or PARNOTE_PROVER_ARTIFACTS");
const pkBytes = readFileSync(pk);
if (sha256(pkBytes) !== PK_PIN) throw new Error("the proving key does not match the SDK pin");
for (const f of ["parnote_sdk_wasm.js", "parnote_sdk_wasm_bg.wasm"]) {
  if (!existsSync(join(pkg, f))) throw new Error(`missing ${f} in ${pkg}: run scripts/build-wasm.sh`);
}
const zephyrTgz = tarballPath(args["zephyr-ts"]);
if (!existsSync(zephyrTgz)) {
  throw new Error(`the pinned ${ZEPHYR_TS.file} is required: run \`node scripts/zephyr-ts.mjs fetch\`, or pass --zephyr-ts <tgz> or PARNOTE_ZEPHYR_TS_TGZ`);
}
const zephyrFiles = extractPinned(readFileSync(zephyrTgz));
const features = existsSync(join(pkg, "FEATURES")) ? readFileSync(join(pkg, "FEATURES"), "utf8").trim() : "";
if (features !== "" && features !== "e2e-local") {
  throw new Error(`unsupported FEATURES value in ${pkg}: ${JSON.stringify(features)}`);
}
const profileRs = readFileSync(join(root, "../sdk/parnote-sdk-wasm/src/profile.rs"), "utf8");
const signerPins = [...profileRs.matchAll(/#\[cfg\((not\()?feature = "e2e-local"\)?\)\]\s*pub const MANIFEST_SIGNER_PUBKEY: &str = "([1-9A-HJ-NP-Za-km-z]+)";/g)];
const wantPin = signerPins.find((m) => (features === "e2e-local") === !m[1]);
const otherPin = signerPins.find((m) => (features === "e2e-local") !== !m[1]);
if (signerPins.length !== 2 || !wantPin || !otherPin) throw new Error("profile.rs: cannot read the two pinned manifest signers");
{
  const wasmCheck = readFileSync(join(pkg, "parnote_sdk_wasm_bg.wasm"));
  if (!wasmCheck.includes(Buffer.from(wantPin[2], "utf8")) || wasmCheck.includes(Buffer.from(otherPin[2], "utf8"))) {
    throw new Error(`FEATURES (${features || "none"}) does not match the compiled .wasm in ${pkg}`);
  }
}

rmSync(out, { recursive: true, force: true });
mkdirSync(join(out, "pkg"), { recursive: true });
mkdirSync(join(out, "lib"), { recursive: true });
mkdirSync(join(out, "circuit"), { recursive: true });
mkdirSync(join(out, "prover"), { recursive: true });
cpSync(join(root, "src/fonts"), join(out, "fonts"), { recursive: true });
for (const f of ["favicon.svg", "theme.js", "styles.css"]) cpSync(join(root, "src", f), join(out, f));
const LIBS = readdirSync(join(root, "src/lib")).filter((f) => f.endsWith(".js")).sort();
for (const f of LIBS) cpSync(join(root, "src/lib", f), join(out, "lib", f));
cpSync(circuit, join(out, "circuit/transact.wasm"));
writeFileSync(join(out, "prover/transact_pk.ark"), pkBytes);
// Served as `.js` (text/javascript under nosniff; the module is imported by
// the Worker, so the MIME map needs no `.mjs`).
const ZEPHYR_JS = "zephyr/zephyr-ts.browser.js";
mkdirSync(join(out, "zephyr"), { recursive: true });
for (const [p, b] of zephyrFiles) writeFileSync(join(out, p === "zephyr/zephyr-ts.browser.mjs" ? ZEPHYR_JS : p), b);
const zephyrJs = readFileSync(join(out, ZEPHYR_JS));
const zephyrWasm = readFileSync(join(out, "zephyr/zephyr.wasm"));
const zephyrWorker = readFileSync(join(out, "zephyr/zephyr.worker.js"));

const glue = readFileSync(join(pkg, "parnote_sdk_wasm.js"));
const wasm = readFileSync(join(pkg, "parnote_sdk_wasm_bg.wasm"));
writeFileSync(join(out, "pkg/parnote_sdk_wasm.js"), glue);
writeFileSync(join(out, "pkg/parnote_sdk_wasm_bg.wasm"), wasm);

const glueUrl = `./pkg/parnote_sdk_wasm.js?v=${v(glue)}`;
const libs = LIBS.map((f) => {
  const b = readFileSync(join(out, "lib", f));
  return { f, bytes: b, url: `./lib/${f}?v=${v(b)}` };
});

function fill(text, map) {
  let t = text;
  for (const [k, val] of Object.entries(map)) {
    if (!t.includes(k)) throw new Error(`placeholder ${k} not found`);
    t = t.split(k).join(val);
  }
  if (/__PARNOTE_[A-Z_]+__/.test(t)) throw new Error(`unfilled placeholder ${/__PARNOTE_[A-Z_]+__/.exec(t)[0]}`);
  return t;
}

let worker = readFileSync(join(root, "src/worker.js"), "utf8");
if (!worker.includes('from "./pkg/parnote_sdk_wasm.js";')) throw new Error("worker.js: the wasm-bindgen import is missing");
worker = worker.replace('from "./pkg/parnote_sdk_wasm.js";', `from "${glueUrl}";`);
for (const l of libs) {
  // Every Worker import gets its immutable URL and an SRI pre-check.
  if (worker.includes(`from "./lib/${l.f}";`)) worker = worker.replace(`from "./lib/${l.f}";`, `from "${l.url}";`);
}
if (/from "\.\/lib\/[^"?]+";/.test(worker)) throw new Error("worker.js imports a lib module that is not versioned");
worker = fill(worker, {
  __PARNOTE_WASM_URL__: `pkg/parnote_sdk_wasm_bg.wasm?v=${v(wasm)}`,
  __PARNOTE_WASM_SRI__: sri(wasm),
  __PARNOTE_FEATURES__: features || "none",
  __PARNOTE_ZEPHYR_TS_PATH__: ZEPHYR_JS,
  __PARNOTE_ZEPHYR_TS_SRI__: sri(zephyrJs),
  __PARNOTE_ZEPHYR_TS_SHA256__: sha256(zephyrJs),
  __PARNOTE_ZEPHYR_WORKER_PATH__: "zephyr/zephyr.worker.js",
  __PARNOTE_ZEPHYR_WORKER_SRI__: sri(zephyrWorker),
  __PARNOTE_ZEPHYR_WORKER_SHA256__: sha256(zephyrWorker),
  __PARNOTE_ZEPHYR_WASM_PATH__: "zephyr/zephyr.wasm",
  __PARNOTE_ZEPHYR_WASM_SHA256__: sha256(zephyrWasm),
  __PARNOTE_ZEPHYR_TS_VERSION__: ZEPHYR_TS.version,
});
writeFileSync(join(out, "worker.js"), worker);
const workerBytes = readFileSync(join(out, "worker.js"));

// Build id: everything except the page script, the HTML and the manifest
// (which embed it).
function listFiles(dir) {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    return statSync(p).isDirectory() ? listFiles(p) : [p];
  });
}
const contentFiles = listFiles(out).map((p) => relative(out, p).split("\\").join("/")).sort();
const buildId = sha256(contentFiles.map((f) => `${f}\0${sha256(readFileSync(join(out, f)))}\n`).join("")).slice(0, 32);

let app = readFileSync(join(root, "src/app.js"), "utf8");
app = fill(app, {
  __PARNOTE_WORKER_URL__: `worker.js?v=${v(workerBytes)}`,
  __PARNOTE_WORKER_SRI__: sri(workerBytes),
  __PARNOTE_WORKER_DEPS__: JSON.stringify([
    { url: glueUrl.slice(2), integrity: sri(glue) },
    ...libs.filter((l) => worker.includes(l.url)).map((l) => ({ url: l.url.slice(2), integrity: sri(l.bytes) })),
  ]).replace(/"/g, '\\"'),
  __PARNOTE_BUILD_ID__: buildId,
});
writeFileSync(join(out, "app.js"), app);

let html = readFileSync(join(root, "src/index.html"), "utf8");
for (const f of ["styles.css", "theme.js", "app.js"]) {
  const b = readFileSync(join(out, f));
  const attr = f.endsWith(".css") ? "href" : "src";
  const before = `${attr}="${f}" integrity="__SRI__"`;
  if (!html.includes(before)) throw new Error(`index.html: ${before} not found`);
  html = html.replace(before, `${attr}="${f}?v=${v(b)}" integrity="${sri(b)}"`);
}
if (html.includes("__SRI__")) throw new Error("index.html: an asset without SRI remains");
writeFileSync(join(out, "index.html"), html);

const files = {};
for (const f of listFiles(out).map((p) => relative(out, p).split("\\").join("/")).sort()) {
  const b = readFileSync(join(out, f));
  files[f] = { bytes: b.length, sha256: sha256(b), ...(/\.(js|css)$/.test(f) ? { sri: sri(b) } : {}) };
}
const manifest = {
  build_id: buildId,
  features: features || "none",
  files,
  name: "parnote-web-wallet",
  network: "devnet",
  version: 1,
  wasm_bindgen: "0.2.130",
};
function canonical(x) {
  if (Array.isArray(x)) return `[${x.map(canonical).join(",")}]`;
  if (x && typeof x === "object") return `{${Object.keys(x).sort().map((k) => `${JSON.stringify(k)}:${canonical(x[k])}`).join(",")}}`;
  return JSON.stringify(x);
}
const manifestBytes = Buffer.from(canonical(manifest));
writeFileSync(join(out, "manifest.json"), manifestBytes);
if (args["sign-key"]) {
  const key = createPrivateKey(readFileSync(args["sign-key"]));
  // The signer must be the key the `.wasm` pins for this feature set.
  const profileRs = readFileSync(join(root, "../sdk/parnote-sdk-wasm/src/profile.rs"), "utf8");
  const pins = [...profileRs.matchAll(/#\[cfg\((not\()?feature = "e2e-local"\)?\)\]\s*pub const MANIFEST_SIGNER_PUBKEY: &str = "([1-9A-HJ-NP-Za-km-z]+)";/g)];
  const want = pins.find((m) => (features === "e2e-local") === !m[1]);
  if (pins.length !== 2 || !want) throw new Error("profile.rs: cannot read the two pinned manifest signers");
  const raw = createPublicKey(key).export({ type: "spki", format: "der" }).subarray(12);
  if (b58(raw) !== want[2]) throw new Error(`--sign-key is ${b58(raw)}, but a "${features || "none"}" build pins ${want[2]}`);
  const sig = sign(null, Buffer.concat([Buffer.from("parnote-web-manifest-v1\0"), manifestBytes]), key);
  writeFileSync(join(out, "manifest.sig"), `${sig.toString("hex")}\n`);
}
writeHeadersConf(join(root, "deploy/headers.conf"));

const summary = {
  build_id: buildId,
  features: features || "none",
  manifest_sha256: sha256(manifestBytes),
  signed: !!args["sign-key"],
  files: Object.keys(files).length,
  sri: Object.fromEntries(Object.entries(files).filter(([, e]) => e.sri).map(([k, e]) => [k, e.sri])),
  wasm_sha256: files["pkg/parnote_sdk_wasm_bg.wasm"].sha256,
  zephyr_ts: { version: ZEPHYR_TS.version, tarball_sha256: ZEPHYR_TS.sha256, js: files[ZEPHYR_JS], worker: files["zephyr/zephyr.worker.js"], wasm: files["zephyr/zephyr.wasm"] },
  total_bytes: Object.values(files).reduce((a, e) => a + e.bytes, 0),
};
console.log(JSON.stringify(summary, null, 2));
