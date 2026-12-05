// SPDX-License-Identifier: AGPL-3.0-or-later
// Independent check of the `parnote-wallet-v1` known-answer vector
// (sdk/parnote-sdk-wasm/tests/fixtures/wallet_file_v1_kat.json, produced by
// the Rust implementation) with node:crypto only: canonical header, scrypt,
// ChaCha20-Poly1305 with the header_b64 ASCII bytes as AAD, the inner
// PNVAULT1 record, the BIP-39 root and the SLIP-0010 Solana address the
// header binds. A second implementation of the format, not a replay.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createDecipheriv, createHash, createHmac, createPrivateKey, createPublicKey, pbkdf2Sync, scryptSync } from "node:crypto";
import { readFileSync } from "node:fs";

const KAT = JSON.parse(readFileSync(new URL("../../../sdk/parnote-sdk-wasm/tests/fixtures/wallet_file_v1_kat.json", import.meta.url), "utf8"));
const SCRYPT_MAXMEM = 512 * 1024 * 1024;

function canonical(x) {
  if (Array.isArray(x)) return `[${x.map(canonical).join(",")}]`;
  if (x && typeof x === "object") return `{${Object.keys(x).sort().map((k) => `${JSON.stringify(k)}:${canonical(x[k])}`).join(",")}}`;
  return JSON.stringify(x);
}

function aeadOpen(key, nonce, aad, sealed) {
  const d = createDecipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
  d.setAAD(aad, { plaintextLength: sealed.length - 16 });
  d.setAuthTag(sealed.subarray(sealed.length - 16));
  return Buffer.concat([d.update(sealed.subarray(0, sealed.length - 16)), d.final()]);
}

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function b58(bytes) {
  let n = BigInt(`0x${Buffer.from(bytes).toString("hex")}`);
  let s = "";
  while (n > 0n) {
    s = B58[Number(n % 58n)] + s;
    n /= 58n;
  }
  for (const b of bytes) {
    if (b !== 0) break;
    s = `1${s}`;
  }
  return s;
}

/** SLIP-0010 Ed25519 m/44'/501'/0'/0' public key of a BIP-39 seed. */
function solanaAddress(seed) {
  let i = createHmac("sha512", "ed25519 seed").update(seed).digest();
  for (const idx of [44, 501, 0, 0]) {
    const child = Buffer.alloc(4);
    child.writeUInt32BE((idx | 0x80000000) >>> 0);
    i = createHmac("sha512", i.subarray(32)).update(Buffer.concat([Buffer.alloc(1), i.subarray(0, 32), child])).digest();
  }
  const pkcs8 = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), i.subarray(0, 32)]);
  const pub = createPublicKey(createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" })).export({ format: "der", type: "spki" });
  return b58(pub.subarray(pub.length - 32));
}

test("parnote-wallet-v1 KAT: file bytes, canonical header, scrypt + ChaCha20-Poly1305 with header_b64 as AAD", () => {
  const file = Buffer.from(KAT.file, "utf8");
  assert.equal(createHash("sha256").update(file).digest("hex"), KAT.file_sha256);
  const outer = JSON.parse(KAT.file);
  assert.deepEqual(Object.keys(outer).sort(), ["ciphertext_b64", "header_b64"]);
  const headerText = Buffer.from(outer.header_b64, "base64").toString("utf8");
  assert.equal(Buffer.from(headerText, "utf8").toString("base64"), outer.header_b64, "canonical base64");
  const h = JSON.parse(headerText);
  assert.equal(canonical(h), headerText, "canonical JSON: sorted keys, no whitespace");
  assert.deepEqual(h, {
    address: KAT.address,
    format: "parnote-wallet-v1",
    kdf: { n: 65536, name: "scrypt", p: 1, r: 8, salt_b64: Buffer.from(KAT.kdf.salt_hex, "hex").toString("base64") },
    kind: "local",
    network: "devnet",
    nonce_b64: Buffer.from(KAT.nonce_hex, "hex").toString("base64"),
    version: 1,
  });
  const key = scryptSync(KAT.password, Buffer.from(h.kdf.salt_b64, "base64"), 32, { N: h.kdf.n, r: h.kdf.r, p: h.kdf.p, maxmem: SCRYPT_MAXMEM });
  const ct = Buffer.from(outer.ciphertext_b64, "base64");
  const inner = aeadOpen(key, Buffer.from(h.nonce_b64, "base64"), Buffer.from(outer.header_b64, "ascii"), ct);
  assert.equal(inner.toString("hex"), KAT.inner_vault_hex);
  // Any other AAD (a single changed header character) fails the tag.
  const otherAad = Buffer.from(outer.header_b64.replace(/.$/, (c) => (c === "=" ? "A" : "=")), "ascii");
  assert.throws(() => aeadOpen(key, Buffer.from(h.nonce_b64, "base64"), otherAad, ct));
});

test("parnote-wallet-v1 KAT: the inner PNVAULT1 record opens to the phrase whose root derives the header address", () => {
  const inner = Buffer.from(KAT.inner_vault_hex, "hex");
  assert.equal(inner.subarray(0, 8).toString("latin1"), "PNVAULT1");
  const salt = inner.subarray(8, 24);
  const nonce = inner.subarray(24, 36);
  const key = scryptSync(KAT.password, salt, 32, { N: 65536, r: 8, p: 1, maxmem: SCRYPT_MAXMEM });
  const pt = aeadOpen(key, nonce, inner.subarray(0, 36), inner.subarray(36));
  assert.equal(pt[0], 0, "kind 0: a BIP-39 phrase vault (a local wallet)");
  const len = pt.readUInt16LE(1);
  const phrase = pt.subarray(3, 3 + len).toString("utf8");
  assert.equal(phrase, KAT.phrase);
  const root = pt.subarray(3 + len);
  assert.equal(root.length, 64);
  const seed = pbkdf2Sync(Buffer.from(phrase.normalize("NFKD"), "utf8"), Buffer.from("mnemonic", "utf8"), 2048, 64, "sha512");
  assert.equal(root.toString("hex"), seed.toString("hex"), "the stored root is the passphrase-free BIP-39 seed");
  assert.equal(solanaAddress(seed), KAT.address, "the header address is the SLIP-0010 main account of that root");
});
