// SPDX-License-Identifier: AGPL-3.0-or-later
// Streaming download with progress for the Worker's large artifacts (the
// 10.3 MB proving key today; a lazily loaded Zephyr WASM module can use the
// same reader and the same page indicator later).
//
// Progress events have the shape the page renders:
//   { state: "idle" | "downloading" | "ready" | "error",
//     loadedBytes, totalBytes, cached, message }
// `totalBytes` comes from the signed manifest when the caller knows it (a
// `Content-Length` may describe a compressed body), else from the header.

/** Reads `response.body` chunk by chunk, calling `onProgress(loaded, total)`
 *  at most every `intervalMs` (and once at the end), and returns the bytes.
 *  A body larger than `maxBytes` aborts the read. */
export async function readWithProgress(response, { totalBytes = null, maxBytes = 64 * 1024 * 1024, intervalMs = 100, onProgress = () => {}, now = () => Date.now() } = {}) {
  const header = Number(response.headers && response.headers.get ? response.headers.get("content-length") : NaN);
  const total = Number.isSafeInteger(totalBytes) && totalBytes > 0 ? totalBytes : Number.isSafeInteger(header) && header > 0 ? header : null;
  if (!response.body || typeof response.body.getReader !== "function") {
    // No streams (very old engines): one progress step at the end.
    const bytes = new Uint8Array(await response.arrayBuffer());
    if (bytes.length > maxBytes) throw new Error("DOWNLOAD: the artifact is larger than allowed");
    onProgress(bytes.length, total || bytes.length);
    return bytes;
  }
  const reader = response.body.getReader();
  const chunks = [];
  let loaded = 0;
  let last = -Infinity;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      loaded += value.byteLength;
      if (loaded > maxBytes) throw new Error("DOWNLOAD: the artifact is larger than allowed");
      chunks.push(value);
      const t = now();
      if (t - last >= intervalMs) {
        last = t;
        onProgress(loaded, total);
      }
    }
  } catch (e) {
    try {
      await reader.cancel();
    } catch (_) {
      /* already closed */
    }
    throw e;
  }
  const out = new Uint8Array(loaded);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  onProgress(loaded, total || loaded);
  return out;
}

/** A progress record for the page. */
export function assetEvent(state, { loadedBytes = 0, totalBytes = null, cached = false, message = "" } = {}) {
  return { state, loadedBytes, totalBytes, cached: !!cached, message: String(message || "") };
}
