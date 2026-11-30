// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Loader for the frozen Gate 0 vectors (spec/vectors/v3_test_vectors.json).

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
export const VECTORS_PATH = join(HERE, "..", "..", "..", "spec", "vectors", "v3_test_vectors.json");
// Gate 0 revision 3 freeze (bd9b8fd): spec/SHA256SUMS entry for the vectors.
export const VECTORS_SHA256 = "45ad657bab8bffa52e3602140c05d898e90b92cfb8ce57f15aeadc697aae3e05";

export const vectorsRaw = readFileSync(VECTORS_PATH);
export const vectors = JSON.parse(vectorsRaw.toString("utf8"));
export const family = (name) => vectors.vectors.filter((v) => v.family === name);
export const byId = (id) => {
  const v = vectors.vectors.find((x) => x.id === id);
  if (!v) throw new Error(`vector ${id} not found`);
  return v;
};

export function extParamsFromVector(v) {
  const b = (h) => Buffer.from(h, "hex");
  return {
    programId: b(v.input.program_id_hex),
    flags: v.input.flags,
    depositor: b(v.input.depositor_hex),
    recipient: b(v.input.recipient_hex),
    feeRecipient: b(v.input.fee_recipient_hex),
    adapterDataHash: b(v.input.adapter_data_hash_hex),
    publicIn: v.input.public_in,
    publicOut: v.input.public_out,
    fee: v.input.fee,
    ct0: b(v.input.ct_0_hex),
    ct1: b(v.input.ct_1_hex),
  };
}
