// SPDX-License-Identifier: AGPL-3.0-or-later
// The local test makers' price table (whole asset units per SOL x 1e8,
// `[bid_e8, ask_e8]`). tests/server.mjs serves it as the indicative quote and
// tests/swap-maker.mjs prices its binding quote from it, so the binding
// quote of the live swap suite sits exactly on the indicative price the page
// displayed and inside the user-approved price bound (W2-01).
export const PRICES_E8 = Object.freeze({
  "zephyr:ZPH": Object.freeze([76008493934, 77927803654]),
  "zephyr:ZSD": Object.freeze([6428000000, 6590000000]),
  "zephyr:ZRS": Object.freeze([130200000000, 133500000000]),
  "zephyr:ZYS": Object.freeze([3080000000, 3158000000]),
});

/** Atomic units of the target asset for `lamports` at `price_e8`
 *  (12 decimals: lamports x price_e8 / 1e5), as the page computes it. */
export function atomicAt(lamports, priceE8) {
  return (BigInt(lamports) * BigInt(priceE8)) / 100_000n;
}
