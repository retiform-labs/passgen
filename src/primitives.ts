/**
 * Non-cryptographic primitives, ported for byte-exactness.
 *
 * WHY THESE EXIST AT ALL
 * They are not security primitives and are never used for entropy. They exist
 * because v1 and v2 derivations depend on their exact numeric output, and v1/v2
 * are frozen forever. `cyrb53` mutates the derivation state across 24 rounds;
 * change one bit of it and every v1/v2 password in the world changes.
 *
 * THE PORTING TRAP, named because it is invisible
 * -------------------------------------------------
 * The legacy code calls `cyrb53(opts.uri, final)` where `final` is a base36
 * STRING, and the signature says `seed: number`. `cyrb53` then does
 * `0xdeadbeef ^ seed`. JavaScript's `^` coerces its operand with ToInt32, and
 * ToInt32 of a string that is not a numeric literal is 0 — so the "seed" is
 * silently discarded and the hash is computed with seed 0.
 *
 * That means the legacy derivation NEVER fed the previous password into uri or
 * user; it only fed it in through `opts.secret = final`. The documented
 * mechanism and the operating mechanism differ. v1/v2 must reproduce the
 * OPERATING behaviour, so the seed is typed `unknown` here and coerced the
 * same way, deliberately, with `toInt32`.
 *
 * This is a frozen defect, not a target. v3 does not use this function.
 */

/**
 * Coerce to a signed 32-bit integer exactly as the `^` operator does.
 *
 * `x | 0` is the idiomatic JS idiom, but it throws on BigInt and it is opaque
 * about the string case that matters here. Spelling it out makes the behaviour
 * reviewable: strings that are not integral numerics become 0.
 *
 * @param x - Any value.
 * @returns A signed 32-bit integer.
 */
export function toInt32(x: unknown): number {
  // BigInt cannot go through |0; ToInt32 of a BigInt throws in JS, so match that.
  if (typeof x === "bigint") {
    throw new TypeError("Cannot convert a BigInt to a number implicitly");
  }
  return Number(x) | 0;
}

/**
 * cyrb53 — 53-bit non-cryptographic string hash.
 *
 * Verbatim port of the bryc (2018-2022) implementation used by passgen 0.3.x.
 * The `seed` parameter is typed `unknown` and passed through `toInt32` so that
 * a string seed collapses to 0 exactly as the legacy `^` did.
 *
 * @param s - Input string.
 * @param seed - Seed value. Non-numeric values coerce to 0 (see STEP-2 note).
 * @returns A 53-bit hash as a NON-NEGATIVE integer (note the `>>> 0`).
 */
export function cyrb53(s: string, seed: unknown = 0x9e3779b9): number {
  const sd = toInt32(seed);
  let h1 = 0xdeadbeef ^ sd;
  let h2 = 0x41c6ce57 ^ sd;
  for (let i = 0; i < s.length; i++) {
    const ch = s.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 =
    Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^
    Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 =
    Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^
    Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return 4294967296 * (2097151 & h2) + (h1 >>> 0);
}

/**
 * cyrb128 — 128-bit non-cryptographic hash, used to seed sfc32.
 *
 * Seeds the PRNG that picks symbol/emoji POSITIONS. Position selection is
 * aesthetic, not cryptographic: the entropy comes from the SHA3 hash that
 * produces the seed, not from this function.
 *
 * @param s - Input string.
 * @param seeds - Four 32-bit initial state words.
 * @returns Four 32-bit state words for {@link sfc32}.
 */
export function cyrb128(
  s: string,
  seeds: readonly [number, number, number, number] = [0, 0, 0, 0],
): [number, number, number, number] {
  const [seed0, seed1, seed2, seed3] = seeds;
  let h1 = 1779033703 ^ seed0;
  let h2 = 3144134277 ^ seed1;
  let h3 = 1013904242 ^ seed2;
  let h4 = 2773480762 ^ seed3;
  for (let i = 0; i < s.length; i++) {
    const k = s.charCodeAt(i);
    h1 = h2 ^ Math.imul(h1 ^ k, 597399067);
    h2 = h3 ^ Math.imul(h2 ^ k, 2869860233);
    h3 = h4 ^ Math.imul(h3 ^ k, 951274213);
    h4 = h1 ^ Math.imul(h4 ^ k, 2716044179);
  }
  h1 = Math.imul(h3 ^ (h1 >>> 18), 597399067);
  h2 = Math.imul(h4 ^ (h2 >>> 22), 2869860233);
  h3 = Math.imul(h1 ^ (h3 >>> 17), 951274213);
  h4 = Math.imul(h2 ^ (h4 >>> 19), 2716044179);
  return [
    (h1 ^ h2 ^ h3 ^ h4) >>> 0,
    (h2 ^ h1) >>> 0,
    (h3 ^ h1) >>> 0,
    (h4 ^ h1) >>> 0,
  ];
}

/** A PRNG returning floats in [0, 1). */
export type Prng = () => number;

/**
 * sfc32 — Small Fast Counter PRNG (Chris Doty-Humphreys), PractRand-passing.
 *
 * Used for deterministic aesthetic placement only. NOT a source of entropy.
 *
 * The `| 0` and `>>> 0` interleaving is load-bearing: dropping any one of them
 * lets JS leave the intermediate values as IEEE doubles and the stream
 * diverges. Kept verbatim from the legacy implementation.
 *
 * @param a - State word 1.
 * @param b - State word 2.
 * @param c - State word 3.
 * @param d - State word 4.
 * @returns A seeded PRNG.
 */
export function sfc32(a: number, b: number, c: number, d: number): Prng {
  return function next(): number {
    a >>>= 0;
    b >>>= 0;
    c >>>= 0;
    d >>>= 0;
    let t = (a + b) | 0;
    a = b ^ (b >>> 9);
    b = (c + (c << 3)) | 0;
    c = (c << 21) | (c >>> 11);
    d = (d + 1) | 0;
    t = (t + d) | 0;
    c = (c + t) | 0;
    return (t >>> 0) / 4294967296;
  };
}

/**
 * sfc32Factory — Seed an sfc32 PRNG from any value via cyrb128.
 *
 * @param seed - Any value; stringified before hashing.
 * @returns A seeded PRNG.
 */
export function sfc32Factory(seed: unknown = 0): Prng {
  const [s0, s1, s2, s3] = cyrb128(String(seed));
  return sfc32(s0, s1, s2, s3);
}

/**
 * rehash0 — Chain a hash function n times, returning ALL intermediates.
 *
 * `generatePassword` calls `rehash0(hash, 3, sha3)` and destructures three
 * independent seeds for caps, symbols and emoji. Independence matters: one
 * stream for all three would correlate the modifications.
 *
 * @param s - Initial input.
 * @param n - Number of iterations.
 * @param hashFn - Hash function returning a hex string.
 * @returns `n` hex digests.
 */
export function rehash0(
  s: string,
  n: number,
  hashFn: (input: string) => string,
): string[] {
  if (n <= 0) return [];
  const results = [hashFn(s)];
  if (n === 1) return results;
  for (let i = 1; i < n; i++) results.push(hashFn(results[i - 1] as string));
  return results;
}

/**
 * rehash1 — Chain a hash function n times, returning only the final digest.
 *
 * `generatePassword` uses `rehash1(seed, 2 << 3, sha3)` as the derivation hash —
 * SIXTEEN rounds (`2 << 3`), not eight. The shift idiom reads like a bit-trick
 * and is easy to misread as 8; the corpus is the only thing that catches it.
 *
 * @param s - Initial input.
 * @param n - Number of iterations.
 * @param hashFn - Hash function returning a hex string.
 * @returns The final hex digest, or `""` when `n <= 0`.
 */
export function rehash1(
  s: string,
  n: number,
  hashFn: (input: string) => string,
): string {
  if (n <= 0) return "";
  let result = s;
  for (let i = 0; i < n; i++) result = hashFn(result);
  return result;
}

/**
 * extendWord — Deterministically lengthen a base36 word to a target length.
 *
 * SHA3-256 produces 32 bytes = 256 bits, which in base36 is about 49
 * characters. A 64- or 128-character password therefore needs more material;
 * this extends from `sha3(seedHex + counter)`, so the result is a pure
 * function of the seed and no entropy is invented.
 *
 * May return longer than `targetLen`; the caller slices.
 *
 * @param word - Initial base36 word.
 * @param seedHex - Hex seed for deterministic extension.
 * @param targetLen - Desired minimum length.
 * @returns The extended word.
 */
export function extendWord(
  word: string,
  seedHex: string,
  targetLen: number,
  hashFn: (input: string) => string,
): string {
  let extended = word;
  let counter = 1;
  while (extended.length < targetLen) {
    const extHash = hashFn(seedHex + String(counter));
    extended += BigInt("0x" + extHash).toString(36);
    counter++;
  }
  return extended;
}

/**
 * streamRng — Read a PRNG stream directly from raw bytes.
 *
 * Four bytes per draw, consumed little-endian (the convention `scrypt.ts`
 * uses for every 64-octet block). The result is `uint32 / 2^32`, which is
 * strictly in `[0, 1)` — the same contract `sfc32` returns, so any caller
 * that takes a `Prng` cannot tell the two apart.
 *
 * EXHAUSTION IS LOUD BY DESIGN. A stream that silently wrapped, repeated,
 * or returned zero past its end would make a short buffer look like a
 * working derivation — the exact failure that sizing the buffer correctly
 * is meant to prevent. It throws instead.
 *
 * @param bytes - Source bytes. Its length must be a multiple of 4.
 * @returns A PRNG that throws `RangeError` once the bytes are spent.
 */
export function streamRng(bytes: Uint8Array): Prng {
  let off = 0;
  return function next(): number {
    if (off + 4 > bytes.length) {
      throw new RangeError(
        `streamRng exhausted: draw at offset ${off} needs 4 bytes, stream holds ${bytes.length}`,
      );
    }
    const w =
      (bytes[off] | (bytes[off + 1] << 8) | (bytes[off + 2] << 16) | (bytes[off + 3] << 24)) >>> 0;
    off += 4;
    return w / 4294967296;
  };
}
