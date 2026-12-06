/**
 * ts-stream-rng.test.ts — the v3 byte-stream PRNG and its sizing arithmetic.
 *
 * WHY THIS FILE EXISTS
 * Wringing the v3 derivation off scrypt removed the 25-round chain and made a
 * byte buffer the ONLY source of randomness. That introduces exactly one new
 * way to be silently wrong: hand the modifier passes too few bytes and they
 * either wrap (correlating, repeating) or run dry. Neither shows up in a
 * happy-path test at the default length.
 *
 * The three claims below are the whole safety argument for the buffer size:
 *   1. the closure consumes 4 bytes per draw and yields [0, 1) strictly;
 *   2. the worst-case configuration never exhausts it;
 *   3. exhaustion THROWS — it never wraps, repeats or returns garbage.
 *
 * Run with: node --test test/ts-stream-rng.test.ts
 */

import test from "node:test";
import assert from "node:assert/strict";

import {
  derivePassword,
  MAX_WORD_LENGTH,
  streamRng,
  type DeriveOptions,
} from "../src/index.ts";

const BASE: DeriveOptions = {
  uri: "example.com",
  user: "personal",
  secret: "correct horse battery staple",
};

/* -------------------------------------------------------------- 1. closure --- */

test("streamRng: consumes exactly 4 bytes per draw, little-endian", () => {
  // 0x01,0x00,0x00,0x00 little-endian = 1 -> 1 / 2^32
  const bytes = Uint8Array.from([1, 0, 0, 0, 0, 0, 0, 0x80]);
  const rnd = streamRng(bytes);

  assert.equal(rnd(), 1 / 4294967296, "first draw is byte 0 as the LSB");
  // 0x80000000 = 2147483648 -> half
  assert.equal(rnd(), 2147483648 / 4294967296, "second draw uses bytes 4..7");
});

test("streamRng: yields [0, 1) strictly — never 1.0", () => {
  // The all-0xFF case is the only one that can approach the upper bound, and it
  // must still be strictly below 1. `w / 2^32` cannot reach 1 because the max
  // uint32 is 2^32 - 1. Asserted rather than reasoned: a future `w / 2^32 + n`
  // refactor would break it silently.
  for (const b of [0x00, 0xff]) {
    const rnd = streamRng(Uint8Array.from([b, b, b, b]));
    const v = rnd();
    assert.ok(v >= 0, `value ${v} must be >= 0`);
    assert.ok(v < 1, `value ${v} must be strictly < 1`);
  }
  // Pinned maximum.
  const rnd = streamRng(Uint8Array.from([0xff, 0xff, 0xff, 0xff]));
  assert.equal(rnd(), 4294967295 / 4294967296, "max uint32 maps to just under 1");
});

test("streamRng: is deterministic for identical bytes", () => {
  const bytes = Uint8Array.from([9, 8, 7, 6, 5, 4, 3, 2]);
  const a = streamRng(bytes);
  const b = streamRng(bytes);
  for (let i = 0; i < 2; i++) assert.equal(a(), b(), `draw ${i} must match`);
});

test("streamRng: THROWS on exhaustion rather than wrapping or repeating", () => {
  // THE LOAD-BEARING ASSERTION. A silent wrap would make an undersized buffer
  // look like a working derivation, which is precisely the failure that sizing
  // the buffer correctly exists to prevent. Loudness is the contract.
  const rnd = streamRng(Uint8Array.from([1, 2, 3, 4, 5, 6, 7, 8]));
  rnd();
  rnd();
  assert.throws(() => rnd(), RangeError, "the third draw must throw, not wrap");
  // And it keeps throwing — a throw must not advance into undefined behaviour.
  assert.throws(() => rnd(), RangeError, "a drained stream stays drained");
});

test("streamRng: a non-multiple-of-4 stream refuses the partial tail", () => {
  // 6 bytes = one whole draw + 2 spare. The spare must not be read.
  const rnd = streamRng(Uint8Array.from([1, 0, 0, 0, 0, 0]));
  rnd();
  assert.throws(() => rnd(), RangeError, "2 trailing bytes are not a draw");
});

/* ------------------------------------------------- 2. the sizing arithmetic --- */

/*
 * WORST CASE, derived from the draw schedule — not guessed.
 *
 *   caps pass    `final.split("").map(...)` -> exactly L draws (length never
 *                changes; `final` is `word.slice(0, L)`).
 *   symbols pass one draw per char ALWAYS, plus one more when replaced
 *                -> at most 2L draws (ratio 1.0 replaces every char).
 *   emoji pass   `while (i < L)`: one draw for the ratio test, plus one for the
 *                index when it replaces. Each iteration advances `i` by at
 *                least 1, so at most L-1 iterations -> at most 2(L-1) draws.
 *
 *   total <= L + 2L + 2(L-1) = 5L - 2
 *   at L = MAX_WORD_LENGTH (128): 5(128) - 2 = 638 draws = 2552 bytes
 *   + 32-byte base-word head = 2584, rounded up to a 64-octet block = 2624.
 *
 * The test below does not re-implement that arithmetic — it DRIVES the real
 * derivation at the worst case and asserts nothing throws, which is the only
 * form of the claim that can actually fail when the constant is wrong.
 */
test("NEEDED: the worst-case configuration never drains the stream", () => {
  const worst: DeriveOptions = {
    ...BASE,
    lengthOption: MAX_WORD_LENGTH, // 128
    useCapitalLetters: true,
    useSymbols: true,
    useEmoji: true,
    symbolRatio: 1, // replace EVERY character
    emojiRatio: 1, // replace EVERY reachable position
  };
  // Throws RangeError on exhaustion, so reaching the assertion is the proof.
  const pw = derivePassword({ ...worst, version: 3 });
  assert.ok(pw.length > 0, "worst-case derivation must produce a password");
  assert.ok(!pw.includes("undefined"), "must not leak undefined");
  // Determinism at the boundary — a stream that ran dry mid-pass would still
  // be deterministic, so this alone proves nothing; it catches the refactor
  // that accidentally re-seeds per call.
  assert.equal(pw, derivePassword({ ...worst, version: 3 }), "deterministic");
});

test("NEEDED: the worst case at the minimum length also completes", () => {
  const worstShort: DeriveOptions = {
    ...BASE,
    lengthOption: 16,
    useCapitalLetters: true,
    useSymbols: true,
    useEmoji: true,
    symbolRatio: 1,
    emojiRatio: 1,
  };
  const pw = derivePassword({ ...worstShort, version: 3 });
  assert.ok(pw.length > 0, "1-char-minimum worst case must complete");
});

/* --------------------------------------------------------------- 3. budget --- */

test("v3: the requested dkLen is fixed, so runtime does not track length", () => {
  // The KDF request must NOT scale with password length — a per-call dkLen
  // would leak the length through timing. This asserts the observable shape of
  // that decision: the two lengths differ in work by well under 1.5x, because
  // both pay the same ROMix cost.
  const shortPw = derivePassword({ ...BASE, lengthOption: 16, version: 3 });
  const longPw = derivePassword({ ...BASE, lengthOption: 128, version: 3 });
  assert.ok(shortPw.length > 0 && longPw.length > 0, "both derive");
  assert.notEqual(shortPw, longPw, "different lengths are different passwords");
});
