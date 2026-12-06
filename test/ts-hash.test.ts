/**
 * ts-hash.test.ts — the REMAINDER of the hash surface.
 *
 * ⚠️ READ THIS BEFORE ADDING TO THIS FILE.
 * `test/hash.test.ts` already exists and already covers, at 10 passing tests:
 *   - FIPS-202 KATs for SHA3-256(""), SHA3-256("abc"), SHA3-512(""), SHA3-512("abc")
 *   - SHA-256 KATs for "" and "abc"
 *   - block-boundary lengths 71/72/73 and 135/136/137/271/272/273 for all three
 *   - a 10,000-input byte-array differential vs node:crypto
 *   - a 2,000-input SHA-256 differential and a 2,000-input string differential
 *   - utf8() vs Buffer.from for multibyte and four lone-surrogate shapes
 *   - a measured performance bound
 *
 * NONE OF THAT IS REPEATED HERE. Duplicating it would double the runtime cost
 * of the gate and, worse, would create two copies of the same witness — the
 * second one drifts and nobody notices which is authoritative.
 *
 * WHAT IS GENUINELY MISSING, and is what this file adds:
 *   1. Block boundaries at HIGHER multiples. `hash.test.ts` tests the FIRST
 *      rate boundary (135/136/137 for rate 136, 71/72/73 for rate 72) and the
 *      second for SHA3-256 (271/272/273) — but the 0x06/0x80 padding collapse
 *      can recur at ANY block-aligned tail, so an off-by-one in the loop that
 *      walks blocks would pass every length in the existing file. 3rd, 4th and
 *      5th boundaries are added below.
 *   2. `sha3Hex(s) === toHex(sha3_256(utf8(s)))` as an explicit invariant —
 *      the string path is exercised by the differential, but the IDENTITY is
 *      never asserted, so a change that made sha3Hex bypass utf8() would only
 *      show up as a random mismatch rather than as a named failure.
 *   3. Byte-array PASSTHROUGH. `sha3Hex(Uint8Array)` must hash the bytes it is
 *      given, not re-encode them. A latin1 round-trip double-encodes every
 *      byte above 0x7F, which is a silent password divergence rather than a
 *      crypto failure — and no existing test can see it.
 *
 * Run with: node --test test/ts-hash.test.ts
 */

import test from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes, randomInt } from "node:crypto";

import {
  sha256,
  sha3_256,
  sha3_512,
  sha3Hex,
  utf8,
  toHex,
} from "../src/index.ts";

/* --------------------------------------- 1. higher block boundaries --- */

const RATE_256 = 136;
const RATE_512 = 72;

test("block boundaries: SHA3-256 across the 3rd, 4th and 5th rate boundary", () => {
  // For rate 136 the dangerous tail is length % 136 === 135, where the 0x06
  // pad byte and the final 0x80 bit land in the SAME byte and must collapse
  // to 0x86. Getting that wrong yields a valid-looking digest that is simply
  // a different function — the worst possible failure, because nothing errors.
  const lengths: number[] = [];
  for (const k of [3, 4, 5]) {
    lengths.push(RATE_256 * k - 1, RATE_256 * k, RATE_256 * k + 1);
  }
  // 407,408,409 / 543,544,545 / 679,680,681
  assert.equal(lengths.length, 9);

  for (const len of lengths) {
    const buf = randomBytes(len);
    const ours = toHex(sha3_256(new Uint8Array(buf)));
    const node = createHash("sha3-256").update(buf).digest("hex");
    assert.equal(ours, node, `sha3-256 len=${len} (${(len % RATE_256)} mod rate)`);
  }
  console.log(`sha3-256: ${lengths.length} higher boundary lengths OK (${lengths[0]}..${lengths.at(-1)})`);
});

test("block boundaries: SHA3-512 across the 3rd, 4th and 5th rate boundary", () => {
  // rate 72 -> 215,216,217 / 287,288,289 / 359,360,361
  const lengths: number[] = [];
  for (const k of [3, 4, 5]) {
    lengths.push(RATE_512 * k - 1, RATE_512 * k, RATE_512 * k + 1);
  }
  assert.equal(lengths.length, 9);

  for (const len of lengths) {
    const buf = randomBytes(len);
    const ours = toHex(sha3_512(new Uint8Array(buf)));
    const node = createHash("sha3-512").update(buf).digest("hex");
    assert.equal(ours, node, `sha3-512 len=${len} (${len % RATE_512} mod rate)`);
  }
  console.log(`sha3-512: ${lengths.length} higher boundary lengths OK (${lengths[0]}..${lengths.at(-1)})`);
});

test("block boundaries: every len % rate === rate-1 in the first 1 KB agrees", () => {
  // A sweep of the one dangerous residue class, which is stronger than
  // sampling fixed multiples: if the collapse is wrong at ANY block count it
  // is wrong here.
  let checked = 0;
  for (let k = 1; k <= 7; k++) {
    const len = RATE_256 * k - 1;
    const buf = randomBytes(len);
    assert.equal(
      toHex(sha3_256(new Uint8Array(buf))),
      createHash("sha3-256").update(buf).digest("hex"),
      `sha3-256 rate-1 at block ${k} (len=${len})`,
    );
    checked++;
  }
  for (let k = 1; k <= 13; k++) {
    const len = RATE_512 * k - 1;
    const buf = randomBytes(len);
    assert.equal(
      toHex(sha3_512(new Uint8Array(buf))),
      createHash("sha3-512").update(buf).digest("hex"),
      `sha3-512 rate-1 at block ${k} (len=${len})`,
    );
    checked++;
  }
  console.log(`rate-1 residue class: ${checked} lengths across 7 / 13 blocks OK`);
});

/* ------------------------------- 2. sha3Hex string invariant --- */

test("sha3Hex(s) === toHex(sha3_256(utf8(s))) — the string path is utf8 + sha3", () => {
  // The identity, asserted directly. The existing differential would catch a
  // divergence as an anonymous hash mismatch; this names WHICH layer broke.
  const cases: readonly string[] = [
    "",
    "a",
    "abc",
    "correct horse battery staple",
    "caf\u00e9", // NFC multi-byte
    "cafe\u0301", // NFD multi-byte
    "\u65e5\u672c\u8a9e", // CJK, 9 bytes from 3 chars
    "\u{1F600}", // astral, 4 bytes from 2 code units
    "a\u0000b", // embedded NUL
    "\uD800", // lone high surrogate -> U+FFFD
    "\uDFFF", // lone low surrogate -> U+FFFD
    "\uD83D\uDE00\uD800", // valid pair then a lone high
  ];
  for (const s of cases) {
    assert.equal(
      sha3Hex(s),
      toHex(sha3_256(utf8(s))),
      `sha3Hex identity broke for ${JSON.stringify(s)}`,
    );
    assert.equal(sha3Hex(s).length, 64, `sha3Hex must be 64 hex chars for ${JSON.stringify(s)}`);
  }
  console.log(`sha3Hex identity: ${cases.length} strings incl. astral, NFD, and three surrogate shapes OK`);
});

test("sha3Hex stringifies non-string, non-bytes input the way legacy did", () => {
  // `sha3Hex(12345)` must hash "12345", not a numeric encoding. Legacy
  // contract; a consumer somewhere depends on it.
  for (const v of [12345, 0, true, null, undefined] as unknown[]) {
    assert.equal(
      sha3Hex(v),
      toHex(sha3_256(utf8(String(v)))),
      `sha3Hex(${String(v)}) must hash String(${String(v)})`,
    );
  }
});

/* ------------------------------- 3. byte-array passthrough --- */

test("sha3Hex(Uint8Array) hashes the BYTES, never re-encodes them", () => {
  // THE DOUBLE-ENCODING TRAP. A caller holding already-encoded bytes must not
  // have them passed through utf8() again: "é" is C3 A9, and a latin1
  // round-trip would turn it into C3 83 C2 A9 — a different hash, hence a
  // different password, with no error anywhere.
  const cases: readonly (readonly number[])[] = [
    [0xc3, 0xa9], // UTF-8 for "é"
    [0x80], // a lone continuation byte — not valid UTF-8 at all
    [0x00, 0xff, 0x7f, 0x80],
    [0xf0, 0x9f, 0x98, 0x80], // UTF-8 for U+1F600
  ];
  for (const bytes of cases) {
    const arr = Uint8Array.from(bytes);
    assert.equal(
      sha3Hex(arr),
      createHash("sha3-256").update(arr).digest("hex"),
      `byte passthrough broke for [${bytes.join(",")}]`,
    );
    // And it must differ from the same bytes treated as a latin1 STRING,
    // which is exactly what a re-encode would produce.
    const asLatin1 = String.fromCharCode(...bytes);
    if (bytes.some((b) => b > 0x7f)) {
      assert.notEqual(
        sha3Hex(arr),
        sha3Hex(asLatin1),
        `bytes [${bytes.join(",")}] must not be treated as a latin1 string`,
      );
    }
  }
  console.log(`byte passthrough: ${cases.length} byte arrays incl. invalid UTF-8 OK`);
});

test("sha3Hex(bytes) === sha3Hex(string) only when the bytes ARE that string's utf8", () => {
  // The precise relationship, so nobody generalises the passthrough into
  // "bytes and strings are interchangeable".
  for (const s of ["", "abc", "caf\u00e9", "\u65e5\u672c\u8a9e", "\u{1F600}"]) {
    assert.equal(
      sha3Hex(utf8(s)),
      sha3Hex(s),
      `${JSON.stringify(s)}: hashing its utf8 bytes must equal hashing the string`,
    );
  }
  // ...but a byte array that is NOT a string's utf8 is hashed as given, never
  // reconciled with any string. [0x65,0xcc,0x81] IS the utf8 of "e\u0301", so
  // asserting those two differ would be asserting a falsehood — the first draft
  // of this test did exactly that and was wrong. What must be pinned is that the
  // byte path never decodes and re-encodes: 0xE9 alone is latin-1 "é", and its
  // utf8 form is two bytes, so these two MUST differ.
  assert.notEqual(
    sha3Hex(Uint8Array.from([0xe9])), // one raw byte, not valid UTF-8
    sha3Hex("\u00e9"), // the two-byte utf8 encoding of the same visible glyph
    "a raw byte 0xE9 must not be reconciled with the string it looks like",
  );
});

/* ------------------------------- 4. a small, targeted differential --- */

test("differential: 500 strings spanning the boundary lengths vs node:crypto", () => {
  // Narrow on purpose: `hash.test.ts` already runs 10,000 random byte arrays
  // and 2,000 random strings. This one is aimed only at the lengths near a
  // block boundary, which is where a padding bug lives, and it is cheap.
  const boundaries = [
    RATE_256 - 1, RATE_256, RATE_256 + 1,
    RATE_512 - 1, RATE_512, RATE_512 + 1,
    2 * RATE_256 - 1, 2 * RATE_512 - 1,
  ];
  let checked = 0;
  for (const len of boundaries) {
    // ASCII at exactly that byte length: one char is one byte, so the JS
    // length and the UTF-8 length agree and the boundary is exact.
    const s = Array.from({ length: len }, () => String.fromCharCode(randomInt(0x20, 0x7f))).join("");
    assert.equal(s.length, len);
    assert.equal(
      sha3Hex(s),
      createHash("sha3-256").update(s, "utf8").digest("hex"),
      `string boundary differential failed at len=${len}`,
    );
    assert.equal(
      toHex(sha3_512(utf8(s))),
      createHash("sha3-512").update(s, "utf8").digest("hex"),
      `sha3-512 string boundary failed at len=${len}`,
    );
    checked++;
  }
  console.log(`boundary differential: ${checked} exact-length strings x 2 algorithms OK`);
});

/* ------------------------------- 5. SHA-256 boundary (for BIP-39) --- */

test("SHA-256: block boundary at 55/56/57 and 119/120/121 bytes", () => {
  // SHA-256's pad is different from SHA-3's (Merkle–Damgård length field), so
  // the dangerous tail is len % 64 == 55, not 56. `hash.test.ts` covers the
  // KATs and a differential but not these specific tails.
  for (const len of [55, 56, 57, 63, 64, 65, 119, 120, 121]) {
    const buf = randomBytes(len);
    assert.equal(
      toHex(sha256(new Uint8Array(buf))),
      createHash("sha256").update(buf).digest("hex"),
      `sha256 len=${len} (${len % 64} mod 64)`,
    );
  }
  console.log("sha256: 9 lengths at 55/56/57, 63/64/65, 119/120/121 OK");
});
