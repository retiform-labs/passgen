/**
 * Gate tests for src/hash.ts — pure SHA3-256 / SHA3-512 / SHA-256.
 *
 * Four checks, in order:
 *   1. FIPS-202 known-answer tests (the published vectors).
 *   2. Differential test against node:crypto — 10,000 random inputs,
 *      random length 0..1000 bytes, both sha3-256 and sha3-512.
 *   3. SHA-256 known-answer tests (needed later for BIP-39).
 *   4. Performance, measured — 400 x SHA3-256 of a ~200-byte string.
 *
 * Run with: node --test test/hash.test.ts
 */

import test from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes, randomInt } from "node:crypto";
import {
  sha256,
  sha3_256,
  sha3_512,
  sha3Hex,
  sha3_512Hex,
  toHex,
  utf8,
} from "../src/hash.ts";

/* -------------------------------------------------- 1. known-answer tests --- */

const KAT_SHA3_256_EMPTY =
  "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a";
const KAT_SHA3_256_ABC =
  "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532";
const KAT_SHA3_512_EMPTY =
  "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6" +
  "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26";
const KAT_SHA3_512_ABC =
  "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e" +
  "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0";

test("KAT: SHA3-256 empty and abc", () => {
  const empty = toHex(sha3_256(""));
  const abc = toHex(sha3_256("abc"));
  console.log(`SHA3-256("")    = ${empty}`);
  console.log(`SHA3-256("abc") = ${abc}`);
  assert.equal(empty, KAT_SHA3_256_EMPTY);
  assert.equal(abc, KAT_SHA3_256_ABC);
});

test("KAT: SHA3-512 empty and abc", () => {
  const empty = toHex(sha3_512(""));
  const abc = toHex(sha3_512("abc"));
  console.log(`SHA3-512("")    = ${empty}`);
  console.log(`SHA3-512("abc") = ${abc}`);
  assert.equal(empty, KAT_SHA3_512_EMPTY);
  assert.equal(abc, KAT_SHA3_512_ABC);
});

/* --------------------------------------------- 2. differential vs node:crypto --- */

test("differential: 10,000 random inputs vs node:crypto (sha3-256 + sha3-512)", () => {
  const N = 10_000;
  let mismatch256 = 0;
  let mismatch512 = 0;
  let firstFailure = "";

  for (let i = 0; i < N; i++) {
    const len = randomInt(0, 1001); /* 0..1000 inclusive */
    const buf = randomBytes(len);

    const want256 = createHash("sha3-256").update(buf).digest("hex");
    const got256 = toHex(sha3_256(new Uint8Array(buf)));
    if (got256 !== want256) {
      mismatch256++;
      if (firstFailure === "") {
        firstFailure = `sha3-256 len=${len} want=${want256} got=${got256}`;
      }
    }

    const want512 = createHash("sha3-512").update(buf).digest("hex");
    const got512 = toHex(sha3_512(new Uint8Array(buf)));
    if (got512 !== want512) {
      mismatch512++;
      if (firstFailure === "") {
        firstFailure = `sha3-512 len=${len} want=${want512} got=${got512}`;
      }
    }
  }

  console.log(`differential: ${N} inputs, sha3-256 mismatches=${mismatch256}, sha3-512 mismatches=${mismatch512}`);
  if (firstFailure !== "") console.log(`first failure: ${firstFailure}`);
  assert.equal(mismatch256, 0);
  assert.equal(mismatch512, 0);
});

/* ------------------------------------------------------ 3. SHA-256 KATs --- */

const KAT_SHA256_EMPTY =
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const KAT_SHA256_ABC =
  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

test("KAT: SHA-256 empty and abc", () => {
  const empty = toHex(sha256(""));
  const abc = toHex(sha256("abc"));
  console.log(`SHA-256("")    = ${empty}`);
  console.log(`SHA-256("abc") = ${abc}`);
  assert.equal(empty, KAT_SHA256_EMPTY);
  assert.equal(abc, KAT_SHA256_ABC);
});

test("SHA-256 differential: 2,000 random inputs vs node:crypto", () => {
  let mismatches = 0;
  for (let i = 0; i < 2000; i++) {
    const buf = randomBytes(randomInt(0, 1001));
    const want = createHash("sha256").update(buf).digest("hex");
    const got = toHex(sha256(new Uint8Array(buf)));
    if (want !== got) mismatches++;
  }
  console.log(`sha256 differential: 2000 inputs, mismatches=${mismatches}`);
  assert.equal(mismatches, 0);
});

/* ------------------------------------------- padding-edge cases explicitly --- */

test("padding edges: rate-1, rate, rate+1 for both rates", () => {
  /* 136 = SHA3-256 rate, 72 = SHA3-512 rate. The 0x06 | 0x80 collapse to 0x86
     when the final block is exactly one byte long — the bug this pins. */
  for (const len of [71, 72, 73, 135, 136, 137, 271, 272, 273]) {
    const buf = randomBytes(len);
    assert.equal(
      toHex(sha3_256(new Uint8Array(buf))),
      createHash("sha3-256").update(buf).digest("hex"),
      `sha3-256 len=${len}`,
    );
    assert.equal(
      toHex(sha3_512(new Uint8Array(buf))),
      createHash("sha3-512").update(buf).digest("hex"),
      `sha3-512 len=${len}`,
    );
    assert.equal(
      toHex(sha256(new Uint8Array(buf))),
      createHash("sha256").update(buf).digest("hex"),
      `sha256 len=${len}`,
    );
  }
  console.log("padding edges: 9 lengths x 3 algorithms OK");
});

/* ------------------------------------------------------- 4. performance --- */

test("performance: 400 x SHA3-256 of a ~200-byte string", () => {
  /* One derivePassword call is 25 rounds x 16 hash ops = 400 hashes of a
     ~200-byte string. This measures exactly that. */
  const payload = "a".repeat(200);
  const bytes = utf8(payload);
  const N = 400;

  /* warm up so JIT compilation is not counted */
  for (let i = 0; i < 200; i++) sha3_256(bytes);

  const t0 = process.hrtime.bigint();
  for (let i = 0; i < N; i++) sha3_256(bytes);
  const t1 = process.hrtime.bigint();
  const oursMs = Number(t1 - t0) / 1e6;

  /* the reference: node:crypto doing the identical work */
  const r0 = process.hrtime.bigint();
  for (let i = 0; i < N; i++) createHash("sha3-256").update(bytes).digest();
  const r1 = process.hrtime.bigint();
  const nodeMs = Number(r1 - r0) / 1e6;

  const perDerivation = oursMs / (N / 400);
  const perHash = oursMs / N;

  console.log("");
  console.log(`perf: ${N} hashes of 200 bytes (one derivePassword call = 400 hashes)`);
  console.log(`  ours        total ${oursMs.toFixed(2)} ms  |  ${perDerivation.toFixed(3)} ms per derivation  |  ${(perHash * 1000).toFixed(2)} us per hash`);
  console.log(`  node:crypto total ${nodeMs.toFixed(2)} ms  |  ${(nodeMs / (N / 400)).toFixed(3)} ms per derivation  |  ${((nodeMs / N) * 1000).toFixed(2)} us per hash`);
  console.log(`  ratio ours/node = ${(oursMs / nodeMs).toFixed(1)}x`);
  console.log("");

  /* a loose sanity bound only — this asserts the impl is not pathological,
     it does not assert a performance target. */
  assert.ok(perHash < 1.0, `per-hash ${perHash.toFixed(3)} ms is pathological`);
});

/* -------------------------------------------------- legacy call shapes --- */

test("legacy sha3Hex / sha3_512Hex shapes", () => {
  assert.equal(sha3Hex(""), KAT_SHA3_256_EMPTY);
  assert.equal(sha3Hex("abc"), KAT_SHA3_256_ABC);
  assert.equal(sha3Hex(12345), toHex(sha3_256("12345")));
  assert.equal(sha3_512Hex("abc"), KAT_SHA3_512_ABC);
  assert.equal(sha3Hex(12345).length, 64);
  assert.match(sha3Hex("x"), /^[0-9a-f]{64}$/);
  console.log("legacy shapes: sha3Hex stringifies with String(), hex is 64 lowercase");
});

test("utf8 matches Buffer.from(s) for multibyte input", () => {
  /* The lone-surrogate cases are the ones that matter: Buffer.from replaces
     them with U+FFFD, and if utf8() encoded them directly as CESU-8 then a
     string with an unpaired surrogate would hash differently here than on the
     legacy node:crypto path. That is a password divergence, not a typo. */
  const cases = [
    "", "abc", "caf\u00e9", "\u00f1", "\u4e16\u754c", "\ud83d\ude00",
    "a\ud800b",            /* lone high surrogate mid-string */
    "\ud800",              /* lone high surrogate, string end */
    "\udc00",              /* lone low surrogate alone */
    "\udc00\ud800",       /* reversed pair: two lone surrogates */
    "\ud83d\ude00\ud800", /* valid pair then lone high */
  ];
  for (const s of cases) {
    assert.deepEqual(Array.from(utf8(s)), Array.from(Buffer.from(s, "utf8")), JSON.stringify(s));
  }
  console.log(`utf8: ${cases.length} strings incl. BMP, astral, and four lone-surrogate shapes OK`);
});

test("string-input differential: 2,000 random unicode strings vs node:crypto", () => {
  /* Exercises the STRING path end to end, so an encoding divergence between
     utf8() and node's own encoder shows up as a hash mismatch. */
  const pool = [
    "a", "\u00e9", "\u00f1", "\u4e16", "\ud83d\ude00", "\ud800", "\udc00",
    " ", "\u0000", "\u007f", "\u0800", "\uffff", "\udbff\udfff",
  ];
  let mismatches = 0;
  for (let i = 0; i < 2000; i++) {
    let s = "";
    const n = randomInt(0, 12);
    for (let j = 0; j < n; j++) s += pool[randomInt(0, pool.length)];
    if (toHex(sha3_256(s)) !== createHash("sha3-256").update(s, "utf8").digest("hex")) mismatches++;
    if (toHex(sha256(s)) !== createHash("sha256").update(s, "utf8").digest("hex")) mismatches++;
  }
  console.log(`string-input differential: 2000 strings, mismatches=${mismatches}`);
  assert.equal(mismatches, 0);
});
