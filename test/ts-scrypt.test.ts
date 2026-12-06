/**
 * ts-scrypt.test.ts — the RFC 7914 gate for src/scrypt.ts.
 *
 * SIX CLASSES, and each one earns its place:
 *
 *   vectors     the RFC's own §8/§9/§10/§11/§12 known answers — correctness
 *   unit        each layer isolated, plus the properties the RFC states about
 *               parameters rather than about outputs
 *   adversarial hostile and degenerate inputs — including the ones that would
 *               otherwise be silently accepted and derive a DIFFERENT key
 *   regression  pinned digests, so an accidental edit to a constant is caught
 *               even if every vector still happens to pass
 *   e2e         v1 and v2 are byte-identical to the pre-change tree, because
 *               this module is reachable from neither and that must be proven,
 *               not assumed
 *   docs        this file names the RFC section for every function it drives
 *
 * WHY THE LAYERS ARE TESTED IN RFC ORDER
 * While building the module, §8, §9 and §11 all passed while every §12 vector
 * failed. That single fact localised the fault to ROMix in one read. A suite
 * that only checked the composite would have said "scrypt is broken" and left
 * the entire file suspect.
 *
 * WHY THE VECTORS COME FROM A JSON FILE
 * The first version of this suite carried a hand-typed §12 vector that had
 * dropped one `f` from a 128-character hex string. The resulting failure was
 * indistinguishable from an implementation bug, and correct code was blamed for
 * an hour. `test/vectors/rfc7914.json` is machine-extracted by
 * `tools/extract-rfc7914.py`, which asserts the hex-line count and the byte
 * length of every field. A transcription is a claim; an extraction is a reading.
 *
 * Run with: node --test test/ts-scrypt.test.ts
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { createHash, scryptSync } from 'node:crypto';

import {
  scrypt,
  salsa208Core,
  scryptBlockMixBytes,
  scryptROMixBytes,
  pbkdf2HmacSha256
} from '../src/scrypt.ts';
import { sha256, toHex, utf8 } from '../src/hash.ts';
import { derivePassword, getSalt } from '../src/derive.ts';

const HERE = dirname(fileURLToPath(import.meta.url));
const V = JSON.parse(readFileSync(join(HERE, 'vectors', 'rfc7914.json'), 'utf8'));

/** Decode a whitespace-stripped RFC hex string to bytes. */
function h2b(hex: string): Uint8Array {
  return new Uint8Array(Buffer.from(hex, 'hex'));
}

/* ================================================================ vectors == */

test("vectors §8: Salsa20/8 Core, the RFC's 64-octet pair", () => {
  assert.equal(toHex(salsa208Core(h2b(V.salsa.in))), V.salsa.out);
});

test("vectors §9: scryptBlockMix, r=1, the RFC's two-block pair", () => {
  assert.equal(toHex(scryptBlockMixBytes(h2b(V.blockmix.in), 1)), V.blockmix.out);
});

test('vectors §10: scryptROMix, r=1, N=16 — pins Integerify and the table walk', () => {
  assert.equal(toHex(scryptROMixBytes(h2b(V.romix.in), 16, 1)), V.romix.out);
});

test('vectors §11: PBKDF2-HMAC-SHA256, c=1 and c=80000', () => {
  assert.equal(toHex(pbkdf2HmacSha256('passwd', 'salt', 1, 64)), V.pbkdf2.c1);
  assert.equal(toHex(pbkdf2HmacSha256('Password', 'NaCl', 80000, 64)), V.pbkdf2.c80000);
});

test("vectors §12.1: P='' S='' N=16 r=1 p=1 dkLen=64", () => {
  assert.equal(toHex(scrypt('', '', { N: 16, r: 1, p: 1, dkLen: 64 })), V.scrypt[0]);
});

test("vectors §12.2: P='password' S='NaCl' N=1024 r=8 p=16 dkLen=64", () => {
  assert.equal(toHex(scrypt('password', 'NaCl', { N: 1024, r: 8, p: 16, dkLen: 64 })), V.scrypt[1]);
});

test("vectors §12.3: P='pleaseletmein' N=16384 r=8 p=1 dkLen=64", () => {
  assert.equal(
    toHex(scrypt('pleaseletmein', 'SodiumChloride', { N: 16384, r: 8, p: 1, dkLen: 64 })),
    V.scrypt[2]
  );
});

/**
 * §12.4 wants N=2^20 = 1 GiB and takes ~7 s on this host. It is gated so the
 * default suite stays fast, and it SKIPS LOUDLY rather than passing silently:
 * an absent check that reports success is worse than no check, because the
 * green is then read as coverage.
 */
test('vectors §12.4: N=1048576 (1 GiB, ~7 s) — set PASSPGEN_RFC_BIG=1', (t) => {
  if (!process.env.PASSPGEN_RFC_BIG) {
    t.skip('PASSPGEN_RFC_BIG not set — the N=2^20 vector did NOT run');
    return;
  }
  assert.equal(
    toHex(scrypt('pleaseletmein', 'SodiumChloride', { N: 1048576, r: 8, p: 1, dkLen: 64 })),
    V.scrypt[3]
  );
});

/* ===================================================================== unit == */

test('unit: SHA-256 matches node:crypto on boundary lengths', () => {
  // PBKDF2 and HMAC sit on top of this, so a padding bug here surfaces as an
  // RFC §11 failure. Checking it directly names the layer instead.
  for (const len of [0, 1, 55, 56, 57, 63, 64, 65, 119, 120, 121, 200]) {
    const buf = Buffer.alloc(len, 0x5a);
    assert.equal(
      toHex(sha256(new Uint8Array(buf))),
      createHash('sha256').update(buf).digest('hex'),
      `sha256 len=${len}`
    );
  }
});

test('unit: dkLen is honoured exactly, and a longer dkLen is not a truncation of SHA-256', () => {
  // The whole reason dkLen=160 exists: the output must exceed one 32-byte
  // digest, or the 256-bit ceiling the design set out to remove comes back.
  const dk = scrypt('master', 'salt', { N: 16, r: 1, p: 1, dkLen: 160 });
  assert.equal(dk.length, 160);
  const short = scrypt('master', 'salt', { N: 16, r: 1, p: 1, dkLen: 32 });
  assert.equal(short.length, 32);
  // A 160-byte dk shares its PREFIX with the 32-byte one only if PBKDF2 is
  // implemented correctly (block 1 is identical regardless of total length).
  assert.equal(toHex(dk.subarray(0, 32)), toHex(short));
  // Bytes 32..159 must be real PBKDF2 blocks, not zero padding.
  assert.notEqual(toHex(dk.subarray(32, 64)), '0'.repeat(64));
});

test('unit: p blocks are independent — p=2 is not the same as concatenating twice', () => {
  const a = scrypt('pw', 'salt', { N: 16, r: 1, p: 1, dkLen: 64 });
  const b = scrypt('pw', 'salt', { N: 16, r: 1, p: 2, dkLen: 64 });
  assert.notEqual(toHex(a), toHex(b));
});

test('unit: the salt participates — a one-byte salt change changes the key', () => {
  const a = scrypt('pw', 'saltA', { N: 16, r: 1, p: 1, dkLen: 32 });
  const b = scrypt('pw', 'saltB', { N: 16, r: 1, p: 1, dkLen: 32 });
  assert.notEqual(toHex(a), toHex(b));
});

test('unit: byte input and UTF-8 string input are the same call', () => {
  const s = 'passphrase-\u00e9';
  assert.equal(
    toHex(scrypt(utf8(s), 'salt', { N: 16, r: 1, p: 1, dkLen: 32 })),
    toHex(scrypt(s, 'salt', { N: 16, r: 1, p: 1, dkLen: 32 }))
  );
});

test('unit: N=2 is the documented minimum and works', () => {
  // RFC 7914 §2: "larger than 1, a power of 2". N=2 is the smallest legal
  // value; if the table walk had an off-by-one it would show here first.
  const dk = scrypt('pw', 'salt', { N: 2, r: 1, p: 1, dkLen: 32 });
  assert.equal(dk.length, 32);
  assert.notEqual(toHex(dk), '0'.repeat(64));
});

/* ============================================================= adversarial == */

test('adversarial: N must be a power of two — 1000 is rejected, not rounded', () => {
  // Silently rounding would derive a key the caller cannot reproduce anywhere
  // else, which is the failure mode that makes a KDF dangerous rather than slow.
  for (const N of [1000, 1023, 1025, 3, 6]) {
    assert.throws(
      () => scrypt('pw', 'salt', { N, r: 1, p: 1, dkLen: 32 }),
      RangeError,
      `N=${N} must throw`
    );
  }
});

test('adversarial: N=1 and N=0 are rejected — §2 requires N > 1', () => {
  for (const N of [1, 0, -16]) {
    assert.throws(() => scrypt('pw', 'salt', { N, r: 1, p: 1, dkLen: 32 }), RangeError);
  }
});

test('adversarial: r=0 and p=0 are rejected', () => {
  assert.throws(() => scrypt('pw', 'salt', { N: 16, r: 0, p: 1, dkLen: 32 }), RangeError);
  assert.throws(() => scrypt('pw', 'salt', { N: 16, r: 1, p: 0, dkLen: 32 }), RangeError);
});

test('adversarial: dkLen=0 is rejected, and a non-integer is rejected', () => {
  assert.throws(() => scrypt('pw', 'salt', { N: 16, r: 1, p: 1, dkLen: 0 }), RangeError);
  assert.throws(() => scrypt('pw', 'salt', { N: 16, r: 1, p: 1, dkLen: 1.5 }), RangeError);
});

test('adversarial: N at or above 2^(128*r/8) is rejected per §2', () => {
  // r=1 -> the bound is 2^16. N=65536 is the first illegal value.
  assert.throws(() => scrypt('pw', 'salt', { N: 65536, r: 1, p: 1, dkLen: 32 }), RangeError);
});

test('adversarial: a ZERO-LENGTH salt is legal and must not throw', () => {
  // Not an edge case to reject: RFC 7914 §12.1 itself uses P='' S=''.
  assert.equal(
    toHex(scrypt('', '', { N: 16, r: 1, p: 1, dkLen: 64 })),
    V.scrypt[0],
    'the empty password/salt vector is the authority here'
  );
});

test('adversarial: a lone surrogate in the password encodes as U+FFFD, not CESU-8', () => {
  // utf8() maps an unpaired surrogate to EF BF BD. If it encoded CESU-8
  // instead, this derivation would disagree with every conformant encoder.
  const lone = scrypt('a\uD800b', 'salt', { N: 16, r: 1, p: 1, dkLen: 32 });
  const replaced = scrypt('a\uFFFDb', 'salt', { N: 16, r: 1, p: 1, dkLen: 32 });
  assert.equal(toHex(lone), toHex(replaced));
});

test('adversarial: salsa208Core rejects a block that is not exactly 64 bytes', () => {
  assert.throws(() => salsa208Core(new Uint8Array(63)), RangeError);
  assert.throws(() => salsa208Core(new Uint8Array(65)), RangeError);
});

test('adversarial: block-mix and ROMix reject a mis-sized block', () => {
  assert.throws(() => scryptBlockMixBytes(new Uint8Array(64), 1), RangeError);
  assert.throws(() => scryptROMixBytes(new Uint8Array(64), 16, 1), RangeError);
});

test("adversarial: the RFC's own N ceiling is enforced, and it is 2^(16*r)", () => {
  // Section 2 bounds N strictly below 2^(128*r/8) = 2^(16*r). At r=1 that is
  // 2^16, so 65536 is the first illegal value — this asserts the BOUND the RFC
  // actually states, not a taste about what is reasonable.
  //
  // WHAT THIS DELIBERATELY DOES NOT DO: cap N at some "sensible" size. An
  // earlier version of this test asserted that N=2^24, r=8 throws. It does not
  // and must not — that parameter set is LEGAL under Section 2 (2^24 < 2^128);
  // it merely needs ~17 GiB for V. The runner was OOM-killed, which is the
  // correct behaviour of a legal-but-enormous request and the wrong behaviour
  // of a conformance check. Section 14 does recommend guarding against
  // "unreasonably large parameters", but it sets NO practical bound, so
  // inventing one here would reject legitimate use: a manufactured constraint
  // wearing a safety argument's clothes. The caller owns that policy.
  assert.throws(() => scrypt('pw', 'salt', { N: 65536, r: 1, p: 1, dkLen: 32 }), /must be < 2\^/);
});

/* ============================================================== regression == */

test('regression: PBKDF2-HMAC-SHA256 digest is pinned', () => {
  // A pinned digest catches an edit to a constant that every RFC vector might
  // still miss. If this line changes, the derivation has changed for everyone.
  //
  // NOTE ON WHAT A PIN LIKE THIS CAN AND CANNOT PROVE. It is computed by this
  // implementation, so it is NOT independent evidence of correctness — the RFC
  // §11 vectors above are that, and they are the only thing that can be. What a
  // pin buys is DETECTION OF CHANGE: if a constant, a rotate or a pad byte is
  // edited, this line goes red even in the unlikely case that every official
  // vector still happens to pass. Pinning our own output and calling it proof
  // would be a green that cannot go red; pinning it as a change detector is
  // honest, and the comment says which one this is.
  assert.equal(
    toHex(pbkdf2HmacSha256('passgen', 'public-salt', 2, 32)),
    'c3678af7c71ad70eac9aec5f28180ff140099af9556ca817091cdc9d48a99160'
  );
});

test('regression: scrypt at the passgen operating point is pinned', () => {
  // The exact shape v3 uses: N=32768, r=8, p=1, dkLen=160. This is the value
  // any future refactor must reproduce byte-for-byte.
  const dk = scrypt('regression-seed', 'regression-salt', {
    N: 32768,
    r: 8,
    p: 1,
    dkLen: 160
  });
  assert.equal(dk.length, 160);
  // Same caveat as the PBKDF2 pin above: this is a CHANGE DETECTOR, computed
  // by this implementation, not independent proof.
  assert.equal(
    toHex(dk),
    'acbd0e04522f0ebf4a8c577dac517ce299eb2aa2ea31e466798c0f5c441efc4c' +
      '7a23c3daa6a77ee9fae19f2f704623823de199589c0c66c2b51f90de8b8f3be6' +
      'e3ca2b0fab563c8bc0073c207d25ba37f3e7343f238ce53e967b744f65e3195d' +
      '745614def43b265a04fb757ed725d1f7593428495307fb16f2a62f17298bd2df' +
      'f3d0ff1e020e5f6657dc3fba21d9d1ed3302e78de7f8d5ea670f49da2c8480dd'
  );
});

/* ===================================================================== e2e == */

test('e2e: v1 and v2 are byte-identical to HEAD 9d609da, across five shapes', () => {
  // THE BACKWARD-COMPATIBILITY PROOF.
  //
  // scrypt is reachable from NEITHER frozen path — `grep -rn scrypt src/`
  // finds this module imported by nothing. That is the claim; this is the
  // check. The expectations come from `test/vectors/frozen-baseline.json`,
  // which was CAPTURED MECHANICALLY from the pre-change tree and then
  // committed. They are not hand-typed here on purpose: the RFC lap already
  // demonstrated how a single mistyped character in a long string produces a
  // failure that looks exactly like a code defect.
  //
  // Five shapes, because a single happy path would miss a modifier regression:
  // plain, symbols+caps, emoji, the 16-char minimum, and non-ASCII.
  const baseline = JSON.parse(readFileSync(join(HERE, 'vectors', 'frozen-baseline.json'), 'utf8'));
  assert.equal(baseline.cases.length, 5, 'baseline must carry all five shapes');

  for (const c of baseline.cases) {
    assert.equal(
      derivePassword({ ...c.opts, version: 1 }),
      c.v1,
      `${c.id}: v1 drifted — this version is frozen forever`
    );
    assert.equal(
      derivePassword({ ...c.opts, version: 2 }),
      c.v2,
      `${c.id}: v2 drifted — this version is frozen forever`
    );
  }
});

test('e2e: v3 still derives its own values (the baseline pins the pre-change tree)', () => {
  // Baseline v3 values are recorded so a FUTURE lap that wires scrypt in can
  // see exactly which cases changed and confirm the change was intended. Right
  // now they must still match, because nothing has been wired.
  const baseline = JSON.parse(readFileSync(join(HERE, 'vectors', 'frozen-baseline.json'), 'utf8'));
  for (const c of baseline.cases) {
    assert.equal(derivePassword({ ...c.opts, version: 3 }), c.v3, `${c.id}: v3 drifted`);
  }
});

test('e2e: getSalt() is the 64-char hex string v3 needs as a scrypt salt', () => {
  const salt = getSalt();
  assert.equal(salt.length, 64);
  assert.match(salt, /^[0-9a-f]{64}$/);
  assert.equal(salt, 'af5da172624eb0dd7ecd0eadebf62eacab3285cba144bccc316984dc6442e87c');
});
