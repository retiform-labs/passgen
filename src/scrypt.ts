/**
 * scrypt (RFC 7914) — memory-hard key derivation, pure TypeScript.
 *
 * WHY SCRYPT AND NOT ARGON2ID
 * Argon2's BlaMka mixing is a 64-bit multiply. JavaScript has no fast 64-bit
 * integer type (BigInt allocates per operation), and Kotlin/Wasm pays the
 * WasmGC boxing tax on the same operation. Salsa20/8 is pure 32-bit
 * add-rotate-xor, so this module runs at the same speed in Node, in a browser,
 * and in any future port that does the same 32-bit arithmetic. Portability of
 * the ONE operation that must never diverge is the reason, not raw strength.
 *
 * ZERO DEPENDENCIES, NO `node:` IMPORTS. The package's posture is that the
 * derivation runs from `file://`; SHA-256 comes from the sibling pure-TS
 * implementation in `hash.ts`, never from `node:crypto`.
 *
 * EVERY FUNCTION NAMES THE RFC SECTION IT IMPLEMENTS. The suite checks each
 * layer separately against RFC 7914 sections 8 (Salsa20/8), 9 (BlockMix),
 * 10 (ROMix), 11 (PBKDF2) and 12 (scrypt), so a reader can verify one layer at
 * a time instead of trusting the composite.
 */

import { sha256, utf8 } from './hash.ts';

/** Octets per Salsa20 block (and per BlockMix element). */
const BLOCK_BYTES = 64;
/** 32-bit words per block. */
const BLOCK_WORDS = BLOCK_BYTES >>> 2;

/** Coerce to UTF-8 bytes. A string is encoded; bytes pass through untouched. */
function toBytes(x: Uint8Array | string): Uint8Array {
  return typeof x === 'string' ? utf8(x) : x;
}

/** Concatenate byte arrays into one buffer. */
function concat(parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const part of parts) total += part.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const part of parts) {
    out.set(part, off);
    off += part.length;
  }
  return out;
}

/* ------------------------------------------------------- 3. Salsa20/8 core --- */

/**
 * 32-bit left rotate. `>>> 0` keeps the result an unsigned 32-bit value; the
 * Uint32Array store would coerce anyway, but the addition feeding this call
 * must be reduced first or the rotate would see a double.
 */
function rotl(x: number, n: number): number {
  return ((x << n) | (x >>> (32 - n))) >>> 0;
}

/**
 * Salsa20/8 Core — RFC 7914 §3.
 *
 * A hash from 64 octets to 64 octets: 8 rounds (four double-rounds) over the
 * 4x4 column/row state, then the input added back to the mixed state.
 *
 * @param input - 16 little-endian words, read-only. MUST NOT alias `out`.
 * @param out - Receives the 16-word result.
 * @param scratch - 16 words of workspace. Must not alias `input` or `out`.
 */
function salsa208(input: Uint32Array, out: Uint32Array, scratch: Uint32Array): void {
  const x = scratch;
  for (let i = 0; i < BLOCK_WORDS; i++) x[i] = input[i];

  // Four double-rounds: the column pass then the row pass of RFC 7914 §3.
  // Transcribed op for op; the index pattern IS the algorithm.
  for (let i = 8; i > 0; i -= 2) {
    x[4] ^= rotl((x[0] + x[12]) >>> 0, 7);
    x[8] ^= rotl((x[4] + x[0]) >>> 0, 9);
    x[12] ^= rotl((x[8] + x[4]) >>> 0, 13);
    x[0] ^= rotl((x[12] + x[8]) >>> 0, 18);
    x[9] ^= rotl((x[5] + x[1]) >>> 0, 7);
    x[13] ^= rotl((x[9] + x[5]) >>> 0, 9);
    x[1] ^= rotl((x[13] + x[9]) >>> 0, 13);
    x[5] ^= rotl((x[1] + x[13]) >>> 0, 18);
    x[14] ^= rotl((x[10] + x[6]) >>> 0, 7);
    x[2] ^= rotl((x[14] + x[10]) >>> 0, 9);
    x[6] ^= rotl((x[2] + x[14]) >>> 0, 13);
    x[10] ^= rotl((x[6] + x[2]) >>> 0, 18);
    x[3] ^= rotl((x[15] + x[11]) >>> 0, 7);
    x[7] ^= rotl((x[3] + x[15]) >>> 0, 9);
    x[11] ^= rotl((x[7] + x[3]) >>> 0, 13);
    x[15] ^= rotl((x[11] + x[7]) >>> 0, 18);

    x[1] ^= rotl((x[0] + x[3]) >>> 0, 7);
    x[2] ^= rotl((x[1] + x[0]) >>> 0, 9);
    x[3] ^= rotl((x[2] + x[1]) >>> 0, 13);
    x[0] ^= rotl((x[3] + x[2]) >>> 0, 18);
    x[6] ^= rotl((x[5] + x[4]) >>> 0, 7);
    x[7] ^= rotl((x[6] + x[5]) >>> 0, 9);
    x[4] ^= rotl((x[7] + x[6]) >>> 0, 13);
    x[5] ^= rotl((x[4] + x[7]) >>> 0, 18);
    x[11] ^= rotl((x[10] + x[9]) >>> 0, 7);
    x[8] ^= rotl((x[11] + x[10]) >>> 0, 9);
    x[9] ^= rotl((x[8] + x[11]) >>> 0, 13);
    x[10] ^= rotl((x[9] + x[8]) >>> 0, 18);
    x[12] ^= rotl((x[15] + x[14]) >>> 0, 7);
    x[13] ^= rotl((x[12] + x[15]) >>> 0, 9);
    x[14] ^= rotl((x[13] + x[12]) >>> 0, 13);
    x[15] ^= rotl((x[14] + x[13]) >>> 0, 18);
  }

  // Feed-forward: out = mixed + original input, mod 2^32.
  for (let i = 0; i < BLOCK_WORDS; i++) out[i] = (x[i] + input[i]) >>> 0;
}

/**
 * Salsa20/8 Core over one 64-byte block — RFC 7914 §3 and §8's test vector.
 *
 * Convenience wrapper for the standalone vector. The hot path in
 * {@link scryptROMix} calls the word-level function directly to avoid
 * reallocating on every one of the 2*N BlockMix steps.
 *
 * @param block - Exactly 64 bytes.
 * @returns The mixed 64 bytes.
 */
export function salsa208Core(block: Uint8Array): Uint8Array {
  if (block.length !== BLOCK_BYTES) {
    throw new RangeError(`salsa208Core expects ${BLOCK_BYTES} bytes, got ${block.length}`);
  }
  const input = new Uint32Array(BLOCK_WORDS);
  wordsFromBytes(block, input);
  const out = new Uint32Array(BLOCK_WORDS);
  salsa208(input, out, new Uint32Array(BLOCK_WORDS));
  return wordsToBytes(out);
}

/* ------------------------------------------------ 4. scryptBlockMix (§4) --- */

/** Reusable workspaces so ROMix allocates once per call, not per BlockMix. */
interface BlockMixWork {
  /** Y — the 2r permuted output blocks. */
  readonly y: Uint32Array;
  /** X — the running 64-byte state. */
  readonly x: Uint32Array;
  /** T — X xor B[i]. */
  readonly t: Uint32Array;
  /** Salsa's own scratch. */
  readonly s: Uint32Array;
  /**
   * XOR scratch sized to a FULL 128*r block.
   *
   * SEPARATE FROM `t` ON PURPOSE, and this is the bug the vectors caught:
   * BlockMix's `t` is one 64-byte block (T = X xor B[i]), while ROMix's
   * T = X xor V[j] spans all 2r blocks. Sizing one buffer for both means
   * writes past index 16 are SILENTLY DROPPED by a Uint32Array -- no throw,
   * no warning -- and the loop then mixes a half-updated block. Every Salsa
   * and BlockMix vector still passes; only ROMix and scrypt fail.
   */
  readonly mix: Uint32Array;
}

function makeWork(r: number): BlockMixWork {
  return {
    y: new Uint32Array(32 * r),
    x: new Uint32Array(BLOCK_WORDS),
    t: new Uint32Array(BLOCK_WORDS),
    s: new Uint32Array(BLOCK_WORDS),
    mix: new Uint32Array(32 * r)
  };
}

/**
 * scryptBlockMix — RFC 7914 §4, in place over a 32*r word buffer.
 *
 *   X = B[2r-1]
 *   for i in 0..2r-1: T = X xor B[i]; X = Salsa(T); Y[i] = X
 *   B' = (Y[0], Y[2], ..., Y[2r-2], Y[1], Y[3], ..., Y[2r-1])
 *
 * THE INTERLEAVE IS THE WHOLE POINT of step 3 and is easy to get wrong: the
 * EVEN-indexed Y blocks are written to the first half and the ODD-indexed ones
 * to the second. A straight sequential copy passes the Salsa vector and fails
 * every ROMix vector, because BlockMix is called twice per index and the error
 * compounds.
 *
 * @param b - 32*r words, modified in place.
 * @param r - Block size parameter.
 * @param w - Workspace from {@link makeWork}.
 */
function scryptBlockMix(b: Uint32Array, r: number, w: BlockMixWork): void {
  const words = 32 * r;
  const { y, x, t, s } = w;

  // X = B[2r-1] — the LAST block, not the first.
  x.set(b.subarray(words - BLOCK_WORDS, words));

  for (let i = 0; i < 2 * r; i++) {
    const off = i * BLOCK_WORDS;
    for (let k = 0; k < BLOCK_WORDS; k++) t[k] = (x[k] ^ b[off + k]) >>> 0;
    salsa208(t, x, s);
    // Even Y index -> first half; odd -> second half, offset by r blocks.
    const dst = (i & 1) === 0 ? i >>> 1 : r + (i >>> 1);
    y.set(x, dst * BLOCK_WORDS);
  }

  b.set(y);
}

/**
 * scryptBlockMix over a byte buffer — RFC 7914 §9's test vector.
 *
 * @param block - Exactly 128*r bytes.
 * @param r - Block size parameter.
 * @returns The permuted 128*r bytes.
 */
export function scryptBlockMixBytes(block: Uint8Array, r: number): Uint8Array {
  if (block.length !== 128 * r) {
    throw new RangeError(`scryptBlockMixBytes expects ${128 * r} bytes, got ${block.length}`);
  }
  const b = new Uint32Array(32 * r);
  wordsFromBytes(block, b);
  scryptBlockMix(b, r, makeWork(r));
  return wordsToBytes(b);
}

/* ------------------------------------------------- 11. PBKDF2-HMAC-SHA256 --- */

/** SHA-256 block size in bytes: HMAC's inner and outer pads are this long. */
const SHA256_BLOCK = 64;
/** SHA-256 digest size in bytes: this is also HMAC's output length. */
const SHA256_DIGEST = 32;

/**
 * HMAC-SHA-256 — RFC 2104 with SHA-256 (FIPS 180-4), RFC 7914 §6's PRF.
 *
 * @param key - Any length. Longer than 64 bytes is hashed first, per the RFC.
 * @param message - The data to authenticate.
 * @returns A 32-byte tag.
 */
function hmacSha256(key: Uint8Array, message: Uint8Array): Uint8Array {
  // Step 1: keys longer than the block size are replaced by their digest.
  const k = key.length > SHA256_BLOCK ? sha256(key) : key;
  const padded = new Uint8Array(SHA256_BLOCK);
  padded.set(k);

  const inner = new Uint8Array(SHA256_BLOCK);
  const outer = new Uint8Array(SHA256_BLOCK);
  for (let i = 0; i < SHA256_BLOCK; i++) {
    inner[i] = padded[i] ^ 0x36;
    outer[i] = padded[i] ^ 0x5c;
  }

  // H((K0 xor opad) || H((K0 xor ipad) || message))
  return sha256(concat([outer, sha256(concat([inner, message]))]));
}

/**
 * PBKDF2 with HMAC-SHA-256 — RFC 2898 §5.2, the wrapper scrypt is defined on.
 *
 * scrypt calls this twice per invocation with c=1: once to expand the password
 * into p blocks, once to compress the mixed blocks down to dkLen. It is exposed
 * because RFC 7914 §11 supplies its own test vectors, which lets a reader
 * verify this layer without having to trust the whole construction.
 *
 * The salt is concatenated with a 4-byte big-endian block counter per RFC
 * 2898 §5.2 step 3, and each block runs `iterations` HMAC rounds with the
 * previous tag as input (step 6c).
 *
 * @param password - Passphrase bytes.
 * @param salt - Salt bytes.
 * @param iterations - Iteration count `c`. Must be >= 1.
 * @param dkLen - Desired output length in octets. Must be >= 1.
 * @returns A `dkLen`-byte derived key.
 * @throws RangeError when `iterations` or `dkLen` is not a positive integer.
 */
export function pbkdf2HmacSha256(
  password: Uint8Array | string,
  salt: Uint8Array | string,
  iterations: number,
  dkLen: number
): Uint8Array {
  if (!Number.isInteger(iterations) || iterations < 1) {
    throw new RangeError(`pbkdf2 iterations must be a positive integer, got ${iterations}`);
  }
  if (!Number.isInteger(dkLen) || dkLen < 1) {
    throw new RangeError(`pbkdf2 dkLen must be a positive integer, got ${dkLen}`);
  }

  const pwd = toBytes(password);
  const slt = toBytes(salt);
  const blocks = Math.ceil(dkLen / SHA256_DIGEST);
  const out = new Uint8Array(blocks * SHA256_DIGEST);

  // Reuse one buffer for the salt||INT32BE(i) input across blocks.
  const seed = new Uint8Array(slt.length + 4);
  seed.set(slt);

  for (let block = 1; block <= blocks; block++) {
    // INT32BE(block) — 1-indexed, big-endian, per RFC 2898 §5.2 step 3.
    seed[slt.length] = (block >>> 24) & 0xff;
    seed[slt.length + 1] = (block >>> 16) & 0xff;
    seed[slt.length + 2] = (block >>> 8) & 0xff;
    seed[slt.length + 3] = block & 0xff;

    let u = hmacSha256(pwd, seed);
    const acc = Uint8Array.from(u);

    // Steps 6b–6c: T = U1 xor U2 xor ... xor Uc.
    for (let iter = 1; iter < iterations; iter++) {
      u = hmacSha256(pwd, u);
      for (let i = 0; i < SHA256_DIGEST; i++) acc[i] ^= u[i];
    }

    out.set(acc, (block - 1) * SHA256_DIGEST);
  }

  return out.subarray(0, dkLen);
}

/* ---------------------------------------------- 5. scryptROMix (§5) --- */

/**
 * scryptROMix — RFC 7914 §5.
 *
 * Fills an N-entry table with successive BlockMix states (the memory-hard part:
 * every entry must be retained), then walks it N times re-reading a
 * pseudo-random entry. The table is the cost; an attacker cannot trade it away
 * without paying more compute than the table costs to store.
 *
 * @param b - 32*r words, modified in place.
 * @param n - CPU/memory cost parameter: power of two, > 1.
 * @param r - Block size parameter.
 * @param w - Workspace from {@link makeWork}.
 */
function scryptROMix(b: Uint32Array, n: number, r: number, w: BlockMixWork): void {
  const words = 32 * r;
  // `mix`, NOT `t`: this XOR spans all 2r blocks (see BlockMixWork.mix).
  const mix = w.mix;

  // V: N blocks of 32*r words. This allocation IS the memory hardness — at
  // N=32768, r=8 it is 32768 * 1024 bytes = 32 MiB, held for the whole call.
  const v = new Uint32Array(n * words);

  // Step 2: fill the table with N successive BlockMix states.
  for (let i = 0; i < n; i++) {
    v.set(b, i * words);
    scryptBlockMix(b, r, w);
  }

  // Step 3: N more mixes, each XORing in the table entry named by Integerify.
  for (let i = 0; i < n; i++) {
    // Integerify(B) is the LAST 64-byte block read as a LITTLE-ENDIAN integer.
    // Only the low 32 bits matter, because the result is taken mod N and N is
    // at most 2^32 — but the last block's first word IS the low 32 bits, so one
    // read suffices. Getting the endianness wrong here still passes the Salsa
    // and BlockMix vectors and fails every ROMix vector.
    const j = b[words - BLOCK_WORDS] & (n - 1);
    const off = j * words;
    for (let k = 0; k < words; k++) mix[k] = (b[k] ^ v[off + k]) >>> 0;
    b.set(mix);
    scryptBlockMix(b, r, w);
  }

  // Step 4: B' = X, and X lives in `b` because every step above was in place.
}

/**
 * scryptROMix over a byte buffer — RFC 7914 §10's test vector.
 *
 * Exported for the same reason {@link pbkdf2HmacSha256} and
 * {@link scryptBlockMixBytes} are: §10 supplies an intermediate vector at
 * r=1, N=16 that pins the Integerify step and the table walk WITHOUT the
 * PBKDF2 wrapper. When the composite vector fails, this is the layer that
 * says whether the fault is in the mixing or in the surrounding expansion.
 *
 * @param block - Exactly 128*r bytes.
 * @param n - CPU/memory cost parameter.
 * @param r - Block size parameter.
 * @returns The 128*r mixed bytes.
 * @throws RangeError when the block length or parameters are invalid.
 */
export function scryptROMixBytes(block: Uint8Array, n: number, r: number): Uint8Array {
  if (block.length !== 128 * r) {
    throw new RangeError(`scryptROMixBytes expects ${128 * r} bytes, got ${block.length}`);
  }
  if (!Number.isInteger(n) || n <= 1 || (n & (n - 1)) !== 0) {
    throw new RangeError(`scryptROMixBytes n must be a power of 2 greater than 1, got ${n}`);
  }
  const b = new Uint32Array(32 * r);
  wordsFromBytes(block, b);
  scryptROMix(b, n, r, makeWork(r));
  return wordsToBytes(b);
}

/* ------------------------------------------------ 6. scrypt (§6) --- */

/** Parameters for {@link scrypt}. */
export interface ScryptParams {
  /** CPU/memory cost: a power of two greater than 1. */
  readonly N: number;
  /** Block size parameter. */
  readonly r: number;
  /** Parallelization parameter. */
  readonly p: number;
  /** Output length in octets. */
  readonly dkLen: number;
}

/**
 * Validate scrypt parameters — RFC 7914 §2 and §6's input constraints.
 *
 * Every check maps to a stated bound in §2 or a division that would otherwise
 * produce nonsense. A rejection here is deliberate: `N=1000` is not a slow
 * derivation, it is a DIFFERENT one, and silently rounding it to a power of two
 * would derive a password the caller cannot reproduce anywhere else.
 *
 * @param params - Candidate parameters.
 * @throws RangeError when any parameter violates RFC 7914 §2.
 */
function validateParams(params: ScryptParams): void {
  const { N, r, p, dkLen } = params;

  if (!Number.isInteger(N) || N <= 1) {
    throw new RangeError(`scrypt N must be an integer > 1, got ${N}`);
  }
  /* §2: "a power of 2".
   *
   * ⚠️ `&` converts its operands to INT32, so the classic `(N & (N-1)) !== 0`
   * test is only valid below 2^31. At N = 2^32+1 the truncation makes
   * `toInt32(N) & toInt32(N-1)` evaluate to 1 & 0 = 0, i.e. "a power of two",
   * and the function then died inside allocation instead. A validation that
   * fails by accident of when the allocator gives up is not a validation.
   *
   * The float form has no width limit at all: for any integer N, `N & (N-1)`'s
   * intent is "exactly one bit set", which `N.toString(2)` answers directly and
   * correctly for every double-representable integer. */
  if (N > Number.MAX_SAFE_INTEGER || (N & (N - 1)) !== 0 || !/^10+$/.test(N.toString(2))) {
    throw new RangeError(`scrypt N must be a power of 2, got ${N}`);
  }
  if (!Number.isInteger(r) || r < 1) {
    throw new RangeError(`scrypt r must be a positive integer, got ${r}`);
  }
  if (!Number.isInteger(p) || p < 1) {
    throw new RangeError(`scrypt p must be a positive integer, got ${p}`);
  }
  if (!Number.isInteger(dkLen) || dkLen < 1) {
    throw new RangeError(`scrypt dkLen must be a positive integer, got ${dkLen}`);
  }
  /* §14 requires guarding against unreasonably large parameters, and §2 caps
   * dkLen at (2^32-1)*32. Without an upper bound the function accepted
   * dkLen = 2^40 and died in the allocator, which is a denial of service rather
   * than a rejection. */
  const DK_LEN_MAX = (2 ** 32 - 1) * 32;
  if (dkLen > DK_LEN_MAX) {
    throw new RangeError(`scrypt dkLen must be <= ${DK_LEN_MAX}, got ${dkLen}`);
  }
  // §2: N < 2^(128*r/8). Above this the Integerify/modular arithmetic over
  // 32-bit words no longer addresses the table correctly.
  if (N >= 2 ** (16 * r)) {
    throw new RangeError(`scrypt N must be < 2^(128*r/8) = 2^${16 * r}, got ${N}`);
  }
  // §2: p <= ((2^32-1)*32) / (128*r).
  if (p > ((2 ** 32 - 1) * 32) / (128 * r)) {
    throw new RangeError(`scrypt p is too large for r=${r}, got ${p}`);
  }
  /* ⚠️ MEMORY SANITY — the RFC bound above is enormous on purpose.
   *
   * §2 permits N < 2^128 and p up to ~2^27/r, which describes a 4-terabyte
   * allocation at N = 2^32, r = 8. Those are LEGAL parameters that no machine
   * can serve, so without a practical bound the function accepts them and dies
   * inside `new ArrayBuffer` — a denial of service, not a rejection. §14 names
   * this obligation explicitly ("should check ... that the parameters are not
   * unreasonably large").
   *
   * 1 GiB is generous: the shipped configuration (N=32768, r=8) allocates
   * 33.5 MB, so this is 30x headroom for a caller who wants a heavier KDF, and
   * still a bound. The V table is N * 128 * r bytes. */
  const SCRYPT_MAX_MEMORY_BYTES = 2 ** 30;
  const workingSet = N * 128 * r;
  if (workingSet > SCRYPT_MAX_MEMORY_BYTES) {
    throw new RangeError(
      `scrypt parameters need ${(workingSet / 2 ** 20).toFixed(0)} MiB ` +
        `(N=${N}, r=${r}); the limit is ${SCRYPT_MAX_MEMORY_BYTES / 2 ** 20} MiB. ` +
        `These are legal per RFC 7914 §2 but not servable — refusing instead of ` +
        `failing in the allocator.`,
    );
  }
}

/**
 * scrypt — RFC 7914 §6.
 *
 * Three steps, exactly as specified:
 *   1. B = PBKDF2-HMAC-SHA256(P, S, 1, p * 128 * r)
 *   2. B[i] = scryptROMix(r, B[i], N) for each of the p blocks
 *   3. DK = PBKDF2-HMAC-SHA256(P, B, 1, dkLen)
 *
 * NOTE ON THE SECOND PBKDF2: it uses B as the SALT and runs with c=1. That is
 * an entropy-compressing step (any dkLen comes from the same B), but B itself
 * carries p*128*r bytes of it, so widening dkLen up to p*1024 bytes costs
 * almost nothing beyond one more HMAC set. That is why a caller who needs more
 * than 32 bytes of output raises `dkLen` rather than raising `p`.
 *
 * @param password - Passphrase bytes or a UTF-8 string.
 * @param salt - Salt bytes or a UTF-8 string.
 * @param params - N, r, p, dkLen.
 * @returns A `dkLen`-byte derived key.
 * @throws RangeError when the parameters violate RFC 7914 §2.
 */
export function scrypt(
  password: Uint8Array | string,
  salt: Uint8Array | string,
  params: ScryptParams
): Uint8Array {
  validateParams(params);
  const { N, r, p, dkLen } = params;
  const pwd = toBytes(password);
  const slt = toBytes(salt);

  const blockBytes = 128 * r;
  const words = 32 * r;

  // Step 1: one PBKDF2 expansion into p blocks of 128*r octets.
  const bBytes = pbkdf2HmacSha256(pwd, slt, 1, p * blockBytes);
  const b = new Uint32Array(p * words);
  wordsFromBytes(bBytes, b);

  // Step 2: ROMix each block independently. p is a parallelism axis; the blocks
  // never interact, so a caller can raise p for cost without raising memory.
  const work = makeWork(r);
  const one = new Uint32Array(words);
  for (let i = 0; i < p; i++) {
    one.set(b.subarray(i * words, (i + 1) * words));
    scryptROMix(one, N, r, work);
    b.set(one, i * words);
  }

  // Step 3: compress to dkLen with the mixed blocks as the salt.
  return pbkdf2HmacSha256(pwd, wordsToBytes(b), 1, dkLen);
}

/* ------------------------------------------------------- byte/word views --- */

/**
 * Load little-endian 32-bit words from bytes.
 *
 * LITTLE-ENDIAN IS MANDATORY. scrypt's Salsa20 core, its Integerify step and
 * its test vectors all treat 64-octet blocks as arrays of little-endian u32.
 * A big-endian loader here reproduces nothing: every vector fails, and the
 * failure looks like a Salsa bug rather than a byte-order bug.
 *
 * @param src - Source bytes. Its length must be a multiple of 4.
 * @param dst - Destination words. Must hold at least `src.length / 4` entries.
 */
function wordsFromBytes(src: Uint8Array, dst: Uint32Array): void {
  const n = src.length >>> 2;
  for (let i = 0; i < n; i++) {
    const o = i << 2;
    dst[i] = (src[o] | (src[o + 1] << 8) | (src[o + 2] << 16) | (src[o + 3] << 24)) >>> 0;
  }
}

/**
 * Store 32-bit words as little-endian bytes.
 *
 * @param src - Source words.
 * @returns A `src.length * 4` byte array.
 */
function wordsToBytes(src: Uint32Array): Uint8Array {
  const out = new Uint8Array(src.length << 2);
  for (let i = 0; i < src.length; i++) {
    const w = src[i];
    const o = i << 2;
    out[o] = w & 0xff;
    out[o + 1] = (w >>> 8) & 0xff;
    out[o + 2] = (w >>> 16) & 0xff;
    out[o + 3] = (w >>> 24) & 0xff;
  }
  return out;
}
