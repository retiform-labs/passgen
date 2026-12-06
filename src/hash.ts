/**
 * Pure TypeScript SHA3-256, SHA3-512 (FIPS-202) and SHA-256.
 *
 * Zero dependencies. Zero node: imports. Runs in a browser from file://.
 *
 * The Keccak-f[1600] state is held as a Uint32Array(50) of (lo, hi) lane pairs.
 * BigInt lanes are 10-30x slower in JS and this module sits in a hot loop
 * (one derivePassword call is 400 hash operations).
 *
 * Bit-exact with node createHash sha3-256 / sha3-512 / sha256.
 */

/* ---------------------------------------------------------------- Keccak --- */

/** 24 round constants as 16-hex-digit strings, parsed once at load. */
const RC_HEX: readonly string[] = [
  "0000000000000001", "0000000000008082", "800000000000808a", "8000000080008000",
  "000000000000808b", "0000000080000001", "8000000080008081", "8000000000008009",
  "000000000000008a", "0000000000000088", "0000000080008009", "000000008000000a",
  "000000008000808b", "800000000000008b", "8000000000008089", "8000000000008003",
  "8000000000008002", "8000000000000080", "000000000000800a", "800000008000000a",
  "8000000080008081", "8000000000008080", "0000000080000001", "8000000080008008",
];

const RC_LO = new Uint32Array(24);
const RC_HI = new Uint32Array(24);
for (let i = 0; i < 24; i++) {
  const h = RC_HEX[i];
  RC_HI[i] = parseInt(h.slice(0, 8), 16) >>> 0;
  RC_LO[i] = parseInt(h.slice(8, 16), 16) >>> 0;
}

/** Rotation offsets, indexed [x][y]. Lane = x + 5y. */
const ROT: readonly (readonly number[])[] = [
  [0, 36, 3, 41, 18],
  [1, 44, 10, 45, 2],
  [62, 6, 43, 15, 61],
  [28, 55, 25, 21, 56],
  [27, 20, 39, 8, 14],
];

/**
 * The Keccak-f[1600] permutation, in place, on 25 lanes stored as 50 uint32.
 *
 * A rotation by exactly 32 needs its own branch: JS shift counts are taken
 * modulo 32, so x >>> 32 is x >>> 0 and silently rotates by nothing.
 */
function keccakF(A: Uint32Array): void {
  const C = new Uint32Array(10);
  const B = new Uint32Array(50);

  for (let round = 0; round < 24; round++) {
    /* theta */
    for (let x = 0; x < 5; x++) {
      C[2 * x] =
        A[2 * x] ^ A[2 * (x + 5)] ^ A[2 * (x + 10)] ^ A[2 * (x + 15)] ^ A[2 * (x + 20)];
      C[2 * x + 1] =
        A[2 * x + 1] ^ A[2 * (x + 5) + 1] ^ A[2 * (x + 10) + 1] ^
        A[2 * (x + 15) + 1] ^ A[2 * (x + 20) + 1];
    }
    for (let x = 0; x < 5; x++) {
      const prev = (x + 4) % 5;
      const next = (x + 1) % 5;
      const nlo = C[2 * next];
      const nhi = C[2 * next + 1];
      const rlo = ((nlo << 1) | (nhi >>> 31)) >>> 0;
      const rhi = ((nhi << 1) | (nlo >>> 31)) >>> 0;
      const dlo = C[2 * prev] ^ rlo;
      const dhi = C[2 * prev + 1] ^ rhi;
      for (let y = 0; y < 5; y++) {
        A[2 * (x + 5 * y)] ^= dlo;
        A[2 * (x + 5 * y) + 1] ^= dhi;
      }
    }

    /* rho + pi */
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        const src = x + 5 * y;
        const dst = y + 5 * ((2 * x + 3 * y) % 5);
        const r = ROT[x][y];
        const lo = A[2 * src];
        const hi = A[2 * src + 1];
        let rlo: number;
        let rhi: number;
        if (r === 0) {
          rlo = lo;
          rhi = hi;
        } else if (r < 32) {
          rlo = ((lo << r) | (hi >>> (32 - r))) >>> 0;
          rhi = ((hi << r) | (lo >>> (32 - r))) >>> 0;
        } else if (r === 32) {
          rlo = hi;
          rhi = lo;
        } else {
          const s = r - 32;
          rlo = ((hi << s) | (lo >>> (32 - s))) >>> 0;
          rhi = ((lo << s) | (hi >>> (32 - s))) >>> 0;
        }
        B[2 * dst] = rlo;
        B[2 * dst + 1] = rhi;
      }
    }

    /* chi */
    for (let y = 0; y < 5; y++) {
      for (let x = 0; x < 5; x++) {
        const i = x + 5 * y;
        const i1 = ((x + 1) % 5) + 5 * y;
        const i2 = ((x + 2) % 5) + 5 * y;
        A[2 * i] = (B[2 * i] ^ (~B[2 * i1] & B[2 * i2])) >>> 0;
        A[2 * i + 1] = (B[2 * i + 1] ^ (~B[2 * i1 + 1] & B[2 * i2 + 1])) >>> 0;
      }
    }

    /* iota */
    A[0] = (A[0] ^ RC_LO[round]) >>> 0;
    A[1] = (A[1] ^ RC_HI[round]) >>> 0;
  }
}

/* ------------------------------------------------------- absorb / squeeze --- */

/**
 * Sponge construction shared by both SHA3 variants.
 *
 * Absorb is little-endian: byte i of the padded block lands in lane
 * floor(i/8) at bit offset (i%8)*8. Squeeze is the same mapping in reverse.
 *
 * Padding is FIPS-202 SHA3 domain separation: append 0x06, zero-fill, and set
 * the high bit of the final byte of the block. `|= 0x80` on the LAST byte is
 * the complement of `|= 0x06` on the FIRST, and both must be on the same byte
 * when the message length is rate-1 (a single-byte final block pads to 0x86).
 */
function keccak(rate: number, outLen: number, data: Uint8Array): Uint8Array {
  const A = new Uint32Array(50);

  const nBlocks = Math.floor(data.length / rate);
  const tail = data.length - nBlocks * rate;

  /* full blocks straight into the state */
  for (let b = 0; b < nBlocks; b++) {
    absorbBlock(A, data, b * rate, rate);
    keccakF(A);
  }

  /* final (possibly partial) block, padded */
  const padded = new Uint8Array(rate);
  padded.set(data.subarray(nBlocks * rate, data.length));
  padded[tail] ^= 0x06;
  padded[rate - 1] ^= 0x80;
  absorbBlock(A, padded, 0, rate);
  keccakF(A);

  const out = new Uint8Array(outLen);
  let written = 0;
  for (;;) {
    const take = Math.min(rate, outLen - written);
    squeezeBlock(A, out, written, take);
    written += take;
    if (written >= outLen) break;
    keccakF(A);
  }
  return out;
}

/** XOR `len` bytes of `src[off..]` into the state, little-endian per lane. */
function absorbBlock(A: Uint32Array, src: Uint8Array, off: number, len: number): void {
  for (let i = 0; i < len; i++) {
    const lane = i >>> 3;
    const shift = (i & 7) << 3;
    const byte = src[off + i];
    if (shift < 32) {
      A[2 * lane] ^= (byte << shift) >>> 0;
    } else {
      A[2 * lane + 1] ^= (byte << (shift - 32)) >>> 0;
    }
  }
}

/** Copy `len` bytes out of the state at byte offset `outOff`, little-endian. */
function squeezeBlock(A: Uint32Array, out: Uint8Array, outOff: number, len: number): void {
  for (let i = 0; i < len; i++) {
    const lane = i >>> 3;
    const shift = (i & 7) << 3;
    out[outOff + i] = shift < 32
      ? (A[2 * lane] >>> shift) & 0xff
      : (A[2 * lane + 1] >>> (shift - 32)) & 0xff;
  }
}

/* ------------------------------------------------------------------ SHA-3 --- */

const RATE_256 = 136; /* (1600 - 2*256) / 8 */
const RATE_512 = 72;  /* (1600 - 2*512) / 8 */

/**
 * SHA3-256 (FIPS-202), pure TypeScript.
 *
 * The derivation hash. Bit-exact with node `createHash("sha3-256")`, verified
 * by the hash test vectors and by the conformance corpus. Pure-TS rather than
 * `node:crypto` so the identical module runs in a browser from `file://` with
 * no build step and no host dependency.
 *
 * @param data - Bytes or a string (encoded as UTF-8).
 * @returns A 32-byte digest.
 */
export function sha3_256(data: Uint8Array | string): Uint8Array {
  return keccak(RATE_256, 32, toBytes(data));
}

/**
 * SHA3-512 (FIPS-202), pure TypeScript.
 *
 * Used by the emoji encoder, which is defined against a 512-bit digest. Rates
 * differ per variant (72 bytes here vs 136 for SHA3-256), which is why the rate
 * is a parameter rather than a constant.
 *
 * @param data - Bytes or a string (encoded as UTF-8).
 * @returns A 64-byte digest.
 */
export function sha3_512(data: Uint8Array | string): Uint8Array {
  return keccak(RATE_512, 64, toBytes(data));
}

/* ----------------------------------------------------------------- SHA-256 --- */

const K256 = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const rotr = (x: number, n: number): number => ((x >>> n) | (x << (32 - n))) >>> 0;

/**
 * SHA-256 (FIPS 180-4), pure TypeScript.
 *
 * Needed only for the BIP-39 checksum, which is defined in terms of SHA-256.
 * Everything else here uses SHA3. Kept in the same file because both share the
 * byte-oriented `toBytes` helper and because the two are the only hash
 * primitives the package ships.
 *
 * @param data - Bytes or a string (encoded as UTF-8).
 * @returns A 32-byte digest.
 */
export function sha256(data: Uint8Array | string): Uint8Array {
  const msg = toBytes(data);

  /* pad: 0x80, zeros, then the 64-bit big-endian bit length */
  const bitLen = msg.length * 8;
  const total = ((msg.length + 9 + 63) >>> 6) << 6;
  const buf = new Uint8Array(total);
  buf.set(msg);
  buf[msg.length] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(total - 8, Math.floor(bitLen / 0x100000000));
  dv.setUint32(total - 4, bitLen >>> 0);

  const H = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);

  const W = new Uint32Array(64);
  const page = new DataView(buf.buffer);

  for (let off = 0; off < total; off += 64) {
    for (let i = 0; i < 16; i++) W[i] = page.getUint32(off + i * 4);
    for (let i = 16; i < 64; i++) {
      const w15 = W[i - 15];
      const w2 = W[i - 2];
      const s0 = (rotr(w15, 7) ^ rotr(w15, 18) ^ (w15 >>> 3)) >>> 0;
      const s1 = (rotr(w2, 17) ^ rotr(w2, 19) ^ (w2 >>> 10)) >>> 0;
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
    }

    let a = H[0], b = H[1], c = H[2], d = H[3];
    let e = H[4], f = H[5], g = H[6], h = H[7];

    for (let i = 0; i < 64; i++) {
      const S1 = (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) >>> 0;
      const ch = ((e & f) ^ (~e & g)) >>> 0;
      const t1 = (h + S1 + ch + K256[i] + W[i]) >>> 0;
      const S0 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) >>> 0;
      const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const t2 = (S0 + maj) >>> 0;

      h = g; g = f; f = e;
      e = (d + t1) >>> 0;
      d = c; c = b; b = a;
      a = (t1 + t2) >>> 0;
    }

    H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0;
    H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0;
    H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) odv.setUint32(i * 4, H[i]);
  return out;
}

/* ------------------------------------------------------------------ utils --- */

/**
 * UTF-8 encode without TextEncoder, so this file has no host dependencies.
 *
 * LONE SURROGATES BECOME U+FFFD, matching WHATWG TextEncoder, Buffer.from and
 * every conformant UTF-8 encoder. This is not pedantry: the output feeds a
 * hash, so a string with an unpaired surrogate would otherwise derive a
 * DIFFERENT password here than through the legacy node:crypto path, which
 * does the replacement. Encoding the surrogate directly (CESU-8) is the
 * failure mode this guards.
 */
export function utf8(s: string): Uint8Array {
  const out: number[] = [];
  for (let i = 0; i < s.length; i++) {
    let cp = s.charCodeAt(i);
    if (cp >= 0xd800 && cp <= 0xdbff) {
      const lo = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
      if (lo >= 0xdc00 && lo <= 0xdfff) {
        cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
        i++;
      } else {
        cp = 0xfffd;
      }
    } else if (cp >= 0xdc00 && cp <= 0xdfff) {
      cp = 0xfffd;
    }
    if (cp < 0x80) {
      out.push(cp);
    } else if (cp < 0x800) {
      out.push(0xc0 | (cp >>> 6), 0x80 | (cp & 0x3f));
    } else if (cp < 0x10000) {
      out.push(0xe0 | (cp >>> 12), 0x80 | ((cp >>> 6) & 0x3f), 0x80 | (cp & 0x3f));
    } else {
      out.push(
        0xf0 | (cp >>> 18),
        0x80 | ((cp >>> 12) & 0x3f),
        0x80 | ((cp >>> 6) & 0x3f),
        0x80 | (cp & 0x3f),
      );
    }
  }
  return Uint8Array.from(out);
}

function toBytes(data: Uint8Array | string): Uint8Array {
  return typeof data === "string" ? utf8(data) : data;
}

/**
 * Render bytes as lowercase hex.
 *
 * Two hex digits per byte, zero-padded. Not using `Buffer.toString("hex")`
 * because this file must not import `node:buffer`: the same code runs in a
 * browser, and a conditional import would make the module host-dependent for
 * no benefit at this size.
 *
 * @param bytes - Raw bytes.
 * @returns Lowercase hex, 2 characters per input byte.
 */
export function toHex(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i++) {
    s += bytes[i] < 16 ? "0" + bytes[i].toString(16) : bytes[i].toString(16);
  }
  return s;
}

/* --------------------------------------------------- legacy hex-call shapes --- */

/**
 * Hash to a lowercase hex string.
 *
 * Accepts a string, a Uint8Array, or any value (stringified, matching the
 * legacy sha3(x) contract where a number became "123").
 *
 * BYTES PASS THROUGH UNTOUCHED. That matters more than it looks: a caller
 * holding already-encoded bytes must not have them re-encoded. Round-tripping
 * bytes through a latin1 string and back through utf8() DOUBLE-ENCODES every
 * byte above 0x7F, so "é" (C3 A9) would become C3 83 C2 A9. That is a silent
 * password divergence, and it is why this branch exists rather than a
 * String(input) coercion.
 */
export function sha3Hex(input: unknown): string {
  if (input instanceof Uint8Array) return toHex(sha3_256(input));
  if (typeof input === "string") return toHex(sha3_256(utf8(input)));
  return toHex(sha3_256(utf8(String(input))));
}

/**
 * SHA3-512 to a lowercase hex string, with the same input contract as
 * {@link sha3Hex}.
 *
 * Exists separately because the emoji encoder needs a 512-bit digest and the
 * legacy code called it by this name. BYTES PASS THROUGH UNTOUCHED, for the
 * same double-encoding reason documented on {@link sha3Hex}: re-encoding bytes
 * above 0x7F would silently change an emoji phrase.
 */
export function sha3_512Hex(input: unknown): string {
  if (input instanceof Uint8Array) return toHex(sha3_512(input));
  if (typeof input === "string") return toHex(sha3_512(utf8(input)));
  return toHex(sha3_512(utf8(String(input))));
}
