/**
 * Seed encoding for every derivation version.
 *
 * This module is the security boundary. Everything above it is presentation;
 * everything below it is hashing. A flaw here is a flaw in every derived
 * password, and — unlike a bug in the character-class layer — it is silent.
 *
 * THREE VERSIONS, THREE ENCODINGS
 *
 * v1  bare concatenation: `${uri}${user}${secret}${salt}`
 *     Ambiguous by construction. ('ba','nk') and ('b','ank') are the same
 *     string. FROZEN FOREVER for compatibility; never extend or "improve".
 *
 * v2  NUL-delimited: `\t${uri}\0${user}\0${secret}\0${salt}`
 *     Fixed the concatenation ambiguity but introduced two new ones:
 *       - a NUL inside any component still shifts the boundaries AT THE SEED
 *         LAYER — measured: seed bytes for ('a\0b','c') and ('a','b\0c') are
 *         byte-identical.
 *         ⚠️ BUT NOT AT THE SHIPPED ENTRY POINT. `derivePassword` runs 25
 *         rounds, and rounds 2..24 rehash `uri` and `user` SEPARATELY through
 *         `cyrb53`, which destroys the boundary collapse. Measured on v2:
 *         `generatePassword` collides (both give `51pwqqrdzj73z46aqmve3ljd`),
 *         `derivePassword` does NOT (`24sy1ucg3cw0f5jnb721xk06` vs
 *         `2vjg3wtyuhgk7uwtftcn10y6`). A prior version of this comment stated
 *         the collision without that scope, overstating a risk no user path has.
 *       - components are used verbatim, so an NFC and an NFD spelling of the
 *         same visual string derive different passwords
 *     FROZEN FOREVER. Both defects are pinned by regression tests — the NUL one
 *     on BOTH functions, since they disagree.
 *
 * v3  length-prefixed and normalized:
 *       "v3"\0 || lp(uri) || lp(user) || lp(secret) || lp(salt) || lp(context)
 *       lp(s) = u32be(len(utf8(NFC(s)))) || utf8(NFC(s))
 *     Three properties, each earning its place:
 *       1. Length prefixes are structurally unambiguous — a component may
 *          contain ANY byte, including NUL, without shifting a boundary.
 *       2. The explicit "v3" tag domain-separates it. No input can produce a
 *          v3 seed that a v2 seed could also produce, so the two can never
 *          be confused even if an encoding bug were to make them overlap.
 *       3. NFC normalization is applied to every component before hashing,
 *          so a string typed on a device that emits NFD (macOS, iOS) derives
 *          the same password as one typed where NFC is emitted (Android,
 *          Windows).
 *
 * WHY NORMALIZATION LIVES HERE AND NOT IN THE UI
 * RFC 8265 §4.2.2 requires NFC on all strings, and §4.1 places that burden on
 * the CLIENT, because the server never sees the plaintext. But a UI-level
 * fix is bypassable by construction: the CLI, the MCP server and the library
 * API are all callers that do not pass through the UI. Normalizing inside the
 * derivation is the only placement that cannot be circumvented.
 *
 * (NIST reversed itself between revisions — SP 800-63B rev 3 said "either
 * NFKC or NFKD", rev 4 says NFC — and OWASP takes no position at all. That is
 * why this file cites the specific RFC rather than a general principle.)
 */

import { utf8 } from "./hash.ts";

/** Derivation version. 1 and 2 are frozen; 3 is the current default. */
export type Version = 1 | 2 | 3;

/** The current default version, per the 0.4.0 version policy. */
export const DEFAULT_VERSION: Version = 3;

/**
 * Normalize a component to Unicode NFC.
 *
 * `String.prototype.normalize` is ES2015 and available in every runtime this
 * library targets (Node 20+ and, since the derivation is isomorphic, any
 * runtime with `String.prototype.normalize`). No hand-rolled normalizer is
 * warranted: a correct one is a
 * multi-megabyte Unicode table, and a partially correct one is worse than none
 * because it fails on exactly the rare inputs nobody tests.
 *
 * @param s - Raw input. Any non-string is stringified first, matching the
 *   legacy behaviour where `sha3(123)` hashes "123".
 */
export function nfc(s: unknown): string {
  return String(s ?? "").normalize("NFC");
}

/**
 * Replace every LONE surrogate with U+FFFD, leaving well-formed pairs intact.
 *
 * A lone surrogate (an unpaired high 0xD800-0xDBFF or low 0xDC00-0xDFFF) is not
 * a character; it is a UTF-16 code unit that no UTF-8 encoder can represent.
 * `utf8()` maps it to `EF BF BD` — the exact three bytes U+FFFD produces — so
 * two inputs that differ only in that way derive the SAME password.
 *
 * `normalize("NFC")` returns a lone surrogate UNCHANGED (measured), so NFC alone
 * cannot close that gap. This must run BEFORE it.
 *
 * Mirrors `Nfc.kt`'s segmentation: well-formed runs are copied through, orphans
 * become U+FFFD. The Kotlin side must produce the same string for the same
 * input, and the digest payload is where that is asserted.
 *
 * @param s - Raw string, possibly containing unpaired surrogates.
 * @returns `s` with every lone surrogate replaced by U+FFFD.
 */
export function replaceLoneSurrogates(s: string): string {
  let out = "";
  let i = 0;
  while (i < s.length) {
    const hi = s.charCodeAt(i);
    if (hi >= 0xd800 && hi <= 0xdbff) {
      const lo = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
      if (lo >= 0xdc00 && lo <= 0xdfff) {
        out += s[i] + s[i + 1];
        i += 2;
        continue;
      }
      out += "\uFFFD";
      i++;
      continue;
    }
    if (hi >= 0xdc00 && hi <= 0xdfff) {
      out += "\uFFFD";
      i++;
      continue;
    }
    out += s[i];
    i++;
  }
  return out;
}

/**
 * Canonicalize the `context` field of the AUDIT-DIGEST payload.
 *
 * ONE caller, and the name says which field: `context` is the only string in
 * the payload whose collapse survives the derivation. Round 1 applies
 * `utf8(nfc(s))`, so a lone surrogate and U+FFFD encode to the same three bytes
 * and derive the same v3 password — but `JSON.stringify` escapes the former as
 * the six ASCII characters `\ud800` and emits the latter literally. Without
 * this the digest reports a difference the password does not have.
 *
 * ⛔ `uri` and `user` must NOT come through here. They are rehashed by
 * `cyrb53` in rounds 2..24, per UTF-16 code unit, which destroys the round-1
 * collapse — those two derive DIFFERENT passwords for NFD/NFC and for
 * lone-surrogate/U+FFFD at every version, so canonicalizing them would invert
 * the same bug in the other direction.
 *
 * @param s - The raw `context` value, already stringified.
 * @returns The canonical form used for hashing.
 */
export function canonicalContext(s: string): string {
  return nfc(replaceLoneSurrogates(s));
}

/**
 * The version-scoped view of a typed `context`.
 *
 * v1 and v2 are frozen encodings that cannot consume a third namespace axis;
 * v3 reads it, and there absent and empty are the same state, so an empty
 * field becomes `null` for one canonical representation.
 *
 * Withholding — rather than passing and warning — is what makes every surface
 * agree. `buildAuditDigest` withholds internally as well, so a direct caller
 * is correct without this; the CLI and MCP go through here so their warning
 * fires from the same place the value is dropped.
 *
 * Mirrors the app's `effectiveContext` (`PassgenScreen.kt:676`).
 *
 * @param typed - What the user supplied.
 * @param version - The resolved derivation version.
 * @returns `null` unless `version` is 3 and `typed` is non-empty.
 */
export function effectiveContext(typed: string, version: number): string | null {
  return version === 3 && typed !== "" ? typed : null;
}

/**
 * Encode a string as a length-prefixed NFC UTF-8 field.
 *
 * The length is the count of UTF-8 BYTES, not UTF-16 code units and not
 * codepoints — it must match what is actually written, or a multi-byte
 * character would desynchronize the reader. Big-endian u32, because it is the
 * conventional network order and this encoding is intended to be portable
 * across languages (the Kotlin implementation reads the same corpus).
 *
 * @param s - Component to encode.
 * @returns `u32be(byteLength) || utf8(nfc(s))`
 */
export function lp(s: unknown): Uint8Array {
  const bytes = utf8(nfc(s));
  const out = new Uint8Array(4 + bytes.length);
  // >>> 24/16/8/0 rather than a DataView: this allocates one buffer instead of
  // two, and the byte order is explicit at the call site.
  out[0] = (bytes.length >>> 24) & 0xff;
  out[1] = (bytes.length >>> 16) & 0xff;
  out[2] = (bytes.length >>> 8) & 0xff;
  out[3] = bytes.length & 0xff;
  out.set(bytes, 4);
  return out;
}

/** Concatenate byte arrays into one buffer. */
function concat(parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

/** The derivation inputs, before version-specific encoding. */
export interface SeedParts {
  /** Service name or URI, e.g. "github.com". */
  readonly uri: unknown;
  /** User identity, e.g. "personal". */
  readonly user: unknown;
  /** Master secret. */
  readonly secret: unknown;
  /** Fixed public salt (see `getSalt`). */
  readonly salt: string;
  /**
   * User-supplied third namespace axis. Absent and empty are the SAME state,
   * normalized at the single entry point below, so callers may pass
   * `undefined`, `null`, `""` interchangeably.
   */
  readonly context?: unknown;
}

/**
 * Build the seed BYTES for a given version.
 *
 * Returns bytes rather than a string because v3's encoding is binary (u32
 * length prefixes may be non-UTF-8 sequences). v1 and v2 are ASCII-safe in
 * practice but are encoded through the same path so that a component
 * containing a NUL byte behaves identically to how it did as a JS string —
 * `utf8()` of a NUL is one 0x00 byte, which is what the legacy code produced.
 *
 * @param parts - The derivation inputs.
 * @param version - Encoding version.
 */
export function buildSeedBytes(parts: SeedParts, version: Version): Uint8Array {
  const { uri, user, secret, salt } = parts;

  if (version === 1) {
    // Legacy: bare concatenation, no normalization, no delimiters.
    // `String(x ?? "")` mirrors the template-literal coercion the legacy code
    // relied on, where undefined became the literal text "undefined" — but
    // callers overwhelmingly pass strings, and v1 predates any validation.
    return utf8(`${uri}${user}${secret}${salt}`);
  }

  if (version === 2) {
    // Frozen v2: NUL-delimited, verbatim components, no normalization.
    // `String(x || "")` — not `?? ""` — because that is what the original
    // used and an empty string must stay empty rather than becoming "0".
    const trueUri = String(uri || "");
    const trueUser = String(user || "");
    const trueSecret = String(secret || "");
    const trueSalt = String(salt);
    return utf8(`\t${trueUri}\0${trueUser}\0${trueSecret}\0${trueSalt}`);
  }

  // v3: tagged, length-prefixed, NFC-normalized.
  // `context` collapses absent/null/"" to the empty string here — the single
  // place that decision is made, so no caller can produce a different result
  // by passing one instead of another.
  const ctx = parts.context ?? "";
  return concat([
    utf8("v3\0"),
    lp(uri),
    lp(user),
    lp(secret),
    lp(salt),
    lp(ctx),
  ]);
}

/**
 * Narrow an arbitrary value to a supported Version.
 *
 * Throws rather than coercing. A silently-wrong version is a silently-wrong
 * password, and the failure would surface as "the site rejected my login",
 * which is indistinguishable from a typo.
 *
 * @param v - Candidate version.
 * @returns A valid Version.
 * @throws RangeError when `v` is not 1, 2 or 3.
 */
export function assertVersion(v: unknown): Version {
  if (v === 1 || v === 2 || v === 3) return v;
  throw new RangeError(
    `Unsupported derivation version: ${String(v)}. Expected 1, 2 or 3.`,
  );
}

/**
 * Resolve the version to use, distinguishing ABSENT from NULL.
 *
 * - `undefined` (key omitted, or a variable that was never set) => the default.
 *   This is required: it is what makes `version: 3` the 0.4.0 policy.
 * - `null` => THROW. `null` is an explicit value meaning "unknown", and
 *   treating unknown as "silently use the newest" is exactly the migration
 *   hazard the version policy creates. A config read that returns null
 *   (`config.version ?? null`, a missing JSON field mapped to null, a database
 *   column that is NULL) would otherwise rotate every password the user has,
 *   with no error and no signal.
 *
 * The distinction is the whole point. A single `??` collapses the two and is
 * how this bug got in the first time.
 *
 * @param v - Candidate version, possibly absent or explicitly null.
 * @returns A valid Version.
 * @throws RangeError when `v` is present but not 1, 2 or 3 (including null).
 */
export function resolveVersion(v: unknown): Version {
  if (v === undefined) return DEFAULT_VERSION;
  return assertVersion(v);
}
