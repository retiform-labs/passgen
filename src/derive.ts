/**
 * The derivation core: seed -> KDF -> base36 -> character classes -> rounds.
 *
 * This file reproduces passgen 0.3.x BYTE FOR BYTE for versions 1 and 2, and
 * implements version 3. The two differ in where the work factor lives: v1/v2
 * stretch one SHA3 digest through a 25-round cyrb53 chain, while v3 hands the
 * whole encoded seed to scrypt and runs a single round.
 *
 * Every constant, every rounding and every mutation order below is
 * load-bearing; the conformance corpus is the gate, and it will go red if any
 * of them drifts.
 *
 * WHY THE ROUND LOOP LOOKS ODD
 * `derivePassword` clones the options, generates once, then loops 24 times:
 *
 *     uri    = String(cyrb53(uri,    final))
 *     user   = String(cyrb53(user,   final))
 *     secret = final
 *     final  = generatePassword(opts)
 *
 * That is 25 generatePassword calls per derivation, each of which is 16 SHA3
 * rounds — 400 hash operations. It is NOT key stretching in any meaningful
 * sense, because the cost is the same for an attacker and a legitimate user;
 * it is state mutation, producing a nonlinear relation between the master
 * secret and the output.
 *
 * The `uri` and `user` mutations do NOT actually consume `final` as a seed:
 * `cyrb53`'s second parameter goes through ToInt32, and a base36 string is not
 * an integral numeric literal, so it collapses to 0. Measured:
 * `cyrb53("github.com", "51d1is0p") === cyrb53("github.com", 0)`. Only
 * `secret = final` genuinely feeds the previous round forward. v1/v2 reproduce
 * that behaviour because users' passwords depend on it. See `primitives.ts`.
 */

import { sha3Hex, toHex } from "./hash.ts";
import {
  buildSeedBytes,
  canonicalContext,
  resolveVersion,
  DEFAULT_VERSION,
  type Version,
} from "./encoding.ts";
import {
  cyrb53,
  extendWord,
  rehash0,
  sfc32Factory,
  streamRng,
  type Prng,
} from "./primitives.ts";
import { scrypt } from "./scrypt.ts";
import { LEGACY_EMOJI_CPS, type EmojiSetId } from "./emoji-data.ts";

/* ------------------------------------------------------------- constants --- */

/**
 * Domain separator for the v3 scrypt salt.
 *
 * The bare fixed-salt hex is shared with other uses of the same constant
 * (the audit digest's namespace, the `--salt` CLI surface). Prefixing it here
 * guarantees the v3 KDF's salt can never collide with any of them, which is
 * what makes this one input rather than one of several partially-related ones.
 */
const SCRYPT_SALT_DOMAIN = "passgen/v3/scrypt|";

/**
 * Bytes requested from scrypt for a v3 derivation.
 *
 * scrypt's final step is a PBKDF2 over the ROMix output, so widening `dkLen`
 * costs a handful of extra HMAC calls and nothing else — measured at ~175 ms
 * for 160 bytes and for 5120 bytes alike, at N=2^15. That is why the stream
 * can simply be asked for in full instead of being stretched from a digest.
 *
 *   layout   [ 32-byte base-word head ][ PRNG stream ]
 *   worst    caps 1 draw/char + symbols 2 + emoji 2 = 5 draws/char
 *   ceiling  5 * MAX_WORD_LENGTH (128) = 640 draws = 2560 bytes
 *   total    32 + 2560 = 2592, rounded up to a 64-octet block boundary = 2624
 *
 * FIXED, never per-call: the cost must not move with password length, or the
 * derivation would leak the length through timing. The worst-case test drives
 * length 128 with emoji at ratio 100 and asserts the stream never runs dry.
 */
const V3_DK_LEN = 2624;

/** scrypt cost parameters for v3. N=2^15 r=8 p=1 = 32 MiB. */
const V3_SCRYPT = { N: 32768, r: 8, p: 1, dkLen: V3_DK_LEN } as const;

/** Minimum password length. */
export const MIN_WORD_LENGTH = 2 << 3; // 16
/** Maximum password length. */
export const MAX_WORD_LENGTH = 2 << 6; // 128
/** Default password length. */
export const DEFAULT_WORD_LENGTH = 2 << 5; // 64
/** Default symbol replacement percentage (0-100). */
export const DEFAULT_SYMBOL_RATIO = 2 << 4; // 32
/** Default emoji replacement percentage (0-100). */
export const DEFAULT_EMOJI_RATIO = 3 << 3; // 24

/**
 * Symbol alphabet, exactly as shipped since 0.3.1.
 *
 * 31 characters, not 32. The progenitor applet's set included an apostrophe,
 * which was dropped; the shipped set is a strict subset. Recorded rather than
 * "fixed", because a change here rotates every symbol-containing password.
 */
export const SYMBOLS = "~!@#$%^&*()_+{}|:\"<>?`-=[]\\;,./";

/** The fixed public salt constant. Derived at module load; see `getSalt`. */
let SALT_CACHE: string | undefined;

/**
 * Return the deterministic salt.
 *
 * The salt is PUBLIC by design. A stateless tool has nowhere to store a
 * per-user salt, so security rests entirely on master-secret entropy. This is
 * a deliberate architectural choice, documented rather than hidden.
 *
 * Constructed from "nothing-up-my-sleeve" constants — fractional parts of
 * irrational numbers, standard in cryptography — so that no accusation of a
 * hidden backdoor is possible: anyone can recompute it.
 *
 * @returns 64-character hex SHA3-256 digest.
 */
export function getSalt(): string {
  if (SALT_CACHE === undefined) {
    // 0x9E3779B9 (φ, Knuth's multiplicative constant)
    // 0x243F6A88 (π, Blowfish S-box init)
    // 0xB7E15162 (e, AES round constant derivation)
    // 1337 ^ 0xDEADBEEF (sentinel)
    // Interpolated as DECIMAL, which is what the legacy code did; the exact
    // string is part of the frozen design and must not be "tidied".
    SALT_CACHE = sha3Hex(
      `${0x9e3779b9}${0x243f6a88}${0xb7e15162}${1337 ^ 0xdeadbeef}`,
    );
  }
  return SALT_CACHE;
}

/* --------------------------------------------------------------- options --- */

/** Options accepted by {@link generatePassword} and {@link derivePassword}. */
export interface DeriveOptions {
  /** Service name or URI. */
  uri?: unknown;
  /** User identity / account name. */
  user?: unknown;
  /** Master secret. */
  secret?: unknown;
  /** Target length, 16-128. */
  lengthOption?: number;
  /** Replace some characters with symbols. */
  useSymbols?: boolean;
  /** Randomly uppercase some characters. */
  useCapitalLetters?: boolean;
  /** Replace some characters with emoji. */
  useEmoji?: boolean;
  /** Symbol replacement fraction, 0-1. */
  symbolRatio?: number;
  /** Emoji replacement fraction, 0-1. */
  emojiRatio?: number;
  /** Derivation version. Defaults to {@link DEFAULT_VERSION}. */
  version?: number;
  /**
   * v3 only: user-supplied third namespace axis. Domain-separated from the
   * fixed salt, NOT a replacement for it. Absent and empty are equivalent.
   * See the module docs for what this is and is not.
   */
  context?: unknown;
}

/** Fully-resolved options, with every default applied. */
interface Resolved {
  readonly uri: string;
  readonly user: string;
  readonly secret: string;
  readonly lengthOption: number;
  readonly useSymbols: boolean;
  readonly useCapitalLetters: boolean;
  readonly useEmoji: boolean;
  readonly symbolRatio: number;
  readonly emojiRatio: number;
  readonly version: Version;
  readonly context: string;
}

/**
 * Refuse a nullish derivation component instead of coercing it.
 *
 * ⚠️ WHY THIS EXISTS, and why it is NOT inside `resolve()`: `resolve()` is
 * shared with {@link buildAuditDigest}, which by design has no secret — the
 * digest omits it so it can be shared safely. A guard there would make the
 * digest of any real call throw.
 *
 * The defect it closes is real and measured. `resolve()` used to coerce with
 * `String(opts.x ?? "")` above the version dispatch, on the strength of a
 * comment claiming "v1/v2 coerce with `|| ""`". That comment was false: v1's
 * legacy engine built the seed with a bare template literal, so `secret: null`
 * became the four characters "null" while this file made it "". Measured on v1
 * with secret null — legacy `3qkxhp5j3r34cra9uw8p4a72hwk30jm1`, this file
 * `4ekr8h1vo1kasekuc31a397qtq1mzjjh`. Two different passwords, both returned
 * without error, on the one contract this file's header calls byte-frozen.
 *
 * Legacy also THREW on a nullish `uri`/`user` (round 2 dereferences `.length`),
 * so the coercion additionally turned a loud failure into a plausible password.
 *
 * Rather than reproduce that inherited asymmetry, the derivation refuses the
 * input. No shipped path passes nullish: the CLI defaults to "" and the MCP
 * schema requires a string.
 *
 * @param opts - Derivation options, before resolution.
 * @throws TypeError when `uri`, `user` or `secret` is null or undefined.
 */
function assertComponentsString(opts: DeriveOptions): void {
  for (const field of ["uri", "user", "secret"] as const) {
    const value = opts[field];
    if (value === null || value === undefined) {
      throw new TypeError(
        `derivePassword: \`${field}\` is ${String(value)}. Pass a string — a ` +
          `nullish component would derive a different password than the same ` +
          `call did under 0.3.x, which is a silent divergence, not an error.`,
      );
    }
  }
}

/**
 * Apply defaults and clamp ranges.
 *
 * Clamping (rather than throwing) matches the legacy CLI and MCP contract,
 * where an out-of-range length is silently brought into bounds. The MCP schema
 * also enforces the range at its own boundary, so this is defence in depth,
 * not the primary guard.
 */
function resolve(opts: DeriveOptions): Resolved {
  const len = opts.lengthOption;

  return {
    uri: String(opts.uri),
    user: String(opts.user),
    secret: String(opts.secret),
    lengthOption:
      typeof len === "number" && Number.isFinite(len)
        ? Math.max(MIN_WORD_LENGTH, Math.min(MAX_WORD_LENGTH, Math.trunc(len)))
        : DEFAULT_WORD_LENGTH,
    useSymbols: opts.useSymbols === true,
    useCapitalLetters: opts.useCapitalLetters === true,
    useEmoji: opts.useEmoji === true,
    symbolRatio: clamp01(opts.symbolRatio ?? DEFAULT_SYMBOL_RATIO / 100),
    emojiRatio: clamp01(opts.emojiRatio ?? DEFAULT_EMOJI_RATIO / 100),
    // resolveVersion, NOT `?? DEFAULT_VERSION`: null must throw, not select v3.
    version: resolveVersion(opts.version),
    context: String(opts.context ?? ""),
  };
}

/** Clamp to the closed interval [0, 1]. */
function clamp01(n: number): number {
  if (!Number.isFinite(n)) return 0;
  return Math.max(0, Math.min(1, n));
}

/* -------------------------------------------------------------- generating --- */

/**
 * Generate ONE round of the derivation. This is the inner loop.
 *
 * @param r - Resolved options.
 * @returns The single-round password.
 */
function generateRound(r: Resolved): string {
  const seed = buildSeedBytes(
    {
      uri: r.uri,
      user: r.user,
      secret: r.secret,
      salt: getSalt(),
      context: r.context,
    },
    r.version,
  );

  // The seed is BYTES and `sha3Hex` passes a Uint8Array through untouched.
  // Never convert to a string first: a latin1 round-trip re-encodes every byte
  // above 0x7F and silently changes the password.
  //
  // ROUND COUNT — measured against legacy, not derived from reading.
  // The legacy call is `rehash1(hashSeed, 2 << 3, sha3)`, which hashes the seed
  // ONCE and then re-hashes 15 more times: 16 total. Writing
  // `rehash1(sha3Hex(seed), 16, ...)` would therefore produce SEVENTEEN, which
  // is what the first draft did and what the corpus caught. So the first hash is
  // taken here and the loop covers the remaining 15.
  // v3 takes its base word AND its PRNG stream from the KDF; v1/v2 keep the
  // 16-round SHA3 chain and three independent sfc32 streams, byte-frozen.
  let hash: string;
  let v3stream: Prng | null = null;

  if (r.version === 3) {
    // The seed is already the fully-encoded, NFC-normalized, length-prefixed
    // v3 payload, so it is exactly what scrypt should stretch. The result is
    // split: the head becomes the base word, the tail becomes the stream the
    // modifier passes draw from.
    const bytes = scrypt(seed, `${SCRYPT_SALT_DOMAIN}${getSalt()}`, V3_SCRYPT);
    hash = toHex(bytes.subarray(0, 32));
    v3stream = streamRng(bytes.subarray(32));
  } else {
    hash = sha3Hex(seed);
    for (let i = 1; i < (2 << 3); i++) hash = sha3Hex(hash);
  }

  let word = BigInt(`0x${hash}`).toString(36);

  if (word.length < r.lengthOption) {
    word = extendWord(word, hash, r.lengthOption, sha3Hex);
  }

  let final = word.slice(0, r.lengthOption);

  if (r.useCapitalLetters || r.useSymbols || r.useEmoji) {
    // v3 runs caps -> symbols -> emoji off ONE continued stream, so each pass
    // sees fresh bytes. v1/v2 keep three independent streams seeded from the
    // same hash: re-seeding a second PRNG from bytes the first had already
    // consumed would correlate the two, and sharing a single sfc32 across all
    // three would defeat the independence `rehash0` exists to provide.
    let capsRnd: Prng;
    let symRnd: Prng;
    let emojiRnd: Prng;

    if (r.version === 3 && v3stream !== null) {
      capsRnd = v3stream;
      symRnd = v3stream;
      emojiRnd = v3stream;
    } else {
      const [seed0, seed1, seed2] = rehash0(hash, 3, sha3Hex);
      capsRnd = sfc32Factory(seed0);
      symRnd = sfc32Factory(seed1);
      emojiRnd = sfc32Factory(seed2);
    }

    if (r.useCapitalLetters) {
      final = final
        .split("")
        .map((c) => (capsRnd() < 0.5 ? c : c.toUpperCase()))
        .join("");
    }

    if (r.useSymbols) {
      final = final
        .split("")
        .map((c) =>
          symRnd() > r.symbolRatio
            ? c
            : (SYMBOLS[Math.floor(symRnd() * SYMBOLS.length)] ?? c),
        )
        .join("");
    }

    if (r.useEmoji) {
      final = applyEmoji(final, r.lengthOption, emojiRnd, r.emojiRatio);
    }
  }

  return final;
}

/**
 * Insert emoji into the password at pseudo-random positions.
 *
 * Reproduces the legacy algorithm exactly, including its two quirks:
 *   - The scan window `i < lengthOption` can never reach the final two
 *     indices, so the tail is never an insertion point.
 *   - A replacement is only made when `i + emojiLength < lengthOption`, so a
 *     multi-unit emoji near the end is skipped rather than truncated.
 * Both are frozen behaviour. Changing either rotates existing passwords.
 *
 * @param final - Password so far.
 * @param lengthOption - Target length in UTF-16 code units.
 * @param rnd - Seeded PRNG.
 * @param emojiRatio - Replacement probability per position.
 */
function applyEmoji(
  final: string,
  lengthOption: number,
  rnd: () => number,
  emojiRatio: number,
): string {
  let out = final;
  let i = 1;
  while (i < lengthOption) {
    if (rnd() < emojiRatio) {
      const emojiIndex = Math.floor(rnd() * EMOJI_UNICODE.length);
      const emoji = EMOJI_UNICODE[emojiIndex] as string;
      const emojiLength = emoji.length;
      if (i + emojiLength < lengthOption) {
        out = out.slice(0, i - 1) + emoji + out.slice(i + emojiLength - 1);
        i += emojiLength;
      } else {
        i += 1;
      }
    } else {
      i += 1;
    }
  }
  return out;
}

/* -------------------------------------------------------------- public API --- */

/**
 * Generate a SINGLE-ROUND password.
 *
 * Exposed because the corpus exercises it directly, and because it is the
 * honest name for what it does. At v1/v2 prefer {@link derivePassword}: a single
 * round there means 16 SHA3 hashes and no stretching, which is trivially
 * invertible by comparison. At v3 the two are identical, because scrypt already
 * carries the work factor.
 *
 * @param opts - Derivation options.
 * @returns The generated password.
 */
export function generatePassword(opts: DeriveOptions): string {
  assertComponentsString(opts);
  return generateRound(resolve(opts));
}

/**
 * Derive a password. The production entry point.
 *
 * At v1/v2 this runs the full 25-round cyrb53 state-mutation chain — that is
 * the frozen legacy behaviour and users' existing passwords depend on it.
 *
 * At v3 the chain is gone: scrypt carries the entire work factor, so one round
 * is all there is to run and this returns exactly what `generatePassword`
 * returns. That is not the two APIs collapsing; it is the honest statement
 * that at v3 there is only one round.
 *
 * @param opts - Derivation options.
 * @returns The derived password.
 */
export function derivePassword(opts: DeriveOptions): string {
  assertComponentsString(opts);
  const r: Resolved = { ...resolve(opts) };

  // v3: the KDF carries the entire work factor, so the state-mutation chain is
  // redundant. It existed to stretch one 256-bit digest into enough characters
  // to fill a password; scrypt produces as many bytes as the derivation
  // consumes, so stretching it further would only re-derive what it already
  // gave us. One round, and the cost is in ROMix where it belongs.
  //
  // Consequence worth stating: at v3, `derivePassword` and `generatePassword`
  // return the same value. That is not a collapse of the two APIs — it is the
  // honest statement that at v3 there is only one round to run.
  if (r.version === 3) return generateRound(r);

  const mutable = {
    uri: r.uri,
    user: r.user,
    secret: r.secret,
  };

  let final = generateRound(r);

  for (let i = 0; i < (3 << 3); i++) {
    mutable.uri = String(cyrb53(mutable.uri, final));
    mutable.user = String(cyrb53(mutable.user, final));
    mutable.secret = final;
    final = generateRound({ ...r, ...mutable });
  }

  return final;
}

/**
 * Build an audit digest of the derivation PARAMETERS, excluding the master
 * secret.
 *
 * Used to answer "why is my password different on another device?" without
 * ever exposing the secret. Two different masters with identical other
 * parameters produce the SAME digest — that is the point, and it is why this
 * must never be used as a password verifier.
 *
 * Fields are listed explicitly rather than spread so that adding an option
 * cannot silently change every historical digest. The field ORDER is part of
 * the frozen format.
 *
 * `context` IS included, and that is a deliberate correction (2026-12-06). It
 * was omitted, which made the digest unable to answer the one question it
 * exists for: two v3 derivations that differ ONLY in context produced the same
 * digest, so the tool reported "identical parameters" for two calls that
 * derive different passwords. A digest that cannot explain a difference is
 * worse than no digest, because it is read as proof that there is none.
 *
 * The value change is safe because v3 is unpublished (registry `latest` is
 * 0.3.6), so no caller has ever persisted a v3 digest. Anyone with a stored
 * digest from a pre-0.4.0 tree must recompute it; there is no migration,
 * because there is nothing to migrate from that shipped.
 *
 * # THE RULE, PER FIELD — collapse exactly where the derivation collapses
 *
 * The rule is one sentence, and the per-field answer CHANGED at v3 on
 * 2026-12-06 when scrypt replaced the 25-round chain. What did not change is
 * the rule itself.
 *
 * `uri` and `user`:
 *   v1/v2 — RAW. Round 1 builds the seed with plain `utf8`, but rounds 2..24
 *           rehash both fields through `cyrb53`, which iterates UTF-16 CODE
 *           UNITS. That destroys any round-1 collapse, so NFD vs NFC and
 *           lone-surrogate vs U+FFFD derive DIFFERENT passwords there.
 *   v3    — CANONICAL. The seed is `lp(s) = u32be(len(utf8(nfc(s)))) ||
 *           utf8(nfc(s))` and it is now the derivation's ONLY input, so the
 *           normalization SURVIVES: those pairs derive the SAME password. The
 *           digest must say so. (Before the scrypt wiring the chain re-entered
 *           the raw strings and undid this, which meant v3 never actually
 *           delivered the NFD/NFC immunity it advertised.)
 *
 * `context` is CANONICALIZED at v3 — lone surrogate -> U+FFFD, then NFC — and
 * withheld entirely at v1/v2, which cannot consume a third namespace axis.
 *
 * `secret` is deliberately NOT a digest field — the master is never hashed into
 * the digest.
 *
 * # WITHHOLDING HAPPENS HERE, NOT IN THE CALLERS
 *
 * v1 and v2 cannot consume a third namespace axis, so `context` resolves to
 * `""` before the payload is built. The CLI and MCP withhold it as well
 * (`effectiveContext`); the builder must be correct alone regardless.
 *
 * @param opts - Derivation options.
 * @returns A 64-character hex digest.
 */
export function buildAuditDigest(opts: DeriveOptions): string {
  const r = resolve(opts);
  return sha3Hex(
    JSON.stringify({
      // THE RULE, PER STRING FIELD — the digest collapses exactly where the
      // derivation collapses, and nowhere else.
      //
      // `uri` / `user`: RAW at v1/v2, CANONICAL at v3.
      //
      // v1/v2 build their seed with plain `utf8`, then rounds 2..24 rehash both
      // fields through `cyrb53`, which iterates UTF-16 code units. That second
      // pass destroys any round-1 collapse, so NFD vs NFC and lone-surrogate vs
      // U+FFFD genuinely derive DIFFERENT passwords there — canonicalizing here
      // would report "identical parameters" for two calls that are not.
      //
      // v3 has no such pass. Its seed is `lp(s) = u32be(len(utf8(nfc(s)))) ||
      // utf8(nfc(s))`, and after the 2026-12-06 scrypt wiring that seed is the
      // ONLY input to the derivation — the 25-round chain was removed because
      // scrypt carries the work factor. So v3's round-1 normalization now
      // SURVIVES: NFD and NFC in `uri`/`user` derive the SAME password, and the
      // digest must agree with that or it re-acquires the exact defect this
      // comment exists to prevent.
      //
      // ⚠️ This was previously the opposite at v3, and the reason is worth
      // recording: the chain was silently undoing v3's own normalization by
      // re-entering the RAW strings. Removing it made v3 finally deliver the
      // NFD/NFC immunity `index.ts` advertises.
      //
      // `context`: CANONICALIZED. It is never rehashed after round 1, so its
      // collapse survives: a lone surrogate and U+FFFD derive the SAME v3
      // password, and the digest must agree. JSON.stringify would otherwise
      // escape the former as `\ud800` and emit the latter literally.
      //
      // `secret` is not a field at all — the master is never hashed into the
      // digest, which is what makes it safe to share.
      uri: r.version === 3 ? canonicalContext(r.uri) : r.uri,
      user: r.version === 3 ? canonicalContext(r.user) : r.user,
      lengthOption: r.lengthOption,
      useSymbols: r.useSymbols,
      useCapitalLetters: r.useCapitalLetters,
      useEmoji: r.useEmoji,
      symbolRatio: r.symbolRatio,
      emojiRatio: r.emojiRatio,
      version: r.version,
      // v3's third namespace axis. WITHHELD at v1/v2 HERE, not by the callers:
      // the derivation ignores it on those versions, so a digest that hashed it
      // would report a parameter difference the password does not have. The CLI
      // and MCP also withhold (effectiveContext) — belt and braces — but a
      // direct caller of this function must be correct alone.
      context: canonicalContext(r.version === 3 ? r.context : ""),
    }),
  );
}

/* ------------------------------------------------------------------- emoji --- */

/**
 * Legacy emoji pool used by `generatePassword`'s emoji substitution.
 *
 * 569 entries, 569 distinct — generated from passgen 0.3.6's own array and kept
 * in its exact original ORDER, because insertion is index-based and frozen. A
 * reordering would change every emoji-bearing password while looking like a
 * formatting change.
 */
export const EMOJI_UNICODE: readonly string[] = LEGACY_EMOJI_CPS.map((c) =>
  String.fromCodePoint(parseInt(c, 16)),
);

/**
 * Number of entries in the legacy emoji pool.
 *
 * Exposed so a test can assert the generated data was actually loaded rather
 * than silently truncated to zero — which is how the first draft of this file
 * shipped, and what the corpus caught.
 */
export function emojiPoolLength(): number {
  return EMOJI_UNICODE.length;
}

/** Metadata for one canonical emoji set. */
export interface EmojiSetMeta {
  /** The set identifier. */
  readonly id: EmojiSetId;
  /** Declared slot count. */
  readonly size: number;
  /**
   * MEASURED bits per symbol, i.e. Shannon entropy of the slot distribution.
   * This is the honest figure and it disagrees with `labelBits` for 1024/2048.
   */
  readonly measuredBitsPerSymbol: number;
  /** Count of distinct symbols in the set. */
  readonly distinct: number;
}

/**
 * Measure a set's real entropy from its slot distribution.
 *
 * Computed rather than declared, because the labels in 0.3.x are WRONG for the
 * two largest sets: emoji-1024 and emoji-2048 both contain only 645 distinct
 * symbols, and both therefore deliver 9.2598 bits/symbol rather than the
 * labelled 10 and 11. At 12 symbols that is 111.12 bits, not 120 or 132.
 *
 * It reports the MEASURED figure only, and cannot report the declared label:
 * `symbols` is an arbitrary table, so the label of the canonical set with the
 * same `id` would describe a different pool. This used to return a placeholder
 * `labelBits: 0` with a comment claiming nothing called it — both untrue, and
 * the placeholder was read by nobody anyway. The label lives on
 * `EMOJI_SETS[id].labelBits` (`emoji.ts`, the frozen DEME table), which is
 * where a caller who wants it should read it.
 *
 * The callers are the CLI's `emoji-sets` command (`src/cli/passgen.ts`, which
 * prints this measurement against the label it reads from `EMOJI_SETS`) and
 * the adversarial suite, which feeds it synthetic skews.
 *
 * @param id - Set identifier the table claims to be.
 * @param symbols - The slot array (may contain duplicates).
 * @returns Metadata including the measured entropy.
 */
export function measureEmojiSet(
  id: EmojiSetId,
  symbols: readonly string[],
): EmojiSetMeta {
  const counts = new Map<string, number>();
  for (const s of symbols) counts.set(s, (counts.get(s) ?? 0) + 1);
  let h = 0;
  for (const c of counts.values()) {
    const p = c / symbols.length;
    h -= p * Math.log2(p);
  }
  return {
    id,
    size: symbols.length,
    measuredBitsPerSymbol: h,
    distinct: counts.size,
  };
}
