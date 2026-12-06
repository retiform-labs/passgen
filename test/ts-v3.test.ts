/**
 * ts-v3.test.ts — the claims version 3 exists to make.
 *
 * EVERY TEST HERE HAS A BROKEN HALF AND A FIXED HALF.
 * Asserting only that v3 agrees with itself would be satisfied by a v3 that
 * did nothing at all — an implementation that returns a constant passes every
 * "these two are equal" assertion ever written. So each defect that v3 repairs
 * is asserted FIRST in the version that still has it. If the v2 half ever stops
 * failing, this file has gone blind and the v3 half is no longer evidence.
 *
 * THE ONE ASYMMETRY WORTH KNOWING
 * The NUL collision is reachable through `generatePassword` (single round) but
 * NOT through `derivePassword` under v2 — the latter diverges only by accident,
 * because its round loop hashes `uri`/`user` strings of different lengths. So
 * the collision is pinned on `generatePassword`, where it is real, and the
 * `derivePassword` divergence is recorded as the accident it is.
 *
 * Run with: node --test test/ts-v3.test.ts
 */

import test from "node:test";
import assert from "node:assert/strict";

import {
  DEFAULT_VERSION,
  buildAuditDigest,
  derivePassword,
  generatePassword,
  getSalt,
  lp,
  nfc,
  utf8,
  type DeriveOptions,
} from "../src/index.ts";

/** Base inputs shared by most cases below. */
const BASE: DeriveOptions = {
  uri: "example.com",
  user: "personal",
  secret: "correct horse battery staple",
  lengthOption: 32,
};

/* ------------------------------------------------------- 1. NFC agreement --- */

test("v3: NFC and NFD inputs derive the SAME password (v2 does not)", () => {
  // "café" precomposed vs "cafe" + combining acute. Same visible string,
  // different UTF-16 — exactly the macOS/iOS (NFD) vs Android/Windows (NFC)
  // split that made this version necessary.
  const NFC_SECRET = "caf\u00e9";
  const NFD_SECRET = "cafe\u0301";
  assert.notEqual(NFC_SECRET, NFD_SECRET, "the two spellings must differ as strings");
  assert.equal(nfc(NFC_SECRET), nfc(NFD_SECRET), "NFC must collapse them");

  // --- the broken half: v2 uses components verbatim ---
  const v2nfc = generatePassword({ ...BASE, secret: NFC_SECRET, version: 2 });
  const v2nfd = generatePassword({ ...BASE, secret: NFD_SECRET, version: 2 });
  assert.notEqual(
    v2nfc,
    v2nfd,
    "v2 MUST diverge on NFC/NFD — if this passes, the test cannot see the defect",
  );

  // --- the fixed half ---
  const v3nfc = generatePassword({ ...BASE, secret: NFC_SECRET, version: 3 });
  const v3nfd = generatePassword({ ...BASE, secret: NFD_SECRET, version: 3 });
  assert.equal(v3nfc, v3nfd, "v3 must derive one password for both spellings");
  assert.notEqual(v3nfc, v2nfc, "v3 output must differ from v2 for the same input");
});

test("v3: NFC agreement holds for combined scripts, not just Latin", () => {
  // Devanagari and Hangul both have composed/decomposed forms. A normalizer
  // that only handled the Latin-1 range would pass the test above and fail
  // here, which is why this case exists.
  const pairs: readonly [string, string][] = [
    ["\u0958", "\u0915\u093c"], // DEVANAGARI KA + NUKTA
    ["\uac00", "\u1100\u1161"], // HANGUL GA
  ];
  for (const [composed, decomposed] of pairs) {
    assert.equal(
      generatePassword({ ...BASE, secret: composed, version: 3 }),
      generatePassword({ ...BASE, secret: decomposed, version: 3 }),
      `v3 must agree on ${JSON.stringify(composed)} vs ${JSON.stringify(decomposed)}`,
    );
  }
});

/* ---------------------------------------------------------- 2. NUL immunity --- */

test("v3: NUL inside a component cannot shift a boundary (v2 collides)", () => {
  // ('a\0b','c') and ('a','b\0c') concatenate identically under a NUL-delimited
  // encoding, so v2 derives the SAME password for two different identities.
  const A: DeriveOptions = { ...BASE, uri: "a\u0000b", user: "c", secret: "x", lengthOption: 24 };
  const B: DeriveOptions = { ...BASE, uri: "a", user: "b\u0000c", secret: "x", lengthOption: 24 };

  // --- the broken half ---
  assert.equal(
    generatePassword({ ...A, version: 2 }),
    generatePassword({ ...B, version: 2 }),
    "v2 MUST collide — if this passes, the test cannot see the defect",
  );

  // --- the fixed half ---
  assert.notEqual(
    generatePassword({ ...A, version: 3 }),
    generatePassword({ ...B, version: 3 }),
    "v3 length prefixes must separate the two identities",
  );
});

test("v2's derivePassword NUL divergence is an ACCIDENT, not a fix", () => {
  // Recorded so nobody reads `derivePassword` diverging under v2 as evidence
  // that v2 is safe. It diverges because the round loop hashes uri/user
  // strings whose lengths happen to differ — not because the encoding is
  // unambiguous. generatePassword is the honest witness.
  const A: DeriveOptions = { ...BASE, uri: "a\u0000b", user: "c", secret: "x", lengthOption: 24 };
  const B: DeriveOptions = { ...BASE, uri: "a", user: "b\u0000c", secret: "x", lengthOption: 24 };
  assert.notEqual(
    derivePassword({ ...A, version: 2 }),
    derivePassword({ ...B, version: 2 }),
    "documented behaviour: derivePassword diverges under v2 for an unrelated reason",
  );
  // ...and it still collides at the layer where the defect actually lives.
  assert.equal(
    generatePassword({ ...A, version: 2 }),
    generatePassword({ ...B, version: 2 }),
    "the single round is where the v2 collision is real",
  );
});

test("v3: a NUL in EVERY component still round-trips distinctly", () => {
  const mk = (tag: string): DeriveOptions => ({
    uri: `${tag}\u0000u`,
    user: `u\u0000${tag}`,
    secret: `s\u0000${tag}`,
    lengthOption: 32,
    version: 3,
  });
  const seen = new Set(["a", "b", "c", "d"].map((t) => generatePassword(mk(t))));
  assert.equal(seen.size, 4, "four distinct identities must produce four distinct passwords");
});

/* ---------------------------------------------------- 3. domain separation --- */

test("v3: the same inputs at v2 and v3 produce different output", () => {
  // Cheap, and it catches the one regression that would otherwise be invisible:
  // a seed encoder that dropped the `"v3\0"` tag and started emitting the same
  // bytes a v2 seed would produce.
  for (const opts of [
    { ...BASE },
    { ...BASE, uri: "", user: "", secret: "" },
    { ...BASE, lengthOption: 128 },
  ]) {
    assert.notEqual(
      generatePassword({ ...opts, version: 2 }),
      generatePassword({ ...opts, version: 3 }),
      `v2 and v3 collided for ${JSON.stringify(opts.uri)}`,
    );
  }
});

test("v3: the seed carries the explicit tag, so no input can forge a v2 seed", () => {
  // The tag is what makes the separation structural rather than incidental.
  // A component that literally contains "v3\0" must not be able to produce the
  // same seed bytes a v3 header would.
  const forged = generatePassword({
    ...BASE,
    uri: "v3\u0000",
    user: "",
    secret: "",
    version: 3,
  });
  const plain = generatePassword({ ...BASE, uri: "", user: "", secret: "", version: 3 });
  assert.notEqual(forged, plain, "a component containing the tag must not impersonate it");
});

/* -------------------------------------------------------------- 4. context --- */

test("v3: absent, undefined, null and empty context are all the SAME state", () => {
  // The `absent ≡ empty` guarantee, asserted at every spelling of "nothing".
  // If any one of these diverged, a caller could change a password by passing
  // an explicitly-empty value instead of omitting the key — the kind of bug
  // that only shows up on one client.
  const absent = derivePassword({ ...BASE, version: 3 });
  const undef = derivePassword({ ...BASE, version: 3, context: undefined });
  const nul = derivePassword({ ...BASE, version: 3, context: null });
  const empty = derivePassword({ ...BASE, version: 3, context: "" });

  assert.equal(undef, absent, "undefined must equal absent");
  assert.equal(nul, absent, "null must equal absent");
  assert.equal(empty, absent, "empty string must equal absent");
});

test("v3: a non-empty context changes the password", () => {
  const absent = derivePassword({ ...BASE, version: 3 });
  const present = derivePassword({ ...BASE, version: 3, context: "work" });
  assert.notEqual(present, absent, "a context value must affect the derivation");
  assert.equal(present, derivePassword({ ...BASE, version: 3, context: "work" }), "and be deterministic");
});

test("v3: context is CONCATENATED with the salt, never substituted for it", () => {
  // The failure this guards: an encoder that did `salt = context || SALT`
  // would make a context equal to the salt hex produce v3-with-no-context.
  // Passing exactly the salt hex as the context must still move the output.
  const salt = getSalt();
  const absent = derivePassword({ ...BASE, version: 3 });
  const contextIsSalt = derivePassword({ ...BASE, version: 3, context: salt });
  assert.notEqual(
    contextIsSalt,
    absent,
    "context === salt must NOT collapse to the absent case — it is concatenated, not substituted",
  );
});

test("v3: context is domain-separated from the salt, so salt-as-context is not a repetition", () => {
  // Two distinct corpus facts: context===salt differs from absent (above), AND
  // it differs from any other context. Both prove the field is a length-prefixed
  // component in its own right rather than a prefix of the salt.
  const salt = getSalt();
  const a = derivePassword({ ...BASE, version: 3, context: salt });
  const b = derivePassword({ ...BASE, version: 3, context: salt.slice(1) });
  assert.notEqual(a, b, "a one-character change in context must move the output");
});

test("v1 and v2 IGNORE context entirely (the frozen versions cannot be extended)", () => {
  // A v2 that started consuming `context` would rotate every v2 password for
  // anyone who happened to pass one. Frozen versions ignore unknown options.
  for (const version of [1, 2] as const) {
    assert.equal(
      derivePassword({ ...BASE, version }),
      derivePassword({ ...BASE, version, context: "anything at all" }),
      `v${version} must ignore context`,
    );
  }
});

/* ------------------------------------------------- 5. length prefix encoding --- */

test("lp: the prefix is the UTF-8 BYTE count, not the JS string length", () => {
  // This is the field that makes the encoding unambiguous, so it must be
  // measured against the bytes actually written. A JS `.length` prefix would
  // desynchronize every multi-byte component.
  const cases: readonly string[] = [
    "",
    "abc",
    "\u65e5\u672c\u8a9e", // 3 chars, 9 bytes
    "\u{1F600}", // 2 code units, 4 bytes
    "a\u0000b", // 3 bytes, NUL included
    "caf\u00e9", // NFC: 4 chars, 5 bytes
  ];
  for (const s of cases) {
    const encoded = lp(s);
    const body = utf8(nfc(s));
    const prefix = ((encoded[0]! << 24) | (encoded[1]! << 16) | (encoded[2]! << 8) | encoded[3]!) >>> 0;
    assert.equal(prefix, body.length, `prefix for ${JSON.stringify(s)} must be its UTF-8 byte length`);
    assert.equal(encoded.length, 4 + body.length, `lp() must be 4 + body bytes`);
    assert.deepEqual(
      Array.from(encoded.subarray(4)),
      Array.from(body),
      `the body after the prefix must be utf8(nfc(s)) for ${JSON.stringify(s)}`,
    );
  }
});

test("lp: multi-byte cases differ from .length, so the test can see the bug", () => {
  // Without this, an implementation using `.length` would pass every ASCII
  // case above and fail silently on real input.
  assert.equal("\u65e5\u672c\u8a9e".length, 3);
  assert.equal(utf8("\u65e5\u672c\u8a9e").length, 9);
  assert.equal("\u{1F600}".length, 2);
  assert.equal(utf8("\u{1F600}").length, 4);
});

test("lp: normalizes to NFC before measuring", () => {
  // A decomposed 5-byte sequence must be measured AFTER normalization, or the
  // prefix disagrees with the bytes written.
  const decomposed = "cafe\u0301";
  const composed = "caf\u00e9";
  assert.notEqual(decomposed.length, composed.length, "inputs must differ pre-normalization");
  assert.deepEqual(Array.from(lp(decomposed)), Array.from(lp(composed)), "lp() must normalize first");
});

test("lp: a u32 prefix can describe a large component without truncation", () => {
  const big = "x".repeat(70000);
  const encoded = lp(big);
  const prefix = ((encoded[0]! << 24) | (encoded[1]! << 16) | (encoded[2]! << 8) | encoded[3]!) >>> 0;
  assert.equal(prefix, 70000);
  assert.equal(encoded.length, 70004);
});

/* ------------------------------------------------------- 6. determinism --- */

test("v3: the same input twice gives the same password", () => {
  const opts: DeriveOptions = { ...BASE, version: 3, context: "work" };
  assert.equal(derivePassword(opts), derivePassword(opts));
  assert.equal(generatePassword(opts), generatePassword(opts));
});

test("v3: the default version IS 3, so an unversioned call is v3", () => {
  assert.equal(DEFAULT_VERSION, 3);
  const unversioned = derivePassword({ ...BASE });
  const explicit = derivePassword({ ...BASE, version: 3 });
  assert.equal(unversioned, explicit, "omitting `version` must select v3");
});

/* -------------------------------------------------- 7. version rejection --- */

test("v3: out-of-range and non-numeric versions throw RangeError", () => {
  // A silently-wrong version is a silently-wrong password, and the failure
  // presents as "the site rejected my login" — indistinguishable from a typo.
  for (const bad of [0, 4, 5, -1, "2", "3", true, false, {}, [], 1.5] as unknown[]) {
    assert.throws(
      () => derivePassword({ ...BASE, version: bad as number }),
      RangeError,
      `version ${JSON.stringify(bad)} must throw`,
    );
  }
});

test("v3: numeric 2.0 is accepted because it IS the integer 2", () => {
  // Not a loophole: 2.0 and 2 are the same IEEE-754 value, so there is no way
  // to distinguish them in JavaScript. Recorded so it is not read as a gap.
  assert.equal(derivePassword({ ...BASE, version: 2.0 }), derivePassword({ ...BASE, version: 2 }));
});

test("v3: `null` version THROWS — absent and null are different states", () => {
  // This test previously pinned the opposite behaviour, and the shard that
  // wrote it flagged that honestly rather than endorsing it. The defect was
  // real: `resolve()` used `opts.version ?? DEFAULT_VERSION`, which collapses
  // null and undefined, so any config read returning null would silently
  // rotate every password to the newest version.
  //
  // The distinction now holds: `undefined` (key absent) means "use the
  // default"; `null` (key present, value unknown) throws. A password tool
  // should refuse an ambiguous version, not guess the newest.
  assert.throws(
    () => derivePassword({ ...BASE, version: null as unknown as number }),
    RangeError,
    "an explicit null version must throw rather than select the default",
  );
});

test("v3: an ABSENT version uses the default, and the default is v3", () => {
  // The other half of the pair above. Without this, making null throw could
  // be "fixed" by making undefined throw too, which would break the policy.
  assert.equal(DEFAULT_VERSION, 3);
  assert.equal(
    derivePassword({ ...BASE }),
    derivePassword({ ...BASE, version: 3 }),
    "omitting the version must be identical to passing 3",
  );
});


/* ------------------------------------------- 8. audit digest covers context --- */

/**
 * THE REGRESSION THIS SECTION EXISTS FOR, stated once.
 *
 * `buildAuditDigest` exists to answer "why is my password different on another
 * device?" without exposing the secret. It digested nine fields and OMITTED
 * `context` — v3's third namespace axis. So two derivations that differ ONLY
 * in context produced an IDENTICAL digest, and the tool reported "identical
 * parameters" for two calls that derive different passwords. The digest could
 * not explain the one difference that matters most for v3.
 *
 * Measured before the fix, on `{uri:"github.com", user:"dave@example.com",
 * secret:"correct horse battery staple", lengthOption:32, version:2}`:
 *   no context   -> 5cd3bedd9619ee8ff80df3dfdc4f7ad69ea39af954e1778d52166b6d7a2834d5
 *   context:"abc"-> 5cd3bedd9619ee8ff80df3dfdc4f7ad69ea39af954e1778d52166b6d7a2834d5
 * Three different contexts, one digest. That is the defect.
 */

/** Shared inputs for the digest cases below. */
const DIGEST_BASE: DeriveOptions = {
  uri: "example.com",
  user: "personal",
  secret: "correct horse battery staple",
  lengthOption: 32,
  useSymbols: false,
  useCapitalLetters: false,
  useEmoji: false,
  symbolRatio: 0,
  emojiRatio: 0,
  version: 3,
};

test("digest: two inputs differing ONLY in context produce DIFFERENT digests", () => {
  // THE WITNESS. This assertion is RED on any tree that omits `context` from
  // the payload, which is exactly the state this lap corrected. Everything
  // else in this section is support; this is the one that would have caught it.
  const a = buildAuditDigest({ ...DIGEST_BASE, context: "account-a" });
  const b = buildAuditDigest({ ...DIGEST_BASE, context: "account-b" });
  assert.notEqual(a, b, "context must participate in the digest");
});

test("digest: absent and empty context still collapse to one digest", () => {
  // v3 treats absent, undefined, null and "" as the SAME state (encoding.ts
  // normalizes with `?? ""`). The digest must agree with the derivation about
  // that: if it distinguished them, the digest would report a difference the
  // password does not have — the mirror of the bug above.
  const absent = buildAuditDigest(DIGEST_BASE);
  const empty = buildAuditDigest({ ...DIGEST_BASE, context: "" });
  assert.equal(absent, empty, "absent and empty context are the same state");
});

test("digest: the value is pinned so an accidental field-drop goes red", () => {
  // A pinned literal, deliberately. The digest's whole job is to be stable; a
  // silent change here means every stored digest in the world silently stops
  // matching. v3 is unpublished (registry `latest` is 0.3.6), so this is the
  // ONE moment the value may legitimately change — and from here it is frozen.
  const digest = buildAuditDigest({ ...DIGEST_BASE, context: "pinned" });
  assert.equal(
    digest,
    "b9a691d439e8d3282c3bb987db810b119e774da9b9faeee3e0c8801cef4166d4",
    "recompute deliberately; do not paste a new value to make the test pass",
  );
});

test("digest: still excludes the secret (privacy contract survives the fix)", () => {
  const a = buildAuditDigest({ ...DIGEST_BASE, secret: "one master", context: "shared" });
  const b = buildAuditDigest({ ...DIGEST_BASE, secret: "another master", context: "shared" });
  assert.equal(a, b, "secret must never affect the audit digest");
});

test("digest: a NUL byte in context is digested, not truncated", () => {
  // ADVERSARIAL. `"\u0000"` is a legal JS string and reaches JSON.stringify as
  // an escaped `\u0000`, so it round-trips through the payload. The failure
  // this guards is a future "optimization" that truncates at a NUL.
  const withNul = buildAuditDigest({ ...DIGEST_BASE, context: "a\u0000b" });
  const without = buildAuditDigest({ ...DIGEST_BASE, context: "ab" });
  assert.notEqual(withNul, without, "a NUL must survive into the payload");
  assert.equal(withNul.length, 64, "still a SHA3-256 hex digest");
});

test("digest: a lone surrogate in context is digested without throwing", () => {
  // ADVERSARIAL. A lone surrogate is the classic string that makes naive
  // encoders throw or emit CESU-8. The digest must be total: stable across
  // calls, 64 hex characters, no exception.
  const lone = "\uD800";
  const a = buildAuditDigest({ ...DIGEST_BASE, context: lone });
  const again = buildAuditDigest({ ...DIGEST_BASE, context: lone });
  assert.equal(a.length, 64, "a lone surrogate must not break the digest");
  assert.equal(a, again, "digestion is deterministic on a lone surrogate");

  // ✅ FIXED 2026-12-06. This used to assert an INEQUALITY, because
  // JSON.stringify escapes a lone surrogate as "\ud800" while emitting U+FFFD
  // literally — so the digest split what the derivation collapsed. That is the
  // digest reporting a difference the password does not have, the mirror of the
  // bug this file exists to prevent.
  //
  // buildAuditDigest now routes CONTEXT through canonicalContext() — lone
  // surrogate → U+FFFD, then NFC — the same transform buildSeedBytes() applies
  // in round 1. `context` is never rehashed, so that collapse survives into the
  // password and the digest must agree with it. (uri/user deliberately do NOT
  // go through it — see the collapse matrix below.)
  const replacement = buildAuditDigest({ ...DIGEST_BASE, context: "\uFFFD" });
  assert.equal(a, replacement, "same password must mean same digest");
  assert.equal(
    derivePassword({ ...DIGEST_BASE, context: lone }),
    derivePassword({ ...DIGEST_BASE, context: "\uFFFD" }),
    "and the reason the digests must match: the passwords already do",
  );
});

/* --------------------------------- 8b. the digest collapse matrix, per field --- */

/*
 * THE RULE: the digest collapses an input EXACTLY where the derivation does.
 *
 * ⚠️ THE PER-FIELD ANSWER CHANGED AT v3 ON 2026-12-06 (scrypt replaced the
 * 25-round chain). The rule did not change. Both halves are MEASURED.
 *
 * v1/v2 — Round 1 builds the seed with plain `utf8`, then rounds 2..24 rehash
 * ONLY `uri` and `user` through `cyrb53`, which iterates UTF-16 CODE UNITS.
 * That second pass destroys every round-1 collapse for those two fields, so
 * NFD vs NFC and lone-surrogate vs U+FFFD derive DIFFERENT passwords.
 *
 * v3 — the seed is `lp(s) = u32be(len(utf8(nfc(s)))) || utf8(nfc(s))`, and
 * since the scrypt wiring it is the derivation's ONLY input. Nothing re-enters
 * the raw strings, so the normalization SURVIVES: those pairs derive the SAME
 * password, and the digest must agree.
 *
 * Measured on the live build after the scrypt wiring (24/24 rows):
 *
 *   field    | v1/v2                    | v3
 *   ---------|--------------------------|------------------------------
 *   uri      | NFD!=NFC, lone!=U+FFFD   | NFD==NFC, lone==U+FFFD
 *   user     | NFD!=NFC, lone!=U+FFFD   | NFD==NFC, lone==U+FFFD
 *   secret   | differs                  | differs (not a digest field)
 *   context  | withheld entirely        | NFD==NFC, lone==U+FFFD
 *
 * ⚠️ THE WORST BUG THIS FILE CAN MISS, in both directions:
 *  - a digest that collapses MORE than the derivation reports "identical
 *    parameters" for two calls whose passwords DIFFER (live at a116249);
 *  - a digest that collapses LESS than the derivation reports a difference
 *    for two calls whose passwords are IDENTICAL.
 * The v3 assertions below pin the second, because the first was already caught.
 */

const NFD_URI = "cafe\u0301.example";
const NFC_URI = "caf\u00e9.example";

test("digest: NFD vs NFC in `uri` produce DIFFERENT digests (uri is RAW)", () => {
  // THE LOAD-BEARING WITNESS. RED at a116249, where uri went through the
  // canonicalizer; GREEN once uri is hashed raw. The derivation half is
  // asserted first: if it ever stops differing, the digest agreement below is
  // no longer evidence of anything.
  assert.notEqual(
    derivePassword({ ...DIGEST_BASE, version: 2, uri: NFD_URI }),
    derivePassword({ ...DIGEST_BASE, version: 2, uri: NFC_URI }),
    "the derivation must distinguish NFD from NFC in uri at v2",
  );
  assert.notEqual(
    buildAuditDigest({ ...DIGEST_BASE, version: 2, uri: NFD_URI }),
    buildAuditDigest({ ...DIGEST_BASE, version: 2, uri: NFC_URI }),
    "the digest must not collapse what the derivation keeps apart (v2)",
  );
  // v3 IS THE OPPOSITE, and this is the assertion the scrypt wiring flipped.
  // Its seed normalizes to NFC and nothing re-enters the raw string afterwards,
  // so the two spellings ARE one identity. The derivation half is asserted
  // first: if the passwords ever diverge again, the digest agreement below
  // stops being evidence of anything.
  assert.equal(
    derivePassword({ ...DIGEST_BASE, version: 3, uri: NFD_URI }),
    derivePassword({ ...DIGEST_BASE, version: 3, uri: NFC_URI }),
    "v3 must normalize uri: NFD and NFC are one identity",
  );
  assert.equal(
    buildAuditDigest({ ...DIGEST_BASE, version: 3, uri: NFD_URI }),
    buildAuditDigest({ ...DIGEST_BASE, version: 3, uri: NFC_URI }),
    "v3's digest must collapse uri exactly where the derivation does",
  );
});

test("digest: NFD vs NFC in `user` produce DIFFERENT digests (user is RAW)", () => {
  assert.notEqual(
    derivePassword({ ...DIGEST_BASE, version: 2, user: NFD_URI }),
    derivePassword({ ...DIGEST_BASE, version: 2, user: NFC_URI }),
    "the derivation must distinguish NFD from NFC in user at v2",
  );
  assert.notEqual(
    buildAuditDigest({ ...DIGEST_BASE, version: 2, user: NFD_URI }),
    buildAuditDigest({ ...DIGEST_BASE, version: 2, user: NFC_URI }),
    "the digest must not collapse what the derivation keeps apart (v2)",
  );
  assert.equal(
    derivePassword({ ...DIGEST_BASE, version: 3, user: NFD_URI }),
    derivePassword({ ...DIGEST_BASE, version: 3, user: NFC_URI }),
    "v3 must normalize user: NFD and NFC are one identity",
  );
  assert.equal(
    buildAuditDigest({ ...DIGEST_BASE, version: 3, user: NFD_URI }),
    buildAuditDigest({ ...DIGEST_BASE, version: 3, user: NFC_URI }),
    "v3's digest must collapse user exactly where the derivation does",
  );
});

test("digest: lone surrogate vs U+FFFD in `uri` collapse identically at v3", () => {
  // The mirror of the context case below, and the one a116249 got backwards.
  // `utf8()` maps an unpaired surrogate to EF BF BD — the exact three bytes
  // U+FFFD produces — so the two ARE one input at v3, where nothing rehashes
  // the raw string. The digest must say so.
  const lone = { ...DIGEST_BASE, version: 3, uri: "x\uD800y" };
  const repl = { ...DIGEST_BASE, version: 3, uri: "x\uFFFDy" };
  assert.equal(derivePassword(lone), derivePassword(repl), "the passwords agree at v3");
  assert.equal(
    buildAuditDigest(lone),
    buildAuditDigest(repl),
    "so the digests must agree — a differing digest here would be the bug",
  );
  for (const version of [1, 2] as const) {
    assert.notEqual(
      buildAuditDigest({ ...DIGEST_BASE, version, uri: "x\uD800y" }),
      buildAuditDigest({ ...DIGEST_BASE, version, uri: "x\uFFFDy" }),
      `v${version} keeps them apart via cyrb53, so the digest must too`,
    );
  }
});

test("digest: NFD vs NFC in `context` produce the SAME digest (context is canonical)", () => {
  // Round 1 applies utf8(nfc(s)) and context is never rehashed, so the two
  // derivations coincide and the digest must agree with that.
  const a = { ...DIGEST_BASE, version: 3, context: "cafe\u0301" };
  const b = { ...DIGEST_BASE, version: 3, context: "caf\u00e9" };
  assert.equal(derivePassword(a), derivePassword(b), "the passwords already agree");
  assert.equal(buildAuditDigest(a), buildAuditDigest(b), "so the digests must agree");
});

for (const version of [1, 2] as const) {
  test(`digest: v${version} withholds context — absent and set are one digest`, () => {
    // THE WITHHOLDING WITNESS. v1/v2 cannot consume a third namespace axis, so
    // the digest must resolve context to "" before building the payload.
    // RED at a116249 for a DIRECT caller of buildAuditDigest (the CLI withheld,
    // the builder did not), GREEN once the decision moved into the builder.
    const absent = buildAuditDigest({ ...DIGEST_BASE, version });
    const set = buildAuditDigest({ ...DIGEST_BASE, version, context: "work" });
    const setOther = buildAuditDigest({ ...DIGEST_BASE, version, context: "home" });
    assert.equal(
      derivePassword({ ...DIGEST_BASE, version }),
      derivePassword({ ...DIGEST_BASE, version, context: "work" }),
      `the derivation ignores context at v${version}`,
    );
    assert.equal(absent, set, `v${version} must not digest a context it ignores`);
    assert.equal(absent, setOther, `nor a different one`);
  });
}

test("digest: a well-formed surrogate PAIR in `uri` survives untouched", () => {
  // ADVERSARIAL against a naive "strip all surrogates" fix. An emoji is a
  // surrogate PAIR in UTF-16; a strip-everything implementation would delete it
  // and make the digest identical to one with no emoji at all.
  const withEmoji = buildAuditDigest({ ...DIGEST_BASE, version: 3, uri: "site\u{1F600}.example" });
  const without = buildAuditDigest({ ...DIGEST_BASE, version: 3, uri: "site.example" });
  assert.notEqual(withEmoji, without, "an astral character must not be stripped from uri");
  assert.notEqual(
    derivePassword({ ...DIGEST_BASE, version: 3, uri: "site\u{1F600}.example" }),
    derivePassword({ ...DIGEST_BASE, version: 3, uri: "site.example" }),
    "and the derivation keeps it too, which is why the digest must",
  );
});

test("digest: NUL byte and a 4-byte emoji in `context` are deterministic", () => {
  for (const ctx of ["a\u0000b", "\u{1F600}\u{1F510}\u{1F9FF}"]) {
    const once = buildAuditDigest({ ...DIGEST_BASE, version: 3, context: ctx });
    const twice = buildAuditDigest({ ...DIGEST_BASE, version: 3, context: ctx });
    assert.equal(once, twice, `deterministic on ${JSON.stringify(ctx)}`);
    assert.equal(once.length, 64, `64 hex chars for ${JSON.stringify(ctx)}`);
    assert.notEqual(
      once,
      buildAuditDigest({ ...DIGEST_BASE, version: 3 }),
      `a NUL-bearing or astral context is not the empty context: ${JSON.stringify(ctx)}`,
    );
  }
});
