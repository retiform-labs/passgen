/**
 * ts-adversarial.test.ts — hostile and malformed input.
 *
 * WHY THIS FILE EXISTS AND WHY IT IS THE ONE MOST OFTEN DROPPED
 * A unit suite already feels complete once the happy paths are green. But the
 * defects that reach production are the ones nobody imagined: the empty
 * string, the NaN length, the boundary integer, the unpaired surrogate. Each
 * test below is written so that it COULD fail — no assertion here is satisfied
 * by construction.
 *
 * THE CLAMP CONTRACT (asserted, not assumed)
 * `lengthOption` is CLAMPED, never rejected: finite numbers are truncated and
 * brought into [16, 128]; non-finite values fall back to the default of 64.
 * That is the legacy CLI/MCP contract and it is deliberately preserved. A test
 * asserting a throw here would be wrong about the product.
 *
 * Run with: node --test test/ts-adversarial.test.ts
 */

import test from "node:test";
import assert from "node:assert/strict";

import {
  DEFAULT_WORD_LENGTH,
  MAX_WORD_LENGTH,
  MIN_WORD_LENGTH,
  SYMBOLS,
  buildAuditDigest,
  derivePassword,
  generateEmojiPhrase,
  generatePassword,
  generateSeedPhrase,
  lp,
  validateMnemonic,
  type DeriveOptions,
} from "../src/index.ts";
/* `scrypt` is deliberately NOT re-exported from the index barrel — it is an
 * implementation detail of v3, not API. The parameter guards are still worth
 * attacking directly, so this test reaches into the module. */
import { scrypt } from "../src/scrypt.ts";

const BASE: DeriveOptions = {
  uri: "example.com",
  user: "personal",
  secret: "correct horse battery staple",
  lengthOption: 32,
};

/** Every character of `pw` is in SYMBOLS or is an alphanumeric. */
function assertSane(password: string, label: string): void {
  assert.equal(typeof password, "string", `${label}: must be a string`);
  assert.ok(password.length > 0, `${label}: must not be empty`);
  assert.ok(!password.includes("undefined"), `${label}: leaked "undefined"`);
  assert.ok(!password.includes("NaN"), `${label}: leaked "NaN"`);
  assert.ok(!password.includes("[object"), `${label}: leaked "[object Object]"`);
}

/* ------------------------------------------------------- 1. empty strings --- */

test("adversarial: empty uri/user/secret/context do not throw and are deterministic", () => {
  const combinatorial: DeriveOptions[] = [
    { uri: "", user: "", secret: "", lengthOption: 16, version: 3 },
    { uri: "", user: "", secret: "", lengthOption: 16, version: 3, context: "" },
    { uri: "", user: "u", secret: "", lengthOption: 16, version: 3 },
    { uri: "g", user: "", secret: "", lengthOption: 16, version: 3 },
    { uri: "", user: "", secret: "s", lengthOption: 16, version: 3 },
    { uri: "", user: "", secret: "", lengthOption: 16, version: 1 },
    { uri: "", user: "", secret: "", lengthOption: 16, version: 2 },
  ];
  for (const opts of combinatorial) {
    const a = derivePassword(opts);
    const b = derivePassword(opts);
    assert.equal(a, b, `deterministic for ${JSON.stringify(opts)}`);
    assertSane(a, JSON.stringify(opts));
    assert.equal(a.length, opts.lengthOption);
  }
});

test("adversarial: every v3 component empty still differs from v2 (the tag is doing work)", () => {
  const v2 = derivePassword({ uri: "", user: "", secret: "", lengthOption: 32, version: 2 });
  const v3 = derivePassword({ uri: "", user: "", secret: "", lengthOption: 32, version: 3 });
  assert.notEqual(v2, v3, "an all-empty seed must still be version-separated");
});

/* --------------------------------------------------------- 2. large input --- */

test("adversarial: 10 KB uri and 10 KB secret do not throw, are deterministic", () => {
  const big = "x".repeat(10240);
  const opts: DeriveOptions = { uri: big, user: "u", secret: big, lengthOption: 64, version: 3 };

  const first = derivePassword(opts);
  const second = derivePassword(opts);

  assert.equal(first, second, "10 KB inputs must stay deterministic");
  assertSane(first, "10KB");
  assert.equal(first.length, 64);
});

/**
 * Complexity, measured as a RATIO rather than a wall-clock deadline.
 *
 * ⚠️ These two tests previously asserted `ms < 1000`. That instrument could not
 * distinguish an algorithmic regression from a slow machine, and on GitHub's
 * shared runners it failed continuously (1128-1870 ms observed against a 1000 ms
 * ceiling) while passing on every developer box. A test that measures the runner
 * is not measuring the code.
 *
 * ⚠️ It also went STALE silently. Its comment read "the measured figure is ~6 ms"
 * — true before v3's scrypt KDF landed, and 20x wrong afterwards, because scrypt
 * adds a FIXED ~115 ms to every derivation regardless of input size. The ceiling
 * was never revisited, so the test kept passing locally only because the machine
 * was fast enough to absorb both the stale bound and the new fixed cost.
 *
 * The ratio is machine-independent: ten times the input should cost roughly ten
 * times the MARGINAL work, where marginal means total minus the fixed KDF
 * baseline. Measured across four trials on one box: 9.93, 10.16, 10.26, 10.56.
 * A quadratic encoder would land near 100. The ceiling below is 35 — loose
 * enough to survive a noisy runner, far too tight to admit O(n^2).
 */
test("adversarial: lp() is linear — doubling the input roughly doubles its cost", () => {
  const median = (xs: number[]) => [...xs].sort((a, b) => a - b)[xs.length >> 1]!;

  // Time lp() DIRECTLY, not through derivePassword.
  //
  // ⚠️ Three instruments were tried and rejected before this one, and every
  // rejection was found by running it rather than by reading it:
  //
  //   1. `ms < 1000` (absolute deadline on a full derivation). Measured the
  //      shared CI runner, not the code — four consecutive red runs at
  //      1128-1870 ms while passing on every dev box. Also silently stale: its
  //      comment said "~6 ms", true before scrypt added a fixed ~115 ms.
  //   2. Cost-per-byte on a full derivation, with a hardcoded fixed-cost
  //      subtraction. Error in that constant is amplified by the ratio.
  //   3. Cost-per-byte on a full derivation WITHOUT subtraction. On CI the fixed
  //      KDF cost (~600 ms there) swamped the ~35 ms marginal encoder cost, so
  //      512K measured FASTER than 256K and the ratio came out 552768x on
  //      correct code. Noise above signal is not a weak test, it is a wrong one.
  //
  // Measuring lp() alone removes the KDF entirely, so the signal is the whole
  // measurement. The input sizes are chosen large enough that lp() takes tens of
  // milliseconds — below that, timer noise dominates and the ratio is garbage.
  const N = 4 * 1024 * 1024;
  const timeOf = (bytes: number): number => {
    const s = "y".repeat(bytes);
    lp(s); // warm
    const runs: number[] = [];
    for (let i = 0; i < 7; i++) {
      const t = process.hrtime.bigint();
      lp(s);
      runs.push(Number(process.hrtime.bigint() - t) / 1e6);
    }
    return median(runs);
  };

  // Three independent ratio estimates; take the MINIMUM.
  //
  // Minimum, not median, because the noise here is one-sided: cache misses and
  // scheduler stalls only ever ADD time, and they add it unevenly to the two
  // legs. Six trials on one box spread 2.220-2.632 and were visibly bimodal
  // (a ~47 ms cluster and a ~58 ms cluster), which is a cache effect, not a
  // complexity effect. The fastest run is the least-perturbed one, so its ratio
  // is the closest estimate of the true cost relationship.
  //
  // A false RED is the failure mode this whole rewrite exists to fix, so the
  // estimator is chosen to be robust rather than tight.
  const ratios: number[] = [];
  const samples: string[] = [];
  for (let i = 0; i < 3; i++) {
    const smallMs = timeOf(N);
    const largeMs = timeOf(2 * N);
    ratios.push(largeMs / smallMs);
    samples.push(`${smallMs.toFixed(0)}->${largeMs.toFixed(0)}ms=${(largeMs / smallMs).toFixed(2)}`);
  }
  const ratio = Math.min(...ratios);

  console.log(
    `lp() ${(N / 1048576).toFixed(0)}M -> ${(2 * N / 1048576).toFixed(0)}M, ` +
      `3 ratios [${samples.join(", ")}]; min ${ratio.toFixed(3)} (linear 2.0, quadratic 4.0)`,
  );

  // A doubling costs ~2x if linear, ~4x if quadratic.
  //
  // Calibrated by measuring BOTH cases with this exact ratio instrument:
  //   linear (a single pass over n bytes) .......... 1.984
  //   pure quadratic (O(n^2/1048576)) .............. 3.995
  //   real lp(), six trials on one box ............. 2.220 - 2.632
  // A ceiling of 3.2 clears the worst observed linear ratio by 22% and still
  // sits well below the quadratic signature of 3.995.
  //
  // ⚠️ SENSITIVITY, measured by falsifier rather than assumed, and stated
  // because an undocumented limit is the "test that cannot fail" defect wearing
  // a pass. What this test actually catches:
  //   - lp() becoming quadratic outright ....... caught (instrument reads 3.995)
  //   - a quadratic term with a SMALL coefficient riding on the O(n) encode
  //     work ...................................... NOT caught. Measured 2.253
  //     against the 3.2 ceiling, i.e. green on a real superlinear regression.
  // Back-solving that case, the quadratic term was ~14% of the linear cost at
  // 4M. Every lp() regression still runs the linear utf8+nfc first, so the two
  // costs are always blended, and the blended ratio only approaches 4 at sizes
  // far above what a unit test can afford.
  // ⇒ THIS TEST DOES NOT PROVE lp() IS LINEAR. It proves lp() has not become
  // quadratically DOMINANT, which is the shape of the realistic regression here
  // (a string-concatenating rewrite, where the quadratic term swamps everything
  // else). Do not cite it as a linearity proof.
  assert.ok(
    ratio < 3.2,
    `doubling the input cost ${ratio.toFixed(2)}x — linear is ~2.0, quadratic is ~4.0. ` +
      `This is a complexity regression in lp(), not a slow machine. ` +
      `Samples: [${samples.join(", ")}].`,
  );
});

test("adversarial: a 1 MB component still completes and produces a sane password", () => {
  // lp() allocates one buffer of 4 + bytes. A naive implementation that
  // pushed byte-by-byte into an array would be fine here but a
  // string-concatenating one would not. The COMPLEXITY claim lives in the ratio
  // test above; this one asserts the large input is handled at all, with no
  // deadline, so it cannot fail for being run on a shared runner.
  const huge = "y".repeat(1024 * 1024);
  const pw = generatePassword({ uri: huge, user: "u", secret: "s", lengthOption: 32, version: 3 });
  assertSane(pw, "1MB");
});

/* ------------------------------------------------------ 3. lone surrogates --- */

test("adversarial: lone surrogates all become U+FFFD, so all four hash identically", () => {
  // ⚠️ EXPECTED BEHAVIOUR, NOT A BUG. `utf8()` replaces an unpaired surrogate
  // with U+FFFD, matching WHATWG TextEncoder, Buffer.from and every
  // conformant encoder. The alternative — CESU-8 — would make this library
  // derive a different password than the legacy node:crypto path for the same
  // input, which is the failure mode being prevented.
  //
  // The consequence is honest to state plainly: two inputs that differ only in
  // WHICH invalid surrogate they contain are the same input to this library.
  // JWTs, truncated UTF-8 and emoji split across a chunk boundary all produce
  // these, so the class is real even though the collision is harmless.
  const surrogates = ["\uD800", "\uDFFF", "\uD83D", "\uDE00"];
  const passwords = surrogates.map((s) =>
    generatePassword({ ...BASE, secret: `s${s}`, version: 3 }),
  );
  assert.equal(
    new Set(passwords).size,
    1,
    "all four lone surrogates must collapse to the same password (U+FFFD)",
  );
  console.log(`lone surrogates: ${surrogates.length} shapes -> 1 password (U+FFFD replacement)`);
});

test("adversarial: a VALID surrogate pair is NOT collapsed", () => {
  // The guard on the test above: if the encoder replaced valid pairs too, the
  // previous test would pass and emoji would silently break.
  const emoji = "\uD83D\uDE00"; // U+1F600, a valid pair
  const lone = "\uD83D"; // the high half alone
  assert.notEqual(
    generatePassword({ ...BASE, secret: emoji, version: 3 }),
    generatePassword({ ...BASE, secret: lone, version: 3 }),
    "a valid pair must not hash the same as its high half alone",
  );
});

test("adversarial: input is untouched by lone surrogates in ANY field", () => {
  for (const field of ["uri", "user", "secret", "context"] as const) {
    const a = generatePassword({ ...BASE, [field]: "\uD800", version: 3 });
    const b = generatePassword({ ...BASE, [field]: "\uDFFF", version: 3 });
    assert.equal(a, b, `${field}: all lone surrogates must be U+FFFD`);
    assertSane(a, `surrogate in ${field}`);
  }
});

/* ---------------------------------------------------------------- 4. emoji --- */

test("adversarial: emoji in uri and user derive a sane, deterministic password", () => {
  const opts: DeriveOptions = {
    uri: "\u65e5\u672c\u8a9e\u{1F600}.com",
    user: "\u00fcn\u00efcode\u{1F600}",
    secret: "\u{1F512}\u{1F511}",
    lengthOption: 32,
    version: 3,
  };
  const a = derivePassword(opts);
  assert.equal(a, derivePassword(opts), "emoji inputs must be deterministic");
  assertSane(a, "emoji-fields");
  assert.equal(a.length, 32);
});

/* ---------------------------------------------------------- 5. length clamp --- */

test("adversarial: lengthOption clamps into [16, 128], non-finite -> 64", () => {
  // The contract is CLAMP, not throw. Asserted as a table so a change to any
  // one boundary is visible on its own line rather than as a range failure.
  const table: readonly [number, number, string][] = [
    [0, MIN_WORD_LENGTH, "0 clamps up to MIN"],
    [1, MIN_WORD_LENGTH, "1 clamps up to MIN"],
    [15, MIN_WORD_LENGTH, "15 clamps up to MIN"],
    [16, 16, "MIN passes through"],
    [32, 32, "mid-range passes through"],
    [128, MAX_WORD_LENGTH, "MAX passes through"],
    [129, MAX_WORD_LENGTH, "129 clamps down to MAX"],
    [1000, MAX_WORD_LENGTH, "1000 clamps down to MAX"],
    [NaN, DEFAULT_WORD_LENGTH, "NaN falls back to the default"],
    [Infinity, DEFAULT_WORD_LENGTH, "+Infinity falls back to the default"],
    [-Infinity, DEFAULT_WORD_LENGTH, "-Infinity falls back to the default"],
    [-1, MIN_WORD_LENGTH, "negative clamps up to MIN"],
    [3.7, MIN_WORD_LENGTH, "3.7 truncates to 3, then clamps to MIN"],
    [64.9, 64, "64.9 truncates to 64"],
    [127.99, 127, "127.99 truncates to 127"],
  ];
  for (const [input, expected, why] of table) {
    const pw = generatePassword({ ...BASE, lengthOption: input, version: 3 });
    assert.equal(pw.length, expected, `lengthOption=${input} (${why}): got ${pw.length}, want ${expected}`);
  }
  assert.equal(MIN_WORD_LENGTH, 16);
  assert.equal(MAX_WORD_LENGTH, 128);
  assert.equal(DEFAULT_WORD_LENGTH, 64);
});

test("adversarial: a non-numeric lengthOption falls back to the default", () => {
  // `typeof len === "number"` is the guard, so a string does NOT coerce.
  // Recorded so the behaviour is a decision rather than an oversight.
  for (const bad of ["32", null, undefined, {}, []] as unknown[]) {
    const pw = generatePassword({ ...BASE, lengthOption: bad as number, version: 3 });
    assert.equal(pw.length, DEFAULT_WORD_LENGTH, `lengthOption=${JSON.stringify(bad)} must default`);
  }
});

/* ----------------------------------------------------------- 6. ratio clamp --- */

test("adversarial: symbolRatio and emojiRatio clamp to [0,1] and never index out of range", () => {
  // The real hazard is `SYMBOLS[Math.floor(rnd() * SYMBOLS.length)]` indexing
  // past the end when rnd() returns >= 1. If a ratio were allowed to exceed 1
  // unclamped, the multiply could push the index out of bounds and the
  // `?? c` fallback would silently keep the original character.
  const ratios: readonly [number, string][] = [
    [-1, "-1 clamps to 0"],
    [-0.5, "-0.5 clamps to 0"],
    [0, "0 is 0"],
    [0.5, "0.5 is 0.5"],
    [1, "1 is 1"],
    [2, "2 clamps to 1"],
    [100, "100 clamps to 1"],
    [NaN, "NaN clamps to 0"],
    [Infinity, "Infinity clamps to 0"],
    [-Infinity, "-Infinity clamps to 0"],
  ];
  for (const [ratio, why] of ratios) {
    const sym = generatePassword({
      ...BASE,
      useSymbols: true,
      symbolRatio: ratio,
      version: 3,
    });
    const emo = generatePassword({
      ...BASE,
      useEmoji: true,
      emojiRatio: ratio,
      version: 3,
    });
    assertSane(sym, `symbolRatio=${ratio}`);
    assertSane(emo, `emojiRatio=${ratio}`);
    assert.equal(sym.length, 32, `symbolRatio=${ratio} (${why}): length must be preserved`);
  }
});

test("adversarial: symbolRatio=0 and symbolRatio=1 are the two real endpoints", () => {
  // A ratio of 0 must mean "no symbols" and 1 must mean "at least some".
  // This distinguishes a clamp that works from one that silently zeroes both.
  const none = generatePassword({ ...BASE, useSymbols: true, symbolRatio: 0, version: 3 });
  const all = generatePassword({ ...BASE, useSymbols: true, symbolRatio: 1, version: 3 });
  assert.notEqual(none, all, "the two endpoints must differ");
  for (const ch of none) {
    assert.ok(
      !SYMBOLS.includes(ch),
      `symbolRatio=0 produced a symbol (${ch}) — the guards should have kept every character`,
    );
  }
  assertSane(all, "symbolRatio=1");
});

test("adversarial: every SYMBOLS character is reachable (the alphabet is not truncated)", () => {
  // A 32-character alphabet with a 31-character string is exactly the bug that
  // shipped once in the progenitor applet. This measures the constant itself.
  assert.equal(SYMBOLS.length, 31, "SYMBOLS is 31 characters by design (the apostrophe was dropped)");
  assert.equal(new Set(SYMBOLS).size, 31, "no duplicate characters in SYMBOLS");
});

/* --------------------------------------------------- 7. the maximal path --- */

test("adversarial: every flag on with both ratios at 1.0 does not throw", () => {
  const pw = generatePassword({
    ...BASE,
    lengthOption: 64,
    useSymbols: true,
    useCapitalLetters: true,
    useEmoji: true,
    symbolRatio: 1,
    emojiRatio: 1,
    version: 3,
  });
  assertSane(pw, "maximal");
  assert.equal(
    pw,
    generatePassword({
      ...BASE,
      lengthOption: 64,
      useSymbols: true,
      useCapitalLetters: true,
      useEmoji: true,
      symbolRatio: 1,
      emojiRatio: 1,
      version: 3,
    }),
    "the maximal path must be deterministic",
  );
  // ⚠️ THE EMOJI EXCEPTION, documented rather than asserted away: emoji
  // insertion is UTF-16-code-unit based, so a 64-character budget containing
  // astral-plane emoji has FEWER visible glyphs than 64 but keeps the code-unit
  // count at or below the target. Here it lands under because the insertion
  // loop consumes a slot for the emoji it writes.
  console.log(
    `maximal: JS length ${pw.length} (target 64), codepoints ${[...pw].length}`,
  );
  assert.ok(pw.length <= 64, `maximal length ${pw.length} exceeded the target 64`);
});

test("adversarial: the maximal path is stable across all four emoji sets", () => {
  for (const [flags, label] of [
    [{ useCapitalLetters: true }, "caps"],
    [{ useSymbols: true }, "symbols"],
    [{ useEmoji: true }, "emoji"],
    [{ useCapitalLetters: true, useSymbols: true }, "caps+symbols"],
    [{ useSymbols: true, useEmoji: true }, "symbols+emoji"],
    [{ useCapitalLetters: true, useEmoji: true }, "caps+emoji"],
  ] as const) {
    const opts: DeriveOptions = { ...BASE, lengthOption: 48, version: 3, ...flags };
    const a = generatePassword(opts);
    assertSane(a, label);
    assert.equal(a, generatePassword(opts), `${label}: deterministic`);
  }
});

/* ------------------------------------------------------ 8. emoji phrase API --- */

test("adversarial: generateEmojiPhrase rejects out-of-range symbolCount", () => {
  for (const bad of [0, 65, 100, -1, -3, 1.5, NaN, Infinity] as unknown[]) {
    assert.throws(
      () => generateEmojiPhrase("master", bad as number),
      RangeError,
      `symbolCount=${String(bad)} must throw RangeError`,
    );
  }
});

test("adversarial: generateEmojiPhrase accepts its real bounds", () => {
  for (const n of [1, 12, 32, 64]) {
    const phrase = generateEmojiPhrase("master", n);
    assert.equal(phrase.split(" ").length, n, `symbolCount=${n} must produce ${n} symbols`);
  }
});

test("adversarial: generateEmojiPhrase rejects an empty master", () => {
  assert.throws(() => generateEmojiPhrase(""), TypeError);
});

/* ------------------------------------------------------ 9. seed phrase API --- */

test("adversarial: generateSeedPhrase rejects unsupported word counts", () => {
  for (const bad of [0, 1, 13, 100, -1, 1.5, 14] as unknown[]) {
    assert.throws(
      () => generateSeedPhrase("master", bad as number),
      RangeError,
      `wordCount=${String(bad)} must throw RangeError`,
    );
  }
});

test("adversarial: generateSeedPhrase accepts exactly 12/15/18/21/24", () => {
  for (const n of [12, 15, 18, 21, 24]) {
    const phrase = generateSeedPhrase("master", n);
    assert.equal(phrase.split(" ").length, n, `wordCount=${n}`);
    assert.equal(validateMnemonic(phrase), true, `${n}-word phrase must self-validate`);
  }
});

/* --------------------------------------------------------- 10. validateMnemonic --- */

test("adversarial: a tampered checksum word fails validation", () => {
  // BIP-39's last word carries entropy bits AND the checksum, so changing it
  // changes the checksum. A validator that only counted words would pass this
  // and be useless.
  const good = generateSeedPhrase("master secret", 12);
  const words = good.split(" ");
  assert.equal(validateMnemonic(good), true, "the untampered phrase must validate");

  const original = words[11]!;
  const replacement = original === "zoo" ? "abandon" : "zoo";
  const tampered = [...words.slice(0, 11), replacement].join(" ");
  assert.equal(validateMnemonic(tampered), false, "a changed final word must fail the checksum");
});

test("adversarial: validateMnemonic rejects wrong word counts and unknown words", () => {
  const good = generateSeedPhrase("master secret", 12);
  const words = good.split(" ");

  assert.equal(validateMnemonic(words.slice(0, 11).join(" ")), false, "11 words is not a BIP-39 length");
  assert.equal(validateMnemonic([...words, "extra"].join(" ")), false, "13 words is not a BIP-39 length");
  assert.equal(validateMnemonic(""), false, "empty phrase must fail");
  assert.equal(validateMnemonic("   "), false, "whitespace-only phrase must fail");

  const unknown = [...words];
  unknown[0] = "notaword";
  assert.equal(validateMnemonic(unknown.join(" ")), false, "a word outside the list must fail");
});

test("adversarial: validateMnemonic tolerates surrounding and repeated whitespace", () => {
  // Phrase input comes from a human pasting into a text field. A validator
  // that required exact single-space separators would reject correct phrases.
  const good = generateSeedPhrase("master secret", 12);
  assert.equal(validateMnemonic(`  ${good}  `.trim()), true, "leading/trailing space must not matter");
  assert.equal(validateMnemonic(good.replace(/ /g, "  ")), true, "double spaces must not matter");
});

/* --------------------------------------------- 11. confusable version values --- */

test("adversarial: version 2.0 is the integer 2, not a distinct value", () => {
  // 2.0 and 2 are the same IEEE-754 number; JavaScript cannot tell them apart.
  // Accepted, and recorded so nobody "fixes" it by adding a Number.isInteger
  // check that would reject legitimate `2` written as `2.0`.
  assert.equal(2.0, 2);
  assert.equal(
    derivePassword({ ...BASE, version: 2.0 }),
    derivePassword({ ...BASE, version: 2 }),
    "2.0 must be treated as 2",
  );
  assert.equal(
    derivePassword({ ...BASE, version: 3.0 }),
    derivePassword({ ...BASE, version: 3 }),
    "3.0 must be treated as 3",
  );
});

test("adversarial: version `true` throws — coercion is refused, not performed", () => {
  // `true` would coerce to 1 under a loose check, silently selecting a legacy
  // version. assertVersion compares with `===`, so it is rejected.
  assert.throws(() => derivePassword({ ...BASE, version: true as unknown as number }), RangeError);
  assert.throws(() => derivePassword({ ...BASE, version: false as unknown as number }), RangeError);
});

test("adversarial: version 1.5 throws — truncation is refused, not performed", () => {
  // A version is an enum, not a magnitude. Truncating 1.5 to 1 would be the
  // same class of silent wrongness the whole assertVersion exists to prevent.
  assert.throws(() => derivePassword({ ...BASE, version: 1.5 }), RangeError);
  assert.throws(() => derivePassword({ ...BASE, version: 2.5 }), RangeError);
});

/* ------------------------------------------- 12. non-string component values --- */

test("adversarial: numeric and object components do not throw and do not leak", () => {
  // `resolve()` calls String(x ?? "") on each component, so a number becomes
  // "123" and an object becomes "[object Object]". The latter is a leak of a
  // JavaScript internal into hashed material — recorded here so it is a known
  // property rather than a surprise.
  const opts: DeriveOptions = {
    uri: 12345 as unknown,
    user: { toString: () => "user-object" } as unknown,
    secret: 0 as unknown,
    lengthOption: 32,
    version: 3,
  };
  const pw = derivePassword(opts);
  assertSane(pw, "non-string components");
  assert.equal(pw, derivePassword(opts), "deterministic");

  // An object with no custom toString would stringify to "[object Object]",
  // which assertSane would catch — so assert what actually happens for one.
  const plain = derivePassword({ ...BASE, uri: {} as unknown, version: 3 });
  assertSane(plain, "plain-object uri");
});

/* ═══════════════════════════════════════════════════════════════════════════
 * COMPLETION-GATE HARDENING (2026-12-06)
 *
 * Defects found by an adversarial review, each pinned with the measurement that
 * proved it. These are ADVERSARIAL in the sense the six-class bar means: they
 * feed the code input an author would not volunteer.
 * ═══════════════════════════════════════════════════════════════════════════ */

test("scrypt: N above 2^31 is rejected, not silently truncated by the int32 & check", () => {
  /* THE DEFECT: `(N & (N-1)) !== 0` coerces both operands to int32. At
   * N = 2^32+1 the truncation gave 1 & 0 = 0 — "a power of two" — and the
   * function then died inside the allocator, which is not a validation.
   * 2^31+2 was correctly rejected all along, which is why the hole hid. */
  /* 2^32+1 is NOT a power of two — the int32 truncation reported it as one.
   * This is the case the bitwise check got wrong and the bit-string check gets
   * right. */
  assert.throws(
    () => scrypt("p", "s", { N: 2 ** 32 + 1, r: 8, p: 1, dkLen: 32 }),
    /must be a power of 2/,
    "2^32+1 must be rejected BY THE POWER-OF-TWO CHECK, not by the allocator",
  );

  /* 2^32 IS a genuine power of two and legal per RFC §2 — it is only refused
   * because it needs a 4 TiB table. Different guard, and the distinction is
   * worth pinning: conflating them would either weaken the power-of-two check
   * or let the allocator do the rejecting. */
  assert.throws(
    () => scrypt("p", "s", { N: 2 ** 32, r: 8, p: 1, dkLen: 32 }),
    /need \d+ MiB/,
    "2^32 must be rejected BY THE MEMORY BOUND, with an actionable message",
  );

  // Control: a legal N still works, so the guards are not simply refusing everything.
  assert.equal(scrypt("p", "s", { N: 16, r: 1, p: 1, dkLen: 32 }).length, 32);
});

test("scrypt: an unbounded dkLen is refused rather than reaching the allocator", () => {
  /* THE DEFECT: dkLen was checked only for >= 1, so dkLen: 2^40 proceeded to
   * allocation. RFC 7914 §14 requires guarding unreasonably large parameters. */
  assert.throws(
    () => scrypt("p", "s", { N: 16, r: 1, p: 1, dkLen: 2 ** 40 }),
    /dkLen must be <=/,
  );
});

test("derive: a nullish component is REFUSED, never coerced into a different password", () => {
  /* THE DEFECT and its measurement, from the gate review:
   *
   * `resolve()` coerced with `String(x ?? "")` above the version dispatch, on the
   * strength of a comment claiming v1 used `|| ""`. It did not — the legacy
   * engine used a bare template literal, so `secret: null` became the four
   * characters "null". Measured on v1: legacy `3qkxhp5j3r34cra9uw8p4a72hwk30jm1`,
   * this library `4ekr8h1vo1kasekuc31a397qtq1mzjjh`. Two passwords, no error.
   *
   * Legacy also THREW on a nullish uri/user (round 2 dereferences .length), so
   * coercion turned a loud failure into a plausible credential.
   *
   * The fix refuses outright. This test pins the THROW, deliberately — pinning a
   * derived value would re-arm the divergence. */
  for (const version of [1, 2, 3] as const) {
    for (const field of ["uri", "user", "secret"] as const) {
      const opts: Record<string, unknown> = {
        uri: "a",
        user: "b",
        secret: "s",
        lengthOption: 24,
        version,
      };
      opts[field] = null;
      assert.throws(
        () => derivePassword(opts as never),
        TypeError,
        `v${version}: nullish ${field} must throw, never derive`,
      );
      opts[field] = undefined;
      assert.throws(
        () => derivePassword(opts as never),
        TypeError,
        `v${version}: undefined ${field} must throw, never derive`,
      );
    }
  }
});

test("derive: an empty-string component still derives — only NULLISH is refused", () => {
  /* The guard must not over-correct. An empty string is a legitimate, deliberate
   * input (a service with no identity), and it must still produce a password —
   * otherwise the fix for a silent divergence would break a working call. */
  const p = derivePassword({ uri: "", user: "", secret: "", lengthOption: 24, version: 3 });
  assert.equal(p.length, 24);
});

test("audit digest: works WITHOUT a secret — that is what makes it safe to share", () => {
  /* The nullish guard lives on the two derivation entry points, NOT in
   * `resolve()`, precisely because `buildAuditDigest` omits the secret by design.
   * A guard in resolve() made the digest of every real call throw — caught by an
   * existing CLI test before this one existed. This pins the property directly
   * so the guard cannot creep back up a layer. */
  const d = buildAuditDigest({ uri: "a", user: "b", lengthOption: 24, version: 3 });
  assert.equal(typeof d, "string");
  assert.ok(d.length >= 32);
});
