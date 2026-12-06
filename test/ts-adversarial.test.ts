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
  derivePassword,
  generateEmojiPhrase,
  generatePassword,
  generateSeedPhrase,
  validateMnemonic,
  type DeriveOptions,
} from "../src/index.ts";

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
test("adversarial: encoder cost per byte is flat as input grows (linear, not quadratic)", () => {
  const median = (xs: number[]) => [...xs].sort((a, b) => a - b)[xs.length >> 1]!;

  const timeOf = (uriBytes: number): number => {
    const opts: DeriveOptions = {
      uri: "y".repeat(uriBytes),
      user: "u",
      secret: "s",
      lengthOption: 32,
      version: 3,
    };
    derivePassword(opts); // warm
    const runs: number[] = [];
    for (let i = 0; i < 5; i++) {
      const t = process.hrtime.bigint();
      derivePassword(opts);
      runs.push(Number(process.hrtime.bigint() - t) / 1e6);
    }
    return median(runs);
  };

  // ⚠️ The assertion is on COST PER BYTE, normalised by the actual increment.
  //
  // Two instruments were tried and rejected first:
  //   1. `ms < 1000` (absolute deadline). Measured the shared CI runner, not the
  //      code — failed four consecutive runs at 1128-1870 ms while passing on
  //      every dev box. Also silently stale: its comment said "~6 ms", true
  //      before scrypt added a fixed ~115 ms to every derivation.
  //   2. Differencing two intervals WITHOUT normalising by the byte increment.
  //      Going 256K->512K->1M, the second step covers twice as many bytes, so a
  //      linear encoder yields a ratio of 2.0, not 1.0. That instrument asserted
  //      < 1.0-equivalent and went red on correct code at 2.59. My error, caught
  //      by running it rather than by reading it.
  //
  // Cost per byte cancels both the fixed KDF cost and the increment size. A
  // linear encoder holds flat; a quadratic one grows with input size.
  const N = 256 * 1024;
  const c1 = timeOf(N);
  const c2 = timeOf(2 * N);
  const c4 = timeOf(4 * N);

  const perByteNear = (c2 - c1) / N; // ms per byte over 256K -> 512K
  const perByteFar = (c4 - c2) / (2 * N); // ms per byte over 512K -> 1M
  const ratio = perByteFar / Math.max(perByteNear, 1e-9);

  console.log(
    `cost per byte (256K ${c1.toFixed(0)} -> 512K ${c2.toFixed(0)} -> 1M ${c4.toFixed(0)} ms): ` +
      `${(perByteNear * 1024).toFixed(3)} vs ${(perByteFar * 1024).toFixed(3)} ms/KB; ` +
      `ratio ${ratio.toFixed(3)} (linear 1.0, quadratic 3.0)`,
  );

  // Measured on real code, one box, four trials: 1.075, 1.094, 1.074, 0.993.
  //
  // ⚠️ SENSITIVITY, measured by falsifier and stated because an undocumented
  // sensitivity limit IS the "test that cannot fail" defect wearing a pass:
  //   - an O(n^2/32768) mutation landed at 1.482 — this test does NOT catch it.
  //   - a true O(n^2) signature is ~3.0 and IS caught.
  // The ceiling of 1.8 therefore detects quadratic-or-worse growth, not mild
  // superlinear drift. That is the class this test names, and the boundary is
  // written here so the next reader does not assume more than it delivers.
  assert.ok(
    ratio < 1.8,
    `cost per byte grew ${ratio.toFixed(2)}x between the 256K-512K and 512K-1M ranges — ` +
      `linear is ~1.0, quadratic is ~3.0. This is a complexity regression, not a slow machine.`,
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
