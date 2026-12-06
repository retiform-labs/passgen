/**
 * ts-conformance.test.ts — the frozen-vector gate, driven through the
 * TypeScript API.
 *
 * WHY THIS FILE IS SEPARATE FROM conformance.test.js
 * That file proves the 0.3.6 JavaScript still derives what 0.3.6 derived.
 * This one proves the 0.4.0 TypeScript derives the same thing. Two
 * implementations that disagree about a frozen version are not two
 * implementations of the same algorithm, and the corpus is the only
 * instrument that can tell.
 *
 * THE VERSION PIN — the critical difference from the JS file
 * The corpus was generated from @retiform/passgen@0.3.6, where version 2 was
 * the DEFAULT. In 0.4.0 the default is version 3. A naive port would therefore
 * call the corpus cases with no `version` key and get v3 output, and every
 * frozen vector would "fail" — which is a bug in the TEST, not in the code.
 *
 * So every derivation case that omits `version` is pinned to 2 by `pinV2`.
 * `pinV2` can only ever be a no-op if DEFAULT_VERSION were still 2, so the
 * file also asserts DEFAULT_VERSION === 3 AND that an unpinned corpus case no
 * longer matches. The pin is proven load-bearing rather than assumed.
 *
 * Run with: node --test test/ts-conformance.test.ts
 */

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  DEFAULT_VERSION,
  EMOJI_SETS,
  derivePassword,
  estimateEmojiPhraseEntropy,
  estimateMasterEntropy,
  generateEmojiPhrase,
  generatePassword,
  getSalt,
  generateSeedPhrase,
  measureEmojiSet,
  measuredEmojiPhraseEntropy,
  type DeriveOptions,
} from "../src/index.ts";

const HERE = path.dirname(fileURLToPath(import.meta.url));

interface CorpusCase {
  readonly id: string;
  readonly args: unknown;
  readonly value?: unknown;
  readonly error?: string;
}

interface Corpus {
  readonly formatVersion: number;
  readonly package: string;
  readonly generatedFrom: string;
  readonly provenance: string;
  readonly cases: readonly CorpusCase[];
  readonly emojiSets: readonly {
    readonly id: string;
    readonly labelBits: number;
    readonly measuredBitsPerSymbol: number;
    readonly distinct: number;
  }[];
}

const CORPUS: Corpus = JSON.parse(
  fs.readFileSync(path.join(HERE, "vectors", "conformance.json"), "utf8"),
) as Corpus;

/* ------------------------------------------------------------- the version pin --- */

/**
 * Pin a derivation case to version 2 unless it already names a version.
 *
 * The corpus predates the v3 default. Without this, every case that omits
 * `version` would be evaluated under v3 and fail against a v2 expectation.
 *
 * @param args - A corpus case's `args`, which may be an options object.
 * @returns The same object with `version: 2` added when absent.
 */
function pinV2<T>(args: T): T {
  if (
    args !== null &&
    typeof args === "object" &&
    !Array.isArray(args) &&
    (args as { version?: unknown }).version === undefined
  ) {
    return { ...(args as object), version: 2 } as T;
  }
  return args;
}

/* ---------------------------------------------------------------- dispatch --- */

type Runner = (args: unknown) => unknown;

const DISPATCH: Readonly<Record<string, Runner>> = {
  derive: (args) => derivePassword(pinV2(args) as DeriveOptions),
  gen: (args) => generatePassword(pinV2(args) as DeriveOptions),
  salt: () => getSalt(),
  // [[master, wordCount]] destructured: passing the array straight through
  // would stringify it to "master,12" and silently default to 24 words.
  seedphrase: (args) => generateSeedPhrase(...(args as [string, number])),
  entropy: (args) => estimateMasterEntropy(args as string),
};

function runCase(c: CorpusCase): unknown {
  if (c.id.startsWith("emojiphrase_")) {
    const [master, setId] = c.args as [string, string];
    return generateEmojiPhrase(master, 12, setId as never);
  }
  const prefix = c.id.split("_")[0] as string;
  const fn = DISPATCH[prefix];
  if (fn === undefined) {
    throw new Error(`No dispatch entry for case id "${c.id}" (prefix "${prefix}")`);
  }
  return fn(c.args);
}

/* ------------------------------------------------------------- the gate --- */

const cases = CORPUS.cases.filter((c) => !c.id.startsWith("emojiset_"));
const withVersion = cases.filter((c) =>
  typeof c.args === "object" && c.args !== null && "version" in (c.args as object),
);

test("corpus is non-empty and declares its provenance", () => {
  // A corpus of zero cases would pass every assertion below vacuously, which
  // is exactly how a gate rots without anyone noticing.
  assert.ok(cases.length >= 25, `expected >= 25 cases, got ${cases.length}`);
  assert.equal(CORPUS.formatVersion, 1);
  assert.match(CORPUS.package, /^@retiform\/passgen$/);
  assert.ok(CORPUS.generatedFrom.length > 0, "corpus must record its source version");
  assert.ok(CORPUS.provenance.length > 50, "corpus must explain where its values came from");
  console.log(
    `corpus: ${CORPUS.cases.length} cases (${cases.length} dispatched), ` +
      `${withVersion.length} carry an explicit version, ${cases.length - withVersion.length} pinned by pinV2`,
  );
});

test("DEFAULT_VERSION is 3, so the v2 pin is not a no-op", () => {
  // If this ever became 2, pinV2 would be vacuous and the gate would silently
  // stop testing the thing it exists to test.
  assert.equal(DEFAULT_VERSION, 3);
});

test("the pin is load-bearing: an unpinned corpus case no longer matches", () => {
  // The strongest form of the check above. A case with no `version` key,
  // evaluated exactly as the corpus expects it NOT to be, must differ. If this
  // passed, pinV2 would be decoration.
  const c = cases.find((x) => x.id === "derive_v2_bank");
  assert.ok(c !== undefined, "derive_v2_bank must exist in the corpus");
  const unpinned = derivePassword(c.args as DeriveOptions);
  assert.notEqual(
    unpinned,
    c.value,
    "unpinned evaluation matched the v2 vector — the v3 default is not in force",
  );
  const pinned = derivePassword(pinV2(c.args) as DeriveOptions);
  assert.equal(pinned, c.value, "pinned evaluation must match the frozen vector");
});

for (const c of cases) {
  test(`conformance: ${c.id}`, () => {
    // The corpus writes `error: null` on every non-error case, so this must
    // test for a truthy message, not for key presence. `!= null` covers both
    // a missing key and an explicit null.
    if (c.error != null) {
      assert.throws(() => runCase(c), { message: new RegExp(c.error) });
      return;
    }
    const actual = runCase(c);
    assert.equal(
      actual,
      c.value,
      `FROZEN VECTOR MISMATCH for ${c.id}\n` +
        `  expected: ${JSON.stringify(c.value)}\n` +
        `  actual:   ${JSON.stringify(actual)}\n` +
        `Versions 1 and 2 are frozen forever. Changing their output rotates real ` +
        `users' passwords. If a new derivation is intended, add a NEW version ` +
        `number rather than editing this one.`,
    );
  });
}

/* ---------------------------------------- regression pins (FROZEN DEFECTS) --- */
//
// Each test below asserts CURRENT behaviour that is DEFECTIVE and will not be
// repaired, because repairing it inside v1/v2 would rotate every affected
// password. They exist as witnesses for the defect, not as targets. A v3 that
// fixes them must look DIFFERENT here — that is the point.

test("regression: derivePassword does NOT collide under v2, unlike generatePassword", () => {
  /* THE FINDING (2026-12-06, adversarial review): the doc at encoding.ts stated
   * the v2 NUL collision as though it applied to the derivation, and the only
   * test pinned `generatePassword` — a function NO USER PATH REACHES (the CLI
   * and MCP both call `derivePassword`). So the documentation overstated a risk
   * users do not have, and the regression certified a defect on the wrong
   * function while the real behaviour was unpinned.
   *
   * Measured: v2 `generatePassword` collides on ('a\0b','c') vs ('a','b\0c'),
   * `derivePassword` does not — its 25 rounds rehash uri and user separately
   * through cyrb53, which destroys the boundary collapse.
   *
   * This pins the DIVERGENCE, in both directions, so neither half can drift
   * silently: if a future change makes derivePassword collide, the doc becomes
   * wrong the other way and this goes red. */
  const A = { uri: "a\u0000b", user: "c", secret: "x", lengthOption: 24, version: 2 } as const;
  const B = { uri: "a", user: "b\u0000c", secret: "x", lengthOption: 24, version: 2 } as const;

  assert.equal(
    generatePassword(A),
    generatePassword(B),
    "generatePassword SHOULD still collide at the seed layer — that is the frozen defect",
  );
  assert.notEqual(
    derivePassword(A),
    derivePassword(B),
    "derivePassword must NOT collide: its 25 rounds rehash uri/user separately, " +
      "so the seed-layer collapse does not survive to the password",
  );
});

test("regression: generatePassword is NUL-collidable under v2 (FROZEN DEFECT, not a target)", () => {
  const a = generatePassword({
    uri: "a\u0000b",
    user: "c",
    secret: "x",
    lengthOption: 24,
    version: 2,
  });
  const b = generatePassword({
    uri: "a",
    user: "b\u0000c",
    secret: "x",
    lengthOption: 24,
    version: 2,
  });
  assert.equal(
    a,
    b,
    "collision behaviour changed — this is a FROZEN defect in v2, never a target to fix",
  );
});

test("regression: v2 applies no Unicode normalization (FROZEN DEFECT, not a target)", () => {
  const nfc = generatePassword({
    uri: "s",
    user: "u",
    secret: "caf\u00e9",
    lengthOption: 32,
    version: 2,
  });
  const nfd = generatePassword({
    uri: "s",
    user: "u",
    secret: "cafe\u0301",
    lengthOption: 32,
    version: 2,
  });
  assert.notEqual(
    nfc,
    nfd,
    "NFC and NFD unexpectedly agree — v2 has no normalization, so they MUST differ",
  );
});

test("regression: emoji-1024 and emoji-2048 deliver identical entropy (FROZEN DEFECT)", () => {
  const s1024 = CORPUS.emojiSets.find((s) => s.id === "emoji-1024");
  const s2048 = CORPUS.emojiSets.find((s) => s.id === "emoji-2048");
  assert.ok(s1024 !== undefined && s2048 !== undefined);
  // Both sets hold only 645 distinct symbols, so both measure 9 bits/symbol
  // despite declaring 10 and 11 in their labels.
  assert.equal(s1024.measuredBitsPerSymbol, 9);
  assert.equal(s2048.measuredBitsPerSymbol, 9);
  assert.notEqual(
    s1024.labelBits,
    s2048.labelBits,
    "the labels are expected to disagree with the measurement in 0.3.x",
  );
  assert.equal(s1024.distinct, 645, "1024-set distinct symbol count");
  assert.equal(s2048.distinct, 645, "2048-set distinct symbol count");
});

/* ------------------------------------- the SHIPPED sets, not the fixture --- */

/**
 * WHY THIS EXISTS SEPARATELY FROM THE CASE ABOVE.
 *
 * The test directly above reads `CORPUS.emojiSets` — the JSON FIXTURE captured
 * from 0.3.6. It proves the snapshot is what it was, which is not the same
 * claim as "the code that ships today measures this." A fixture and the
 * shipped table can diverge and that test stays green, because it never
 * touches `EMOJI_SETS`.
 *
 * These cases read the SHIPPED data through the SHIPPED function. They are the
 * ones that would go red if someone rebuilt the emoji pools, deduped them, or
 * "corrected" `measuredBitsPerSymbol` back to the label.
 */

test("shipped: measuredEmojiPhraseEntropy reports the MEASUREMENT, not the label", () => {
  // 12 symbols is the default phrase length and the figure every surface
  // prints. Pinned as the exact float (9.259765625 x 12), because a swallowed
  // rounding would otherwise pass `Math.abs(a - b) < 0.01` forever.
  const measured1024 = measuredEmojiPhraseEntropy(12, "emoji-1024");
  const measured2048 = measuredEmojiPhraseEntropy(12, "emoji-2048");
  assert.equal(measured1024, 111.1171875, "emoji-1024 at 12 symbols");
  assert.equal(measured2048, 111.1171875, "emoji-2048 at 12 symbols");

  // THE REGRESSION: this exact defect shipped in the CLI and the MCP server,
  // both of which reported the label as fact. Assert the divergence explicitly
  // so the test fails loudly if a future "simplification" makes the two
  // functions agree by routing one into the other.
  assert.notEqual(measured1024, estimateEmojiPhraseEntropy(12, "emoji-1024"), "must not equal the 120-bit label");
  assert.notEqual(measured2048, estimateEmojiPhraseEntropy(12, "emoji-2048"), "must not equal the 132-bit label");
  assert.equal(estimateEmojiPhraseEntropy(12, "emoji-1024"), 120, "label estimator itself is untouched API");
  assert.equal(estimateEmojiPhraseEntropy(12, "emoji-2048"), 132, "label estimator itself is untouched API");
});

test("shipped: the two largest sets deliver IDENTICAL entropy — 2048 adds nothing", () => {
  // The consequence a user pays for: choosing the 2048 pool to "get more
  // entropy" buys exactly zero. Stated as equality because it is arithmetic,
  // not an accident of sampling.
  assert.equal(
    measuredEmojiPhraseEntropy(1, "emoji-1024"),
    measuredEmojiPhraseEntropy(1, "emoji-2048"),
    "both pools hold 645 distinct glyphs",
  );
  assert.equal(EMOJI_SETS["emoji-1024"].distinct, 645);
  assert.equal(EMOJI_SETS["emoji-2048"].distinct, 645);
});

test("shipped: the two SMALL sets are unaffected — measurement equals label", () => {
  // The guard on the OTHER side. A fix that made every set report "measured"
  // would be wrong for these two, and a UI that always printed the label
  // disagreement note would be noise here. If this goes red, the fix over-
  // corrected.
  for (const id of ["emoji-256", "emoji-512"] as const) {
    const set = EMOJI_SETS[id];
    assert.equal(set.measuredBitsPerSymbol, set.labelBits, `${id}: measurement equals label`);
    assert.equal(
      measuredEmojiPhraseEntropy(12, id),
      estimateEmojiPhraseEntropy(12, id),
      `${id}: the two functions agree at 12 symbols`,
    );
  }
});

test("adversarial: a duplicate-heavy slot table measures below its arithmetic ceiling", () => {
  // `measureEmojiSet` is the instrument the whole correction rests on, and it
  // is exercised nowhere else with a table that is not the shipped one. If its
  // Shannon arithmetic were wrong, every "measured" figure above would be
  // wrong in the same direction and every test would still pass.
  const allSame = measureEmojiSet("emoji-256", ["a", "a", "a", "a"]);
  assert.equal(allSame.measuredBitsPerSymbol, 0, "one distinct glyph carries no entropy");
  assert.equal(allSame.distinct, 1);
  assert.equal(allSame.size, 4, "size is SLOTS, distinct is GLYPHS — they differ");

  // 3:1 distribution: -((3/4)log2(3/4) + (1/4)log2(1/4))
  const skewed = measureEmojiSet("emoji-256", ["a", "a", "a", "b"]);
  assert.ok(
    skewed.measuredBitsPerSymbol > 0 && skewed.measuredBitsPerSymbol < 1,
    `3:1 skew must sit strictly between 0 and log2(2)=1, got ${skewed.measuredBitsPerSymbol}`,
  );
  assert.equal(skewed.distinct, 2);

  // And a fully distinct table must equal log2(n) exactly — the case the
  // shipped small sets rely on.
  const uniform = measureEmojiSet("emoji-512", ["a", "b", "c", "d"]);
  assert.equal(uniform.measuredBitsPerSymbol, 2, "4 distinct glyphs = log2(4) = 2 bits");
});
