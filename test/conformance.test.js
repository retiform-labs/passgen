// ── Conformance corpus ────────────────────────────────────────────────
// Drives this implementation against the frozen vector corpus in
// test/vectors/conformance.json.
//
// WHY THIS FILE EXISTS
// The derivation algorithm has silently changed twice in its history
// (Keccak -> SHA3, cyrb53 salt -> SHA3 salt), and each change would have
// rotated every user's password if anyone had been relying on the old
// output. Nothing caught it, because the expected values lived inline in
// the tests that were rewritten alongside the code.
//
// This corpus was generated from the PUBLISHED package (@retiform/passgen
// @0.3.6 installed from the registry), not from this tree. That makes it
// an independent reference: if this tree drifts, these tests go red.
//
// When the TypeScript implementation lands, it MUST run this same file's
// cases. Two implementations that disagree about a frozen version are not
// two implementations of the same algorithm.

import test from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import * as pg from '../passgen.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const CORPUS = JSON.parse(
  fs.readFileSync(path.join(__dirname, 'vectors', 'conformance.json'), 'utf8')
);

// Dispatch table: maps a case id prefix to the function that produces it.
// Adding a new kind of case means adding one entry here, not editing the
// loop below.
const DISPATCH = {
  derive: (args) => pg.derivePassword(args),
  gen: (args) => pg.generatePassword(args),
  salt: () => pg.getSalt(),
  // seedphrase cases carry [master, wordCount] — destructure, never pass the
  // array through as master (that stringifies to "master,12" and silently
  // defaults wordCount to 24).
  seedphrase: ([master, wordCount]) => pg.generateSeedPhrase(master, wordCount),
  entropy: (args) => pg.estimateMasterEntropy(args),
};

// Emoji phrase cases carry [master, setId] rather than an options object.
function runEmojiCase(args) {
  return pg.generateEmojiPhrase(args[0], 12, args[1]);
}

function runCase(c) {
  if (c.id.startsWith('emojiphrase_')) return runEmojiCase(c.args);
  if (c.id.startsWith('emojiset_')) return null; // handled separately
  const prefix = c.id.split('_')[0];
  const fn = DISPATCH[prefix];
  if (!fn) throw new Error(`No dispatch entry for case id "${c.id}" (prefix "${prefix}")`);
  return fn(c.args);
}

const cases = CORPUS.cases.filter((c) => !c.id.startsWith('emojiset_'));

test('corpus is non-empty and declares its provenance', () => {
  // A corpus of zero cases would pass every assertion below vacuously.
  assert.ok(cases.length >= 25, `expected >= 25 cases, got ${cases.length}`);
  assert.strictEqual(CORPUS.formatVersion, 1);
  assert.match(CORPUS.package, /^@retiform\/passgen$/);
  assert.ok(CORPUS.generatedFrom, 'corpus must record which package version produced it');
  assert.ok(CORPUS.provenance.length > 50, 'corpus must explain where its values came from');
});

for (const c of cases) {
  test(`conformance: ${c.id}`, () => {
    if (c.error) {
      assert.throws(() => runCase(c), { message: new RegExp(c.error) });
      return;
    }
    const actual = runCase(c);
    assert.strictEqual(
      actual,
      c.value,
      `FROZEN VECTOR MISMATCH for ${c.id}.\n` +
        `  expected: ${JSON.stringify(c.value)}\n` +
        `  actual:   ${JSON.stringify(actual)}\n` +
        `This means the derivation changed. Versions 1 and 2 are frozen forever; ` +
        `changing their output rotates real users' passwords. If you intended a new ` +
        `derivation, add a NEW version number instead of editing this one.`
    );
  });
}

// ── Regression: the two measured defects, pinned ──────────────────────
// These document CURRENT behaviour, which is defective but frozen. They
// exist so the defects cannot be silently "fixed" in v1/v2 (which would
// break users) and so a v3 that fixes them is visibly DIFFERENT.

test('regression: generatePassword is NUL-collidable (v2, frozen defect)', () => {
  const a = pg.generatePassword({ uri: 'a\u0000b', user: 'c', secret: 'x', lengthOption: 24 });
  const b = pg.generatePassword({ uri: 'a', user: 'b\u0000c', secret: 'x', lengthOption: 24 });
  assert.strictEqual(a, b, 'collision behaviour changed — this is a FROZEN defect, not a target');
});

test('regression: Unicode normalization is not applied (v2, frozen defect)', () => {
  const nfc = pg.generatePassword({ uri: 's', user: 'u', secret: 'caf\u00e9', lengthOption: 32 });
  const nfd = pg.generatePassword({ uri: 's', user: 'u', secret: 'cafe\u0301', lengthOption: 32 });
  assert.notStrictEqual(
    nfc,
    nfd,
    'NFC/NFD unexpectedly agree — v2 has no normalization, so this should differ'
  );
});

test('regression: emoji-1024 and emoji-2048 deliver identical entropy', () => {
  const s1024 = CORPUS.emojiSets.find((s) => s.id === 'emoji-1024');
  const s2048 = CORPUS.emojiSets.find((s) => s.id === 'emoji-2048');
  assert.strictEqual(s1024.measuredBitsPerSymbol, 9);
  assert.strictEqual(s2048.measuredBitsPerSymbol, 9);
  // The labels disagree with the measurement. Recorded, not endorsed.
  assert.notStrictEqual(
    s1024.labelBits,
    s2048.labelBits,
    'labels are expected to disagree with the measurement in 0.3.x'
  );
});
