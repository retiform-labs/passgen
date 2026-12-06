/**
 * Phase 3 — MCP Server Tests
 * Test tool execute functions directly (no transport-layer testing)
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

// Dynamically import the ESM module to extract tools
let tools = [];
let generatePassword, checkEntropy, auditParams;

describe('Phase 3: MCP Server Tools', async () => {
  // Load tools from ESM module via dynamic import
  tools = (await import('../mcp-server.mjs')).tools;
  generatePassword = tools.find(t => t.name === 'generate_password');
  checkEntropy = tools.find(t => t.name === 'check_entropy');
  auditParams = tools.find(t => t.name === 'audit_params');

  let generateSeedPhrase, generateEmojiPhrase;

  // Resolve all tool handles at suite level
  generateSeedPhrase = tools.find(t => t.name === 'generate_seed_phrase');
  generateEmojiPhrase = tools.find(t => t.name === 'generate_emoji_phrase');

  it('loads all nine tools', () => {
    assert.strictEqual(tools.length, 9);
    assert.ok(generatePassword, 'generate_password tool exists');
    assert.ok(checkEntropy, 'check_entropy tool exists');
    assert.ok(auditParams, 'audit_params tool exists');
    assert.ok(generateSeedPhrase, 'generate_seed_phrase tool exists');
    assert.ok(generateEmojiPhrase, 'generate_emoji_phrase tool exists');
  });

  it('generate_password returns correct length', async () => {
    const result = await generatePassword.execute({
      master: 'brainwallet-test',
      service: 'github',
      identity: 'personal',
      length: 32,
      symbols: false,
      caps: false,
      emoji: false,
      symbolRatio: 0,
      emojiRatio: 0,
      version: 2,
    });
    assert.ok(!result.isError, result.content?.[0]?.text);
    const pwd = result.content[0].text;
    assert.strictEqual(pwd.length, 32);
  });

  it('generate_password rejects empty master', async () => {
    const result = await generatePassword.execute({
      master: '',
      service: 'test',
      identity: 'test',
      length: 16,
      symbols: false,
      caps: false,
      emoji: false,
      symbolRatio: 0,
      emojiRatio: 0,
      version: 2,
    });
    assert.strictEqual(result.isError, true);
    assert.ok(result.content[0].text.includes('master secret is required'));
  });

  it('generate_password v1 differs from v2', async () => {
    const v1 = await generatePassword.execute({
      master: 'same', service: 'svc', identity: 'me',
      length: 32, symbols: false, caps: false, emoji: false,
      symbolRatio: 0, emojiRatio: 0, version: 1,
    });
    const v2 = await generatePassword.execute({
      master: 'same', service: 'svc', identity: 'me',
      length: 32, symbols: false, caps: false, emoji: false,
      symbolRatio: 0, emojiRatio: 0, version: 2,
    });
    assert.notStrictEqual(v1.content[0].text, v2.content[0].text);
  });

  it('generate_password with symbols+caps changes output', async () => {
    const plain = await generatePassword.execute({
      master: 'test', service: 'svc', identity: 'me',
      length: 32, symbols: false, caps: false, emoji: false,
      symbolRatio: 0, emojiRatio: 0, version: 2,
    });
    const fancy = await generatePassword.execute({
      master: 'test', service: 'svc', identity: 'me',
      length: 32, symbols: true, caps: true, emoji: false,
      symbolRatio: 50, emojiRatio: 0, version: 2,
    });
    assert.notStrictEqual(plain.content[0].text, fancy.content[0].text);
  });

  it('check_entropy classifies weak master', async () => {
    const result = await checkEntropy.execute({ master: 'abc' });
    assert.ok(!result.isError);
    assert.ok(result.content[0].text.includes('bits'));
    assert.ok(result.content[0].text.includes('Weak') || result.content[0].text.includes('Very Weak'));
  });

  it('check_entropy classifies strong master', async () => {
    const result = await checkEntropy.execute({
      master: 'super.duper.extra.long.passphrase!123$%^',
    });
    assert.ok(!result.isError);
    assert.ok(result.content[0].text.includes('Very Strong') || result.content[0].text.includes('Strong'));
  });

  it('check_entropy handles both master and password', async () => {
    const result = await checkEntropy.execute({
      master: 'test',
      password: 'abcdefghijklmnopqrstuvwxyz012345',
    });
    assert.ok(!result.isError);
    assert.ok(result.content[0].text.includes('Master secret:'));
    assert.ok(result.content[0].text.includes('Password:'));
  });

  it('check_entropy errors on empty input', async () => {
    const result = await checkEntropy.execute({});
    assert.strictEqual(result.isError, true);
  });

  it('audit_params returns 64-char hex digest', async () => {
    const result = await auditParams.execute({
      service: 'github',
      identity: 'personal',
      length: 32,
      symbols: false,
      caps: false,
      emoji: false,
      symbolRatio: 0,
      emojiRatio: 0,
      version: 2,
    });
    assert.ok(!result.isError);
    // Extract hex from "Audit digest: <hex>\nCompare ..."
    const match = result.content[0].text.match(/Audit digest: ([a-f0-9]+)/);
    assert.ok(match, 'Audit digest found');
    assert.strictEqual(match[1].length, 64, 'Digest is SHA3-256 hex');
  });

  it('audit_params is deterministic for same parameters', async () => {
    const params = {
      service: 'test', identity: 'me', length: 16,
      symbols: false, caps: false, emoji: false,
      symbolRatio: 0, emojiRatio: 0, version: 2,
    };
    const a = await auditParams.execute(params);
    const b = await auditParams.execute(params);
    const digestA = a.content[0].text.match(/Audit digest: ([a-f0-9]+)/)[1];
    const digestB = b.content[0].text.match(/Audit digest: ([a-f0-9]+)/)[1];
    assert.strictEqual(digestA, digestB);
  });

  // ── Phase 5: Seed Phrase + Emoji Phrase Tools ──

  it('generate_seed_phrase returns correct word count', async () => {
    const result = await generateSeedPhrase.execute({ master: 'test-seed', wordCount: 12 });
    assert.ok(!result.isError);
    const phrase = result.content[0].text.split('\n')[0];
    assert.strictEqual(phrase.split(' ').length, 12);
  });

  it('generate_seed_phrase is deterministic', async () => {
    const a = await generateSeedPhrase.execute({ master: 'same-master', wordCount: 24 });
    const b = await generateSeedPhrase.execute({ master: 'same-master', wordCount: 24 });
    const phraseA = a.content[0].text.split('\n')[0];
    const phraseB = b.content[0].text.split('\n')[0];
    assert.strictEqual(phraseA, phraseB);
  });

  it('generate_seed_phrase rejects empty master', async () => {
    const result = await generateSeedPhrase.execute({ master: '', wordCount: 12 });
    assert.strictEqual(result.isError, true);
  });

  it('generate_seed_phrase rejects invalid word count', async () => {
    const result = await generateSeedPhrase.execute({ master: 'test', wordCount: 13 });
    assert.strictEqual(result.isError, true);
  });

  it('generate_emoji_phrase returns correct symbol count', async () => {
    const result = await generateEmojiPhrase.execute({ master: 'test-emoji', count: 12 });
    assert.ok(!result.isError);
    const phrase = result.content[0].text.split('\n')[0];
    assert.strictEqual(phrase.split(' ').length, 12);
  });

  it('generate_emoji_phrase is deterministic', async () => {
    const a = await generateEmojiPhrase.execute({ master: 'same-emoji', count: 8 });
    const b = await generateEmojiPhrase.execute({ master: 'same-emoji', count: 8 });
    const phraseA = a.content[0].text.split('\n')[0];
    const phraseB = b.content[0].text.split('\n')[0];
    assert.strictEqual(phraseA, phraseB);
  });

  it('generate_emoji_phrase rejects count > 64', async () => {
    const result = await generateEmojiPhrase.execute({ master: 'test', count: 65 });
    assert.strictEqual(result.isError, true);
  });

  /**
   * REGRESSION: the tool output used to carry the LABEL as the entropy.
   *
   * `estimateEmojiPhraseEntropy` is symbolCount x labelBits, so 12 symbols from
   * emoji-1024 were reported as "~120 bits theoretical". That pool holds only
   * 645 DISTINCT glyphs and delivers 9.2598 bits/symbol, i.e. 111.12 bits.
   *
   * A tool output is a claim an LLM will repeat verbatim to a human, so an
   * 8.88-bit overclaim here propagates further than the same bug in a CLI
   * line. The label must remain VISIBLE (named, not silently replaced) so the
   * discrepancy cannot be mistaken for a number that was always right.
   */
  it('generate_emoji_phrase reports MEASURED entropy, not the label', async () => {
    const result = await generateEmojiPhrase.execute({ master: 'entropy-check', count: 12 });
    assert.ok(!result.isError);
    const text = result.content[0].text;

    assert.ok(text.includes('111.12'), `must report the measured 111.12 bits: ${text}`);
    assert.ok(!text.includes('~120 bits'), `must NOT report the 120-bit label as truth: ${text}`);
    assert.ok(text.includes('label says 120'), `the label must still be named: ${text}`);
    assert.ok(text.includes('645 distinct'), `the reason must still be named: ${text}`);
  });

  /**
   * ADVERSARIAL: a count that maps to NO known label disagreement still works.
   *
   * The note is conditional on `measured !== label`. A one-symbol phrase is the
   * smallest legal count and the cheapest place for a formatting branch to
   * throw or produce `undefined` in the output.
   */
  it('generate_emoji_phrase at count 1 never emits an undefined in its note', async () => {
    const result = await generateEmojiPhrase.execute({ master: 'boundary', count: 1 });
    assert.ok(!result.isError);
    const text = result.content[0].text;
    assert.ok(!text.includes('undefined'), `no undefined in output: ${text}`);
    assert.ok(!text.includes('NaN'), `no NaN in output: ${text}`);
  });
  // ── context: the v3 third namespace axis, surfaced at the tool boundary ──

  /**
   * The engine has carried `context` since 0.4.0, but no MCP schema field
   * reached it. These cases are the schema's witness.
   *
   * `context` is a SECOND SECRET. Nothing here can be recovered.
   */

  it('generate_password schema EXPOSES context', () => {
    // The field must exist on the schema, not merely be destructured — an
    // undeclared parameter is invisible to every MCP client, which is exactly
    // the defect this change removes.
    const parsed = generatePassword.inputSchema.context
    assert.ok(parsed, 'inputSchema must declare context')
    // Optional: an existing caller that omits it must keep working.
    assert.strictEqual(parsed.isOptional(), true, 'context must be optional')
  });

  it('generate_password: a context reaches the engine and changes the password', async () => {
    const base = {
      master: 'brainwallet-test', service: 'github', identity: 'personal',
      length: 32, symbols: false, caps: false, emoji: false,
      symbolRatio: 0, emojiRatio: 0, version: 3,
    }
    const absent = await generatePassword.execute({ ...base })
    const scoped = await generatePassword.execute({ ...base, context: 'work' })
    assert.ok(!absent.isError, absent.content?.[0]?.text)
    assert.ok(!scoped.isError, scoped.content?.[0]?.text)
    assert.notStrictEqual(scoped.content[0].text, absent.content[0].text)
  });

  it('generate_password: empty context is identical to omitting it', async () => {
    const base = {
      master: 'brainwallet-test', service: 'github', identity: 'personal',
      length: 32, symbols: false, caps: false, emoji: false,
      symbolRatio: 0, emojiRatio: 0, version: 3,
    }
    const absent = await generatePassword.execute({ ...base })
    const empty = await generatePassword.execute({ ...base, context: '' })
    assert.strictEqual(empty.content[0].text, absent.content[0].text)
  });

  it('generate_password: a context on v2 warns and does not change the password', async () => {
    // v2 is frozen. The tool cannot error — the call is legal — so it must SAY
    // the context was void, or a caller believes a secret took part that never
    // reached the derivation.
    const base = {
      master: 'brainwallet-test', service: 'github', identity: 'personal',
      length: 32, symbols: false, caps: false, emoji: false,
      symbolRatio: 0, emojiRatio: 0, version: 2,
    }
    const plain = await generatePassword.execute({ ...base })
    const scoped = await generatePassword.execute({ ...base, context: 'work' })
    assert.ok(!scoped.isError, scoped.content?.[0]?.text)

    // The password is still the FIRST line, so an existing caller's parse holds.
    const pwLine = scoped.content[0].text.split('\n')[0]
    assert.strictEqual(pwLine, plain.content[0].text)
    assert.match(scoped.content[0].text, /no effect/i, scoped.content[0].text)
  });

  it('generate_password: a context on v3 appends NO warning', async () => {
    const result = await generatePassword.execute({
      master: 'brainwallet-test', service: 'github', identity: 'personal',
      length: 32, symbols: false, caps: false, emoji: false,
      symbolRatio: 0, emojiRatio: 0, version: 3, context: 'work',
    })
    assert.ok(!result.isError)
    assert.doesNotMatch(result.content[0].text, /no effect/i)
  });

  it('generate_password: hostile Unicode in context is deterministic and never crashes', async () => {
    // NUL is included HERE and not in the CLI cases: argv is NUL-terminated at
    // the kernel boundary, so a NUL cannot cross execve. Here the value is an
    // ordinary JS string, which is exactly where the length-prefix encoder has
    // to cope with it.
    const contexts = [
      'a\u0000b',              // embedded NUL — the v2 collision defect's shape
      '\uD800',                // lone high surrogate
      '\uDFFF',                // lone low surrogate
      '\uD83D\uDE00',          // U+1F600, 4-byte UTF-8
      '\u65E5\u672C\u8A9E',    // multi-byte CJK
    ]
    for (const ctx of contexts) {
      const opts = {
        master: 'hostile', service: 'svc', identity: 'me',
        length: 24, symbols: false, caps: false, emoji: false,
        symbolRatio: 0, emojiRatio: 0, version: 3, context: ctx,
      }
      const a = await generatePassword.execute(opts)
      const b = await generatePassword.execute(opts)
      const label = JSON.stringify(ctx)
      assert.ok(!a.isError, `${label}: ${a.content?.[0]?.text}`)
      assert.strictEqual(a.content[0].text, b.content[0].text, `${label} deterministic`)
      assert.strictEqual(a.content[0].text.length, 24, `${label} length kept`)
    }
  });

  it('audit_params schema EXPOSES context', () => {
    // Load-bearing: buildAuditDigest hashes context since 0.4.0, so without
    // this field the digest is computed over an always-empty context.
    assert.ok(auditParams.inputSchema.context, 'inputSchema must declare context')
  });

  it('audit_params: differing contexts produce DIFFERENT digests', async () => {
    // The whole purpose of the digest is "why is my password different on
    // another device". A digest blind to context reports two devices as
    // matching while their passwords differ — the worst possible answer.
    const base = {
      service: 'github', identity: 'personal', length: 32,
      symbols: false, caps: false, emoji: false,
      symbolRatio: 0, emojiRatio: 0, version: 3,
    }
    const hex = (t) => t.match(/Audit digest: ([a-f0-9]+)/)[1]
    const absent = hex((await auditParams.execute({ ...base })).content[0].text)
    const scoped = hex((await auditParams.execute({ ...base, context: 'work' })).content[0].text)
    assert.notStrictEqual(scoped, absent, 'context must move the digest')
  });

  it('audit_params: an empty context is identical to omitting it', async () => {
    const base = {
      service: 'github', identity: 'personal', length: 32,
      symbols: false, caps: false, emoji: false,
      symbolRatio: 0, emojiRatio: 0, version: 3,
    }
    const hex = (t) => t.match(/Audit digest: ([a-f0-9]+)/)[1]
    const absent = hex((await auditParams.execute({ ...base })).content[0].text)
    const empty = hex((await auditParams.execute({ ...base, context: '' })).content[0].text)
    assert.strictEqual(empty, absent)
  });

  it('generate_emoji_phrase schema EXPOSES context', () => {
    assert.ok(generateEmojiPhrase.inputSchema.context, 'inputSchema must declare context')
  });

  it('generate_emoji_phrase: a context reaches the generator and changes the phrase', async () => {
    // The generator's 4th `salt` parameter. Exposed under the SAME name as the
    // password tool so the tool boundary has one axis, not two vocabularies.
    const absent = await generateEmojiPhrase.execute({ master: 'ctx-emoji', count: 8 })
    const scoped = await generateEmojiPhrase.execute({ master: 'ctx-emoji', count: 8, context: 'work' })
    const empty = await generateEmojiPhrase.execute({ master: 'ctx-emoji', count: 8, context: '' })
    assert.ok(!scoped.isError, scoped.content?.[0]?.text)
    assert.notStrictEqual(scoped.content[0].text, absent.content[0].text)
    assert.strictEqual(empty.content[0].text, absent.content[0].text)
  });
});
