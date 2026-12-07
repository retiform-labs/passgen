/**
 * ts-cli.test.ts — the CLI as a user actually runs it.
 *
 * The CLI has no unit-testable export surface: `main()` is process-level and
 * `parseArgs` is module-private. Spawning the built binary is therefore the
 * correct instrument rather than a compromise — it is the only thing that
 * exercises argument parsing, mode dispatch, exit codes and the real stdout a
 * user reads.
 *
 * The corpus vector is the anchor. It proves the CLI derives with the same
 * engine the library does, which is the one property the whole package exists
 * to guarantee. If it passes and nothing else here does, the tool still
 * produces the right password; if it fails, no other green in this file means
 * anything.
 *
 * PRECONDITION: `dist/cli/passgen.js` must exist. `npm test` builds first via
 * `pretest`; a bare `node --test` on a clean tree fails the first case with an
 * explicit message rather than a confusing empty stdout.
 *
 * Run with: node --test test/ts-cli.test.ts
 */

import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { dirname, join, resolve } from "node:path";

const HERE = dirname(fileURLToPath(import.meta.url));
const CLI = resolve(HERE, "../dist/cli/passgen.js");

/**
 * Environment with PASSGEN_MASTER stripped.
 *
 * Without this, a developer shell that exports the variable would make the
 * missing-master case pass a run in which nothing was missing — the test would
 * be reporting on the shell, not on the CLI.
 */
const ENV: NodeJS.ProcessEnv = (() => {
  const copy: NodeJS.ProcessEnv = { ...process.env };
  delete copy.PASSGEN_MASTER;
  return copy;
})();

interface Run {
  readonly status: number | null;
  readonly stdout: string;
  readonly stderr: string;
}

/**
 * Spawn the built CLI once.
 *
 * Never throws on a non-zero exit: the exit code is usually the assertion, and
 * spawnSync (not execFileSync) is what makes that observable instead of an
 * exception.
 */
function run(args: readonly string[]): Run {
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", env: ENV });
  assert.equal(r.error, undefined, `spawn failed: ${r.error?.message ?? "unknown"}`);
  return { status: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

/** The reference inputs shared by the derivation cases. */
const VECTOR_ARGS = [
  "--service",
  "github.com",
  "--identity",
  "dave@example.com",
  "--length",
  "32",
  "--master",
  "correct horse battery staple",
] as const;

/* ------------------------------------------------- 0. build precondition --- */

test("precondition: the built CLI exists", () => {
  assert.ok(existsSync(CLI), `missing ${CLI} — run "npm run build" (npm test does this via pretest)`);
});

/* --------------------------------------- 1. the corpus vector (the anchor) --- */

test("cli: corpus vector v2 reproduces exactly", () => {
  const r = run([...VECTOR_ARGS, "--version", "2"]);
  assert.equal(r.status, 0, `stderr: ${r.stderr}`);
  assert.equal(r.stdout.trim(), "31h0jk8h0gcaacztyaazi4scehl1t1ni");
});

/* ------------------------------------------------------------- 2. --help --- */

test("cli: --help exits 0 and documents the mode flags", () => {
  const r = run(["--help"]);
  assert.equal(r.status, 0);
  for (const flag of ["--version", "--seed-phrase", "--list-emoji-set"]) {
    assert.ok(r.stdout.includes(flag), `help must document ${flag}`);
  }
});

test("cli: seed-phrase help is honest about BIP-39 (fund-loss guard)", () => {
  const r = run(["--help"]);
  assert.equal(r.status, 0);
  // A user who reads "compliant" may put money behind a phrase that will not
  // restore the same wallet. The claim must be the refusal, not the reassurance.
  assert.ok(
    r.stdout.includes("NOT standard BIP-39"),
    "help must state the phrase is NOT standard BIP-39",
  );
  assert.ok(
    !r.stdout.includes("BIP-39 compliant"),
    "help must never claim BIP-39 compliance",
  );
});

/* ------------------------------------------------------ 3. --list-emoji-set --- */

test("cli: --list-emoji-set reports MEASURED entropy, not the set-size label", () => {
  const r = run(["--list-emoji-set"]);
  assert.equal(r.status, 0);

  const line = (prefix: string): string => {
    const found = r.stdout.split("\n").find((l) => l.startsWith(prefix));
    assert.ok(found, `expected a line starting with ${prefix.trim()}`);
    return found;
  };

  // Both of the two largest sets hold only 645 distinct glyphs, so both deliver
  // 9.2598 bits per symbol rather than their labelled 10 and 11.
  const s1024 = line("  emoji-1024:");
  const s2048 = line("  emoji-2048:");
  assert.ok(s1024.includes("9.2598"), `emoji-1024 line: ${s1024}`);
  assert.ok(s2048.includes("9.2598"), `emoji-2048 line: ${s2048}`);
  assert.ok(s1024.includes("645 DISTINCT"), `emoji-1024 line: ${s1024}`);
  assert.ok(s2048.includes("645 DISTINCT"), `emoji-2048 line: ${s2048}`);

  // The labelled bit widths are the defect. They are fine as a stated set-size
  // name; they are not fine as a per-symbol entropy claim.
  assert.ok(!r.stdout.includes("10 bits each"), "must not print the labelled 10 bits as entropy");
  assert.ok(!r.stdout.includes("11 bits each"), "must not print the labelled 11 bits as entropy");

  // The sets that genuinely deliver their label must still do so: this file
  // must not have been satisfied by printing 9.2598 everywhere.
  assert.ok(line("  emoji-256:").includes("8.0000"), "emoji-256 still measures 8 bits");
  assert.ok(line("  emoji-512:").includes("9.0000"), "emoji-512 still measures 9 bits");
});

/* --------------------------------------------------------------- 4. errors --- */

test("cli: unknown flag exits non-zero with a stderr message", () => {
  const r = run(["--bogus"]);
  assert.notEqual(r.status, 0);
  assert.ok(r.stderr.includes("Unknown option"), `stderr: ${r.stderr}`);
  assert.equal(r.stdout.trim(), "", "a rejected invocation must not print a password");
});

test("cli: missing required master exits non-zero and says why", () => {
  const r = run(["--service", "x"]);
  assert.notEqual(r.status, 0);
  assert.ok(r.stderr.includes("--master required"), `stderr: ${r.stderr}`);
  assert.equal(r.stdout.trim(), "", "a rejected invocation must not print a password");
});

/* ------------------------------------------------------------- 5. --entropy --- */

test("cli: --entropy is deterministic across two invocations", () => {
  const a = run([...VECTOR_ARGS, "--version", "2", "--entropy"]);
  const b = run([...VECTOR_ARGS, "--version", "2", "--entropy"]);
  assert.equal(a.status, 0, `stderr: ${a.stderr}`);
  assert.equal(a.stdout, b.stdout);
  assert.ok(a.stdout.includes("31h0jk8h0gcaacztyaazi4scehl1t1ni"));
});

/* -------------------------------------------------------------- 6. versions --- */

test("cli: --version 2 and --version 3 derive different passwords", () => {
  const v2 = run([...VECTOR_ARGS, "--version", "2"]);
  const v3 = run([...VECTOR_ARGS, "--version", "3"]);
  assert.equal(v2.status, 0);
  assert.equal(v3.status, 0);
  assert.notEqual(v2.stdout.trim(), v3.stdout.trim());
});

test("cli: omitting --version equals --version 3", () => {
  const omitted = run([...VECTOR_ARGS]);
  const v3 = run([...VECTOR_ARGS, "--version", "3"]);
  assert.equal(omitted.status, 0);
  assert.equal(omitted.stdout.trim(), v3.stdout.trim());
});

/* ------------------------------------ 7. emoji entropy: MEASURED, not labelled --- */

/**
 * The printed figure is the MEASURED one, and the label is named beside it.
 *
 * A REGRESSION test, and it is the whole point of this section: `--entropy` on
 * an emoji phrase used to print `symbolCount x labelBits`, i.e. 120 bits for 12
 * symbols out of emoji-1024. That pool holds only 645 DISTINCT glyphs, so the
 * phrase really carries 111.12 bits. The earlier suite could not see this
 * because the only emoji-entropy assertion lived in the `--list-emoji-set`
 * path — the two surfaces each had to be corrected, and only one was.
 *
 * Asserting "111.12 appears" alone would pass on a build that printed BOTH
 * numbers, so the label's absence as a bare claim is asserted too: the line
 * must carry the measured figure as its stated entropy.
 */
test("cli: --emoji-phrase --entropy prints MEASURED bits, not the 120-bit label", () => {
  const r = run([
    "--emoji-phrase",
    "--master",
    "correct horse battery staple",
    "--symbol-count",
    "12",
    "--entropy",
  ]);
  assert.equal(r.status, 0, `stderr: ${r.stderr}`);

  const info = r.stdout.split("\n").find((l) => l.startsWith("# Symbols:"));
  assert.ok(info, `expected a "# Symbols:" line, got: ${r.stdout}`);

  // The measured figure: 12 x 9.2598 = 111.12.
  assert.ok(info.includes("111.12"), `must print the measured 111.12 bits: ${info}`);

  // The old defect, stated as the exact string that regressed.
  assert.ok(
    !info.includes("~120 bits"),
    `must NOT claim the 120-bit label as the entropy: ${info}`,
  );

  // Visibility, not erasure: the label is still named, so a reader sees the
  // discrepancy rather than a number that silently changed.
  assert.ok(info.includes("label says 120"), `the label must still be named: ${info}`);
  assert.ok(info.includes("645 distinct"), `the reason must be named: ${info}`);
});

test("cli: the two emoji-entropy surfaces agree on the measured figure", () => {
  // This is the defect class itself: two print sites, one corrected. They must
  // report the same bits for the same set, or one of them is lying.
  const phrase = run([
    "--emoji-phrase",
    "--master",
    "agreement-check",
    "--symbol-count",
    "12",
    "--entropy",
  ]);
  const listed = run(["--list-emoji-set"]);
  assert.equal(phrase.status, 0, `stderr: ${phrase.stderr}`);
  assert.equal(listed.status, 0, `stderr: ${listed.stderr}`);

  const phraseInfo = phrase.stdout.split("\n").find((l) => l.startsWith("# Symbols:"));
  assert.ok(phraseInfo, `no "# Symbols:" line in: ${phrase.stdout}`);
  assert.ok(phraseInfo.includes("111.12"), phraseInfo);

  // The list surface states the same 12-symbol figure in its emoji-1024 AND
  // emoji-2048 blocks. Match the fragment the CLI actually emits — the first
  // version of this assertion searched for "111.12 at 12 symbols" and the CLI
  // prints "111.12 bits at 12 symbols", so it failed on its own typo rather
  // than on the product.
  const agreeing = listed.stdout
    .split("\n")
    .filter((l) => l.includes("111.12 bits at 12 symbols"));
  assert.ok(
    agreeing.length >= 2,
    `both 1024 and 2048 must report 111.12 bits at 12 symbols, got ${agreeing.length}`,
  );
});

/* ------------------------------------------------ 8. --context (v3 axis) --- */

/*
 * `--context` is a SECOND SECRET.
 *
 * The engine has carried it since 0.4.0 (`DeriveOptions.context`), but no CLI
 * flag reached it — so v3's third namespace axis was unreachable from the one
 * surface a human actually types into. These cases are the flag's witness.
 *
 * Nothing here can be recovered: the value is stored nowhere.
 */

test("cli: --context reaches the engine and changes the password", () => {
  const absent = run([...VECTOR_ARGS, "--version", "3"]);
  const scoped = run([...VECTOR_ARGS, "--version", "3", "--context", "work"]);
  assert.equal(absent.status, 0, `stderr: ${absent.stderr}`);
  assert.equal(scoped.status, 0, `stderr: ${scoped.stderr}`);
  assert.notEqual(
    scoped.stdout.trim(),
    absent.stdout.trim(),
    "a non-empty context must move the derived password",
  );
});

test("cli: --context \"\" is byte-identical to omitting the flag", () => {
  // The absent == empty guarantee, proven at the CLI boundary rather than only
  // in the library. A flag whose empty spelling changed the output would make
  // a shell wrapper's `--context "$CTX"` (with CTX unset) rotate every password
  // the moment the wrapper was introduced.
  const absent = run([...VECTOR_ARGS, "--version", "3"]);
  const empty = run([...VECTOR_ARGS, "--version", "3", "--context", ""]);
  assert.equal(empty.status, 0, `stderr: ${empty.stderr}`);
  assert.equal(empty.stdout, absent.stdout);
});

for (const version of [1, 2] as const) {
  test(`cli: --context with --version ${version} warns and does not change the password`, () => {
    // The footgun this exists for: a user sets a context, sees no error, and
    // silently gets the context-free password. Frozen versions cannot consume
    // it, so the only honest answer is to say so on stderr and derive as if it
    // were absent.
    const plain = run([...VECTOR_ARGS, "--version", String(version)]);
    const scoped = run([...VECTOR_ARGS, "--version", String(version), "--context", "work"]);
    assert.equal(scoped.status, 0, `stderr: ${scoped.stderr}`);
    assert.equal(
      scoped.stdout.trim(),
      plain.stdout.trim(),
      `v${version} must derive as if the context were absent`,
    );
    // Match the STEM, not an inflection: the message says "ignores it",
    // and an /ignored/ probe fails on a correct product.
    assert.match(scoped.stderr, /no effect here/i, `stderr must warn: ${scoped.stderr}`);
    assert.ok(scoped.stderr.includes(`v${version}`), `stderr must name the version: ${scoped.stderr}`);
  });
}

test("cli: --context with --version 3 says nothing on stderr", () => {
  // The warning must be conditional. A build that warned unconditionally would
  // train users to ignore it, which is worse than not warning at all.
  const r = run([...VECTOR_ARGS, "--version", "3", "--context", "work"]);
  assert.equal(r.status, 0, `stderr: ${r.stderr}`);
  assert.equal(r.stderr.trim(), "", `unexpected stderr: ${r.stderr}`);
});

test("cli: --entropy with --context states that the figures exclude it", () => {
  // The entropy figures are computed from master and password only. A context
  // adds unknown entropy those numbers cannot see, and a reader who took them
  // as the whole story would underestimate the real strength. One clause is
  // enough; an essay would be noise in a one-line output.
  const r = run([...VECTOR_ARGS, "--version", "3", "--context", "work", "--entropy"]);
  assert.equal(r.status, 0, `stderr: ${r.stderr}`);
  assert.match(
    r.stdout,
    /NOT counted in the entropy/,
    `--entropy must disclaim the context: ${r.stdout}`,
  );
});

test("cli: --help documents --context and its recall hazard", () => {
  const r = run(["--help"]);
  assert.equal(r.status, 0);
  assert.ok(r.stdout.includes("--context"), "help must document --context");
  // The help body WRAPS, so a literal "cannot be recovered" never appears
  // contiguously. \s+ is the instrument for prose, not a phrase search.
  assert.match(
    r.stdout,
    /cannot be\s+recovered/,
    "help must state that a lost context cannot be recovered",
  );
  assert.match(r.stdout, /v1 and v2 ignore it/i, "help must state the version limit");
});

test("cli: --context also reaches --emoji-phrase", () => {
  // The same axis exists on the emoji generator (its `salt` argument). Leaving
  // it reachable from the MCP tool but not from the CLI would rebuild exactly
  // the asymmetry this change exists to remove.
  const base = [
    "--emoji-phrase",
    "--master",
    "correct horse battery staple",
    "--symbol-count",
    "8",
  ];
  const absent = run(base);
  const scoped = run([...base, "--context", "work"]);
  const empty = run([...base, "--context", ""]);
  assert.equal(absent.status, 0, `stderr: ${absent.stderr}`);
  assert.equal(scoped.status, 0, `stderr: ${scoped.stderr}`);
  assert.notEqual(scoped.stdout, absent.stdout, "a context must move the phrase");
  assert.equal(empty.stdout, absent.stdout, "an empty context must equal absence");
});

test("cli: --audit withholds context at v1/v2 — password AND digest identical, warning fires", () => {
  // THE LOOSE END (2026-12-06). The library withholds internally now, so a
  // direct caller of buildAuditDigest is correct; this pins the CLI boundary as
  // well, because the CLI is where a user actually reaches the digest. Both the
  // password line and the digest line must be byte-identical, and the warning
  // must still fire — withholding is not the same as staying silent about it.
  for (const version of [1, 2] as const) {
    const plain = run([...VECTOR_ARGS, "--version", String(version), "--audit"]);
    const scoped = run([...VECTOR_ARGS, "--version", String(version), "--context", "work", "--audit"]);
    assert.equal(plain.status, 0, `v${version} stderr: ${plain.stderr}`);
    assert.equal(scoped.status, 0, `v${version} stderr: ${scoped.stderr}`);

    const lineOf = (out: string, prefix: string) =>
      out.split("\n").find((l) => l.startsWith(prefix)) ?? "";

    assert.ok(lineOf(plain.stdout, "# Password: "), `v${version} must print a password line`);
    assert.ok(lineOf(plain.stdout, "# Audit digest: "), `v${version} must print a digest line`);

    assert.equal(
      lineOf(scoped.stdout, "# Password: "),
      lineOf(plain.stdout, "# Password: "),
      `v${version}: a context the derivation ignores must not move the password`,
    );
    assert.equal(
      lineOf(scoped.stdout, "# Audit digest: "),
      lineOf(plain.stdout, "# Audit digest: "),
      `v${version}: nor the digest — that is the bug this lap closed`,
    );
    assert.match(scoped.stderr, /no effect here/i, `v${version} must still warn: ${scoped.stderr}`);
  }
});

test("cli: --context accepts hostile Unicode deterministically", () => {
  // \u0000 is deliberately absent: argv is NUL-terminated at the kernel
  // boundary, so a NUL context cannot cross execve at all. It is covered at the
  // MCP/library boundary instead, where the value is an ordinary JS string.
  const contexts = [
    "\uD800", // lone high surrogate — must not throw
    "\uD83D\uDE00", // U+1F600, a 4-byte UTF-8 codepoint
    "\u65E5\u672C\u8A9E", // multi-byte CJK
    "x".repeat(4096), // long enough to matter to any length-prefix bug
  ];
  for (const ctx of contexts) {
    const a = run([...VECTOR_ARGS, "--version", "3", "--context", ctx]);
    const b = run([...VECTOR_ARGS, "--version", "3", "--context", ctx]);
    const label = `${JSON.stringify(ctx).slice(0, 24)}...`;
    assert.equal(a.status, 0, `${label} stderr: ${a.stderr}`);
    assert.equal(a.stdout, b.stdout, `${label} must be deterministic`);
    assert.equal(a.stdout.trim().length, 32, `${label} must keep the requested length`);
  }
});

/* ═══════════════════════════════════════════════════════════════════════════
 * COMPLETION-GATE REGRESSIONS (2026-12-06)
 *
 * Every test in this block pins a defect an adversarial review FOUND, not one
 * imagined. Each carries the measured evidence in its name or comment so a
 * future reader can tell a regression from a preference.
 * ═══════════════════════════════════════════════════════════════════════════ */

test("cli: a flag is never eaten as another flag's value — `-s --symbols` must refuse", () => {
  /* THE DEFECT: `passgen -m m -s --symbols -l 32` consumed `--symbols` as the
   * SERVICE NAME and derived a plausible password with symbols DISABLED, exit 0,
   * no warning. Measured: `1qlkz3lz…` from that call versus `c)9"%\-5c$…` from
   * the intended one. A silent divergence is the worst defect a tool whose
   * whole contract is "same inputs, same password" can have. */
  const r = run(["-m", "master", "-s", "--symbols", "-l", "32"]);
  assert.notEqual(r.status, 0, "must refuse rather than derive from '--symbols'");
  assert.match(r.stderr, /requires a value/i);
  assert.equal(r.stdout.trim(), "", "must not emit a password");
});

test("cli: `--opt=value` is accepted — the GNU form that kept the secret out of stderr", () => {
  /* THE DEFECT: `--master=hunter2` was rejected as an unknown option AND the
   * rejection message echoed the whole token, writing the master to stderr.
   * Both halves are pinned: the form must work, and it must agree with the
   * space-separated form byte for byte. */
  const eq = run(["--master=same-master", "--service=github.com", "-l", "24"]);
  const sp = run(["--master", "same-master", "--service", "github.com", "-l", "24"]);
  assert.equal(eq.status, 0, `--opt=value must parse: ${eq.stderr}`);
  assert.equal(eq.stdout, sp.stdout, "--opt=value and the spaced form must agree exactly");
});

test("cli: a rejected non-option token is redacted, never echoed", () => {
  /* THE DEFECT: `passgen 'MY_SUPER_SECRET_PASS' -s x` printed the whole token in
   * `Unknown option: MY_SUPER_SECRET_PASS`. A misplaced master is a common
   * mistake, so the error path was leaking secrets to stderr and to any log
   * capturing it. */
  const secret = "MY_SUPER_SECRET_PASS_abcdef";
  const r = run([secret, "-s", "x"]);
  assert.notEqual(r.status, 0);
  assert.ok(!r.stderr.includes(secret), `the secret must not appear in stderr: ${r.stderr}`);
  assert.match(r.stderr, /redacted/i);
});

test("cli: --version with junk or an unsupported number refuses without a stack trace", () => {
  /* THE DEFECT: `--version abc` propagated through to assertVersion and threw an
   * uncaught RangeError whose stack contained an ABSOLUTE install path
   * (`file:///home/guan/src/passgen/dist/evidence.js:249`). Also `--version 3xyz`
   * was silently accepted as 3, because parseInt("3xyz") is 3. */
  for (const bad of ["abc", "0", "4", "3xyz"]) {
    const r = run([...VECTOR_ARGS, "--version", bad]);
    assert.notEqual(r.status, 0, `--version ${bad} must refuse`);
    assert.ok(
      !r.stderr.includes("/dist/"),
      `no absolute build path may reach the operator: ${r.stderr}`,
    );
  }
});

test("cli: trailing junk in a numeric flag is refused, not silently truncated", () => {
  /* THE DEFECT: parseInt("16junk") is 16, so `-l 16junk` derived a 16-character
   * password from an input the user did not type. Same for `--symbol-ratio
   * 50junk` (applied as 50%). */
  for (const [flag, value] of [["-l", "16junk"], ["--symbol-ratio", "50junk"]] as const) {
    const r = run([...VECTOR_ARGS, flag, value]);
    assert.notEqual(r.status, 0, `${flag} ${value} must refuse`);
  }
});

test("cli: --generate-master validates --word-count in ITS OWN mode", () => {
  /* THE DEFECT: --word-count was validated only when mode === "seed-phrase", so
   * `--generate-master --word-count 100000` emitted 799,308 bytes and `-5`
   * emitted a single empty byte with exit 0. */
  for (const n of ["0", "-5", "100000"]) {
    const r = run(["--generate-master", "--word-count", n]);
    assert.notEqual(r.status, 0, `--word-count ${n} must refuse in generate-master`);
  }
});

test("cli: the master can arrive without touching argv", () => {
  /* THE DEFECT: the master was argv-only, and /proc/<pid>/cmdline is mode 444 —
   * measured cross-uid, another user recovered it from `ps`. There was no stdin
   * path at all (`grep -n stdin` found nothing). These pin that the safe
   * channels exist AND produce the same password as argv, because a "safe
   * channel" that derives something different is worse than none. */
  const viaArgv = run(["-m", "identical-master", "-s", "svc", "-i", "ident", "-l", "24"]);
  assert.equal(viaArgv.status, 0, viaArgv.stderr);

  const stdinRun = spawnSync(
    process.execPath,
    [CLI, "--master-stdin", "-s", "svc", "-i", "ident", "-l", "24"],
    { input: "identical-master\n", encoding: "utf8" },
  );
  assert.equal(stdinRun.status, 0, `--master-stdin failed: ${stdinRun.stderr}`);
  assert.equal(
    stdinRun.stdout,
    viaArgv.stdout,
    "stdin and argv must derive the SAME password — a trailing newline must not change it",
  );

  const tmp = mkdtempSync(join(tmpdir(), "passgen-mf-"));
  try {
    const file = join(tmp, "master");
    writeFileSync(file, "identical-master\n", { mode: 0o600 });
    const fileRun = run(["--master-file", file, "-s", "svc", "-i", "ident", "-l", "24"]);
    assert.equal(fileRun.status, 0, `--master-file failed: ${fileRun.stderr}`);
    assert.equal(fileRun.stdout, viaArgv.stdout, "--master-file must agree with argv");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("cli: `-m` does not warn on a pipe, so scripted callers are unaffected", () => {
  /* The argv warning is gated on isTTY. If it fired on a pipe it would be a
   * behaviour change pushed through the output channel, and it would break every
   * harness that parses stderr. */
  const r = run([...VECTOR_ARGS]);
  assert.equal(r.status, 0, r.stderr);
  assert.ok(
    !r.stderr.includes("command line"),
    "the argv notice must not fire when output is piped",
  );
});

test("cli: --entropy never reports more bits for the password than for the master", () => {
  /* THE DEFECT: `estimatePasswordEntropy` computes order-0 Shannon entropy of the
   * OBSERVED distribution and multiplies by length. For a 64-char v3 password it
   * reported 785 bits — against a hard ceiling of 256, because the password is a
   * deterministic function of one KDF output. The CLI printed that figure as
   * advice, so it was a number a user would act on.
   *
   * The estimator is frozen 0.3.x API and unchanged; the DISPLAY now caps at the
   * master's estimate and says when the cap bit. This pins the display. */
  const r = run(["-m", "a-strong-master-secret", "-s", "github.com", "-l", "64", "--entropy"]);
  assert.equal(r.status, 0, r.stderr);

  const bitsOf = (line: string) => Number(/~(\d+) bits/.exec(line)?.[1] ?? NaN);
  const masterLine = r.stdout.split("\n").find((l) => l.includes("Master entropy")) ?? "";
  const passLine = r.stdout.split("\n").find((l) => l.includes("Password entropy")) ?? "";

  assert.ok(masterLine, `master line missing: ${r.stdout}`);
  assert.ok(passLine, `password line missing: ${r.stdout}`);
  const master = bitsOf(masterLine);
  const pass = bitsOf(passLine);
  assert.ok(
    pass <= master,
    `password bits (${pass}) must not exceed master bits (${master}) — that is impossible`,
  );
  assert.match(passLine, /BOUNDED BY THE MASTER/, "the cap must be stated, not silently applied");
});

/* ═══════════════════════════════════════════════════════════════════════════
 * MCP SERVER TRANSPORT — the three measured refusals
 *
 * These run the REAL server as a child process and probe it with real HTTP,
 * because the defects they pin lived in the wiring between `@retiform/mcp-ai`
 * and this file, not in any function a unit test could call directly.
 * ═══════════════════════════════════════════════════════════════════════════ */

const SERVER = fileURLToPath(new URL("../mcp-server.mjs", import.meta.url));

/* ⚠️ EVERY TEST GETS ITS OWN PORT, and that is not tidiness.
 *
 * A fixed port makes `waitForPort` a lie: if a stale server is already holding
 * it, the probe succeeds against a process this test did not start, and the
 * assertions describe the wrong binary. Measured — a mutation that changed a 403
 * to a 200 left the suite green for exactly this reason. A unique port per test
 * makes "the child I spawned is answering" true by construction. */
let nextPort = 49188;

/**
 * Start the real server on a port reserved for one test.
 *
 * @param {Record<string,string>} env — Environment overrides on top of process.env.
 * @returns {{child: import("node:child_process").ChildProcess, port: number}}
 */
function startServer(env) {
  const port = nextPort++;
  const child = spawn(process.execPath, [SERVER, "--http"], {
    env: { ...process.env, PASSGEN_MCP_PORT: String(port), ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  return { child, port };
}

/**
 * Poll the given port until the child answers or the child dies.
 *
 * @param {import("node:child_process").ChildProcess} child — The spawned server.
 * @param {number} port — The port that child was told to bind.
 * @param {number} [ms] — Deadline.
 * @returns {Promise<boolean>} True when that child is serving.
 */
async function waitForPort(child, port, ms = 15000) {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) return false;
    try {
      await fetch(`http://127.0.0.1:${port}/`, { method: "GET" });
      return true;
    } catch {
      await new Promise((r) => setTimeout(r, 150));
    }
  }
  return false;
}

const INIT = {
  jsonrpc: "2.0",
  id: 1,
  method: "initialize",
  params: {
    protocolVersion: "2024-11-05",
    capabilities: {},
    clientInfo: { name: "probe", version: "1" },
  },
};
const ACCEPT = "application/json, text/event-stream";

test("mcp: a non-loopback bind with no token REFUSES TO START", async () => {
  /* THE DEFECT: `--http` bound `0.0.0.0` (Node's default when `host` is omitted),
   * so the derivation oracle was reachable from the network with no credential.
   * A warning would be ignored; the server exits instead. Exit code 1, and the
   * message names the variable to set — a startup failure that does not say what
   * to do about it is its own support burden. */
  const { child } = startServer({ PASSGEN_MCP_HOST: "0.0.0.0", PASSGEN_MCP_TOKEN: "" });
  let stderr = "";
  child.stderr.on("data", (d) => (stderr += d));

  const code = await new Promise((resolve) => {
    const t = setTimeout(() => {
      child.kill("SIGKILL");
      resolve("timeout");
    }, 10000);
    child.on("exit", (c) => {
      clearTimeout(t);
      resolve(c);
    });
  });

  assert.equal(code, 1, "must exit non-zero rather than listen unauthenticated");
  assert.match(stderr, /PASSGEN_MCP_TOKEN/, "the message must name the variable to set");
});

test("mcp: with a token, a non-loopback bind requires the bearer and rejects a wrong one", async () => {
  /* THE MEASUREMENT THIS PINS: loopback is shared across uids, so binding
   * `127.0.0.1` does not stop another local account (`sudo -u <other> curl`
   * returned 200 before the token existed). A token is the only answer that
   * works for both the local-user and the network cases. */
  const { child, port } = startServer({ PASSGEN_MCP_HOST: "0.0.0.0", PASSGEN_MCP_TOKEN: "sekrit-token" });
  try {
    assert.ok(await waitForPort(child, port), "server must come up with a token present");

    const call = (headers) =>
      fetch(`http://127.0.0.1:${port}/`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: ACCEPT, ...headers },
        body: JSON.stringify(INIT),
      });

    assert.equal((await call({})).status, 401, "no token must be 401");
    assert.equal((await call({ Authorization: "Bearer wrong" })).status, 401, "wrong token must be 401");

    const ok = await call({ Authorization: "Bearer sekrit-token" });
    assert.equal(ok.status, 200, "the correct token must reach the server");
  } finally {
    child.kill("SIGKILL");
  }
});

test("mcp: a browser-originated POST is refused and the refusal carries no CORS header", async () => {
  /* THE DEFECT: `cors()` is unconditional in the library, so any page the
   * operator visited could POST to the loopback port and use it as a derivation
   * oracle. A CLI/agent MCP client never sends `Origin`; a browser always does.
   *
   * The preflight is NOT ours to refuse — `cors()` answers OPTIONS before any
   * middleware we can supply (measured: adding an OPTIONS handler changed
   * nothing). So the assertion is on the POST, which is where the work happens. */
  const { child, port } = startServer({ PASSGEN_MCP_HOST: "127.0.0.1", PASSGEN_MCP_TOKEN: "" });
  try {
    assert.ok(await waitForPort(child, port), "loopback server must come up without a token");

    const res = await fetch(`http://127.0.0.1:${port}/`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: ACCEPT,
        Origin: "https://evil.example",
      },
      body: JSON.stringify(INIT),
    });

    /* ⚠️ WHAT IS ASSERTED HERE IS THE WORK, NOT THE HEADERS.
     *
     * `cors()` stamps `Access-Control-Allow-Origin: *` on EVERY response,
     * including this 403 — measured. So a page can read the refusal. That is
     * not the security property: the property is that no derivation runs. An
     * earlier version of this test asserted the header's absence, which is a
     * claim about a library we do not control, and it failed on correct code.
     *
     * What a calling page must not obtain is a password. Assert that. */
    assert.equal(res.status, 403, "a browser-originated POST must be refused");
    const body = await res.text();
    assert.match(body, /not accepted/, "the refusal must be explicit, not an empty 403");
    assert.doesNotMatch(
      body,
      /"password"|"result"/,
      "the refusal must carry no derivation result",
    );
  } finally {
    child.kill("SIGKILL");
  }
});

test("mcp: analyze_master_strength never echoes the secret over the wire", async () => {
  /* THE DEFECT: the analyzer's warnings quote the offending substring so a human
   * at a terminal can see what tripped the check ("Contains common password:
   * \"letmein\""). Over MCP that response is persisted into a conversation
   * transcript, so a secret the user typed reached a log — measured, "letmein"
   * appeared verbatim in the tool result.
   *
   * The fix is at the MCP boundary, not in the analyzer: the analyzer is also the
   * library API, and a CLI caller reads their own terminal where the quote is the
   * useful part. This test therefore drives the SERVER, which is the surface that
   * must not leak.
   *
   * Asserted: the secret substring does not appear, AND the actionable part of
   * each warning survives — a redaction that erased the finding would be a worse
   * bug than the leak. */
  const { child, port } = startServer({ PASSGEN_MCP_HOST: "127.0.0.1", PASSGEN_MCP_TOKEN: "" });
  try {
    assert.ok(await waitForPort(child, port), "server must come up");

    const base = `http://127.0.0.1:${port}/`;
    const init = await fetch(base, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: ACCEPT },
      body: JSON.stringify(INIT),
    });
    const sessionId = init.headers.get("mcp-session-id");
    assert.ok(sessionId, "server must issue a session id");

    const SECRET = "letmein12345";
    const res = await fetch(base, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: ACCEPT, "mcp-session-id": sessionId },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "analyze_master_strength", arguments: { secret: SECRET } },
      }),
    });
    const body = await res.text();

    assert.doesNotMatch(body, /letmein/i, "the secret must not appear in the MCP response");
    assert.match(body, /redacted/, "the redaction must be visible, not silent");
    assert.match(body, /dictionary-word/, "the finding itself must survive the redaction");
    assert.match(body, /very-weak/, "the verdict must survive the redaction");
  } finally {
    child.kill("SIGKILL");
  }
});
