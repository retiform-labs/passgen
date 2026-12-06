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
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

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
