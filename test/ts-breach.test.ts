/**
 * ts-breach.test.ts — the breach check, exercised with NO NETWORK.
 *
 * `checkMasterPwned` reaches the HIBP range API over `node:https`. A test that
 * depends on that being up is a flake generator, and a flake in a security
 * regression guard is worse than no guard: it teaches the team to re-run
 * rather than to read.
 *
 * HOW THE ISOLATION WORKS (and why the obvious version fails)
 * -----------------------------------------------------------
 * `src/node/breach.ts` does `import { get } from "node:https"`. That is a LIVE
 * BINDING into the builtin ESM namespace, not a property read — so patching the
 * CJS object after the import does NOT reach it, and a naive stub silently
 * makes a real network call while appearing to pass.
 * MEASURED: the first attempt returned the live count 52,373,976 with no
 * "STUB HIT" line printed at all.
 *
 * `syncBuiltinESMExports()` re-copies the CJS surface onto the ESM namespace,
 * which DOES update the binding. The patch is installed at module scope,
 * BEFORE the dynamic import of the module under test, and every assertion then
 * reads the count we injected rather than the one the API would have returned.
 *
 * ⚠️ CONSEQUENCE, stated deliberately: this file patches `https.get` for the
 * whole process. It is safe because `node --test` runs each file in its own
 * process and nothing else here needs the network. Do not add a live-network
 * test to this file.
 *
 * THE DEFECT THIS FILE EXISTS FOR
 * -------------------------------
 * In 0.3.x the check returned `{ found }` while `mcp-server.mjs` read
 * `result.breached`. `undefined` is falsy, so the tool reported "✅ Clean" for
 * EVERY input — including "password". Both keys are now written on every path.
 * The end-to-end cases at the bottom pin that agreement through the real MCP
 * tool, which is the only test that would have caught the original bug.
 *
 * Run with: node --test test/ts-breach.test.ts
 */

import test from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import { EventEmitter } from "node:events";
import { syncBuiltinESMExports } from "node:module";
import { createHash } from "node:crypto";

/* ------------------------------------------------------------- the stub --- */

/** What the next stubbed request will do. Armed before each case. */
type Stub =
  | { readonly kind: "body"; readonly body: string; readonly chunks?: readonly string[] }
  | { readonly kind: "error"; readonly message: string }
  | { readonly kind: "timeout" };

let stub: Stub = { kind: "body", body: "" };
/** Every URL the module actually requested, so the privacy claim is testable. */
const requested: string[] = [];

function respond(body: string, chunks?: readonly string[]): void {
  stub = chunks ? { kind: "body", body, chunks } : { kind: "body", body };
}
function failWith(message: string): void {
  stub = { kind: "error", message };
}
function timeOut(): void {
  stub = { kind: "timeout" };
}

/**
 * Replacement for `https.get` that never opens a socket.
 *
 * The real call shape is `get(url, options, callback)`. The callback receives a
 * response object on which the module subscribes `data` and `end` only, so an
 * EventEmitter is a faithful stand-in — no IncomingMessage internals are used.
 */
const fakeGet = ((url: string, _opts: unknown, cb: (res: EventEmitter) => void) => {
  requested.push(String(url));
  const req = new EventEmitter() as EventEmitter & { destroy: () => void };
  req.destroy = () => {};
  setImmediate(() => {
    if (stub.kind === "error") {
      req.emit("error", new Error(stub.message));
      return;
    }
    if (stub.kind === "timeout") {
      req.emit("timeout");
      return;
    }
    const res = new EventEmitter();
    cb(res);
    for (const part of stub.chunks ?? [stub.body]) res.emit("data", Buffer.from(part));
    res.emit("end");
  });
  return req;
}) as unknown as typeof https.get;

https.get = fakeGet;
// The module imported `get` as a live binding; this is what rebinds it.
syncBuiltinESMExports();

const { checkMasterPwned } = await import("../dist/node/breach.js");

/* ------------------------------------------------------------- helpers --- */

/** SHA-1, uppercase hex — restated here so the expectation is independent. */
const sha1 = (s: string): string => createHash("sha1").update(s).digest("hex").toUpperCase();

/* ------------------------------------------- 1. the k-anonymity contract --- */

test("breach: the request carries the 5-char prefix and nothing else", async () => {
  requested.length = 0;
  const secret = "correct horse battery staple";
  const hash = sha1(secret);
  const prefix = hash.slice(0, 5);
  const suffix = hash.slice(5);

  respond(`${suffix}:42`);
  const r = await checkMasterPwned(secret);

  assert.equal(requested.length, 1, "exactly one request per lookup");
  assert.equal(new URL(requested[0]).pathname, `/range/${prefix}`);
  assert.equal(r.prefix, prefix);

  // THE PRIVACY CLAIM, asserted rather than trusted. Compare the PATH, not the
  // whole URL: the hostname is api.pwnedpasswords.com, which contains the
  // literal "password" — a whole-URL substring check would "find" a secret the
  // request never carried. (Measured; this file was written wrong first.)
  const path = new URL(requested[0]).pathname;
  assert.ok(!path.includes(suffix), "the suffix must never be sent");
  assert.ok(!path.includes(sha1(secret)), "the full hash must never be sent");
  assert.ok(!path.includes(encodeURIComponent(secret)), "the secret must never be sent");
});

/* --------------------------------------------------------- 2. the result --- */

test("breach: a matching suffix yields breached, count and the legacy alias", async () => {
  const suffix = sha1("password").slice(5);
  respond(`${suffix}:9659365\r\n${"DEADBEEF".repeat(5)}:1`);
  const r = await checkMasterPwned("password");

  assert.equal(r.breached, true);
  assert.equal(r.found, true, "the legacy alias must agree");
  assert.equal(r.count, 9659365);
  assert.equal(r.offline, undefined, "a successful lookup is not offline");
});

test("breach: no matching suffix yields a clean result with count 0", async () => {
  respond(`${"DEADBEEF".repeat(5)}:1\r\n${"CAFEBABE".repeat(5)}:7`);
  const r = await checkMasterPwned("a-secret-not-in-this-range");

  assert.equal(r.breached, false);
  assert.equal(r.found, false);
  assert.equal(r.count, 0);
});

/* ------------------------------------ 3. THE REGRESSION: the two keys agree --- */

test("breach: result carries BOTH `breached` and `found`, always equal (the 0.3.x defect)", async () => {
  // The MCP server reads `.breached`; the 0.3.x CLI-era callers read `.found`.
  // A reader of an ABSENT key gets `undefined`, which `if (…)` treats as false —
  // that is exactly how the tool reported "Clean" for "password". So pin
  // PRESENCE, not merely equality: `undefined` and `false` are indistinguishable
  // to every downstream `if (result.breached)` in this repo.
  const suffix = sha1("password").slice(5);

  respond(`${suffix}:1`);
  const hit = await checkMasterPwned("password");
  assert.ok("breached" in hit, "`breached` must be present — the MCP server reads it");
  assert.ok("found" in hit, "`found` must be present for the legacy callers");
  assert.equal(hit.breached, hit.found);

  respond(`${"AAAAAAAA".repeat(5)}:1`);
  const miss = await checkMasterPwned("clean");
  assert.ok("breached" in miss);
  assert.ok("found" in miss);
  assert.equal(miss.breached, miss.found);

  // The offline path is a different construction site and must agree too.
  failWith("boom");
  const off = await checkMasterPwned("clean");
  assert.ok("breached" in off);
  assert.ok("found" in off);
  assert.equal(off.breached, off.found);
});

/* ------------------------------------------------------------ 4. offline --- */

test("breach: a transport failure resolves offline rather than throwing", async () => {
  failWith("getaddrinfo ENOTFOUND");
  const r = await checkMasterPwned("anything");

  assert.equal(r.offline, true);
  assert.equal(r.breached, false);
  assert.equal(r.found, false);
  assert.equal(r.count, 0);
  assert.equal(r.error, "getaddrinfo ENOTFOUND");
});

test("breach: a timeout resolves offline with error 'timeout'", async () => {
  timeOut();
  const r = await checkMasterPwned("anything");

  assert.equal(r.offline, true);
  assert.equal(r.error, "timeout");
  assert.equal(r.breached, r.found);
});

/* ------------------------------------------------------- 5. the range parse --- */

test("breach: a response split across chunks is reassembled before matching", async () => {
  const suffix = sha1("password").slice(5);
  // The match straddles a chunk boundary: a reader that tested each chunk
  // independently would miss it and report a breached secret as clean.
  const body = `${"B".repeat(35)}:1\r\n${suffix}:12345\r\n`;
  const cut = body.indexOf(suffix) + 12;
  respond(body, [body.slice(0, cut), body.slice(cut)]);
  const r = await checkMasterPwned("password");

  assert.equal(r.breached, true);
  assert.equal(r.count, 12345);
});

test("breach: a non-numeric count falls back to 0 instead of NaN", async () => {
  const suffix = sha1("password").slice(5);
  respond(`${suffix}:not-a-number`);
  const r = await checkMasterPwned("password");

  assert.equal(r.breached, true);
  assert.equal(r.count, 0, "parseInt fallback must produce 0, never NaN");
  assert.ok(Number.isFinite(r.count));
});

test("breach: a zero count on a matched suffix is still a breach", async () => {
  const suffix = sha1("password").slice(5);
  respond(`${suffix}:0`);
  const r = await checkMasterPwned("password");

  assert.equal(r.breached, true, "presence in the range is the signal, not the count");
  assert.equal(r.count, 0);
});

/* -------------------------- 6. END TO END through the real MCP tool -------- */

interface McpTool {
  readonly name: string;
  readonly execute: (args: unknown) => Promise<{
    content: { text: string }[];
    isError?: boolean;
  }>;
}

/** The tool the browser surface actually calls. */
async function breachTool(): Promise<McpTool> {
  const mcp = (await import("../mcp-server.mjs")) as { tools: McpTool[] };
  const tool = mcp.tools.find((t) => t.name === "check_master_breach");
  assert.ok(tool, "check_master_breach tool must exist");
  return tool;
}

test("breach: the MCP tool reports BREACHED for a breached master (the original defect)", async () => {
  const tool = await breachTool();
  respond(`${sha1("password").slice(5)}:52373976`);
  const r = await tool.execute({ master: "password" });

  assert.ok(!r.isError, r.content?.[0]?.text);
  const text = r.content[0].text;
  // THE ASSERTION THAT MATTERS. "✅ Clean" for "password" IS the symptom of the
  // `{found}` vs `.breached` mismatch. If this ever reads Clean again, the two
  // spellings have diverged.
  assert.ok(text.includes("BREACHED"), `tool said: ${text}`);
  assert.ok(!text.includes("Clean"), `tool said: ${text}`);
});

test("breach: the MCP tool reports Clean for a clean master", async () => {
  const tool = await breachTool();
  respond(`${"AAAAAAAA".repeat(5)}:1`);
  const r = await tool.execute({ master: "unlikely-secret" });

  assert.ok(!r.isError);
  assert.ok(r.content[0].text.includes("Clean"), r.content[0].text);
});
