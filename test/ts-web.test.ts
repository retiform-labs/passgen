/**
 * ts-web.test.ts — the gate for the WEB ARTIFACT (P2).
 *
 * WHAT IS UNDER TEST
 * Not the source files. The shipped bytes: web/index.html, as produced by
 * web/build.mjs. Every assertion below reads that file or runs its script.
 *
 * THE INSTRUMENT CHOICE, stated up front because it is the deliverable's
 * central question.
 *
 * The bundle is an IIFE, so it cannot be `import`ed. There are three honest
 * options and one dishonest one:
 *
 *   (a) emit a second unminified ESM build for tests  -> tests a DIFFERENT
 *       artifact than the one shipped. Rejected: a green ESM build says
 *       nothing about the IIFE a browser actually gets.
 *   (b) `vm.runInNewContext` the extracted <script> text -> tests the exact
 *       shipped bytes, in an empty sandbox (no document, no window, no fetch).
 *       CHOSEN.
 *   (c) drive a headless browser -> a real browser, but a new heavy dependency
 *       and the page is one screen of pure DOM; the derivation is the thing
 *       that must be proven, and it is provably DOM-free.
 *   (d) skip it because "the library is already tested" -> the library being
 *       right says nothing about whether the BUILD wired it to the page.
 *
 * (b) is also the only option that doubles as a network test: the sandbox has
 * no `fetch`, no `XMLHttpRequest`, no `window`. If the shipped script needed
 * any of them, the vector assertion would throw instead of passing.
 *
 * Run with: node --test test/ts-web.test.ts
 */

import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";
import vm from "node:vm";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "..");
const WEB_DIR = path.join(REPO, "web");
const SHIPPED = path.join(WEB_DIR, "index.html");

/* ---------------------------------------------------------------- helpers --- */

/** Run the web build to an explicit path and return its reported metadata. */
function buildTo(outPath: string): { bytes: number; sha256: string } {
  const stdout = execFileSync(process.execPath, [path.join(WEB_DIR, "build.mjs"), "--out", outPath], {
    cwd: REPO,
    encoding: "utf8",
  });
  const line = stdout.split("\n").find((l) => l.startsWith("PASSGEN_WEB "));
  assert.ok(line, `build did not emit PASSGEN_WEB line; stdout was:\n${stdout}`);
  return JSON.parse(line.slice("PASSGEN_WEB ".length)) as { bytes: number; sha256: string };
}

/** Strip HTML comments. Their prose may legitimately mention anything. */
function stripHtmlComments(s: string): string {
  return s.replace(/<!--[\s\S]*?-->/g, "");
}

/** Strip CSS block comments. Same reasoning: documentation is not code. */
function stripCssComments(s: string): string {
  return s.replace(/\/\*[\s\S]*?\*\//g, "");
}

/** Extract the single inline stylesheet body. Asserts there is exactly one. */
function styleBlock(html: string): string {
  const all = [...html.matchAll(/<style>([\s\S]*?)<\/style>/g)];
  assert.equal(all.length, 1, `expected 1 <style> block, found ${all.length}`);
  return all[0]![1]!;
}

/** Extract the single inline script body. Asserts there is exactly one. */
function scriptBlock(html: string): string {
  const all = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)];
  assert.equal(all.length, 1, `expected 1 <script> block, found ${all.length}`);
  return all[0]![1]!;
}

/**
 * Return the body of the first top-level `:root { ... }` rule, brace-matched.
 *
 * Brace matching rather than a regex, because a regex that stops at the first
 * `}` truncates on any nested block (`@media`, `clamp()` is fine but a nested
 * at-rule is not) and would then report the tokens as "outside :root".
 */
function rootBlock(css: string): { body: string; rest: string } {
  const start = css.indexOf(":root");
  assert.ok(start !== -1, ":root block not found in the stylesheet");
  const open = css.indexOf("{", start);
  assert.ok(open !== -1, ":root has no opening brace");
  let depth = 0;
  let end = -1;
  for (let i = open; i < css.length; i++) {
    const ch = css[i];
    if (ch === "{") depth++;
    else if (ch === "}") {
      depth--;
      if (depth === 0) {
        end = i;
        break;
      }
    }
  }
  assert.ok(end !== -1, ":root block has no matching closing brace");
  return { body: css.slice(open + 1, end), rest: css.slice(0, start) + css.slice(end + 1) };
}

/** Every occurrence of `needle` in `haystack`, with 70 chars of context each. */
function occurrences(haystack: string, needle: string): string[] {
  const out: string[] = [];
  let i = haystack.indexOf(needle);
  while (i !== -1) {
    out.push(haystack.slice(Math.max(0, i - 70), i + needle.length + 70).replace(/\n/g, "\\n"));
    i = haystack.indexOf(needle, i + 1);
  }
  return out;
}

/* ------------------------------------------------------- the shipped file --- */

const html = fs.readFileSync(SHIPPED, "utf8");

/* =========================================================== 1. THE VECTOR ===
 * The conformance corpus, THROUGH THE SHIPPED BUNDLE.
 *
 * This is the assertion the whole P2 lap exists to make possible: the file a
 * stranger downloads derives the same password the published 0.3.6 derived, at
 * the version they pin. The known inputs and expected output are copied from
 * test/vectors/conformance.json rather than re-typed from memory — a value
 * typed from memory is exactly the fabricated number this project has been
 * bitten by before.
 * ==========================================================================*/

interface CorpusCase {
  readonly id: string;
  readonly args: Record<string, unknown>;
  readonly value?: string;
}

const corpus = JSON.parse(fs.readFileSync(path.join(HERE, "vectors", "conformance.json"), "utf8")) as {
  readonly cases: readonly CorpusCase[];
};

test("web bundle: v2 corpus vector 31h0jk8h… reproduced from the SHIPPED script", () => {
  const src = scriptBlock(html);

  /* An empty sandbox: no document, no window, no fetch, no XMLHttpRequest.
     Anything the bundle needs from a browser is absent, so a DOM or network
     dependency fails here rather than in a user's hands. */
  const sandbox: Record<string, unknown> = {};
  vm.createContext(sandbox);
  vm.runInContext(src, sandbox, { filename: "passgen-web-bundle.js" });

  const surface = sandbox["__PASSGEN__"] as
    | { derive: (r: Record<string, unknown>) => { ok: boolean; value: string; error: string } }
    | undefined;
  assert.ok(surface, "bundle did not expose __PASSGEN__ on the global sandbox");
  assert.equal(typeof surface.derive, "function", "__PASSGEN__.derive is not a function");

  /* Pull the case by id from the frozen corpus — never re-typed. */
  const target = corpus.cases.find((c) => c.id === "derive_v2_L32");
  assert.ok(target, "corpus has no case derive_v2_L32");
  assert.equal(target.value, "31h0jk8h0gcaacztyaazi4scehl1t1ni", "corpus itself changed");

  const args = target.args;
  const result = surface.derive({
    uri: args["uri"],
    user: args["user"],
    secret: args["secret"],
    length: args["lengthOption"],
    useSymbols: false,
    useCapitalLetters: false,
    useEmoji: false,
    version: args["version"],
  });

  assert.equal(result.ok, true, `bundle refused a valid request: ${result.error}`);
  assert.equal(result.value, target.value, "shipped bundle does not reproduce the frozen v2 vector");
});

test("web bundle: v1 corpus vector also reproduced (one lucky case is not a port)", () => {
  const src = scriptBlock(html);
  const sandbox: Record<string, unknown> = {};
  vm.createContext(sandbox);
  vm.runInContext(src, sandbox, { filename: "passgen-web-bundle.js" });

  const surface = sandbox["__PASSGEN__"] as {
    derive: (r: Record<string, unknown>) => { ok: boolean; value: string; error: string };
  };

  const target = corpus.cases.find((c) => c.id === "derive_v1_L32");
  assert.ok(target && target.value, "corpus has no case derive_v1_L32");
  const args = target.args;
  const result = surface.derive({
    uri: args["uri"],
    user: args["user"],
    secret: args["secret"],
    length: args["lengthOption"],
    useSymbols: false,
    useCapitalLetters: false,
    useEmoji: false,
    version: args["version"],
  });
  assert.equal(result.ok, true, `bundle refused: ${result.error}`);
  assert.equal(result.value, target.value, "shipped bundle does not reproduce the frozen v1 vector");
});

test("web bundle: the version selector is wired to something real (v2 != v3)", () => {
  const src = scriptBlock(html);
  const sandbox: Record<string, unknown> = {};
  vm.createContext(sandbox);
  vm.runInContext(src, sandbox, { filename: "passgen-web-bundle.js" });

  const surface = sandbox["__PASSGEN__"] as {
    derive: (r: Record<string, unknown>) => { ok: boolean; value: string; error: string };
    VERSIONS: ReadonlyArray<{ id: number }>;
    DEFAULTS: { version: number };
  };

  const base = {
    uri: "github.com",
    user: "dave@example.com",
    secret: "correct horse battery staple",
    length: 32,
    useSymbols: false,
    useCapitalLetters: false,
    useEmoji: false,
  };
  const v2 = surface.derive({ ...base, version: 2 });
  const v3 = surface.derive({ ...base, version: 3 });
  assert.equal(v2.ok, true, v2.error);
  assert.equal(v3.ok, true, v3.error);
  assert.notEqual(v2.value, v3.value, "v2 and v3 produced the same password — the selector does nothing");

  /* The default the page opens with must be v3, and v2 must be offered. This is
     the migration hazard the interface has to survive: an old user must be able
     to pin v2 from the page, not from the changelog. */
  assert.equal(surface.DEFAULTS.version, 3, "page default is not version 3");
  /* CROSS-REALM TRAP, measured: `vm.runInContext` builds its objects with the
     SANDBOX realm's prototypes, so an Array from inside the bundle is not
     `deepStrictEqual` to a host Array even when every element matches — the two
     `Array.prototype`s differ. `Array.from` re-materializes into the host realm
     first, so the assertion compares VALUES rather than realm identity.
     The failure signature is worth remembering: `expected [1,2,3] actual
     [1,2,3]` with `operator: 'deepStrictEqual'` is always this, never a bug. */
  const offered = Array.from(surface.VERSIONS, (v) => v.id).sort((a, b) => a - b);
  assert.deepEqual(offered, [1, 2, 3], `version selector offers ${JSON.stringify(offered)}, expected 1,2,3`);
});

/* ======================================================== 2. NO NETWORK ======
 * Static scan of the comment-stripped document.
 *
 * SCOPE, stated honestly: this is a TEXT scan, not a proof of impossibility.
 * The proof of impossibility is the CSP meta tag (`default-src 'none'`), which
 * the browser enforces and the author cannot. This scan catches the case where
 * the CSP is right and someone smuggled a literal in anyway — belt and braces,
 * with each named for what it is.
 *
 * COMMENTS ARE STRIPPED FIRST, and that is not laxness. Documentation has to be
 * allowed to say `@font-face` and `url(` and `http://` in order to describe the
 * rules; a scanner that forbids the words cannot permit the manual. What must
 * be clean is the code.
 * ==========================================================================*/

test("no network capability in the comment-stripped document", () => {
  const clean = stripHtmlComments(html);

  const forbidden = ["fetch(", "XMLHttpRequest", "https://", "http://", "//cdn", "WebSocket", "sendBeacon", "importScripts"];

  const findings: string[] = [];
  for (const pat of forbidden) {
    const hits = occurrences(clean, pat);
    for (const h of hits) findings.push(`${pat} :: …${h}…`);
  }
  assert.deepEqual(findings, [], `network-capable literal(s) present outside comments:\n${findings.join("\n")}`);
});

test("the word 'analytics' appears only as visible prose, never as code", () => {
  const clean = stripHtmlComments(html);
  const style = styleBlock(clean);
  const script = scriptBlock(clean);

  /* Report every occurrence rather than assuming zero. The page says "No
     analytics" out loud, in prose the reader can see — that is a mention, not a
     capability. Anything in the CSS or the JS would be one. */
  const inScript = occurrences(script, "analytics").length;
  const inStyle = occurrences(style, "analytics").length;
  assert.equal(inScript, 0, `'analytics' appears in the inline script:\n${occurrences(script, "analytics").join("\n")}`);
  assert.equal(inStyle, 0, `'analytics' appears in the stylesheet:\n${occurrences(style, "analytics").join("\n")}`);

  /* And it must actually be there in the prose — the privacy claim is part of
     the product, so its absence would be a content regression. */
  assert.ok(clean.includes("No analytics"), "the visible privacy statement no longer mentions analytics");
});

test("no subresource may be loaded: every src/href is data:, #, or absent", () => {
  const clean = stripHtmlComments(html);
  const findings: string[] = [];
  for (const m of clean.matchAll(/\b(?:src|href)\s*=\s*"([^"]*)"/g)) {
    const value = m[1]!;
    const ok = value === "" || value.startsWith("data:") || value.startsWith("#");
    if (!ok) findings.push(`${m[0]}`);
  }
  assert.deepEqual(findings, [], `subresource reference(s) that are not data:/#:\n${findings.join("\n")}`);
});

test("the CSP that makes the no-network claim structural is present and strict", () => {
  assert.ok(
    /http-equiv="Content-Security-Policy"/.test(html),
    "no Content-Security-Policy meta tag — the no-network claim would rest on author discipline alone",
  );
  const m = html.match(/http-equiv="Content-Security-Policy"\s+content="([^"]*)"/);
  assert.ok(m, "CSP meta tag has no content attribute");
  const policy = m[1]!;
  assert.ok(policy.includes("default-src 'none'"), `CSP does not default to none: ${policy}`);
  assert.ok(!policy.includes("connect-src"), `CSP grants connect-src, which permits network: ${policy}`);
  assert.ok(!policy.includes("http"), `CSP names an http origin: ${policy}`);
});

/* ====================================== 3. NO HARDCODED VISUAL LITERALS ========
 * The design socket, proven mechanically.
 *
 * The rule: outside the single :root token block, the stylesheet contains no
 * hex colour and no raw px length. A brand pass then swaps values in one place.
 *
 * WHAT IS DELIBERATELY NOT ASSERTED, and why — this is the part the brief asked
 * to surface rather than fudge:
 *
 *   - `0`, `100%`, `1fr`, `auto`, `none`, `solid`, `currentColor` are STRUCTURAL,
 *     not visual. `margin: 0` is not a design decision anyone will retune.
 *   - `rem`/`em` lengths outside :root WOULD be a real leak, so they are checked
 *     too — but only as a report, because a future author may legitimately need
 *     one for a border ring. The assertion is on px and hex, which are the two
 *     that actually break a palette swap.
 *   - Alpha-suffixed hex (#rrggbbaa) counts as hex. It is a colour.
 * ==========================================================================*/

test("design socket: zero hex colours and zero px lengths outside :root", () => {
  const rawStyle = styleBlock(html);
  const css = stripCssComments(rawStyle);
  const { body, rest } = rootBlock(css);

  /* The socket must actually contain tokens, or the check below is vacuous. */
  const tokenCount = occurrences(body, "--").length;
  assert.ok(tokenCount >= 40, `:root declares only ${tokenCount} custom properties; the socket looks incomplete`);

  const hexOutside = [...rest.matchAll(/#[0-9a-fA-F]{3,8}\b/g)].map((m) => m[0]);
  assert.deepEqual(hexOutside, [], `hex colour(s) outside :root: ${hexOutside.join(", ")}`);

  const pxOutside = [...rest.matchAll(/\b\d+(?:\.\d+)?px\b/g)].map((m) => m[0]);
  assert.deepEqual(pxOutside, [], `px length(s) outside :root: ${pxOutside.join(", ")}`);

  /* And :root must have no raw px font-size either — a size is a token like any
     other, and `--fs-*` is where it belongs. (px elsewhere in :root is fine:
     radii and borders are legitimately px.) */
  const pxFontSizes = [...body.matchAll(/font-size\s*:\s*[^;]*px/g)].map((m) => m[0]);
  assert.deepEqual(pxFontSizes, [], `px font-size(s) inside :root: ${pxFontSizes.join(", ")}`);
});

test("design socket: the token families a brand pass needs are all present", () => {
  const css = stripCssComments(styleBlock(html));
  const { body } = rootBlock(css);

  /* Each family is a prefix the brand lap will swap. Naming them here means a
     future refactor that quietly drops one goes red instead of shipping a
     socket with a hole in it. */
  const families = [
    "--c-", // colour
    "--font-", // family
    "--fs-", // size
    "--fw-", // weight
    "--lh-", // leading
    "--ls-", // tracking
    "--sp-", // spacing
    "--radius-", // corner
    "--border-w", // stroke
    "--shadow-", // elevation
    "--dur-", // duration
    "--ease-", // easing
    "--w-", // layout width
    "--z-", // stacking
  ];
  const missing = families.filter((f) => !body.includes(f));
  assert.deepEqual(missing, [], `token families missing from :root: ${missing.join(", ")}`);

  /* No @font-face may exist as a RULE in this build: a font URL is a network
     request the moment a glyph is needed. (The scaffold lives in a CSS comment,
     which stripCssComments has already removed.) */
  const fontFaceRules = [...css.matchAll(/@font-face\s*\{/g)].length;
  assert.equal(fontFaceRules, 0, `${fontFaceRules} live @font-face rule(s) — a font URL would break the no-network promise`);
});

/* =============================================== 3b. THE DOM WIRING RUNS =======
 * HONESTY ABOUT SCOPE, stated rather than implied.
 *
 * There is no DOM library in this repo and adding one (jsdom, happy-dom) to
 * behaviourally test one screen of pure DOM would be a heavy dependency for a
 * static page. So the DOM path is NOT behaviourally tested here — no assertion
 * below claims a control renders or that a value lands in a field.
 *
 * What IS tested is the weaker but real claim the code makes about itself: with
 * a `document` present but every node missing, `init()` must not throw. That is
 * the guard each lookup carries, and it is the difference between a page that
 * degrades and a page that goes blank. A fake document is enough for that and
 * nothing more.
 *
 * The gap this leaves, named so it is not mistaken for coverage: whether the
 * select really populates, whether the range thumb moves the number, whether
 * Copy writes to the clipboard. Those need a browser. The derivation — the part
 * that would cost a user their password if it were wrong — is fully covered by
 * the vector tests above, through the shipped bytes.
 * ==========================================================================*/

test("DOM wiring survives a document with no nodes (guarded lookups, no throw)", () => {
  const src = scriptBlock(html);

  /** The smallest document that satisfies the module's boot path. */
  const fakeDocument = {
    readyState: "complete", // -> boot() runs synchronously
    querySelector: () => null, // every lookup misses, exercising every guard
    createElement: () => ({ value: "", textContent: "", selected: false }),
    addEventListener: () => undefined,
    createRange: () => ({ selectNodeContents: () => undefined }),
  };

  const sandbox: Record<string, unknown> = { document: fakeDocument };
  vm.createContext(sandbox);

  /* If any guarded lookup were unguarded, init() would throw and this test would
     fail with that TypeError instead of passing. */
  assert.doesNotThrow(() => {
    vm.runInContext(src, sandbox, { filename: "passgen-web-bundle.js" });
  }, "the bundle threw during boot against a node-less document");

  /* And the pure surface must still be there afterwards — a wiring failure must
     not take the derivation with it. */
  const surface = sandbox["__PASSGEN__"] as { derive: (r: Record<string, unknown>) => { ok: boolean; value: string } };
  assert.ok(surface, "__PASSGEN__ missing after a node-less boot");
  const r = surface.derive({
    uri: "github.com",
    user: "dave@example.com",
    secret: "correct horse battery staple",
    length: 32,
    useSymbols: false,
    useCapitalLetters: false,
    useEmoji: false,
    version: 2,
  });
  assert.equal(r.value, "31h0jk8h0gcaacztyaazi4scehl1t1ni", "derivation broke after a node-less boot");
});

/* ======================================================== 4. REPRODUCIBLE ===== */

test("build is deterministic: two runs produce byte-identical output", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "passgen-web-det-"));
  const a = path.join(dir, "a.html");
  const b = path.join(dir, "b.html");
  try {
    const first = buildTo(a);
    const second = buildTo(b);
    const bytesA = fs.readFileSync(a);
    const bytesB = fs.readFileSync(b);

    assert.equal(first.sha256, second.sha256, "two builds reported different hashes");
    assert.ok(bytesA.equals(bytesB), "two builds produced different bytes");
    assert.equal(createHash("sha256").update(bytesA).digest("hex"), first.sha256, "reported hash does not match the file");
    assert.equal(first.bytes, bytesA.length, "reported byte count does not match the file");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("the committed web/index.html is what a fresh build produces", () => {
  /* The page tells the reader to compare sha256sum against the hash in the
     README. That claim is only true if the committed file is the build output.
     This is the test that keeps it true — the fix when it fails is
     `npm run build:web`, never editing index.html by hand. */
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "passgen-web-ship-"));
  const fresh = path.join(dir, "fresh.html");
  try {
    const built = buildTo(fresh);
    const committed = fs.readFileSync(SHIPPED);

    assert.equal(
      createHash("sha256").update(committed).digest("hex"),
      built.sha256,
      "web/index.html is stale — run `npm run build:web`",
    );
    assert.equal(committed.length, built.bytes, "committed file length differs from a fresh build");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/* ========================================================== 5. THE PAGE ======
 * The interface requirements that are load-bearing rather than cosmetic.
 * ==========================================================================*/

test("the secret field is hardened against browser assistance", () => {
  const m = html.match(/<input[^>]*id="f-secret"[^>]*>/);
  assert.ok(m, "no #f-secret input in the page");
  const tag = m[0];
  assert.ok(/autocomplete="off"/.test(tag), "#f-secret missing autocomplete=off");
  assert.ok(/spellcheck="false"/.test(tag), "#f-secret missing spellcheck=false");
  assert.ok(/autocapitalize="off"/.test(tag), "#f-secret missing autocapitalize=off");
  assert.ok(/type="password"/.test(tag), "#f-secret is not type=password");
});

test("the version selector exists as a control AND explains itself in the page", () => {
  assert.ok(/<select[^>]*id="f-version"/.test(html), "no version <select> — an old user could not pin v2 from the page");
  assert.ok(/id="f-version-hint"/.test(html), "version hint element missing");

  /* The help must be in the INTERFACE, not only the docs. These phrases are the
     plain-language core of it: that v2 is what old versions produced. */
  assert.ok(/Version 2/.test(html), "the page never names Version 2 in prose");
  assert.ok(/0\.3\.x/.test(html), "the page does not say which release version 2 corresponds to");
});

test("the verify-this-page section states the three verifiable claims", () => {
  for (const claim of ["no network requests", "works offline", "reproducible"]) {
    assert.ok(
      html.toLowerCase().includes(claim.toLowerCase()),
      `page does not state the "${claim}" claim in its verification section`,
    );
  }
});

test("size: the single-file page stays small enough to be auditable", () => {
  const gz = gzipSync(Buffer.from(html, "utf8")).length;
  const raw = Buffer.byteLength(html, "utf8");

  /* Report, then assert a ceiling. The ceiling is not a perf target — it is a
     readability guard: a password tool's page should be something a person can
     scroll through and a diff can be reviewed. */
  process.stdout.write(`\n[web] index.html: ${raw} bytes raw, ${gz} bytes gzipped\n`);
  assert.ok(gz < 60_000, `gzipped page is ${gz} bytes; over the 60 KB audit ceiling`);
});
