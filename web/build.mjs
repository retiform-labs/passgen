#!/usr/bin/env node
/**
 * build.mjs — build the passgen web page.
 *
 * Produces ONE file: web/index.html. Everything — CSS and JS — is inlined,
 * because the page's central promise is that it makes no network requests, and
 * an external stylesheet or script would break that promise on the first load.
 *
 * DETERMINISM
 * Same input bytes -> same output bytes. That is a claim, so it is defended
 * rather than assumed:
 *
 *   - esbuild runs with sourcemaps off and legal-comment inlining OFF, because
 *     both embed paths and possibly timestamps.
 *   - No date, no version, no build counter is written into the output. The
 *     reproducible hash IS the version marker; a timestamp would make every
 *     build differ while telling the reader nothing they can verify.
 *   - The HTML template is byte-copied apart from two placeholder substitutions,
 *     in a fixed order.
 *   - No file mtimes, no directory listings, no `git` output enters the result.
 *
 * The build prints the SHA-256 of the finished index.html. That hash is what a
 * reader compares against the repository README to know the file they hold is
 * the file this source produces.
 *
 * Usage: node web/build.mjs
 */

import { build } from "esbuild";
import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import path from "node:path";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "..");

const TEMPLATE = path.join(HERE, "index.src.html");
const TOKENS = path.join(HERE, "tokens.css");
const APP_CSS = path.join(HERE, "app.css");
const ENTRY = path.join(HERE, "app.ts");
const DEFAULT_OUT = path.join(HERE, "index.html");

/**
 * `--out <path>` lets the test build to a scratch path so the determinism check
 * and the "is the committed file reproducible" check do not fight each other
 * over one file. Defaulting is the normal invocation.
 */
function resolveOut(argv) {
  const i = argv.indexOf("--out");
  if (i === -1) return DEFAULT_OUT;
  const given = argv[i + 1];
  if (!given) throw new Error("--out requires a path");
  return path.resolve(process.cwd(), given);
}

const OUT = resolveOut(process.argv.slice(2));

/**
 * Make a JS bundle safe to place inside <script>.
 *
 * The HTML parser ends a script block at the literal `</script`, wherever it
 * appears — including inside a string. Escaping the slash keeps the JS
 * semantics identical (`<\/` is `</` in a JS string) and stops the parser
 * ending the block early. This is the classic inline-script hazard, and it is
 * silent when it bites: the script is truncated and the page half-works.
 */
function escapeScript(js) {
  return js.replace(/<\/(script)/gi, "<\\/$1");
}

/**
 * The same hazard for CSS inside <style>, which ends at `</style`.
 * Minified CSS will not normally contain it, but "normally" is not a guard.
 */
function escapeStyle(css) {
  return css.replace(/<\/(style)/gi, "<\\/$1");
}

async function main() {
  const [template, tokens, appCss] = await Promise.all([
    readFile(TEMPLATE, "utf8"),
    readFile(TOKENS, "utf8"),
    readFile(APP_CSS, "utf8"),
  ]);

  /* Tokens first, then components. Order matters and is fixed here: app.css
     reads the custom properties, and a later :root block would be the only way
     that ever breaks. */
  const css = escapeStyle(`${tokens.trimEnd()}\n\n${appCss.trimEnd()}\n`);

  const result = await build({
    entryPoints: [ENTRY],
    bundle: true,
    format: "iife",
    platform: "browser",
    target: ["es2020"],
    minify: true,
    sourcemap: false,
    legalComments: "none",
    write: false,
    absWorkingDir: REPO,
    logLevel: "warning",
    /* Determinism: no banner/footer, and no JSX/loader surprises. */
    charset: "utf8",
  });

  /* `write: false` yields exactly one in-memory file. Its `path` is the literal
     string "<stdout>", NOT a filename ending in .js — matching on the suffix
     silently finds nothing and throws. Index it, and assert the count, so a
     future multi-output config fails loudly instead of publishing half a page. */
  if (result.outputFiles.length !== 1) {
    throw new Error(`expected exactly 1 output file, got ${result.outputFiles.length}`);
  }
  const jsOut = result.outputFiles[0];
  const js = escapeScript(jsOut.text.trimEnd());

  /* Two fixed substitutions, in a fixed order. `split/join` rather than
     `replace` so a `$` in the payload cannot be read as a replacement token —
     the exact template-injection bug that bites every naive HTML inliner. */
  const withCss = template.split("/*INLINE_CSS*/").join(css);
  if (withCss === template) throw new Error("template has no /*INLINE_CSS*/ marker");
  const html = withCss.split("/*INLINE_JS*/").join(js);
  if (html === withCss) throw new Error("template has no /*INLINE_JS*/ marker");

  await writeFile(OUT, html, "utf8");

  const digest = createHash("sha256").update(html, "utf8").digest("hex");
  const bytes = Buffer.byteLength(html, "utf8");

  process.stdout.write(`wrote ${path.relative(REPO, OUT)}\n`);
  process.stdout.write(`bytes  ${bytes}\n`);
  process.stdout.write(`sha256 ${digest}\n`);
  /* Machine-readable line for the test harness. Appended last so a human
     reading the output sees the prose first. */
  process.stdout.write(`PASSGEN_WEB ${JSON.stringify({ bytes, sha256: digest, out: OUT })}\n`);
}

main().catch((err) => {
  process.stderr.write(`build failed: ${err && err.message ? err.message : String(err)}\n`);
  process.exitCode = 1;
});
