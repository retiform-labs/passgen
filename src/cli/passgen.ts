#!/usr/bin/env node
/**
 * passgen — the command-line interface.
 *
 * This file is the ONLY place in the package that touches the filesystem or the
 * network. Everything it derives comes from `../index.ts`, which is the same
 * code the browser bundle and the MCP server run. The Node-only extras
 * (Diceware, the breach lookup) live in `../node/` and are deliberately absent
 * from the isomorphic surface.
 *
 * ⚠️ WHY IT LIVES IN `src/cli/` AND NOT `bin/`: the repo has one tsconfig with
 * `rootDir: "src"` and an include covering only the src tree. A file at bin/passgen.ts
 * is outside BOTH, so `tsc` neither compiles it nor errors about it — it simply
 * produces nothing, and the published `bin` would point at a file that does not
 * exist. Measured, not assumed. Moving it here costs the `bin/` directory name
 * and buys a build that actually works.
 */

import { readFileSync, realpathSync } from "node:fs";
import { pathToFileURL } from "node:url";

import {
  BIP39_CONFIG,
  EMOJI_SETS,
  EMOJI_SET_IDS,
  analyzeMasterStrength,
  buildAuditDigest,
  classifyStrength,
  derivePassword,
  estimateMasterEntropy,
  estimatePasswordEntropy,
  formatCrackTime,
  generateEmojiPhrase,
  generateSeedPhrase,
  measureEmojiSet,
  measuredEmojiPhraseEntropy,
  validateMnemonic,
  DEFAULT_EMOJI_RATIO,
  DEFAULT_SYMBOL_RATIO,
  DEFAULT_VERSION,
  effectiveContext,
  DEFAULT_WORD_LENGTH,
  MAX_WORD_LENGTH,
  MIN_WORD_LENGTH,
} from "../index.ts";

import {
  generateDicewareMaster,
  loadDicewareWordlist,
} from "../node/diceware.ts";

/** Which mode the flags selected. The first mode flag on the command line wins. */
type Mode =
  | "password"
  | "seed-phrase"
  | "emoji-phrase"
  | "validate"
  | "list"
  | "generate-master"
  | "check-master"
  | "wordlist";

/** Fully-parsed command line. Field-for-field the 0.3.6 shape. */
interface CliOptions {
  service: string;
  identity: string;
  master: string;
  length: number;
  symbols: boolean;
  caps: boolean;
  emoji: boolean;
  symbolRatio: number;
  emojiRatio: number;
  version: number;
  context: string;
  showEntropy: boolean;
  showAudit: boolean;
  mode: Mode;
  wordCount: number;
  symbolCount: number;
  validatePhrase: string | null;
  /* Raw numeric arguments, captured verbatim so they can be validated for
   * trailing junk BEFORE they are parsed. parseInt("16junk") is 16, which is how
   * a typo used to become a plausible password. `undefined` means the flag was
   * not supplied and the default stands. */
  lengthRaw?: string;
  versionRaw?: string;
  wordCountRaw?: string;
  symbolCountRaw?: string;
  symbolRatioRaw?: string;
  emojiRatioRaw?: string;
  /* Where the master came from, so the security notice can be specific:
   * argv is world-readable through /proc/<pid>/cmdline; env and stdin are not. */
  masterSource: "argv" | "env" | "stdin" | "file" | "none";
}

/** Word counts BIP-39 permits. */
const VALID_SEED_COUNTS = [12, 15, 18, 21, 24];

/** Derivation versions this build can produce. v1/v2 are frozen; v3 is current. */
const VALID_VERSIONS = [1, 2, 3];

/** Modes that do not require a master secret. */
const MASTER_OPTIONAL: readonly Mode[] = [
  "validate",
  "list",
  "generate-master",
  "check-master",
  "wordlist",
];

/**
 * Print the usage summary to stdout and return.
 *
 * Kept as a plain function rather than inline text so `--help` and the unknown
 * option path can share it. The caller decides whether to exit.
 */
function showHelp(): void {
  console.log(`
Passgen — Stateless Deterministic Passphrase Generator
Usage: passgen [options]

Password Mode (default):
  -s, --service <name>     Service/URI (default: "service")
  -i, --identity <name>    User identity (default: "user")
  -m, --master <secret>    Master secret / brain-wallet seed
  -l, --length <n>         Password length [16–128] (default: 64)
  -S, --symbols            Include symbols
  -C, --caps               Include capitalized letters
  -E, --emoji              Include emoji (not recommended for most services)
  --symbol-ratio <n>       Symbol replacement ratio % [0–100] (default: 32)
  --emoji-ratio <n>        Emoji replacement ratio % [0–100] (default: 24)
  --version <n>            Derivation version [1|2|3] (default: 3)
  --context <value>        Optional extra secret mixed into the v3 derivation.
                           Empty is the default. v1 and v2 ignore it.
                           ⚠️  SECOND SECRET: if you set one, you must remember
                           it exactly. It is not stored anywhere and cannot be
                           recovered — lose it and every password it scoped is
                           gone.

Seed Phrase Mode:
  --seed-phrase            Generate a deterministic mnemonic

                           NOT standard BIP-39. The words are a deterministic
                           function of your master, not of random entropy, so
                           the phrase will NOT restore the same wallet in
                           MetaMask or a hardware device. Use it to back up a
                           passgen master, not to hold funds.
  --word-count <n>         Word count [12|15|18|21|24] (default: 24)
  --validate <phrase>      CI sum-check a phrase this tool generated

Emoji Phrase Mode:
  --emoji-phrase           Generate an emoji mnemonic phrase
  --symbol-count <n>       How many emoji symbols [1–64] (default: 12)
  --list-emoji-set         Show the Emoji Alphabet categories

Master Quality & Diceware:
  --generate-master        Generate a Diceware master passphrase
  --check-master <secret>  Analyze master password strength
  --wordlist               Show Diceware wordlist info

Info & Audit:
  --entropy                Show entropy estimates
  --audit                  Show derivation audit digest
  -h, --help               Show this help

Master secret may also be set via PASSGEN_MASTER env var.

  --master-stdin           Read the master from stdin (fd 0). NOT world-readable.
  --master-file <path>     Read the master from a file. NOT world-readable.

⚠️  "-m <secret>" puts the master in this process's command line, which
    /proc/<pid>/cmdline exposes to every local user while it runs. Use
    --master-stdin, --master-file, or PASSGEN_MASTER instead on a shared host.

Modes are mutually exclusive — the first mode flag wins.

⚠️  Version 3 is the default. A call that omits --version derives a DIFFERENT
    password than 0.3.x did (which defaulted to 2). Pass --version 2 to keep
    your existing passwords.
`);
}

/**
 * Parse `process.argv` into a fully-populated options object.
 *
 * Unknown options and out-of-range values exit the process rather than
 * returning, matching 0.3.6 exactly — a script that mis-invokes the CLI must
 * fail loudly, never silently derive something unexpected.
 *
 * @param argv - The full argv array (node path included), so the scan starts at 2.
 * @returns The parsed options.
 */
function parseArgs(argv: string[]): CliOptions {
  const opts: CliOptions = {
    service: "service",
    identity: "user",
    master: process.env.PASSGEN_MASTER ?? "",
    length: DEFAULT_WORD_LENGTH,
    symbols: false,
    caps: false,
    emoji: false,
    symbolRatio: DEFAULT_SYMBOL_RATIO / 100,
    emojiRatio: DEFAULT_EMOJI_RATIO / 100,
    version: DEFAULT_VERSION,
    context: "",
    showEntropy: false,
    showAudit: false,
    mode: "password",
    wordCount: 24,
    symbolCount: 12,
    validatePhrase: null,
    masterSource: process.env.PASSGEN_MASTER ? "env" : "none",
  };

  /* ── SECRET HYGIENE ────────────────────────────────────────────────────
   * `--master` on the command line is world-readable: /proc/<pid>/cmdline is
   * mode 444, so ANY local user can recover the master from `ps` while the
   * process runs. /proc/<pid>/environ is 400 and denied to other uids, so
   * PASSGEN_MASTER is the safe channel and this CLI never offers a stdin path —
   * a gap this parser cannot close on its own, documented in --help.
   *
   * What it CAN do: never echo a secret back. A rejected option used to print
   * its whole argument, so `passgen --master=hunter2` wrote the secret to
   * stderr, and a stray positional master printed itself too.
   * ─────────────────────────────────────────────────────────────────────── */
  let sawDoubleDash = false;
  for (let i = 2; i < argv.length; i++) {
    let arg = argv[i];

    /* `--` ends option parsing: everything after it is positional. Standard
     * getopt behaviour, and its absence meant there was no way to pass a
     * service name that begins with a dash. */
    if (sawDoubleDash) {
      console.error(`Error: unexpected positional argument (redacted, ${arg.length} chars)`);
      process.exit(1);
    }
    if (arg === "--") {
      sawDoubleDash = true;
      continue;
    }

    /* `--opt=value` — the GNU form. Accepting it removes the most common way a
     * user's secret lands in an error message, because the rejected form WAS
     * echoing the whole token. */
    let inlineValue: string | null = null;
    if (arg.startsWith("--") && arg.includes("=")) {
      const eq = arg.indexOf("=");
      inlineValue = arg.slice(eq + 1);
      arg = arg.slice(0, eq);
    }

    /* Every value-taking flag advances i. `?? ""` keeps the type honest when a
     * flag is the last token, and the loop then exits with an empty value —
     * which the mode guards below reject.
     *
     * ⚠️ THE GUARD THAT WAS MISSING: `-s --symbols` used to consume `--symbols`
     * as the SERVICE NAME, silently disabling symbols and deriving a plausible
     * wrong password with exit 0. The tool's entire contract is "same inputs,
     * same password", so a silent divergence is the worst defect it can have.
     * An option that begins with `-` is refused as a value unless the caller
     * wrote `--opt=-value` or used `--` first. */
    const next = (): string => {
      if (inlineValue !== null) return inlineValue;
      const peek = argv[i + 1];
      if (peek !== undefined && peek.startsWith("-") && peek !== "-") {
        console.error(
          `Error: ${arg} requires a value, but the next token looks like an option. ` +
          `Use ${arg}=<value> if the value really starts with a dash.`,
        );
        process.exit(1);
      }
      return argv[++i] ?? "";
    };
    switch (arg) {
      case "-s":
      case "--service":
        opts.service = next();
        break;
      case "-i":
      case "--identity":
        opts.identity = next();
        break;
      case "-m":
      case "--master":
        opts.master = next();
        opts.masterSource = "argv";
        break;
      /* ── THE SAFE MASTER CHANNELS ──────────────────────────────────────
       * `-m` puts the master in argv, and /proc/<pid>/cmdline is mode 444 —
       * ANY local user can read it from `ps` while the process runs. Measured
       * cross-uid on this box: `sudo -u <other> cat /proc/<pid>/cmdline`
       * recovered the master; `/proc/<pid>/environ` returned Permission denied.
       * So the master has to be able to arrive somewhere argv cannot reach.
       * ───────────────────────────────────────────────────────────────── */
      case "--master-stdin":
        /* fd 0. Piped input cannot be read by another user, and it does not
         * reach shell history. Trailing newline stripped because `echo secret |`
         * is the obvious invocation and a stray 
 would silently change every
         * derived password. */
        opts.master = readFileSync(0, "utf8").replace(/\r?\n$/, "");
        opts.masterSource = "stdin";
        break;
      case "--master-file": {
        const path = next();
        if (!path) {
          console.error("Error: --master-file requires a path");
          process.exit(1);
        }
        opts.master = readFileSync(path, "utf8").replace(/\r?\n$/, "");
        opts.masterSource = "file";
        break;
      }
      case "-l":
      case "--length":
        opts.lengthRaw = next();
        break;
      case "-S":
      case "--symbols":
        opts.symbols = true;
        break;
      case "-C":
      case "--caps":
        opts.caps = true;
        break;
      case "-E":
      case "--emoji":
        opts.emoji = true;
        break;
      case "--symbol-ratio":
        opts.symbolRatioRaw = next();
        break;
      case "--emoji-ratio":
        opts.emojiRatioRaw = next();
        break;
      case "--version":
        opts.versionRaw = next();
        break;
      case "--context":
        opts.context = next();
        break;
      case "--seed-phrase":
        opts.mode = "seed-phrase";
        break;
      case "--emoji-phrase":
        opts.mode = "emoji-phrase";
        break;
      case "--word-count":
        opts.wordCountRaw = next();
        break;
      case "--symbol-count":
        opts.symbolCountRaw = next();
        break;
      case "--validate":
        opts.mode = "validate";
        opts.validatePhrase = next();
        break;
      case "--list-emoji-set":
        opts.mode = "list";
        break;
      case "--entropy":
        opts.showEntropy = true;
        break;
      case "--audit":
        opts.showAudit = true;
        break;
      case "--generate-master":
        opts.mode = "generate-master";
        break;
      case "--check-master":
        opts.mode = "check-master";
        opts.master = next();
        break;
      case "--wordlist":
        opts.mode = "wordlist";
        break;
      case "-h":
      case "--help":
        showHelp();
        process.exit(0);
        break;
      default:
        /* Redacted on purpose. A rejected token may BE the secret: the common
         * mistake `--master=hunter2` arrives here, and echoing it writes the
         * master to stderr and therefore to any log capturing stderr. Name the
         * option, never its payload. */
        console.error(
          `Unknown option: ${arg.startsWith("-") ? arg : `<redacted, ${arg.length} chars>`}`,
        );
        process.exit(1);
    }
  }

  /* ── STRICT NUMERIC VALIDATION ─────────────────────────────────────────
   * `parseInt("16junk")` is 16 and `parseInt("50junk")` is 50, so a typo used to
   * be accepted with the junk silently discarded — a plausible password from an
   * input the user did not type. Every numeric flag is now checked for trailing
   * non-numeric characters. NaN and out-of-range still clamp, per the 0.3.6
   * contract; only genuinely malformed input is refused.
   * ───────────────────────────────────────────────────────────────────── */
  const strictInt = (raw: string, flag: string): number => {
    const trimmed = raw.trim();
    if (trimmed !== "" && !/^-?\d+$/.test(trimmed)) {
      console.error(`Error: ${flag} expects an integer, got \`${trimmed}\``);
      process.exit(1);
    }
    return parseInt(trimmed, 10);
  };
  if (opts.versionRaw !== undefined) opts.version = strictInt(opts.versionRaw, "--version");
  if (opts.lengthRaw !== undefined) opts.length = strictInt(opts.lengthRaw, "--length");
  if (opts.wordCountRaw !== undefined) opts.wordCount = strictInt(opts.wordCountRaw, "--word-count");
  if (opts.symbolCountRaw !== undefined) opts.symbolCount = strictInt(opts.symbolCountRaw, "--symbol-count");
  if (opts.symbolRatioRaw !== undefined) opts.symbolRatio = strictInt(opts.symbolRatioRaw, "--symbol-ratio") / 100;
  if (opts.emojiRatioRaw !== undefined) opts.emojiRatio = strictInt(opts.emojiRatioRaw, "--emoji-ratio") / 100;

  /* --version is validated HERE, not left to reach assertVersion through the
   * derivation. An unguarded RangeError printed a full stack trace containing
   * the absolute install path — `file:///home/.../dist/evidence.js:249` — to an
   * operator who had simply typed a bad number. */
  if (!VALID_VERSIONS.includes(opts.version)) {
    console.error(`Error: --version must be one of: ${VALID_VERSIONS.join(", ")}`);
    process.exit(1);
  }

  /* --word-count is validated in EVERY mode that consumes it. It was checked
   * only for --seed-phrase, so `--generate-master --word-count 100000` emitted
   * 799,308 bytes and `-5` emitted a single empty byte with exit 0. */
  if (opts.mode === "generate-master" && (Number.isNaN(opts.wordCount) || opts.wordCount < 1 || opts.wordCount > 100)) {
    console.error("Error: --word-count must be between 1 and 100 for --generate-master");
    process.exit(1);
  }

  // Clamp the password length, per 0.3.6: NaN and out-of-range both collapse to
  // a legal value rather than erroring.
  if (opts.mode === "password" && Number.isNaN(opts.length)) {
    opts.length = MIN_WORD_LENGTH;
  }
  if (opts.mode === "password" && opts.length < MIN_WORD_LENGTH) {
    opts.length = MIN_WORD_LENGTH;
  }
  if (opts.mode === "password" && opts.length > MAX_WORD_LENGTH) {
    opts.length = MAX_WORD_LENGTH;
  }

  if (opts.mode === "seed-phrase" && !VALID_SEED_COUNTS.includes(opts.wordCount)) {
    console.error(`Error: --word-count must be one of: ${VALID_SEED_COUNTS.join(", ")}`);
    process.exit(1);
  }

  if (opts.mode === "emoji-phrase") {
    if (Number.isNaN(opts.symbolCount) || opts.symbolCount < 1 || opts.symbolCount > 64) {
      console.error("Error: --symbol-count must be between 1 and 64");
      process.exit(1);
    }
  }

  opts.symbolRatio = Math.max(0, Math.min(1, opts.symbolRatio));
  opts.emojiRatio = Math.max(0, Math.min(1, opts.emojiRatio));

  if (!opts.master && !MASTER_OPTIONAL.includes(opts.mode)) {
    console.error("Error: --master required or set PASSGEN_MASTER env var");
    process.exit(1);
  }

  return opts;
}

/**
 * Print every canonical emoji symbol set with its size, bit width and a sample.
 */
function showEmojiSet(): void {
  console.log("The Emoji Alphabet — Canonical Symbol Sets (DEME Draft 00)");
  console.log("");
  /* Object.entries widens the key to string; the set ids are a closed union,
   * so narrow explicitly rather than casting later at the call site. */
  for (const setId of EMOJI_SET_IDS) {
    const set = EMOJI_SETS[setId];
    /* Print the MEASURED entropy, not the label.
     *
     * This used to print set.labelBits, which is wrong for the two largest
     * sets: emoji-1024 and emoji-2048 each hold only 645 DISTINCT glyphs, so
     * both deliver 9.2598 bits per symbol rather than the labelled 10 and 11.
     * The label is a set-SIZE name (1024, 2048), not an entropy claim, and a
     * user reading "11 bits each" would overestimate a phrase by 20.88 bits.
     *
     * measureEmojiSet exists for exactly this and was never wired in. */
    const m = measureEmojiSet(setId, set.symbols);
    const distinctNote =
      m.distinct === m.size ? "" : ` — only ${m.distinct} DISTINCT, so `;
    console.log(
      m.distinct === m.size
        ? `  ${setId}: ${m.size} slots, ${m.measuredBitsPerSymbol.toFixed(4)} bits each`
        : `  ${setId}: ${m.size} slots${distinctNote}${m.measuredBitsPerSymbol.toFixed(4)} bits each`,
    );
    console.log(
      `    label says ${set.labelBits} bits; measured is ${m.measuredBitsPerSymbol.toFixed(4)}` +
        (m.distinct === m.size ? "" : ` (${(12 * m.measuredBitsPerSymbol).toFixed(2)} bits at 12 symbols)`),
    );
    const sample = set.symbols.slice(0, 16).join(" ");
    const ellipsis = set.symbols.length > 16 ? " ..." : "";
    console.log(`    ${sample}${ellipsis}`);
  }
  console.log("");
  console.log("  Usage:");
  console.log("    passgen emoji-phrase --symbol-count <n>");
  console.log("");
  console.log("  Design principles:");
  console.log("    • Single Unicode codepoint only (no ZWJ sequences)");
  console.log("    • No skin-tone modifiers");
  console.log("    • No flag/country-code sequences");
  console.log("    • Bit-precise encoding: no truncation waste");
}

/**
 * CLI entry point: parse the command line and dispatch to one generator.
 *
 * @param argv - The full `process.argv`.
 */
export function main(argv: string[]): void {
  const cli = parseArgs(argv);

  /* ⚠️ WARN ONCE, TO A TERMINAL ONLY, when the master came in on argv.
   *
   * /proc/<pid>/cmdline is mode 444: every local user can read `ps` output
   * while this process runs. /proc/<pid>/environ is 400 and denied. So `-m`
   * publishes the master and `PASSGEN_MASTER` does not.
   *
   * Gated on isTTY because a script or a test harness pipes its output, and a
   * notice on a pipe is noise that would break `passgen --check-master x | ...`
   * — worse, it would be a behaviour change pushed through the output channel.
   * Never on stdout, always on stderr. */
  if (cli.masterSource === "argv" && process.stderr.isTTY) {
    console.error(
      "⚠️  The master was passed with -m, which puts it in this process's command line.\n" +
        "    Any local user can read it from `ps` while this runs. Prefer:\n" +
        "      passgen --master-stdin ...        (echo \"$MASTER\" | passgen --master-stdin ...)\n" +
        "      PASSGEN_MASTER=... passgen ...    (inherited by child processes)",
    );
  }

  /* A context is a SECOND SECRET, and a version-scoped one.
   *
   * v1 and v2 are frozen and cannot consume it; the seed-phrase generator
   * never takes it at all. Deriving silently as if it were absent is the
   * footgun this closes: the user set a context, saw no error, and received a
   * password that any context-less tool reproduces exactly.
   *
   * WITHHELD, not merely warned about. The audit digest hashes `context` on
   * every version, so passing it to a v2 derivation made the digest report a
   * difference the derivation does not have — a v2 call with and without a
   * context derived the same password and printed different digests. The app
   * never had that bug because it withholds (`effectiveContext`), and this is
   * the CLI being brought into line rather than the app being changed.
   *
   * Warn, never error. The invocation is legal and the password it yields is
   * the one those parameters actually describe; inventing a failure would be
   * the over-correction. */
  const effectiveContextValue = effectiveContext(cli.context, cli.version);
  if (
    cli.context !== "" &&
    (cli.mode === "seed-phrase" ||
      (cli.mode === "password" && effectiveContextValue === null))
  ) {
    const why =
      cli.mode === "seed-phrase"
        ? "the seed-phrase generator never uses one"
        : `v${cli.version} is frozen and ignores it`;
    console.error(`Warning: --context has no effect here — ${why}.`);
  }

  switch (cli.mode) {
    case "seed-phrase": {
      const phrase = generateSeedPhrase(cli.master, cli.wordCount);
      console.log(phrase);
      if (cli.showEntropy) {
        const bits = estimateMasterEntropy(cli.master);
        console.log(`# Master entropy: ~${bits} bits (${classifyStrength(bits)})`);
        const cfg = BIP39_CONFIG[cli.wordCount];
        console.log(
          `# Phrase words: ${cli.wordCount} (${cfg?.entropyBits} bits + ${cfg?.checksumBits} checksum)`,
        );
      }
      break;
    }

    case "emoji-phrase": {
      /* 3rd arg is the symbol set; `undefined` keeps its default (emoji-1024).
       * The 4th is the domain-separating salt, which is this tool's --context.
       * Passing it positionally is what keeps the CLI and the MCP tool on ONE
       * axis instead of two differently-named ones. */
      const phrase = generateEmojiPhrase(
        cli.master,
        cli.symbolCount,
        undefined,
        cli.context,
      );
      console.log(phrase);
      if (cli.showEntropy) {
        /* The MEASURED figure, never the label.
         *
         * This path used to print the label estimate, which is
         * symbolCount x labelBits: 120 bits claimed for 12 symbols out of
         * emoji-1024. That pool holds only 645 DISTINCT glyphs, so the phrase
         * really carries 111.12 bits. An 8.88-bit overclaim, printed as fact,
         * in the one output a user reads to judge their own mnemonic.
         *
         * `--list-emoji-set` already prints the measured figure; this is the
         * other half of the same correction and it was missed. The label is
         * still NAMED here when it disagrees, for the same reason it is named
         * there: hiding it lets a reader assume the label was always right, and
         * a future session then "fixes" the measurement back to the label. */
        const set = EMOJI_SETS["emoji-1024"];
        const bits = measuredEmojiPhraseEntropy(cli.symbolCount, "emoji-1024");
        const labelNote =
          set.labelBits === set.measuredBitsPerSymbol
            ? ""
            : `  |  label says ${cli.symbolCount * set.labelBits} bits, measured is ${bits.toFixed(2)} (only ${set.distinct} distinct glyphs in ${set.size} slots)`;
        console.log(
          `# Symbols: ${cli.symbolCount}  |  Entropy: ~${bits.toFixed(2)} bits  |  Set size: ${set.size} (emoji-1024)${labelNote}`,
        );
        if (cli.context !== "") {
          console.log("# Context is a separate secret and is NOT counted in the entropy above.");
        }
      }
      break;
    }

    case "validate": {
      const isValid = validateMnemonic(cli.validatePhrase ?? "");
      console.log(
        isValid
          ? "✅ Checksum valid (passgen mnemonic — NOT a standard wallet seed)"
          : "❌ Checksum invalid",
      );
      process.exit(isValid ? 0 : 1);
      break;
    }

    case "list":
      showEmojiSet();
      break;

    case "generate-master": {
      // ⚠️ PRESERVED AS-IS: `wordCount` defaults to 24 on this object, so a bare
      // `--generate-master` yields 24 words (~310 bits), not the 8 the MCP tool
      // uses. That is 0.3.6 behaviour and changing it would change output.
      const res = generateDicewareMaster(cli.wordCount || 8);
      console.log(res.phrase);
      if (cli.showEntropy) {
        console.error(` _entropy: ${res.entropyBits} bits (${res.strengthClass})`);
      }
      break;
    }

    case "check-master": {
      const report = analyzeMasterStrength(cli.master);
      console.log(`Strength: ${report.strengthClass}`);
      console.log(`Shannon entropy: ${report.shannonBits} bits`);
      console.log(`Pattern-adjusted: ${report.patternAdjustedBits} bits`);
      console.log(
        `Estimated crack time: ${formatCrackTime(report.estimatedCrackTimeSeconds)}`,
      );
      if (report.warnings.length) {
        console.log("\nWarnings:");
        report.warnings.forEach((w) => console.log(`  • ${w}`));
      }
      if (report.patternsDetected.length) {
        console.log("\nPatterns detected:");
        report.patternsDetected.forEach((p) => console.log(`  • ${p.type} (${p.severity})`));
      }
      console.log(`\nRecommendation: ${report.recommendedAction}`);
      break;
    }

    case "wordlist": {
      const list = loadDicewareWordlist();
      console.log(`EFF Large Wordlist: ${list.length} words loaded`);
      console.log(`First 5: ${list.slice(0, 5).join(", ")}`);
      break;
    }

    case "password":
    default: {
      const password = derivePassword({
        uri: cli.service,
        user: cli.identity,
        secret: cli.master,
        useSymbols: cli.symbols,
        useCapitalLetters: cli.caps,
        useEmoji: cli.emoji,
        lengthOption: cli.length,
        symbolRatio: cli.symbolRatio,
        emojiRatio: cli.emojiRatio,
        version: cli.version,
        context: effectiveContextValue ?? undefined,
      });

      if (cli.showEntropy) {
        const masterBits = estimateMasterEntropy(cli.master);
        /* ⚠️ THE PASSWORD'S ENTROPY IS BOUNDED BY THE MASTER'S, and the raw
         * estimator cannot see that.
         *
         * `estimatePasswordEntropy` computes order-0 Shannon entropy of the
         * OBSERVED character distribution and multiplies by length. For a
         * 64-character v3 password it reports 785 bits — against a hard ceiling
         * of 256, because the password is a deterministic function of one KDF
         * output and cannot carry more entropy than its input. Reporting 785
         * and labelling it "Very Strong" is not a rounding error; it is a number
         * a user acts on.
         *
         * The estimator itself is frozen 0.3.x behaviour and stays as it is (its
         * docstring says so, and a library caller may want the raw shape). The
         * fix belongs HERE, where the master is known and the number is printed
         * as advice: cap at the master's estimate, and say when the cap bites. */
        const rawPassBits = estimatePasswordEntropy(password);
        const passBits = Math.min(rawPassBits, masterBits);
        console.log(`# Password: ${password}`);
        console.log(
          `# Master entropy estimate: ~${masterBits} bits (${classifyStrength(masterBits)})`,
        );
        console.log(
          rawPassBits > masterBits
            ? `# Password entropy estimate: ~${passBits} bits — BOUNDED BY THE MASTER ` +
              `(the raw character-distribution estimate is ${rawPassBits} bits, which is ` +
              `impossible: this password is a deterministic function of the master and ` +
              `cannot carry more entropy than it does)`
            : `# Password entropy estimate: ~${passBits} bits`,
        );
        /* A context is a second secret carrying UNKNOWN entropy that these
         * two figures cannot see. Printing them unqualified would understate
         * the real strength for anyone reading the numbers as the whole story. */
        if (cli.context !== "") {
          console.log("# Context is a separate secret and is NOT counted in the entropy above.");
        }
      } else if (cli.showAudit) {
        const digest = buildAuditDigest({
          uri: cli.service,
          user: cli.identity,
          lengthOption: cli.length,
          useSymbols: cli.symbols,
          useCapitalLetters: cli.caps,
          useEmoji: cli.emoji,
          symbolRatio: cli.symbolRatio,
          emojiRatio: cli.emojiRatio,
          version: cli.version,
          context: effectiveContextValue ?? undefined,
        });
        console.log(`# Password: ${password}`);
        console.log(`# Audit digest: ${digest.slice(0, 32)}…`);
      } else {
        console.log(password);
      }
    }
  }
}

/**
 * True when this module is the process entry point.
 *
 * `process.argv[1]` is resolved through `realpathSync` BEFORE comparing, which
 * is what makes the npm `bin` symlink case work: npm creates
 * `node_modules/.bin/passgen` as a symlink, so argv[1] is the SYMLINK path while
 * `import.meta.url` is the REAL file. Comparing them unresolved is always false,
 * and the CLI then exits 0 having done nothing — the silent-no-op failure.
 */
const isMain = ((): boolean => {
  if (!process.argv[1]) return false;
  try {
    return import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href;
  } catch {
    return false;
  }
})();

if (isMain) {
  main(process.argv);
}
