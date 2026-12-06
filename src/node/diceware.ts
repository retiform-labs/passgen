/**
 * Diceware — Node-only helper, deliberately OUTSIDE the isomorphic surface.
 *
 * The browser bundle inlines `src/index.ts` and everything it reaches. This
 * module is not reachable from `index.ts`, so it never enters that bundle: it
 * reads `eff_large_wordlist.txt` from disk, which a browser cannot do.
 *
 * It lives under `src/` only because the repo's single tsconfig has
 * `rootDir: "src"`, so this is the sole location that compiles at all. The
 * isomorphic guarantee is preserved by the import graph, not by the directory.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { randomInt } from "node:crypto";

/**
 * Absolute path to the EFF wordlist at the PACKAGE ROOT.
 *
 * `import.meta.dirname` is this module's directory. From both `src/node/` (run
 * directly by Node's type stripping) and `dist/node/` (compiled) the package
 * root is exactly two levels up, so one expression is correct in both.
 */
const WORDLIST_PATH = join(import.meta.dirname, "..", "..", "eff_large_wordlist.txt");

/** Words in the EFF Large Wordlist. 7776 = 6^5, i.e. five fair dice. */
const EFF_WORD_COUNT = 7776;

/** log2(7776) — 12.925 bits per word, the true per-word entropy. */
const BITS_PER_WORD = Math.log2(EFF_WORD_COUNT);

/**
 * Load the EFF Large Wordlist (7776 words) from disk.
 *
 * The file is tab-delimited `dice-roll<TAB>word`; only the word column is kept.
 *
 * @returns The 7776 words, or an EMPTY ARRAY if the file is missing or
 *   unreadable. Callers must treat empty as "not loaded" rather than as an
 *   empty wordlist, because `generateDicewareMaster` refuses to run on it.
 */
export function loadDicewareWordlist(): string[] {
  try {
    const data = readFileSync(WORDLIST_PATH, "utf8");
    return data
      .trim()
      .split("\n")
      .map((line) => line.split("\t")[1])
      .filter((word): word is string => Boolean(word));
  } catch {
    return [];
  }
}

/** The shape `generateDicewareMaster` returns. */
export interface DicewareResult {
  /** The chosen words, in order. */
  readonly words: readonly string[];
  /** Floor of wordCount * log2(7776). */
  readonly entropyBits: number;
  /** Qualitative bucket derived from `entropyBits`. */
  readonly strengthClass: string;
  /** The words joined by single spaces. */
  readonly phrase: string;
}

/**
 * Generate a Diceware passphrase using the CSPRNG.
 *
 * NOT deterministic: every call draws fresh randomness, unlike every other
 * generator in this package. Five `randomInt(0, 6)` calls per word reproduce
 * five physical dice; `% 6` was rejected because byte modulo 6 is biased
 * 43:42 by construction.
 *
 * @param wordCount - Words to draw. Default 8 (~103 bits).
 * @returns The phrase, its words, and its entropy bucket.
 * @throws Error if the wordlist is missing or truncated.
 */
export function generateDicewareMaster(wordCount = 8): DicewareResult {
  const wordlist = loadDicewareWordlist();
  if (wordlist.length < EFF_WORD_COUNT) {
    throw new Error(
      "Diceware wordlist not loaded. Ensure eff_large_wordlist.txt is present.",
    );
  }

  const words: string[] = [];
  for (let w = 0; w < wordCount; w++) {
    let roll = 0;
    for (let d = 0; d < 5; d++) {
      roll = roll * 6 + randomInt(0, 6);
    }
    // The list is exactly 7776 long, so roll is always in range; the fallback
    // exists only to keep the type honest without a non-null assertion.
    words.push(wordlist[roll] ?? "");
  }

  const entropyBits = Math.floor(wordCount * BITS_PER_WORD);
  let strengthClass: string;
  if (entropyBits < 60) strengthClass = "weak";
  else if (entropyBits < 80) strengthClass = "moderate";
  else if (entropyBits < 100) strengthClass = "strong";
  else strengthClass = "very-strong";

  return { words, entropyBits, strengthClass, phrase: words.join(" ") };
}
