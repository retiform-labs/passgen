/**
 * Emoji phrase generation and the canonical DEME symbol sets.
 *
 * Kept separate from `derive.ts` because it is a DIFFERENT primitive: an emoji
 * phrase is a mnemonic for visual verification, not a password. It does not go
 * through the 24-round derivation and it is not affected by the version policy.
 *
 * THE ENTROPY LABELS IN 0.3.x ARE WRONG FOR THE TWO LARGEST SETS
 * ---------------------------------------------------------------
 * `emoji-256` and `emoji-512` are clean: 256 and 512 distinct symbols, exactly
 * 8.0000 and 9.0000 bits per symbol.
 *
 * `emoji-1024` and `emoji-2048` both contain only **645 distinct** symbols
 * (measured: `new Set(symbols).size`). The 1024-slot pool duplicates some
 * entries twice and the 2048-slot pool duplicates up to four times, because
 * there are not 2048 visually-distinct single-codepoint emoji in existence.
 * The honest figure for both is **9.2598 bits/symbol**, so a 12-symbol phrase
 * carries **111.12 bits**, not the labelled 120 or 132. The 2048 set adds
 * exactly ZERO entropy over the 1024 set.
 *
 * This module MEASURES the entropy rather than repeating the label, so the
 * number cannot drift from the data again.
 */

import { sha3_512Hex } from "./hash.ts";
import { EMOJI_CODEPOINTS, type EmojiSetId } from "./emoji-data.ts";

/* Re-exported because it is part of the public surface advertised by
 * index.ts. The type is DECLARED in emoji-data.ts (it is the key type of the
 * generated tables) and re-exported here so consumers import emoji concepts
 * from one module rather than reaching into a generated data file. */
export type { EmojiSetId };

/** Metadata for one canonical emoji set. */
export interface EmojiSetMeta {
  /** Set identifier. */
  readonly id: EmojiSetId;
  /** Number of slots in the pool (may exceed the distinct count). */
  readonly size: number;
  /**
   * Bits per symbol as DECLARED by the DEME Draft 00 label in 0.3.x.
   * WRONG for emoji-1024 (says 10) and emoji-2048 (says 11). Kept so a caller
   * can see the discrepancy rather than have it quietly disappear.
   */
  readonly labelBits: number;
  /** MEASURED Shannon entropy of the slot distribution, in bits/symbol. */
  readonly measuredBitsPerSymbol: number;
  /** Count of distinct symbols in the pool. */
  readonly distinct: number;
  /** Materialized symbols, in frozen index order. */
  readonly symbols: readonly string[];
}

/**
 * The frozen label table, exactly as 0.3.x declared it.
 *
 * Retained deliberately. Removing it would hide that the labels and the data
 * disagree, and a future reader would assume the correction had always been
 * there. The test suite asserts the disagreement stays visible.
 */
const LABEL_BITS: Readonly<Record<EmojiSetId, number>> = {
  "emoji-256": 8,
  "emoji-512": 9,
  "emoji-1024": 10,
  "emoji-2048": 11,
};

/** Compute Shannon entropy of a symbol multiset, in bits per slot. */
function shannonBits(symbols: readonly string[]): number {
  const counts = new Map<string, number>();
  for (const s of symbols) counts.set(s, (counts.get(s) ?? 0) + 1);
  let h = 0;
  for (const c of counts.values()) {
    const p = c / symbols.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/**
 * Build one set's metadata from the generated codepoint table.
 *
 * @param id - Set identifier.
 * @param cps - Uppercase hex codepoints, in frozen index order.
 */
function buildSet(id: EmojiSetId, cps: readonly string[]): EmojiSetMeta {
  const symbols = cps.map((c) => String.fromCodePoint(parseInt(c, 16)));
  return {
    id,
    size: symbols.length,
    labelBits: LABEL_BITS[id],
    measuredBitsPerSymbol: shannonBits(symbols),
    distinct: new Set(symbols).size,
    symbols,
  };
}

/**
 * All four canonical sets, built once at module load.
 *
 * The `as const` on the codepoint arrays makes the set ids a closed union, so a
 * typo in a set name is a compile error rather than a runtime one.
 */
export const EMOJI_SETS: Readonly<Record<EmojiSetId, EmojiSetMeta>> = {
  "emoji-256": buildSet("emoji-256", EMOJI_CODEPOINTS["emoji-256"]),
  "emoji-512": buildSet("emoji-512", EMOJI_CODEPOINTS["emoji-512"]),
  "emoji-1024": buildSet("emoji-1024", EMOJI_CODEPOINTS["emoji-1024"]),
  "emoji-2048": buildSet("emoji-2048", EMOJI_CODEPOINTS["emoji-2048"]),
};

/** Ordered list of set identifiers, ascending by size. */
export const EMOJI_SET_IDS: readonly EmojiSetId[] = [
  "emoji-256",
  "emoji-512",
  "emoji-1024",
  "emoji-2048",
];

/**
 * Generate a deterministic emoji phrase from a master secret.
 *
 * Bit-precise: each symbol consumes exactly `labelBits` bits from a SHA3-512
 * bit stream, so no entropy is discarded to rounding. Note that `labelBits` is
 * the DECLARED width used for INDEXING, which is correct for the algorithm
 * even where the delivered entropy is lower — the positions are still
 * uniformly distributed across the slot pool.
 *
 * The bit stream is extended by re-hashing when `symbolCount * bitsPerSymbol`
 * exceeds 512 bits, up to the 64-symbol maximum (64 × 11 = 704 bits).
 *
 * @param master - Master secret.
 * @param symbolCount - 1-64 symbols. Default 12.
 * @param setIdentifier - Which canonical set. Default emoji-1024.
 * @param salt - Optional extra domain separator, prepended. Default "".
 * @returns Space-separated emoji phrase.
 * @throws RangeError for an out-of-range count or an unknown set.
 */
export function generateEmojiPhrase(
  master: string,
  symbolCount = 12,
  setIdentifier: EmojiSetId = "emoji-1024",
  salt = "",
): string {
  if (!master || typeof master !== "string") {
    throw new TypeError("Master secret is required");
  }
  if (!Number.isInteger(symbolCount) || symbolCount < 1 || symbolCount > 64) {
    throw new RangeError("symbolCount must be between 1 and 64");
  }

  const set = EMOJI_SETS[setIdentifier];
  if (!set) {
    throw new RangeError(`Invalid symbol set: ${setIdentifier}`);
  }

  const domain = "\x00";
  let hash = sha3_512Hex(
    salt + domain + master + domain + setIdentifier + domain + "emoji",
  );
  const digests: string[] = [hash];
  const bitsNeeded = symbolCount * set.labelBits;

  let iteration = 1;
  while (digests.length * 512 < bitsNeeded) {
    hash = sha3_512Hex(hash + domain + String(iteration));
    digests.push(hash);
    iteration++;
  }

  const bitStream = digests
    .map((dg) => BigInt(`0x${dg}`).toString(2).padStart(512, "0"))
    .join("");

  const symbols: string[] = [];
  for (let k = 0; k < symbolCount; k++) {
    const bitOffset = k * set.labelBits;
    const chunk = bitStream.slice(bitOffset, bitOffset + set.labelBits);
    const index = parseInt(chunk, 2) % set.size;
    symbols.push(set.symbols[index] as string);
  }

  return symbols.join(" ");
}

/**
 * Theoretical entropy of an emoji phrase, in bits.
 *
 * Returns the LABEL-derived figure (symbolCount × labelBits), preserving the
 * legacy contract. For the honest figure use {@link generateEmojiPhrase}'s
 * companion: `EMOJI_SETS[id].measuredBitsPerSymbol × symbolCount`.
 *
 * The two disagree, and that is the point — the discrepancy is documented,
 * measured, and pinned by test rather than silently corrected.
 *
 * @param symbolCount - Number of symbols in the phrase.
 * @param setIdentifier - Which canonical set.
 * @returns Whole bits, per the declared label.
 */
export function estimateEmojiPhraseEntropy(
  symbolCount: number,
  setIdentifier: EmojiSetId = "emoji-1024",
): number {
  const set = EMOJI_SETS[setIdentifier];
  if (!set) {
    throw new RangeError(`Invalid symbol set: ${setIdentifier}`);
  }
  return Math.floor(symbolCount * set.labelBits);
}

/**
 * Entropy an emoji phrase ACTUALLY delivers, in bits.
 *
 * Uses the measured slot entropy rather than the label. For emoji-256 and
 * emoji-512 this equals the theoretical figure; for emoji-1024 and emoji-2048
 * it is lower, because those pools contain duplicates.
 *
 * @param symbolCount - Number of symbols in the phrase.
 * @param setIdentifier - Which canonical set.
 * @returns Bits of real entropy.
 */
export function measuredEmojiPhraseEntropy(
  symbolCount: number,
  setIdentifier: EmojiSetId = "emoji-1024",
): number {
  const set = EMOJI_SETS[setIdentifier];
  if (!set) {
    throw new RangeError(`Invalid symbol set: ${setIdentifier}`);
  }
  return symbolCount * set.measuredBitsPerSymbol;
}
