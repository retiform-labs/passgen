/**
 * @retiform/passgen — stateless deterministic password derivation.
 *
 * The public surface. Everything a consumer needs is exported here; the
 * per-module files are implementation detail and may be reorganized, but the
 * names below are the API contract.
 *
 * QUICK START
 * ```ts
 * import { derivePassword } from "@retiform/passgen";
 *
 * const pw = derivePassword({
 *   uri: "github.com",
 *   user: "personal",
 *   secret: "correct horse battery staple",
 *   lengthOption: 32,
 * });
 * ```
 *
 * ⚠️ VERSION 3 IS THE DEFAULT IN 0.4.0. A call that omits `version` derives a
 * DIFFERENT password than the same call did under 0.3.x, which defaulted to
 * version 2. If you are upgrading and must keep your existing passwords, pass
 * `version: 2` explicitly. The Migration section of README.md and CHANGELOG.md
 * carries the same warning and the exact code to pin.
 *
 * WHY THIS MATTERS, precisely: v2 uses components verbatim, so a master secret
 * typed on a device that emits NFD (macOS, iOS) and one typed where NFC is
 * emitted (Android, Windows) derive DIFFERENT passwords from the same visible
 * input — silently, with no error. v3 normalizes to NFC and length-prefixes
 * every component, which fixes both that and the NUL-collision defect. The old
 * versions are frozen, not repaired, because repairing them would rotate real
 * users' passwords.
 */

/* ------------------------------------------------------------------ hashing --- */
export {
  sha3_256,
  sha3_512,
  sha256,
  toHex,
  utf8,
  sha3Hex,
  sha3_512Hex,
} from "./hash.ts";

/* ---------------------------------------------------------------- encoding --- */
export {
  DEFAULT_VERSION,
  nfc,
  replaceLoneSurrogates,
  canonicalContext,
  effectiveContext,
  lp,
  buildSeedBytes,
  assertVersion,
  resolveVersion,
  type Version,
  type SeedParts,
} from "./encoding.ts";

/* -------------------------------------------------------------- primitives --- */
export {
  cyrb53,
  cyrb128,
  sfc32,
  sfc32Factory,
  rehash0,
  rehash1,
  extendWord,
  streamRng,
  toInt32,
  type Prng,
} from "./primitives.ts";

/* ----------------------------------------------------------------- deriving --- */
export {
  derivePassword,
  generatePassword,
  getSalt,
  buildAuditDigest,
  measureEmojiSet,
  emojiPoolLength,
  SYMBOLS,
  MIN_WORD_LENGTH,
  MAX_WORD_LENGTH,
  DEFAULT_WORD_LENGTH,
  DEFAULT_SYMBOL_RATIO,
  DEFAULT_EMOJI_RATIO,
  type DeriveOptions,
  type EmojiSetMeta,
} from "./derive.ts";

/* -------------------------------------------------------------------- emoji --- */
export {
  EMOJI_SETS,
  EMOJI_SET_IDS,
  generateEmojiPhrase,
  estimateEmojiPhraseEntropy,
  measuredEmojiPhraseEntropy,
  type EmojiSetId,
} from "./emoji.ts";

/* --------------------------------------------------------------------- seed --- */
export {
  BIP39_CONFIG,
  VALID_WORD_COUNTS,
  generateSeedPhrase,
  validateMnemonic,
} from "./seed.ts";

/* ------------------------------------------------------------------ entropy --- */
export {
  estimateMasterEntropy,
  estimatePasswordEntropy,
  estimateShannonBits,
  classifyStrength,
  analyzeMasterStrength,
  formatCrackTime,
  type DetectedPattern,
  type MasterStrengthReport,
} from "./entropy.ts";

/* ----------------------------------------------------------------- data-sets --- */
export { BIP39_WORDLIST } from "./bip39-data.ts";
export { EMOJI_CODEPOINTS } from "./emoji-data.ts";
