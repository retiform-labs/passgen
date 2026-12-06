/**
 * BIP-39 mnemonic generation and validation.
 *
 * NON-STANDARD DERIVATION, and this is the most important thing in the file:
 *
 * This does NOT follow BIP-39. Standard BIP-39 takes RANDOM ENTROPY, encodes
 * it to a mnemonic, and derives a 512-bit seed via PBKDF2-HMAC-SHA512 with
 * 2048 iterations and an optional passphrase. This takes a MASTER SECRET,
 * hashes it with SHA3-256, and encodes the hash as a mnemonic.
 *
 * The output phrases are CHECKSUM-VALID — they will pass any BIP-39 validator,
 * including the one below — but they are NOT COMPATIBLE with standard wallets.
 * Importing one into MetaMask or a hardware wallet derives an entirely
 * different seed, and funds sent to that address are not recoverable from the
 * phrase you are holding.
 *
 * That warning is duplicated in the README, the CLI help, the MCP tool
 * description and here, because a user who pastes one of these into a wallet
 * and loses money is the worst outcome this library can produce. The
 * duplication is deliberate.
 *
 * If you need standard BIP-39, use a dedicated wallet tool.
 */

import { sha256, sha3Hex } from "./hash.ts";
import { BIP39_WORDLIST } from "./bip39-data.ts";

/**
 * Entropy and checksum sizes per supported word count.
 *
 * BIP-39 defines a 32-bit-checksum-per-128-bits-entropy relationship, which
 * yields exactly these five combinations. Anything else is not a valid
 * mnemonic length.
 */
export const BIP39_CONFIG: Readonly<
  Record<number, { readonly entropyBits: number; readonly checksumBits: number }>
> = {
  12: { entropyBits: 128, checksumBits: 4 },
  15: { entropyBits: 160, checksumBits: 5 },
  18: { entropyBits: 192, checksumBits: 6 },
  21: { entropyBits: 224, checksumBits: 7 },
  24: { entropyBits: 256, checksumBits: 8 },
};

/** The word counts this module accepts, in ascending order. */
export const VALID_WORD_COUNTS: readonly number[] = [12, 15, 18, 21, 24];

/**
 * Generate a deterministic BIP-39-shaped mnemonic from a master secret.
 *
 * Deterministic: the same master and word count always produce the same phrase.
 * That is the feature (cross-device recovery of the mnemonic itself) and also
 * the hazard (weak master -> predictable phrase).
 *
 * @param master - The master secret.
 * @param wordCount - One of 12, 15, 18, 21, 24. Default 24.
 * @returns Space-separated mnemonic, checksum-valid under BIP-39.
 * @throws RangeError for an unsupported word count.
 */
export function generateSeedPhrase(master: string, wordCount = 24): string {
  const config = BIP39_CONFIG[wordCount];
  if (!config) {
    throw new RangeError(
      "Invalid wordCount. Must be one of: 12, 15, 18, 21, 24",
    );
  }

  // Two SHA3-256 rounds over a domain-separated input, then truncate to the
  // needed entropy length. The domain tag keeps this from ever colliding with
  // a password derivation over the same master.
  const entropyHash = sha3Hex(sha3Hex(`${master}:bip39-seed-phrase`));
  const entropyHex = entropyHash.slice(0, config.entropyBits / 4);
  const entropy = hexToBytes(entropyHex);

  // Checksum is the leading `checksumBits` of SHA-256(entropy).
  const checksumHash = sha256(entropy);
  const checksumBits = bytesToBitString(checksumHash).slice(0, config.checksumBits);

  const combined = bytesToBitString(entropy) + checksumBits;

  const words: string[] = [];
  for (let i = 0; i < combined.length; i += 11) {
    const index = parseInt(combined.slice(i, i + 11), 2);
    words.push(BIP39_WORDLIST[index] as string);
  }

  return words.join(" ");
}

/**
 * Validate a BIP-39 mnemonic's checksum.
 *
 * Accepts ANY valid BIP-39 phrase, not only ones this library produced — the
 * checksum is a format property, independent of how the entropy was chosen.
 *
 * @param phrase - Space-separated words.
 * @returns True when the word count, word membership and checksum all check out.
 */
export function validateMnemonic(phrase: string): boolean {
  const words = phrase.trim().split(/\s+/);
  const config = BIP39_CONFIG[words.length];
  if (!config) return false;

  const indices = words.map((w) => BIP39_WORDLIST.indexOf(w));
  if (indices.some((i) => i === -1)) return false;

  const combinedBinary = indices
    .map((i) => i.toString(2).padStart(11, "0"))
    .join("");
  const entropyBinary = combinedBinary.slice(0, config.entropyBits);
  const checksum = combinedBinary.slice(config.entropyBits);

  const entropy = bitsToBytes(entropyBinary);
  const expectedChecksum = bytesToBitString(sha256(entropy)).slice(
    0,
    config.checksumBits,
  );

  return checksum === expectedChecksum;
}

/* ------------------------------------------------------------- bit helpers --- */

/** Parse a lowercase hex string into bytes. */
function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/** Render bytes as a big-endian bit string, 8 chars per byte. */
function bytesToBitString(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i++) {
    s += (bytes[i] as number).toString(2).padStart(8, "0");
  }
  return s;
}

/** Parse a bit string (multiple of 8) into bytes. */
function bitsToBytes(bits: string): Uint8Array {
  const out = new Uint8Array(bits.length / 8);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
  }
  return out;
}
