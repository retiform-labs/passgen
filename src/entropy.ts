/**
 * Strength estimation for master secrets and generated passwords.
 *
 * HONESTY NOTE, stated before the code because it governs how to read it:
 * none of these figures is a measurement of real strength. Character-class
 * arithmetic cannot tell "correct horse battery staple" from "Tr0ub4dor&3".
 * They are heuristic diagnostics whose value is in their CONSISTENCY and in the
 * pattern warnings, not in the bits they print. The real instruction is to
 * generate the master with Diceware, not to invent one and check the score.
 *
 * Everything here reproduces passgen 0.3.x exactly, because the conformance
 * corpus pins `entropy_master` = 164 and users compare figures across versions.
 * Where a formula looks odd, it is preserved and explained rather than
 * corrected — a "better" estimator here would silently change a number people
 * have been reading for months.
 */

/**
 * The one environment read this module performs.
 *
 * PASSGEN_ROUNDS lets an operator trade speed for the crack-time estimate. It
 * is read defensively (guarded by `typeof process !== "undefined"`) because
 * this module also runs in a browser, where `process` does not exist.
 *
 * Declared here rather than pulling in @types/node: the Node type surface would
 * make `process` appear available throughout src/ and invite a real runtime
 * error in the web build. One narrow ambient declaration, at the only site that
 * needs it, keeps the isomorphic boundary visible.
 */
declare const process: { env: Record<string, string | undefined> } | undefined;

/**
 * Estimated entropy of a master secret, in bits.
 *
 * The formula is `floor(len * log2(max(26, charSetSize)))`:
 *
 *   - `charSetSize` sums the classes PRESENT (26 lower + 26 upper + 10 digit +
 *     33 punctuation). So a lowercase-only phrase gets log2(26) per character
 *     and an all-classes password gets log2(95).
 *   - The `max(26, …)` floor applies to the CLASS SIZE, not to the length.
 *     That is the part that is easy to get wrong: the floor stops a digit-only
 *     secret from being scored at log2(10) = 3.3 bits/char, which would be
 *     absurdly punitive. It does NOT rescue a short four-class string.
 *   - `floor`, not `round`, because a fractional bit is not a claim to make.
 *
 * @param master - The master secret.
 * @returns Estimated bits; 0 for an empty or absent value.
 */
export function estimateMasterEntropy(master: string): number {
  if (!master || master.length === 0) return 0;
  const len = master.length;
  const hasLower = /[a-z]/.test(master);
  const hasUpper = /[A-Z]/.test(master);
  const hasDigit = /[0-9]/.test(master);
  const hasSymbol = /[^a-zA-Z0-9]/.test(master);
  const charSetSize =
    (hasLower ? 26 : 0) +
    (hasUpper ? 26 : 0) +
    (hasDigit ? 10 : 0) +
    (hasSymbol ? 33 : 0);
  // Floor the CLASS SIZE at 26 so a narrow alphabet is not scored absurdly
  // low; this is a lower bound on plausibility, not on length.
  const bitsPerChar = Math.log2(Math.max(26, charSetSize));
  return Math.floor(len * bitsPerChar);
}

/**
 * Shannon entropy of a string, multiplied by its length.
 *
 * Note the shape: this computes the per-character entropy of the observed
 * distribution and then multiplies by length, which OVERSTATES repeated input
 * (a string of 100 identical characters scores 0 per char, but a string of
 * 50 distinct characters scores high). It is an order-0 approximation and is
 * reproduced exactly because 0.3.x shipped it.
 *
 * @param password - Input string.
 * @returns Bits.
 */
export function estimatePasswordEntropy(password: string): number {
  if (!password) return 0;
  const freq = new Map<string, number>();
  const chars = [...password];
  for (const ch of chars) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let entropy = 0;
  for (const ch of chars) {
    const p = (freq.get(ch) as number) / chars.length;
    entropy -= p * Math.log2(p);
  }
  return Math.round(entropy * chars.length);
}

/**
 * Map a bit count to a qualitative strength label.
 *
 * Thresholds differ from {@link classifyStrength}'s because they were written
 * for different audiences in 0.3.x: this one is the CLI's coarse display,
 * classifyStrength is the analyzer's. Both are preserved.
 *
 * @param bits - Entropy in bits.
 * @returns A label with an indicator.
 */
export function classifyStrength(bits: number): string {
  if (bits >= 200) return "Very Strong 💪";
  if (bits >= 150) return "Strong ✅";
  if (bits >= 100) return "Moderate ⚠️";
  if (bits >= 60) return "Weak ❌";
  return "Very Weak 💀";
}

/** Common passwords, checked case-insensitively as substrings. */
const WEAK_PASSWORDS: ReadonlySet<string> = new Set([
  "password", "123456", "12345678", "qwerty", "abc123", "monkey", "letmein",
  "dragon", "111111", "baseball", "iloveyou", "trustno1", "sunshine",
  "princess", "admin", "welcome", "shadow", "ashley", "football", "jesus",
  "michael", "ninja", "mustang", "password1", "123456789", "adobe123",
  "admin123", "letmein1", "photoshop", "master", "hello", "freedom",
  "whatever", "qazwsx", "starwars", "zaq12wsx", "password123", "login",
  "princess1", "solo", "qwertyuiop", "rockyou", "mynoob", "thomas",
  "batman", "passw0rd", "hacker", "love123", "welcome1", "charlie",
]);

/** Keyboard walks, checked case-insensitively as substrings. */
const KEYBOARD_WALKS: readonly string[] = [
  "qwerty", "asdf", "zxcvb", "qwertyuiop", "asdfghjkl", "zxcvbnm",
  "qazwsx", "wsxedcrfvtgb", "ytrewq", "fdsa", "bvxcz",
  "1qaz2wsx", "qwertzuiop", "yxcvbnm", "poiuytrewq", "lkjhgfdsa",
  "mnbvcxz", "edcrfvtgb", "plmoknijb", "qawsedrf", "zaq1xsw2",
];

/** Leet substitutions to reverse before re-checking the dictionary. */
const REVERSE_SUBSTITUTIONS: Readonly<Record<string, string>> = {
  "@": "a", $: "s", 1: "i", "!": "i", 0: "o", 3: "e", 7: "t", 9: "g", 8: "b", 5: "s",
};

/** One detected weakness. */
export interface DetectedPattern {
  /** Pattern family. */
  readonly type:
    | "dictionary-word"
    | "keyboard-walk"
    | "sequential-digits"
    | "repeated-digits"
    | "repeated-char"
    | "substitution-mask";
  /** How much this should reduce confidence. */
  readonly severity: "critical" | "high" | "medium";
  /** The matched substring, when available. */
  readonly match?: string;
}

/** Result of {@link analyzeMasterStrength}. */
export interface MasterStrengthReport {
  /** Order-0 Shannon estimate of the raw string. */
  readonly shannonBits: number;
  /** Shannon estimate after pattern penalties. */
  readonly patternAdjustedBits: number;
  /** Crack-time estimate, assuming 10^12 guesses/sec. */
  readonly estimatedCrackTimeSeconds: number;
  /** Qualitative bucket. */
  readonly strengthClass: "very-weak" | "weak" | "moderate" | "strong" | "very-strong";
  /** Everything detected. */
  readonly patternsDetected: readonly DetectedPattern[];
  /** Human-readable warnings, one per detected pattern. */
  readonly warnings: readonly string[];
  /** What to do about it. */
  readonly recommendedAction: string;
}

/**
 * Shannon bits of the raw character distribution, multiplied by length.
 *
 * Same function as {@link estimatePasswordEntropy}; kept as a separate name
 * because 0.3.x had both and the CLI prints one while the analyzer uses the
 * other. Merging them would be tidier and would change nothing.
 *
 * @param master - Input string.
 * @returns Bits.
 */
export function estimateShannonBits(master: string): number {
  return estimatePasswordEntropy(master);
}

/**
 * Deep, pattern-aware analysis of a master secret.
 *
 * Detects common passwords, keyboard walks, sequential and repeated digits,
 * repeated characters and leet-substitution masks, then subtracts a severity
 * penalty from the Shannon estimate. The penalty weights (20/10/5) are
 * judgement calls from 0.3.x, not measured constants — stated here so the
 * figure is not mistaken for a calibrated model.
 *
 * `PASSGEN_ROUNDS` is honoured for the slowdown factor, preserving the 0.3.x
 * contract where a higher round count modestly extends the crack-time estimate.
 *
 * @param master - The master secret to analyze.
 * @returns A full report.
 */
export function analyzeMasterStrength(master: string): MasterStrengthReport {
  const patterns: DetectedPattern[] = [];
  const warnings: string[] = [];
  const lower = master.toLowerCase();
  const shannonBits = estimateShannonBits(master);

  for (const weak of WEAK_PASSWORDS) {
    if (lower.includes(weak)) {
      patterns.push({ type: "dictionary-word", severity: "critical", match: weak });
      warnings.push(`Contains common password: "${weak}"`);
    }
  }

  for (const walk of KEYBOARD_WALKS) {
    if (lower.includes(walk)) {
      patterns.push({ type: "keyboard-walk", severity: "high", match: walk });
      warnings.push(`Contains keyboard walk: "${walk}"`);
    }
  }

  const digitMatch = master.match(/\d{3,}/);
  if (digitMatch) {
    const match = digitMatch[0];
    const chars = [...match];
    const isSeq = chars
      .slice(1)
      .every((c, i) => parseInt(c, 10) === parseInt(match[i] as string, 10) + 1);
    const isRep = new Set(match).size === 1;
    if (isSeq || isRep) {
      patterns.push({
        type: isSeq ? "sequential-digits" : "repeated-digits",
        severity: "high",
        match,
      });
      warnings.push(`${isSeq ? "Sequential" : "Repeated"} digits: "${match}"`);
    }
  }

  const repMatch = master.match(/(.)\1{2,}/);
  if (repMatch) {
    patterns.push({ type: "repeated-char", severity: "medium", match: repMatch[0] });
    warnings.push(`Repeated character: "${repMatch[0]}"`);
  }

  // Reverse leet substitutions, then re-check the dictionary. Written with a
  // character-class regex rather than RegExp("\\" + sub) because the original
  // escaped every key, including digits where the backslash is an error in
  // unicode mode. The class form is equivalent and cannot throw.
  let unsubst = lower;
  const subs = Object.keys(REVERSE_SUBSTITUTIONS);
  for (const ch of subs) {
    unsubst = unsubst
      .split(ch)
      .join(REVERSE_SUBSTITUTIONS[ch] as string);
  }
  if (unsubst !== lower) {
    for (const weak of WEAK_PASSWORDS) {
      if (unsubst.includes(weak)) {
        patterns.push({ type: "substitution-mask", severity: "high", match: weak });
        warnings.push(`Common word with substitutions: "${weak}"`);
        break;
      }
    }
  }

  let penalty = 0;
  for (const p of patterns) {
    if (p.severity === "critical") penalty += 20;
    else if (p.severity === "high") penalty += 10;
    else if (p.severity === "medium") penalty += 5;
  }
  const patternAdjustedBits = Math.max(0, shannonBits - penalty);

  const guessesPerSecond = 1e12;
  const roundsEnv = Number.parseInt(
    (typeof process !== "undefined" ? process.env.PASSGEN_ROUNDS : undefined) ?? "24",
    10,
  );
  const rounds = Number.isFinite(roundsEnv) && roundsEnv > 0 ? roundsEnv : 24;
  const slowdownFactor = Math.max(1, rounds / 24);
  const estimatedCrackTimeSeconds =
    (Math.pow(2, patternAdjustedBits) / guessesPerSecond) * slowdownFactor;

  let strengthClass: MasterStrengthReport["strengthClass"];
  if (patternAdjustedBits < 30) strengthClass = "very-weak";
  else if (patternAdjustedBits < 50) strengthClass = "weak";
  else if (patternAdjustedBits < 70) strengthClass = "moderate";
  else if (patternAdjustedBits < 90) strengthClass = "strong";
  else strengthClass = "very-strong";

  const actions: Readonly<Record<MasterStrengthReport["strengthClass"], string>> = {
    "very-weak": "Generate Diceware passphrase immediately.",
    weak: "Use a longer passphrase or Diceware.",
    moderate: "Consider 8+ Diceware words for critical assets.",
    strong: "Good. Use 10+ Diceware for nation-state resistance.",
    "very-strong": "Excellent. Maintain operational security.",
  };

  return {
    shannonBits,
    patternAdjustedBits,
    estimatedCrackTimeSeconds,
    strengthClass,
    patternsDetected: patterns,
    warnings,
    recommendedAction: actions[strengthClass],
  };
}

/**
 * Human-readable crack time from seconds.
 *
 * Boundaries are the 0.3.x ones, including the odd `<= 86400` for hours, which
 * means exactly 24 hours reads as "24 hours" rather than "1 days". Preserved.
 *
 * @param seconds - Estimated seconds to crack.
 * @returns A phrase.
 */
export function formatCrackTime(seconds: number): string {
  if (seconds < 1e-9) return "instant";
  if (seconds < 1) return "< 1 second";
  if (seconds < 60) return `${Math.round(seconds)} seconds`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} minutes`;
  if (seconds <= 86400) return `${Math.round(seconds / 3600)} hours`;
  if (seconds < 2.628e6) return `${Math.round(seconds / 86400)} days`;
  if (seconds < 3.154e7) return `${Math.round(seconds / 2.628e6)} months`;
  if (seconds < 3.154e8) return `${Math.round(seconds / 3.154e7)} years`;
  if (seconds < 3.154e10) return `${Math.round(seconds / 3.154e7 / 100)} centuries`;
  return "heat death of universe";
}
