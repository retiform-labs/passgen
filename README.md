# Passgen

> Stateless deterministic password derivation.
> Same inputs, same password, forever. Nothing is stored.
> MIT | Node.js >= 20.19 | ESM

---

## ⚠️ Upgrading from 0.3.x? Your passwords will change.

**0.4.0 changed the default derivation version from 2 to 3.** A call that omits
`version` now produces a **different password** on the same inputs, with no
error and no warning.

If you have passwords in use, pin the version:

```js
import { derivePassword } from "@retiform/passgen";

const pw = derivePassword({
  uri: "github.com",
  user: "personal",
  secret: "your master secret",
  version: 2, // keeps your existing passwords
});
```

CLI: `--version 2`. MCP: `version: 2` on `generate_password`.

Versions 1 and 2 are **frozen forever**. Their output will never change and
they stay reachable by explicit argument. Only the *default* moved. Passwords
already derived with 0.3.x are not lost — they are one argument away.

<details>
<summary>Why the default moved</summary>

Version 3 fixes two defects that cannot be fixed inside v2 without rotating
every existing password: NFC normalization of the inputs, and immunity to NUL
bytes shifting field boundaries. A tool this young is better off with the
correct default while its user base is small. Versions 1 and 2 keep their
defects, visibly, pinned by regression tests.

</details>

---

## Quick Start

```bash
npm install -g @retiform/passgen   # global
npm install @retiform/passgen      # or local
```

⚠️ The package is **scoped**. The unscoped name `passgen` on npm is an
unrelated package by a different author.

### Library

```js
import { derivePassword } from "@retiform/passgen";

// Always pass version explicitly. Pin the generation you intend to keep.
const pw = derivePassword({
  uri: "github.com",
  user: "personal",
  secret: "correct horse battery staple", // stand-in for your master secret
  lengthOption: 32,
  version: 3,
});

// version: 2 → 14d5y56d9dwxta5m8r4vmne54p43t0w7
// version: 3 → 5jzr060tc3w4umhz62x6ni6iez5q2p7f
```

Those two strings are real, measured output from that exact call with only
`version` changed. That is the whole migration in one line.

Note the master secret is a literal above so the output is reproducible. In
real use read it from the environment — `process.env.PASSGEN_MASTER` — so it
never lands in a file or a shell history.

### CLI

```bash
# Password (default mode)
passgen -s github.com -i personal -m "your master secret" -l 32

# Keeping existing 0.3.x passwords
passgen -s github.com -i personal -m "your master secret" --version 2

# Master via env (keeps it out of shell history)
PASSGEN_MASTER="your-master-secret" passgen -s github.com -i personal

# Seed phrase
passgen --seed-phrase -m "your master secret" --word-count 12
# → wool subject leopard test three say occur bunker reform step curtain seek

# Emoji phrase
passgen --emoji-phrase -m "your master secret" --symbol-count 12
# → 🍒 🏩 🐸 📒 💍 👮 👤 🚌 🎿 🎡 🏡 📮

# Audit digest, to answer "why is my password different on that device?"
passgen -s github.com -i personal -m "your master secret" -l 32 --audit
```

---

## Versions

| Version | Encoding | State | Notes |
|---|---|---|---|
| **1** | Bare concatenation: `uri+user+secret+salt` | **Frozen forever** | Ambiguous by construction: `("ba","nk")` and `("b","ank")` produce the same string. Legacy only. |
| **2** | NUL-delimited: `\turi\0user\0secret\0salt` | **Frozen forever** | Fixed concatenation ambiguity. Has two remaining defects, documented below and pinned by tests. Was the default through 0.3.6. |
| **3** | Tagged + length-prefixed + NFC: `"v3"\0 ‖ lp(uri) ‖ lp(user) ‖ lp(secret) ‖ lp(salt) ‖ lp(context)` | **Default since 0.4.0** | Structurally unambiguous. NFC-normalized. Domain-separated from v1/v2 by the explicit tag. |

**The rule: old versions never change.** A derivation version is a contract with
everyone who already holds a password from it. v1 and v2 keep their defects
rather than silently rotating real users' credentials.

### What v3 fixes

**NFC normalization.** macOS and iOS emit NFD; Android and Windows emit NFC. A
master secret typed on a Mac and the *same visible secret* typed on a phone were
two different byte strings, and v2 used them verbatim — so they derived two
different passwords, silently. Measured under v2: `caf\u00e9` → `50qan5wj5ayul517`,
`cafe\u0301` → `1xtak24eag3x1jyh`. Under v3 both → `15fq69vx3f6690xj`.

Authority: [RFC 8265](https://www.rfc-editor.org/rfc/rfc8265) §4.2.2 requires
NFC on all strings; §4.1 places that burden on the **client**, because the
server never sees the plaintext. Normalization happens **inside the derivation**,
not in the UI, because the CLI, the MCP server and the library API are all
callers that never pass through a UI. A UI-level fix is bypassable by
construction.

**NUL immunity.** Under v2 a NUL byte inside a component shifted the field
boundaries, so `(uri: "a\0b", user: "c")` and `(uri: "a", user: "b\0c")`
collapsed to the same input. Measured: both derive `kfiu7k6jq4lz4l8n`. In v3
each field is length-prefixed, so the ambiguity is structural.

> A note on what we did *not* cite. NIST SP 800-63B reversed itself between
> revisions — rev 3 said "either NFKC or NFKD", rev 4 says NFC — so citing it
> without the reversal is misleading. OWASP takes no position on normalization
> at all. The specific RFC is the only stable authority here.

### `context` (v3 only)

An optional third namespace axis, domain-separated from the fixed salt. Useful
for separating "work" from "personal" derivations without a second master.
Absent, `null` and `""` are the same state — normalized at one point in the
encoder. **Treat it as a public namespace or a second secret; your choice.**
Losing it loses every password derived with it, exactly as losing the master
would.

---

## What this is and is not

**It is** a deterministic derivation: master secret + service + identity →
password. No database, no vault, no file to lose. The master secret *is* the
backup.

**It is not** a password manager, a KDF, or a recovery system. There is no
second factor and no key rotation at the derivation layer. If the master
leaks, every password derived from it is compromised.

---

## Emoji phrases

```bash
passgen --emoji-phrase -m "master" --symbol-count 12
```

An emoji phrase is a **mnemonic for visual verification**, not a password. It
does not pass through the 24-round derivation and is not affected by the
version policy.

### ⚠️ The entropy labels were wrong, and this is the correction

| Set | Slots | **Distinct** | Label bits | **Measured bits/symbol** | 12-symbol phrase |
|---|---|---|---|---|---|
| `emoji-256` | 256 | 256 | 8 | **8.0000** | 96.00 bits |
| `emoji-512` | 512 | 512 | 9 | **9.0000** | 108.00 bits |
| `emoji-1024` | 1024 | **645** | 10 | **9.2598** | **111.12 bits** |
| `emoji-2048` | 2048 | **645** | 11 | **9.2598** | **111.12 bits** |

`emoji-1024` and `emoji-2048` both contain only **645 distinct glyphs** — there
are not 2048 visually distinct single-codepoint symbols in existence. The
padding slots are duplicates, so both sets deliver **9.2598 bits per symbol**,
not the labelled 10 and 11.

**Consequences, stated plainly:**

- A 12-symbol phrase from the 1024 or 2048 set carries **111.12 bits**, not 120
  or 132.
- **`emoji-2048` adds exactly zero entropy over `emoji-1024`.** Choose between
  them for looks, not for strength.
- This was an overclaim that shipped for months. It is corrected in the code
  (`measuredBitsPerSymbol`, `measuredEmojiPhraseEntropy`) and kept visible in
  the metadata (`labelBits` still reports the old declared value) rather than
  quietly made to agree.

The field is named `labelBits`, not `bits`, specifically so a label can never
again be mistaken for a measurement.

Design constraints: single Unicode codepoint only (no ZWJ sequences like
👨‍👩‍👧), no skin-tone modifiers, bit-precise indexing with no truncation waste.

---

## ⚠️ Seed phrases — not for wallets

```bash
passgen --seed-phrase -m "master" --word-count 24
```

**These phrases are checksum-valid BIP-39 mnemonics, and they are NOT
compatible with standard wallets.**

What this actually does (`src/seed.ts`):

1. Takes your **master secret** (not random entropy).
2. Hashes it: `SHA3-256(SHA3-256(master + ":bip39-seed-phrase"))`.
3. Truncates to the required bit length (128/160/192/224/256).
4. Appends the BIP-39 checksum: leading bits of `SHA-256(entropy)`.
5. Maps 11-bit groups to the official 2048-word list.

What standard BIP-39 does: takes **random** entropy, encodes it to a mnemonic,
then derives a 512-bit seed via **PBKDF2-HMAC-SHA512, 2048 iterations**, with an
optional passphrase.

**The gap that matters:** because the entropy path is different, importing one
of these phrases into MetaMask, Ledger, or any standard wallet derives an
**entirely different seed** than this library would. Funds sent to the address
that wallet shows are not recoverable from the phrase you are holding.

**What it does guarantee:** the same master secret always produces the same
phrase, and the phrase passes any BIP-39 checksum validator. That makes it
useful as a *deterministic mnemonic* — a memorable, verifiable rendering of a
master secret. It does not make it a wallet seed.

`validateMnemonic()` accepts **any** valid BIP-39 phrase, not just ones this
library produced — the checksum is a format property, independent of how the
entropy was chosen.

If you need a real wallet seed phrase, use a wallet.

---

## MCP server

Nine tools over the Model Context Protocol, served from `mcp-server.mjs`.

```bash
node mcp-server.mjs --stdio    # agent integration (also the default on a pipe)
node mcp-server.mjs --http
node mcp-server.mjs --sse
# or: PASSGEN_MCP_TRANSPORT=sse node mcp-server.mjs
```

| Tool | Purpose |
|---|---|
| `generate_password` | Derive a password from master + service + identity |
| `analyze_master_strength` | Pattern detection + crack-time estimate |
| `check_entropy` | Quick entropy estimate |
| `audit_params` | Digest of derivation parameters (no secret), for cross-device comparison |
| `generate_seed_phrase` | Deterministic BIP-39-shaped mnemonic |
| `generate_emoji_phrase` | Emoji mnemonic |
| `generate_diceware_passphrase` | CSPRNG Diceware (not deterministic) |
| `check_master_breach` | HaveIBeenPwned k-Anonymity lookup |
| `get_diceware_wordlist_info` | Wordlist metadata |

Config:

```json
{
  "mcpServers": {
    "passgen": {
      "command": "node",
      "args": ["/path/to/node_modules/@retiform/passgen/mcp-server.mjs", "--stdio"]
    }
  }
}
```

⚠️ `generate_password` and `audit_params` take `version` up to 3. **Omit it and
you get v3**, which differs from what 0.3.x returned for the same call.

---

## Security model — the honest version

**This is not a KDF, and it is not trying to be.**

The 24-round state-mutation chain is *not* key stretching. The cost is the same
for an attacker and for you, so it buys no resistance to brute force. What it
buys is a **nonlinear relation between the master secret and the output**, so
the derivation cannot be trivially reversed from one hash. That is a real but
modest property, and it is the honest description of what the loop does.

**Security rests on master entropy, and on nothing else.** Generate the master
with Diceware (8+ words, ~103 bits). Do not invent one and check the score —
the entropy estimators in this package are heuristic diagnostics whose value is
in their *consistency* and their pattern warnings, not in the bits they print.
Character-class arithmetic cannot tell `correct horse battery staple` from
`Tr0ub4dor&3`.

**The salt is public by design.** A stateless tool has nowhere to store a
per-user salt, so the salt is a fixed constant derived from
nothing-up-my-sleeve values (fractional parts of φ, π, e, plus a sentinel).
Anyone can recompute it. That is the point: no accusation of a hidden backdoor
is possible.

**Measured derivation cost.** A `derivePassword()` call is 25 rounds × 16 SHA3
hashes = 400 hash operations.

| Implementation | Median | Rate |
|---|---|---|
| 0.4.0, pure-TypeScript SHA3 | **2.69 ms** | ~372 derivations/sec |
| 0.3.6, native `node:crypto` SHA3 | 0.32 ms | ~3,160 derivations/sec |

⚠️ **This is slower than 0.3.6, by roughly 8×.** The reason is deliberate: the
new hash is a pure-TS FIPS-202 implementation with zero dependencies, which is
what lets the same code run in a browser from `file://` with no build step and
no `node:` imports. A password tool that runs one derivation when you ask for
one does not care about 2.4 ms. If you are deriving thousands of passwords in a
loop, you will notice.

**Other honest limits:**

- **HaveIBeenPwned k-Anonymity** sends the first 5 hex characters of the SHA-1.
  The API returns every suffix sharing that prefix and matching happens
  locally. The service never learns the secret, but it does learn that someone
  asked about that prefix. If the request fails the result is `offline: true` —
  **a lookup failure is not a clean bill of health.**
- **Emoji in passwords** is badly supported. Most services truncate or reject
  non-ASCII. The emoji generator is for mnemonics and visual verification.
- **Fixed salt** means a precomputation attack against a *known-set* of weak
  masters is possible. Master entropy is the defence, not salting.

---

## Conformance corpus — the actual contract

`test/vectors/conformance.json` holds **30 frozen cases**.

They were generated by **installing `@retiform/passgen@0.3.6` from the npm
registry** — not from a working tree — and driving the published module. Then
independently re-verified against this repo's tree: identical output.

**Every implementation of this algorithm, in any language, must reproduce every
case byte for byte.** That includes versions 1 and 2, the NFC/NFD pair, the NUL
collision pair, all four emoji sets, the seed phrases and the salt.

This is why a second implementation is safe to ship. The Kotlin/KMP app is held
to the same corpus, so "the TypeScript and Kotlin agree" is a measured fact
rather than an intention. A drift in any constant — a rounding, a mutation
order, a round count — turns cases red.

The corpus was generated from the published package precisely so that it cannot
encode a bug that only exists in this repo.

---

## CLI reference

22 flags. Modes are mutually exclusive; the first mode flag wins.

### Password mode (default)

| Flag | Default | Meaning |
|---|---|---|
| `-s, --service <name>` | `"service"` | Service name or URI |
| `-i, --identity <name>` | `"user"` | User identity / account name |
| `-m, --master <secret>` | `PASSGEN_MASTER` | Master secret |
| `-l, --length <n>` | `64` | Length, 16–128 (clamped) |
| `-S, --symbols` | off | Include symbols |
| `-C, --caps` | off | Include uppercase |
| `-E, --emoji` | off | Include emoji |
| `--symbol-ratio <n>` | `32` | Percent of chars replaced by symbols, 0–100 |
| `--emoji-ratio <n>` | `24` | Percent replaced by emoji, 0–100 |
| `--version <n>` | **`3`** | Derivation version: 1, 2 or 3 |

### Seed phrase mode

| Flag | Default | Meaning |
|---|---|---|
| `--seed-phrase` | — | Enter seed-phrase mode |
| `--word-count <n>` | `24` | 12, 15, 18, 21 or 24 |
| `--validate <phrase>` | — | Validate a BIP-39 mnemonic's checksum |

### Emoji phrase mode

| Flag | Default | Meaning |
|---|---|---|
| `--emoji-phrase` | — | Enter emoji-phrase mode |
| `--symbol-count <n>` | `12` | Symbols, 1–64 |
| `--list-emoji-set` | — | Print the canonical sets |

### Master quality and Diceware

| Flag | Meaning |
|---|---|
| `--generate-master` | Generate a CSPRNG Diceware passphrase |
| `--check-master <secret>` | Analyze a master secret's strength |
| `--wordlist` | Show Diceware wordlist info |

### Info

| Flag | Meaning |
|---|---|
| `--entropy` | Print entropy estimates |
| `--audit` | Print the derivation audit digest |
| `-h, --help` | Print help |

---

## Library API

The public surface is what `src/index.ts` exports. Everything else is
implementation detail and may be reorganized.

### Derivation

```js
import {
  derivePassword,        // 25 rounds — use this
  generatePassword,      // 1 round — for the corpus and diagnostics
  buildAuditDigest,      // parameter digest, excludes the secret
  buildSeedBytes,        // raw seed bytes for a given version
  getSalt,               // the fixed public salt
  DEFAULT_VERSION,       // currently 3
  resolveVersion,        // absent -> default, null -> throws
  assertVersion,         // narrows to 1 | 2 | 3 or throws
} from "@retiform/passgen";
```

`version: undefined` (key omitted) selects the default. `version: null`
**throws** — `null` is an explicit value meaning "unknown", and silently
treating unknown as "use the newest" is exactly the migration hazard described
at the top of this file. A config file with a missing field mapped to `null`
would otherwise rotate every password silently.

### Emoji

```js
import {
  EMOJI_SETS, EMOJI_SET_IDS, generateEmojiPhrase,
  estimateEmojiPhraseEntropy,   // label-derived — legacy figure
  measuredEmojiPhraseEntropy,   // measured — the honest figure
} from "@retiform/passgen";

EMOJI_SETS["emoji-1024"].labelBits;             // 10
EMOJI_SETS["emoji-1024"].distinct;              // 645
EMOJI_SETS["emoji-1024"].measuredBitsPerSymbol; // 9.259765625
estimateEmojiPhraseEntropy(12, "emoji-1024");   // 120   (label)
measuredEmojiPhraseEntropy(12, "emoji-1024");   // 111.12 (real)
```

### Seed

```js
import {
  generateSeedPhrase, validateMnemonic, BIP39_CONFIG, VALID_WORD_COUNTS,
} from "@retiform/passgen";
```

### Entropy and analysis

```js
import {
  estimateMasterEntropy, estimatePasswordEntropy, estimateShannonBits,
  classifyStrength, analyzeMasterStrength, formatCrackTime,
} from "@retiform/passgen";
```

### Hashing primitives

```js
import { sha3_256, sha3_512, sha256, sha3Hex, sha3_512Hex, utf8, toHex }
  from "@retiform/passgen";
```

### ⚠️ Not on the library surface

`checkMasterPwned` (HaveIBeenPwned) and `generateDicewareMaster` /
`loadDicewareWordlist` are **Node-only** and live in `src/node/`. They are
reachable through the **CLI and the MCP server**, not by importing the package
root: they touch `node:https` and the filesystem, and pulling them into
`index.ts` would break the browser build.

The `exports` map exposes only `.`, `./mcp` and `./package.json`. Verified:

```
import "@retiform/passgen/dist/node/breach.js"
  → ERR_PACKAGE_PATH_NOT_EXPORTED
```

So they are not an advertised subpath, and no resolution rule in the package
sanctions importing them. A relative path straight into `node_modules` will of
course "work" — that is a filesystem read, not an interface, and it is not
covered by any version contract. **Use the MCP server or the CLI.**

### Package layout

| Path | Contents |
|---|---|
| `src/index.ts` | The isomorphic public surface |
| `src/hash.ts` | Pure-TS SHA3/SHA256, zero dependencies |
| `src/encoding.ts` | The security boundary: three version encodings |
| `src/derive.ts` | Derivation core, character classes, 25 rounds |
| `src/emoji.ts` | Emoji sets and phrase generation |
| `src/seed.ts` | BIP-39-shaped mnemonic (non-standard derivation) |
| `src/entropy.ts` | Strength estimation (heuristic, documented as such) |
| `src/primitives.ts` | Frozen non-crypto primitives, ported for byte-exactness |
| `src/cli/` | The CLI (only place that touches fs/network) |
| `src/node/` | Node-only extras, outside the isomorphic surface |
| `mcp-server.mjs` | MCP server |
| `web/` | The static single-file web page (**not shipped** — absent from `package.json` `files`) |

---

## Web page

`web/` builds a single self-contained `index.html` that derives passwords in the
browser. It is not part of the published package and is not built on install.

```sh
npm run build:web   # -> web/index.html
```

**The build is deterministic.** The same inputs produce byte-identical output,
so the file can be verified rather than trusted:

```
sha256  9110f063572fa8ccaf649db371473a5719bf0aecf66b6eada1ea7bbe0f2a6718
bytes   71795
```

Rebuild and compare — `sha256sum web/index.html`. If it differs from the line
above, the file you have is not the file the source produces.

### What the page guarantees, and how each is enforced

| Claim | Enforced by |
|---|---|
| No network requests | A `Content-Security-Policy` meta tag with `default-src 'none'`, plus a test that scans the built page for network-capable literals |
| Works offline | Everything is inlined; the test runs the shipped script in an empty `vm` sandbox with no `fetch`, no `window`, no `document` |
| Reproducible | `test/ts-web.test.ts` builds twice and compares hashes, and also asserts the committed file matches a fresh build |
| Derivation is correct | The frozen conformance vectors, driven through the **shipped** bundle rather than through `src/` |
| The design is re-skinnable | Every visual value is a CSS custom property in one `:root` block; a test fails on any hex colour or `px` length outside it |

### Design tokens

`web/tokens.css` holds the entire visual identity as custom properties —
colour, type scale, weights, leading, tracking, spacing, radii, borders,
shadows, durations, easings, layout widths and stacking. `web/app.css` contains
**no literal visual value**; it references tokens only. A rebrand is a swap of
values in `tokens.css`, not a rewrite of the page.

Fonts are **deliberately absent** in this build: no `@font-face` rule points at
any URL, because a font URL is a network request the moment a glyph is needed.
The scaffold for adding self-hosted fonts is a comment at the bottom of
`tokens.css`.

---

## Sponsors

If passgen is useful to you:

- **[GitHub Sponsors](https://github.com/sponsors/guan-tends)**
- **Bitcoin:** `bc1q0gd3mwjg3zy9sghv22kmpg823vss4c0zzdzg24`
- **Solana:** `Eu8wQcW68TKMs1a6eqzZu8znzU52QLqQugAMG8uCD6y6`
- **Ethereum / EVM:** `0x2733ff7c865C56d565a99BE1DC11B81cc76850A5`
- **XRP Ledger:** `r4X6e7McAQj7e8vBCeued1RYu4mCJrREDG`

---

## License

MIT — Copyright (c) 2026 Retiform Labs LLC
Authored by David Newman &lt;david@retiform.dev&gt; and Guan &lt;guan@retiform.dev&gt;

See [CHANGELOG.md](CHANGELOG.md) for the full version history.

---

Crafted with ❤️ by [Retiform Labs](https://retiform.dev)
