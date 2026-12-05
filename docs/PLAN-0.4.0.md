# Passgen 0.4.0 — TypeScript supersede + KMP app

Status: PLAN, awaiting Freeman's review. No implementation beyond P0 (the
conformance corpus) has begun.

## 1. Goal / definition of done

Ship `@retiform/passgen@0.4.0` as a TypeScript implementation that
**supersedes** the JavaScript one at the same package name, plus a Kotlin
Multiplatform app (desktop + Android) built on the same algorithm.

Done verifiably means all of:

- v1 and v2 reproduce the frozen corpus **byte-for-byte**, in both
  TypeScript and Kotlin, proven by the same `conformance.json`.
- v3 (new) normalizes Unicode to NFC, uses length-prefixed encoding, and
  accepts an optional user context string.
- The published package's public API is typed and documented; every
  previously exported name still resolves as a deprecated alias.
- The app runs on desktop and on a real Android device, deriving a password
  that matches the CLI for the same inputs and version.
- `npm test` green; the completion-gate has been run and its findings
  discharged or named.

## 2. Context — what the substrate actually is (measured 2026-12-05)

- Repo `/home/guan/src/passgen`, HEAD `6ebc555`, **CommonJS**, 1,389 lines
  in `passgen.js`, 334 in `mcp-server.mjs`, `package.json` version `0.3.6`.
- **CI is test-only.** `.github/workflows/ci.yml` runs `npm install && npm
  test` on push/PR to main, Node 20.x and 22.x. **There is no publish step**,
  so pushing main does not publish. (This matters: the usual "a push IS a
  publish" hazard does not apply here.)
- Registry: `latest = 0.3.6`; published versions are `0.0.0-stage` and
  `0.3.1`–`0.3.6`. The `0.0.0-stage` entry is a 366-byte stub with no code.
- The working tree derives **byte-identical** output to the published 0.3.6.
  The artifact is reproducible from the tree; there is no untracked drift.
- 30 names are exported, including internals (`cyrb53`, `cyrb128`, `sfc32`,
  `rehash0`, `rehash1`, `extendWord`). `sha3_512` is defined but not
  exported, contradicting a CHANGELOG claim.
- `CHANGELOG.md` headings are out of order and reference 0.1.0/0.2.0, which
  were never published on any scope.
- Cost: 0.436 ms per derivation (~2,293/sec single core), 25 calls to
  `generatePassword` per `derivePassword`. This is not a memory-hard KDF;
  security rests entirely on master entropy.

## 3. Prior decisions that bind this work

- **Salt is public by design.** `getSalt()` derives from nothing-up-my-sleeve
  constants; a stateless tool has nowhere to store a per-user salt, and
  security comes from master entropy. Any user-supplied salt feature must
  respect this or deliberately amend it.
- **Versions 1 and 2 are frozen.** Their output may never change. This is
  now enforced by `test/vectors/conformance.json`.
- **The emoji entropy correction stands.** emoji-1024 and emoji-2048 both
  deliver 9.0 bits/symbol (645 distinct, max duplication 2 and 4). The
  labels 10 and 11 are wrong; a design note claiming "slightly below 11
  bits" is wrong; `test/emoji-alphabet.test.js:193` asserts the wrong number.

## 4. Design and reasoning

### 4.1 Why TypeScript, and why a supersede

The JS is byte-stable and has 170 passing tests. It is also 1,389 lines of
untyped code in which the only thing preventing a silent algorithm change is
a corpus that did not exist until today.

Adding v3 means touching every byte-encoding path, and a second
implementation (Kotlin) needs a reference with a **machine-checkable**
contract rather than a prose description. Types plus a frozen corpus give
that. A sibling package would have meant three implementations to keep
honest; a supersede means one JS-lineage reference (TS) and one conforming
port (Kotlin). That is the reason the earlier "no TypeScript" position is
withdrawn: it was argued against the sibling shape.

### 4.2 Version policy

| Version | Status | Default where |
|---|---|---|
| v1 | frozen forever | reachable only when asked |
| v2 | frozen forever | **library and CLI default** |
| v3 | new | **app default for new sites** |

`DEFAULT_VERSION` stays `2` in the library and CLI. Changing it would
silently rotate every existing user's password — the single most damaging
thing this release could do. The app stores a version per site, so an
existing site keeps whatever it was created with; only new sites get v3.

This is Spectre's model, and its version history is instructive: V0 through
V3 were **all** byte-encoding bugs (host-endian arithmetic; then a site name
sized in characters rather than bytes; then the same bug in the user name).
None was a strength change. A stateless derivator does not version for
strength; it versions when its encoding was wrong. That is exactly our case.

### 4.3 v3 encoding

```
v3 seed = "v3" NUL
        ‖ lp(uri) ‖ lp(user) ‖ lp(secret) ‖ lp(salt) ‖ lp(context)

lp(s) = u32be(len(utf8(NFC(s)))) ‖ utf8(NFC(s))
```

Three properties, each earning its place:

- **Length prefixes make the encoding unambiguous structurally.** The NUL
  collision in v2 exists because `('a\0b','c')` and `('a','b\0c')` produce
  the same delimited string. Lengths cannot collide that way.
- **The explicit version tag domain-separates v3 from v2.** No input can
  produce a v3 seed that a v2 seed could also produce.
- **NFC normalization is applied to every component before hashing.**

### 4.4 Unicode normalization is normative, not a preference

RFC 8265 §4.2.2 says NFC **MUST** be applied to all strings, and §4.1 puts
that burden on **the client** precisely because the server never holds the
plaintext. We are that client. Combined with the measured fact that macOS
and iOS produce NFD while Android and Windows produce NFC, this is the
highest-value defect v3 fixes: today the same visible master secret yields
two different passwords with no error and no diagnostic.

**Consequence for architecture:** normalization must live inside the
derivation, before the first hash word. It cannot live in the UI, or a
caller that bypasses the UI silently feeds NFD through the front door.

Note that NIST reversed itself between revisions — SP 800-63B rev 3 said
"either NFKC or NFKD", rev 4 says NFC — and OWASP has no position at all.
The spec will pin the revision it cites.

### 4.5 The user-supplied salt

The request was "a way for a user to optionally use their own salt". In
stateless derivation **the username already is the salt** — Spectre computes
`salt = scope ‖ len(username) ‖ username`, which is the same job NIST
assigns a stored salt (minimizing collisions). So the new parameter is not a
salt in the cryptographic sense; it is a **third namespace axis**, letting
one service name carry several independent derivations.

It will be called `salt` because that is the word people search for, and
because it is Freeman's word. It will be *documented* as what it is.

**Domain-separated, never replacing.** Concatenated into the seed under its
own length prefix. Replacing the fixed salt would let a user salt collide
with a future version tag and collapse two derivations into one.

**Absent and empty are the same state**, normalized at every entry point.
That is the compatibility guarantee: every existing derivation is the
"no context" branch, byte for byte.

**Documented honestly as either of two things the user chooses between:**
a public namespace (fine, since a salt need not be secret) or a second
secret (equally fine, and then losing it loses every password it touched,
exactly as losing the master does). The tool will not pretend to know which
the user meant.

## 5. Tasks

### P0 — Land the conformance corpus  ✅ DONE (`bc17ef7`)
- [x] Generate 30 vectors from the **published** package installed from the
      registry, not from the tree.
- [x] Re-verify against tree `6ebc555`: identical.
- [x] `test/conformance.test.js` drives the corpus.
- [x] Falsified by mutation: NUL→0x01 turns 17/30 red; restore → 30/30 green.
- [x] Three regression tests pinning current defects without endorsing them.

### P1 — TypeScript rewrite, `0.4.0`
- [ ] Toolchain: `tsc` to ESM + CJS, `vitest`, `eslint`, `prettier`. Keep
      `engines.node >= 20`.
- [ ] `src/` modules: `hash.ts`, `encoding.ts`, `derive.ts`, `entropy.ts`,
      `emoji.ts`, `seed.ts`, `index.ts`.
- [ ] v1 and v2 byte-exact against the corpus. **No behavioural changes.**
- [ ] v3 per §4.3, with the user context parameter.
- [ ] Public API narrows to ~7 names; every old export remains as a
      deprecated alias that logs once.
- [ ] Docs: README rewritten with the version table, the NFC rule, and the
      salt-as-namespace explanation. JSDoc on every export.
- [ ] Tests: unit per module, adversarial (NUL, lone surrogates, empty,
      max-length, emoji at every position, malformed options), regression
      (the three pinned defects), and the conformance corpus.

### P2 — KMP app
- [ ] Library survey **CLOSED**: `org.kotlincrypto.hash:sha3:0.8.0` in
      commonMain. FIPS-202 by source (`dsByte = PAD_SHA3` = 0x06, where
      Keccak uses 0x01). Apache-2.0. ~141 KiB versus Bouncy Castle's 7.3 MB.
- [ ] **Settle the one remaining build question first:** confirm an
      `androidTarget()` resolves the `jvm` variant. One
      `./gradlew :composeApp:compileDebugKotlinAndroid` before any further
      commitment. If it does not resolve, the fallback is an `expect/actual`
      over a small vendored Keccak permutation — but the survey predicts it
      will, since okio and coroutines rely on the same mechanism.
- [ ] Targets: `android()`, `jvm()`. Desktop packaging via jpackage, the
      same path Mneme uses.
- [ ] UI per the applet's information architecture, minus its defects:
      identity triple (service / user / secret) · inputs above, modifiers
      below, output between · generate → wipe the secret field → copy →
      confirm · ratio sliders that enable with their checkbox and share one
      source of truth · no state in the DOM · hard-fail validation.
- [ ] **Saved knob history per site** — `(service, user, length, flags,
      version)` with **no secret stored**. Highest-value addition; absent
      from the applet, the CLI and the MCP server alike.
- [ ] Per-site version stored and shown; new sites default to v3.
- [ ] Kotlin conformance test running the same `conformance.json`.

### P3 — Publish and deprecate
- [ ] `get_skill("release-pipeline")` first.
- [ ] Publish `0.4.0`.
- [ ] **Confirm it is live** by reading the registry document directly.
- [ ] **Only then** deprecate anything. Never in the same step: a deprecation
      that points at a 404 is worse than none.

### P4 — completion-gate
- [ ] Load and execute `completion-gate`.

## 6. Verification protocol

Every task names its instrument, and the three honest forms are all
permitted: **(a)** ran the named instrument; **(b)** ran a substitute and
named it; **(c)** skipped and said why.

| Claim | Instrument |
|---|---|
| v1/v2 byte-exact | `conformance.json`, 30 cases, both implementations |
| The corpus can fail | delimiter mutation → red, restore → green |
| v3 normalizes | NFC/NFD pair must now AGREE under v3 (they disagree under v2) |
| v3 has no NUL collision | the collision pair must now DIVERGE under v3 |
| Salt is domain-separated | same inputs, different salt → different output; no salt ≡ empty salt |
| App matches CLI | derive the same triple on device and on adder, compare strings |
| Publish landed | registry document read, not `npm view` (it lags) |

## 7. Risks

| Risk | Mitigation |
|---|---|
| v3 changes v1/v2 output by accident | corpus is the gate; any v2 drift is red before merge |
| `DEFAULT_VERSION` gets flipped | it is documented as frozen and asserted in a test |
| Kotlin SHA3 is Keccak, not FIPS-202 | `SHA3-256("")` must equal `a7ffc6f8…f8434a`; `c5d24601…` means Keccak |
| Android lacks SHA3 in `MessageDigest` | we do not use `MessageDigest`; we bundle the implementation |
| Deprecation published before the new version is live | P3 ordering, enforced by checklist |
| The app stores a secret | the saved-history schema has no secret field, by construction |

## 8. Docs and tests mandate

Per Freeman's standing bar: **docs, comments, unit, adversarial, regression,
and e2e** on every new or modified code path. Adversarial is the class most
often silently dropped, so it is named explicitly in P1 and P2 and each
adversarial test must be shown to go red under a mutation.

## 9. What this plan does NOT establish

- **It does not prove the algorithm is cryptographically strong.** 25 rounds
  of SHA3-256 is not a memory-hard KDF. Security rests on master entropy,
  which is a documented design choice, not a property this work tests.
- **It does not recover anyone who has lost a master secret.** Stateless
  means stateless.
- **It does not fix v1 or v2.** They are frozen; v3 is a new path, not a
  repair of the old ones. A user on v2 stays on v2 forever unless they
  choose to rotate.
- **It does not settle provenance.** 0.3.1 ordered a scrub of Aurora OS
  references on the reasoning that passgen "was never part of its boot
  chain", which is true of the boot chain but not of the applet lineage.
  Whether 0.4.0 names the applet as progenitor is Freeman's call, not mine.
- **It does not include the MCP server rewrite.** `mcp-server.mjs` gets
  updated to call the new entry point and keep its nine tools, but its own
  design is out of scope for 0.4.0.
- **iOS and wasm are not built**, though the chosen SHA3 library already
  publishes both variants, so adding them later is a Gradle line rather
  than a migration.

## 10. Named unknowns

- Whether `androidTarget()` resolves the KotlinCrypto `jvm` variant. Predicted
  yes; **unverified by build**.
- Post-R8 APK size delta for the sha3 dependency. Jar size measured (141 KiB);
  APK delta not measured.
- Whether any pre-0.3.1 build ever derived passwords people actually used.
  Affects only how loudly to warn about v1.
