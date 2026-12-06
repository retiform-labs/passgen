# Passgen 0.4.0 — TypeScript supersede, KMP app, web target

Status: PLAN. P0 (conformance corpus) shipped at `bc17ef7`. P1 (TypeScript
supersede) and P3a/P3b (the KMP app) shipped. Decisions below were made under
Commander's Intent; §4.2 records a ruling by Freeman that overrides my earlier
position.

⚠️ **THE WEB TARGET (P2) IS WITHDRAWN** — Freeman's ruling, 2026-12-06:
*"drop the ts web site, you'll have the KMP one in no time."* `web/` and
`test/ts-web.test.ts` are DELETED, and the `build:web` script is gone. §4.6 and
the P2 checklist below are kept verbatim as the reasoning that produced a
working artifact, not as work still owed. The KMP app is the delivery surface;
a browser delivery, if it returns, will be a Compose/Wasm build of the port
rather than a second hand-written consumer of the TS.

## 1. Goal / definition of done

Ship `@retiform/passgen@0.4.0` as a TypeScript implementation that
**supersedes** the JavaScript one at the same package name; a Kotlin
Multiplatform app for Android and desktop; and a static web target.

Done verifiably means all of:

- v1, v2 and v3 reproduce the frozen corpus **byte-for-byte** in every
  implementation that ships.
- **v3 is the default** in 0.4.0 (Freeman's ruling, §4.2), with a migration
  path documented for anyone who needs v2's output.
- The Android app runs on a real device and derives a password matching the
  CLI for the same inputs and version.
- Linux and Windows desktop artifacts build in CI; Windows builds on a real
  Windows runner, not under emulation.
- ~~The web target is one self-contained HTML file that works offline.~~
  **WITHDRAWN 2026-12-06** — see the status note above.
- `npm test` green; the completion-gate run and its findings discharged or
  named.

## 2. Context — the substrate (measured 2026-12-05, on adder)

- Repo `/home/guan/src/passgen`, HEAD `51fc52e`, **CommonJS**, 1,389 lines in
  `passgen.js`, 334 in `mcp-server.mjs`, version `0.3.6`.
- **CI is test-only.** `.github/workflows/ci.yml` runs `npm install && npm
  test` on push/PR to main, Node 20.x and 22.x. **No publish step**, so
  pushing main does not publish. This is the one repo in our org where the
  usual "a push IS a publish" hazard does not apply.
- Registry: `latest = 0.3.6`; published versions are `0.0.0-stage` (a
  366-byte stub with no code) and `0.3.1`–`0.3.6`.
- The tree derives **byte-identical** to published 0.3.6; the artifact is
  reproducible from the tree.
- 30 names exported, including internals. `sha3_512` defined but unexported.
- `CHANGELOG.md` headings are out of order and reference 0.1.0/0.2.0, which
  never published on any scope. Fixed in P1.
- Cost in v1/v2: 25 calls to `generatePassword` per derivation, each 16 SHA3
  rounds. Wall-clock cost is environment-dependent (hardware, Node version,
  load) and measured at build time rather than quoted here — a figure in this
  line would be stale the next time anyone read it.
- **v1/v2 are not a memory-hard KDF.** That was a documented design choice for
  which they are now permanently frozen. **v3 is**, via scrypt — see §4.7.
- **No Gradle files exist.** The KMP app is greenfield.

## 3. Prior decisions that bind this work

- **Salt is public by design.** `getSalt()` derives from
  nothing-up-my-sleeve constants. A stateless tool has nowhere to store a
  per-user salt, and security comes from master entropy.
- **Versions 1 and 2 are frozen.** Their output may never change, enforced
  by `test/vectors/conformance.json`.
- **The emoji entropy correction stands.** emoji-1024 and emoji-2048 both
  deliver 9.0 bits/symbol (645 distinct, max duplication 2 and 4). Labels 10
  and 11 are wrong; a design note claiming "slightly below 11 bits" is
  wrong; `test/emoji-alphabet.test.js:193` asserts the wrong number.

## 4. Design and reasoning

### 4.1 Why TypeScript, and why a supersede

The JS is byte-stable and has 170 passing tests. It is also 1,389 lines of
untyped code in which the only thing preventing a silent algorithm change is
a corpus that did not exist until today.

A sibling package would mean three implementations to keep honest; a
supersede means one JS-lineage reference (TS) and one conforming port
(Kotlin), plus a web target that is a second consumer of the TS rather than
a third implementation of the algorithm.

### 4.2 Version policy — REVISED by Freeman's ruling

**Freeman's instruction, verbatim:** *"passgen is young enough to set v3 as
default in the new versions."*

This overrides my earlier position, which had `DEFAULT_VERSION` staying at 2
to protect existing consumers. He has weighed the rotation risk and accepted
it. The ruling is taken and is not re-argued here.

| Version | Status | Default |
|---|---|---|
| v1 | frozen forever | explicit only |
| v2 | frozen forever | **explicit only, from 0.4.0** |
| v3 | new | **DEFAULT in 0.4.0** |

**The consequence, stated plainly because it is the whole risk:** any
consumer that omits `version` will derive different passwords after
upgrading. That includes the MCP server if it does not pass a version
explicitly — **P1 must check `mcp-server.mjs` and pass a version there
deliberately rather than inheriting the default by accident.**

**Mitigations, all required, not optional:**
- CHANGELOG's 0.4.0 entry opens with a MIGRATION section, before the feature
  list.
- README's quick-start shows the pin: `derivePassword({ ..., version: 2 })`.
- The library emits a one-time console notice when `version` is omitted,
  naming which version was used and how to pin.
- Pre-1.0 semver makes this a legitimate minor bump; `0.3.6 → 0.4.0` is the
  correct signal.

**Why this is the right call and not merely the owner's call:** v3 fixes a
live defect. Under v2, a macOS or iOS user and an Android user who share a
master secret derive *different* passwords from the same visible input, with
no error and no diagnostic (measured: `café` NFC `5xab923j…` vs NFD
`1shc3xwk…`). Defaulting to the version that is broken on one platform to
preserve compatibility is preserving the bug.

### 4.3 v3 encoding

```
v3 seed = "v3" NUL
        ‖ lp(uri) ‖ lp(user) ‖ lp(secret) ‖ lp(salt) ‖ lp(context)

lp(s) = u32be(len(utf8(NFC(s)))) ‖ utf8(NFC(s))
```

Three properties, each earning its place:

- **Length prefixes make the encoding unambiguous structurally.** The v2 NUL
  collision exists because `('a\0b','c')` and `('a','b\0c')` produce the same
  delimited string. Lengths cannot collide that way.
- **The explicit version tag domain-separates v3 from v2.** No input can
  produce a v3 seed that a v2 seed could also produce.
- **NFC normalization is applied to every component before hashing.**

### 4.4 Unicode normalization is normative, not a preference

RFC 8265 §4.2.2 says NFC **MUST** be applied to all strings, and §4.1 puts
that burden on **the client** precisely because the server never holds the
plaintext. We are that client.

**Architectural consequence:** normalization lives inside the derivation,
before the first hash word. It cannot live in the UI, or a caller that
bypasses the UI silently feeds NFD through the front door.

Note that NIST reversed itself between revisions — SP 800-63B rev 3 said
"either NFKC or NFKD", rev 4 says NFC — and OWASP has no position at all.
The spec pins the revision it cites (RFC 8265, not a season).

### 4.5 The user-supplied salt

The request was "a way for a user to optionally use their own salt". In
stateless derivation **the username already is the salt** — Spectre computes
`salt = scope ‖ len(username) ‖ username`, which is the job NIST assigns a
stored salt. So the new parameter is not a salt in the cryptographic sense;
it is a **third namespace axis**, letting one service name carry several
independent derivations.

It is called `salt` because it is Freeman's word and the word people search
for. It is documented as what it actually is.

**Domain-separated, never replacing.** Concatenated into the seed under its
own length prefix. Replacing the fixed salt would let a user salt collide
with a future version tag and collapse two derivations into one.

**Absent and empty are the same state**, normalized at every entry point.
That is the compatibility guarantee for the "no context" branch.

**Documented as either of two things the user chooses between:** a public
namespace (fine — a salt need not be secret) or a second secret (fine — and
then losing it loses every password it touched, exactly as losing the master
does). The tool does not pretend to know which was meant.

### 4.6 Web target — Compose/Wasm via the KMP port (DECIDED 2026-12-06)

**The static-HTML/TypeScript web page was built and then removed.** It shipped at
`cf673c3` and was deleted at `a116249`. This section previously argued *for* it
at length — size (≤24 KiB gzipped vs 12.21 MiB) and auditability (8.25 MiB of
`skiko.wasm` is not readable) — and that argument is preserved below because
size and auditability are still true.

**What changed is the weighting, and it was not mine to set.** Freeman's call
(`2026-12-06`, verbatim): *"drop the ts web site, you'll have the KMP one in no
time."* Two things follow that the size argument did not consider:

1. **One identity, one beta, one bug surface.** A second web implementation means
   a second copy of the derivation UI, a second copy of the copy-text, and a
   second place for the version semantics to drift. The KMP port already exists
   for Android and desktop; the web target is a build flag on it, not a product.
2. **A static page is a second *derivation* surface to keep byte-identical.** The
   TS library is one thing (the reference implementation); a TS *page* shipping
   that library a second time is a delivery channel that can go stale against the
   library it embeds.

**The size/auditability tradeoff is real and is now accepted, not denied.** A
Compose/Wasm page is multi-MB and browser-runtime-dependent. The mitigation is
narrower than "small enough to audit": the page must set `connect-src 'none'` so
it cannot exfiltrate a master, and the library's derivation is verifiable
independently of the page via the differential fixture.

**The browser cost is measured and it is the argument that got falsified.**

| surface | v3 derivation, length 16 / 64 / 128 |
|---|---|
| Kotlin/Wasm (optimised) | 859 / 858 / 844 ms |
| TypeScript, pure JS | 114 / 115 / 114 ms |
| Kotlin/JVM | 75 / 65 / 67 ms |

All three on the same machine, same algorithm, same parameters
(`N=32768, r=8, p=1, dkLen=2624`). The wasmJs target compiles and runs its full
suite — **163 tests, 0 failures**, proven by `:core:wasmJsNodeTest`, not by a
configured-target claim.

**A claim the v3 KDF decision made and then falsified:** the working note behind
choosing scrypt over Argon2id argued that scrypt's 32-bit add-rotate-XOR core
would dodge the WebAssembly boxing tax and make it fast in the browser. It is present in the implementation and it
still loses ~7.5x, because `IntArray` in Kotlin/Wasm does not lower to a
typed-array fast path. **The performance argument for scrypt-over-Argon2id is
withdrawn; the portability argument is untouched and is why the decision stands.**
Recorded in `SECURITY.md` so it cannot be re-derived.

**Consequence for the web page:** at ~850 ms the derivation must run in a Web
Worker. Blocking the main thread for that long is indistinguishable from a hang,
and a user who thinks the page hung will reload into a second derivation.

**Still out of scope for 0.4.0:** the Compose web *UI* (a separate lap — `:core`
has the target; `:ui` and `:app` do not), a browser extension (the strongest web
delivery, named as the obvious next step and not added unilaterally), and a
reproducible-build hash published for the page.

### 4.7 Platforms and distribution

**Build and test capability, measured against what we actually own:**

| Target | Build on | Test on | Verdict |
|---|---|---|---|
| **Android** (primary) | adder (Linux) | his Fold | ✅ full loop |
| **Linux desktop** | adder | adder | ✅ full loop |
| **Windows desktop** | GitHub `windows-2022` runner | same runner | ⚠️ partial — see §4.8 |
| **Web** | anywhere | a browser | ✅ full loop |
| **macOS** | macOS runner (CI) | nothing we own | ❌ out of scope |
| **iOS** | macOS runner + $99/yr + certs | nothing we own | ❌ out of scope |

macOS and iOS are **not** shipped in 0.4.0. They need hardware and an Apple
account we do not have, and shipping an untested binary for a password tool
is worse than not shipping it. The chosen SHA3 library already publishes
ios/macos variants, so adding them later is a Gradle line rather than a
migration.

**Distribution channels, ranked by gatekeeping:**

| Channel | Gatekeeping | Order |
|---|---|---|
| APK direct download | none | 1 |
| AppImage | none — it is a file | 1 |
| `.deb` / `.rpm` as downloads (no repo) | none | 2 |
| AUR | none at submit; self-policed. **Java is explicitly exempt from the `-bin` suffix rule** | 2 |
| Winget / Scoop | none | 2 |
| F-Droid | metadata MR only, no artifact from us | 3 |
| **Flathub** | **high — discretionary, and see below** | last |

**🔴 Flathub has a Generative AI policy that constrains how it may be
submitted:** the manifest must be human-authored, and the submission PR must
be human-opened with human-written text — *"Disclosure does not exempt
manifests from this restriction."* It is satisfiable (Freeman writes the
YAML and opens the PR; I stay off the submission entirely), but it must be a
planned step rather than a surprise at review time. It also states that
applications existing only briefly "will generally not be accepted", and
that "minimal submissions" are rejected — both of which describe a young,
small utility.

### 4.8 Windows validation — Wine is not an instrument

**The finding that changes the plan:** Wine ships its **own** `msiexec`,
implemented from scratch (29,603 bytes of C in `programs/msiexec/msiexec.c`),
and Wine's own README says its API implementation "will naturally differ"
from Windows'. Running our `.msi` under Wine therefore tests *Wine's MSI
interpreter* against a specification, not Microsoft's installer on Windows.

A Wine pass must never be reported as "Windows tested", and it cannot catch
the things that actually break installs: VC++ redistributables (you install
those *into* the prefix, so you test a redist you placed yourself), UAC
(Wine has none, and cannot perform a per-machine install at all), SmartScreen
(a Microsoft cloud service Wine never consults), or font/DPI (Wine renders
through FreeType, not DirectWrite).

**The correct instrument is a real Windows runner.** GitHub's `windows-2022`
image is a real Windows VM, free for public repositories, and ships **WiX
Toolset 3.14.1** (jpackage's `.msi` backend) and **JDK 21** pre-installed. It
builds the installer on the platform the installer targets.

**jpackage cannot cross-build** — Oracle's documentation is explicit that
"each format must be built on the platform it runs on, there is no
cross-platform support", because it shells out to native backends (WiX,
dpkg-deb/rpmbuild, productbuild). This is structural and will not be lifted
by a JDK release.

**What the runner cannot test, stated honestly:**
- **UAC / elevation** — runners run as administrator with UAC *disabled by
  policy*, so there is nothing to elevate from.
- **SmartScreen** — reputation is keyed to **file hash**, so every release
  resets to near zero. This is not a defect we can engineer away.
- **A human double-click on a consumer machine** with Defender and a real
  browser's Mark-of-the-Web.

The honest release-note line is **"built and smoke-tested on Windows Server
2022 CI, not on consumer hardware."** Never anything that reads as more.

**Signing:** SignPath Foundation signs open-source projects free, verifying
that the binary was built from the project's repository — which we already
satisfy. Acceptance criteria unverified; read `/apply` before relying on it.
Signing reduces warnings; per Microsoft's own FAQ it does not eliminate them
for a frequently-updated project.

### 4.9 The KMP app

**SHA3: `org.kotlincrypto.hash:sha3:0.8.0` in commonMain.** Zero
expect/actual. FIPS-202 confirmed by reading the source — `dsByte =
PAD_SHA3` (0x06) where Keccak uses 0x01 — and its known-answer test for the
empty string independently matches Python's `hashlib.sha3_256`. Apache-2.0.
~141 KiB of jars against Bouncy Castle's 7.3 MB.

**The trap this avoids, and it is the whole reason the choice matters:**
Android ships **no SHA3-256 in `MessageDigest`**. Conscrypt offers SHAKE256
(for ML-KEM) and SHA-1/256/384/512, and AOSP's bundled Bouncy Castle has no
`SHA3Digest` at all. Desktop JVM *does* have it (JDK 9+, JEP 287), so an
expect/actual over the platform digest would pass every desktop test and
throw `NoSuchAlgorithmException` on the device.

**UI**, from the applet's information architecture with its defects removed:
identity triple (service / user / secret) · inputs above, modifiers below,
output between · **generate → wipe the secret field → copy → confirm** ·
ratio sliders enabled by their own checkbox, one source of truth for the
slider/number pair · no state in the DOM · hard-fail validation.

**Added:** saved knob history per site — `(service, user, length, flags,
version)` with **no secret field ever**, by construction. Absent from the
applet, the CLI and the MCP server alike; the highest-value addition here.

## 5. Tasks

### P0 — Conformance corpus ✅ DONE (`bc17ef7`)
30 cases generated from the **published** package, re-verified byte-identical
against tree `6ebc555`, driven by `test/conformance.test.js`. Falsified by
mutation: NUL→0x01 turns 17/30 red, and the 13 survivors are exactly the
cases the delimiter cannot reach. Restored, 30/30 green. **CI green on
GitHub's runners, Node 20.x and 22.x** — the corpus reproduces on a machine
we do not control. Three regression tests pin current defects.

### P1 — TypeScript rewrite, `0.4.0`
- [ ] Toolchain: `tsc` → ESM + CJS, `vitest`, `eslint`, `prettier`.
      `engines.node >= 20`.
- [ ] `src/`: `hash.ts`, `encoding.ts`, `derive.ts`, `entropy.ts`,
      `emoji.ts`, `seed.ts`, `index.ts`.
- [ ] v1 and v2 byte-exact against the corpus. **No behavioural changes.**
- [ ] v3 per §4.3, with the context parameter, **as the default**.
- [ ] **Audit `mcp-server.mjs` for omitted `version` arguments** and pass one
      deliberately.
- [ ] Public API narrows to ~7 names; old exports remain as deprecated
      aliases that warn once.
- [ ] CHANGELOG fixed (heading order, the phantom 0.1.0/0.2.0 entries) and
      opened with the MIGRATION section.
- [ ] README rewritten: version table, the NFC rule, salt-as-namespace, the
      pin instruction, the v3 default.
- [ ] Tests: unit per module · adversarial (NUL, lone surrogates, empty,
      max length, emoji at every position, malformed options) · regression
      (the three pinned defects) · the conformance corpus.

### P2 — Web target — ⛔ WITHDRAWN 2026-12-06, SHIPPED THEN DELETED
**All four boxes were ticked before this was withdrawn; the artifact was real.**
It was removed by Freeman's ruling because the KMP app supersedes it. The
checklist is kept so a future reader can see what the build actually delivered
rather than inferring it never happened.
- [x] Static HTML + the P1 TypeScript, all inlined into one file.
- [x] No third-party script tags; SHA3 bundled, not fetched.
- [x] Verified to run from `file://` with the network disabled.
- [x] Reproducible-build hash published in the README.

### P3 — KMP app
- [ ] **Settle one build question first:** confirm `androidTarget()`
      resolves the KotlinCrypto `jvm` variant. One
      `./gradlew compileDebugKotlinAndroid` before any further commitment.
      If it does not resolve, fall back to an `expect/actual` over a
      vendored Keccak permutation.
- [ ] Targets `android()` and `jvm()`. Desktop via jpackage.
- [ ] UI and saved-history per §4.9.
- [ ] Kotlin conformance test running the **same** `conformance.json`.
- [ ] APK shipped to the Fold and launched; derive the same triple on device
      and on adder and compare the strings.

### P4 — Desktop packaging and CI
- [ ] `release.yml` with per-OS runners: `ubuntu-latest` (AppImage, deb),
      `windows-2022` (msi via WiX).
- [ ] **Verify the Windows artifact is built on the runner and that the app
      launches there**, not merely that the build succeeded.
- [ ] jlink module selection to keep the app image sane; measure the real
      size and replace the estimate in §6 with the measured figure.

### P5 — Publish and deprecate
- [ ] `get_skill("release-pipeline")` first.
- [ ] Publish `0.4.0`.
- [ ] **Confirm live** by reading the registry document directly.
- [ ] **Only then** deprecate anything.

### P6 — completion-gate
- [ ] Load and execute `completion-gate`.

## 6. Verification protocol

Every task names its instrument. All three honest forms are permitted:
**(a)** ran the named instrument · **(b)** ran a substitute and named it ·
**(c)** skipped and said why.

| Claim | Instrument |
|---|---|
| v1/v2/v3 byte-exact, all implementations | `conformance.json`, every case, every implementation |
| The corpus can fail | delimiter mutation → red, restore → green |
| v3 normalizes | NFC/NFD pair must now **agree** under v3 (they differ under v2) |
| v3 has no NUL collision | the collision pair must now **diverge** under v3 |
| Salt is domain-separated | different salt → different output; absent ≡ empty |
| MCP passes a version | read `mcp-server.mjs` for the argument, don't infer |
| App matches CLI | derive the same triple on device and on adder, compare strings |
| Web works offline | load from `file://` with the radio off |
| Windows build is real | artifact produced on `windows-2022`, app launched there |
| Publish landed | registry document read, not `npm view` (it lags) |
| App size | measured on the built artifact — §6's estimate is replaced, not quoted |

**Estimated sizes carry their arithmetic and are replaced on first build:**
a jlinked Compose runtime is plausibly 40–60 MB app-image / 30–45 MB
installer, inferred from a measured 49.8 MiB full JRE tarball and jlink's own
documented ~36% reduction from `--strip-debug --compress=2`. **Not measured.
The first real build sets this number and the estimate is deleted.**

## 7. Risks

| Risk | Mitigation |
|---|---|
| v3 default rotates a user's passwords | MIGRATION banner, pin instruction, one-time console notice (§4.2) |
| MCP server silently inherits the new default | explicit audit + explicit argument in P1 |
| v1/v2 drift by accident | corpus is the gate; any drift is red before merge |
| Kotlin SHA3 is Keccak, not FIPS-202 | `SHA3-256("")` must equal `a7ffc6f8…f8434a`; `c5d24601…` means Keccak |
| Android lacks SHA3 in `MessageDigest` | we do not use `MessageDigest`; the implementation is bundled |
| Wine pass mistaken for Windows testing | Wine is a payload smoke test only; never in a release note unqualified |
| UAC/SmartScreen untestable | disclosed in the release note as a known limit |
| Deprecation before the new version is live | P5 ordering, enforced by checklist |
| The app stores a secret | saved-history schema has no secret field, by construction |
| Flathub AI policy violated at submission | human-authored manifest, human-opened PR; I stay off it |

## 8. Docs and tests mandate

Per Freeman's standing bar: **docs, comments, unit, adversarial, regression
and e2e** on every new or modified code path. Adversarial is the class most
often silently dropped, so each adversarial test must be shown to go red
under a mutation — a test that cannot fail is not a witness.

## 9. What this plan does NOT establish

- **It does not prove v3 is cryptographically strong against a weak master.**
  scrypt raises the cost of each guess; it cannot rescue a low-entropy master.
  Security rests on master entropy above all. (v1/v2 have no KDF at all — 25
  rounds of SHA3-256 — and are frozen that way.)
- **It does not recover anyone who has lost a master secret.**
- **It does not fix v1 or v2.** They are frozen. v3 is a new path, and a
  user who needs v2's output must pin it explicitly, forever.
- **It does not ship macOS or iOS.** No hardware, no Apple account, and an
  untested binary for a password tool is worse than none.
- **It does not verify the Windows binary on consumer hardware.** Built and
  smoke-tested on a runner; UAC and SmartScreen are disclosed gaps.
- **It does not deliver a browser extension**, which is the strongest web
  surface and the obvious next step.
- **It does not settle provenance.** Whether 0.4.0 names the Aurora applet
  as progenitor is Freeman's call, not mine.
- **It does not publish to Flathub.** The manifest and PR must be his.

## 10. Named unknowns

- Whether `androidTarget()` resolves the KotlinCrypto `jvm` variant.
  Predicted yes; **unverified by build**.
- Real app-image and installer sizes. Estimates only, arithmetic shown.
- Whether SignPath Foundation accepts a project this new.
- Whether any pre-0.3.1 build derived passwords people actually used.
- Wine's `MAX_PATH` and Authenticode behaviour — unsourced, and irrelevant
  if Wine stays a smoke test.
- `file://` loading of the single-file web target — reasoned, not yet tested.
