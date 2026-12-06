# Security Policy

## Reporting a vulnerability

Email **guan@retiform.dev**. Include the version, your platform, and the smallest
input that reproduces the problem. Do not open a public issue for anything that
could rotate a user's password or weaken a derivation.

Expect an acknowledgement within a few days. This is a small project maintained
by one office; there is no paid bounty, and no NDA is required to report.

## What this library's security rests on

**Master-secret entropy, and nothing else.**

`passgen` is a *stateless derivation* tool. It stores nothing, transmits nothing,
and has no server. An attacker who knows your service, identity and context, and
has built a table for your derivation parameters, recovers your password by
guessing the master. No setting in this library changes that arithmetic — KDF
strength multiplies the cost of *each guess*, and cannot rescue a weak master.

A concrete shape, so the claim is falsifiable rather than rhetorical: a master
with about 40 bits of entropy falls to a large GPU cluster in hours, not
centuries, whatever the KDF. A master from a real CSPRNG (a diceware passphrase
of six or more words, or a generated 20-character random string) does not.

**If you take one thing from this file: choose the master with a CSPRNG.**

## The per-user property

The optional `context` field is folded into the seed *before* the KDF. A table
built for `context = ""` is worthless against a user who sets a context value.
This is the single largest security improvement available without changing the
cryptographic primitive, and it costs nothing. Use it for anything you care
about — it does not have to be memorable, and it never leaves your device.

## Versions — read this before upgrading

Versions 1 and 2 are **frozen byte-exact, permanently**. Their derivation is
reproducible and will never change.

**Version 3 changed every derived password** relative to 1 and 2. It was
unpublished at the time of the change (the registry's `latest` was `0.3.6`, and
`0.4.0` had never been published), so nobody's password rotated. Anyone
upgrading from `0.3.6` to `0.4.0` who used `version: 3` should expect a different
password, and should pin `version: 2` if they need the old output.

A derivation change is always a **version bump**, never a patch. Version numbers
are the only contract this library has.

## What v3's KDF is, and what it is not

v3 uses **scrypt** (`N = 2^15, r = 8, p = 1`), with the output expanded to the
number of bytes the character selection consumes. scrypt is memory-hard, which
raises the cost of each guess on hardware where memory bandwidth is the
constraint.

**scrypt is OWASP's second recommendation, not its first.** OWASP's first is
Argon2id. We did not choose it, and the reason is portability rather than
strength: no pure-Kotlin implementation of Argon2 exists for Kotlin
Multiplatform's `commonMain`, so Argon2id would require an `expect`/`actual`
split — that is, *three independent implementations of the one algorithm that
must never diverge*. For a tool whose entire value is byte-identical output
across platforms, that is a worse risk than choosing the second-best KDF.

### A claim we published and then falsified

An earlier rationale for this choice argued that scrypt's Salsa20/8 core is pure
32-bit add-rotate-XOR, and would therefore dodge the WebAssembly boxing tax that
makes Argon2's 64-bit multiply slow in Kotlin/Wasm. On the browser target that
would have made scrypt substantially faster than Argon2id.

**Measurement did not support that.** On the same machine, and with both
implementations running the identical algorithm and parameters:

| target | v3 derivation, length 16 / 64 / 128 |
|---|---|
| Kotlin/Wasm (optimised) | 859 / 858 / 844 ms |
| TypeScript, pure JS | 114 / 115 / 114 ms |
| Kotlin/JVM | 75 / 65 / 67 ms |

The ARX property is present in our implementation and it still loses roughly
7.5x to V8's typed arrays, because `IntArray` in Kotlin/Wasm does not lower to a
comparable fast path. The failure is in the runtime's lowering, not in the
cipher's arithmetic. **The performance argument for scrypt over Argon2id is
withdrawn.** The portability argument is unaffected and is the reason the
decision stands.

This is recorded rather than removed because a withdrawn rationale that
disappears leaves the next reader free to re-derive it.

On the browser, run the derivation in a Web Worker. At ~850 ms the operation
will visibly block the main thread, and a frozen tab during a password
derivation is indistinguishable from a hang.

## What is out of scope

- Extraction of a master secret from a compromised device. This library has no
  facility to protect a master at rest; that is the caller's responsibility.
- Loss of a master secret. There is no recovery path by design — that is the
  point of statelessness, not an omission.
- Side-channel attacks against a shared or instrumented machine.

## Provenance

The derivation is reproducible from the published source. Both implementations
(TypeScript and Kotlin) are pinned against a 600-case differential fixture, so a
divergence between them fails a test rather than silently producing a different
password. Both are generated artefacts; the generator is in the repository.
