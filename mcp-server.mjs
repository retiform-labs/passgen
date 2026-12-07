#!/usr/bin/env node
/**
 * Passgen MCP Server
 *
 * @module passgen-mcp
 * @author David Newman & Guan
 * @license MIT
 * @version 1.0.0
 *
 * @description
 * Wraps the passgen core as an MCP-compatible tool server, exposing 9 tools
 * for integration with agentic AI systems (Claude, GPT, local LLMs via MCP).
 *
 * Transport modes: stdio (default for agents), http, sse
 * Most tools are stateless and deterministic — same inputs always produce
 * the same outputs. The Diceware passphrase generator is the exception:
 * it uses crypto.randomInt() (CSPRNG) and produces fresh output each call.
 *
 * Security model:
 *   - Master secrets are accepted as tool parameters but NEVER logged or stored
 *   - Audit digests exclude the master secret by design
 *   - k-Anonymity breach checking sends only the first 5 SHA-1 hash chars
 *
 * @phase Phase 3 — MCP Integration + Phase 7 Security Modeling
 */
import { createSimpleServer } from '@retiform/mcp-ai/simple-server/index.js'
import { z } from 'zod'

// ── Core implementation ───────────────────────────────
// ESM static imports from the NEW TypeScript implementation, never from
// passgen.js. Two implementations of one algorithm is the exact divergence the
// port exists to prevent, so this file no longer has a second source of truth.
//
// WHY `dist/` AND NOT `src/index.ts`: Node can import a .ts file with no flag
// only from 22.18 onward. CI runs 20.x as well (see .github/workflows/ci.yml),
// so a .ts specifier here would fail on the 20.x leg. `dist/` is emitted by
// `npm run build`, which `pretest` and `prepublishOnly` both run.
import {
  derivePassword,
  estimateMasterEntropy,
  estimatePasswordEntropy,
  classifyStrength,
  buildAuditDigest,
  generateSeedPhrase,
  generateEmojiPhrase,
  measuredEmojiPhraseEntropy,
  EMOJI_SETS,
  analyzeMasterStrength,
  formatCrackTime,
  BIP39_CONFIG,
  MIN_WORD_LENGTH,
  MAX_WORD_LENGTH,
  DEFAULT_WORD_LENGTH,
  DEFAULT_SYMBOL_RATIO,
  DEFAULT_VERSION,
  effectiveContext,
} from './dist/index.js'

// Node-only features. Deliberately outside the isomorphic surface because they
// touch the filesystem and the network; never reachable from dist/index.js.
import {
  loadDicewareWordlist,
  generateDicewareMaster,
} from './dist/node/diceware.js'
import { checkMasterPwned } from './dist/node/breach.js'

/* Express renders stack traces — including absolute install paths and the
 * dependency layout — in its error handler unless NODE_ENV is 'production'.
 * It was unset, so an unauthenticated caller could GET a 413 or a malformed
 * JSON body and read our filesystem structure back out of the response.
 * This must run before express is constructed anywhere below. */
process.env.NODE_ENV ||= 'production'

// ── Transport Detection ───────────────────────────────
/**
 * detectTransport — Determine MCP transport mode from env or explicit CLI flags.
 *
 * Priority: PASSGEN_MCP_TRANSPORT env → explicit CLI flag → stdio.
 *
 * ⚠️ A BOUND PORT IS NEVER INFERRED. This function used to fall through to
 * `http` whenever both stdin and stdout were TTYs — i.e. exactly the interactive
 * case — which meant running `mcp-server.mjs` by hand silently opened a
 * password-derivation oracle on the network. The default is now `stdio`, and a
 * listening socket requires the operator to ask for one by name.
 *
 * @returns {'stdio'|'http'|'sse'} Transport mode
 */
function detectTransport() {
  const env = process.env.PASSGEN_MCP_TRANSPORT?.toLowerCase()
  if (env && ['stdio', 'http', 'sse'].includes(env)) return env
  const args = process.argv.slice(2)
  if (args.includes('--http')) return 'http'
  if (args.includes('--sse')) return 'sse'
  return 'stdio'
}

/**
 * resolvePort — The TCP port an HTTP/SSE listener binds to.
 *
 * Overridable so that two servers can run at once, which matters more than it
 * sounds: a test suite that spawns the real server against a FIXED port will
 * silently attach to a stale instance already holding it, and then assert about
 * a process it did not start. That happened here — a mutation that turned a 403
 * into a 200 left the test green because the old server answered the readiness
 * probe. A hardcoded port in a process-spawning test is a shared-state hazard.
 *
 * @returns {number} Port number for app.listen().
 */
function resolvePort() {
  const raw = process.env.PASSGEN_MCP_PORT
  if (!raw) return 48188
  const port = Number(raw)
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    console.error(`[Passgen MCP] PASSGEN_MCP_PORT must be an integer 1-65535, got ${JSON.stringify(raw)}`)
    process.exit(1)
  }
  return port
}

/**
 * resolveHost — The interface an HTTP/SSE listener binds to.
 *
 * Loopback by default. Widening requires PASSGEN_MCP_HOST or `--host <addr>`,
 * which is a deliberate act with a paper trail in the operator's shell.
 *
 * @returns {string} Interface address for app.listen().
 */
function resolveHost() {
  const fromEnv = process.env.PASSGEN_MCP_HOST
  if (fromEnv) return fromEnv
  const idx = process.argv.indexOf('--host')
  if (idx !== -1 && process.argv[idx + 1]) return process.argv[idx + 1]
  return '127.0.0.1'
}

/**
 * isLoopbackHost — Does this bind address stay on this machine?
 *
 * Only `127.0.0.0/8` and `::1` count. `localhost` resolves to one of them but its
 * resolution order is platform-dependent, so it is treated as NON-loopback and
 * requires a token — failing safe in the direction where a mistake costs a
 * startup error rather than an open port.
 *
 * @param {string} host — Address from {@link resolveHost}.
 * @returns {boolean} True when the address cannot be reached from another host.
 */
function isLoopbackHost(host) {
  return /^127\./.test(host) || host === '::1' || host === '[::1]'
}

/**
 * resolveToken — The bearer token required for a non-loopback bind.
 *
 * A non-loopback listener without authentication is an unauthenticated password
 * derivation oracle on the network. Rather than print a warning nobody reads,
 * the server REFUSES TO START. The token comes from PASSGEN_MCP_TOKEN; a
 * `--token <value>` flag is deliberately not offered, because argv is mode 444
 * and world-readable (measured cross-uid) and a token is a secret.
 *
 * @param {string} host — Address from {@link resolveHost}.
 * @returns {string|null} The token, or null when the bind is loopback-only.
 */
function resolveToken(host) {
  const token = process.env.PASSGEN_MCP_TOKEN
  if (isLoopbackHost(host)) return null
  if (!token) {
    console.error(
      `[Passgen MCP] Refusing to bind ${host}: a non-loopback listener needs ` +
        `PASSGEN_MCP_TOKEN. Without it this port is an unauthenticated password ` +
        `derivation oracle. Set PASSGEN_MCP_TOKEN, or bind 127.0.0.1 and reach ` +
        `it through an SSH tunnel.`,
    )
    process.exit(1)
  }
  return token
}

/**
 * buildServerConfig — Construct MCP server config for the selected transport.
 * @param {'stdio'|'http'|'sse'} transport — Transport mode
 * @returns {{name: string, version: string, server: object}} Server config
 */
function buildServerConfig(transport) {
  const base = { name: 'passgen-mcp', version: '1.0.0' }
  switch (transport) {
    case 'stdio':  return { ...base, server: { connection: { type: 'cli' } } }
    /* `host` is passed straight through to express's `app.listen(port, host)`.
     * Omitting it is Node's default, which is every interface — the defect this
     * closes. `url` is required by the config type and is the browser-facing
     * form of the same address; it is not a second bind decision. */
    case 'sse': {
      const host = resolveHost()
      const port = resolvePort()
      return { ...base, server: { connection: { type: 'sse', url: `http://${host}:${port}`, port, host } } }
    }
    case 'http':
    default: {
      const host = resolveHost()
      const port = resolvePort()
      return { ...base, server: { connection: { type: 'http', url: `http://${host}:${port}`, port, host } } }
    }
  }
}

const TRANSPORT = detectTransport()

// ── Tools ─────────────────────────────────────────────
const tools = [
  {
    name: 'generate_password',
    description: 'Derive a deterministic, cryptographically-stretched password from a master secret and service identity. Stateless: same inputs always produce the same password. An optional `context` (v3 only) is a SECOND SECRET mixed into the derivation: if you set one you must remember it exactly — it is not stored and cannot be recovered.',
    inputSchema: {
      master: z.string().min(1).describe('Master secret (brain-wallet seed). Keep this safe — it is the root of all derived passwords.'),
      service: z.string().min(1).default('service').describe('Service name or URI (e.g. "github.com", "mybank").'),
      identity: z.string().min(1).default('user').describe('User identity or account name (e.g. "personal", "work").'),
      length: z.number().int().min(MIN_WORD_LENGTH).max(MAX_WORD_LENGTH).default(DEFAULT_WORD_LENGTH).describe(`Password length in characters. Clamped to ${MIN_WORD_LENGTH}–${MAX_WORD_LENGTH}.`),
      symbols: z.boolean().default(false).describe('Include symbol characters (~!@#$% etc).'),
      caps: z.boolean().default(false).describe('Include capitalized letters.'),
      emoji: z.boolean().default(false).describe('Include emoji characters (NOT recommended for most services).'),
      symbolRatio: z.number().min(0).max(100).default(DEFAULT_SYMBOL_RATIO).describe('Percentage of characters to replace with symbols when --symbols is true.'),
      emojiRatio: z.number().min(0).max(100).default(24).describe('Percentage of characters to replace with emoji when --emoji is true.'),
      version: z.number().int().min(1).max(3).default(DEFAULT_VERSION).describe('Derivation version. v1=legacy bare concat; v2=null-delimited encoding (0.3.x default); v3=NFC-normalized length-prefixed encoding (DEFAULT since 0.4.0). Omitting this now yields v3, which derives a DIFFERENT password than the same call did under 0.3.x — pass 2 to keep existing passwords.'),
      /* v3 ONLY. v1 and v2 are frozen and cannot consume it, so a context on
       * those versions derives as if it were absent. This tool has no stderr —
       * its only surface is the returned text — so the warning rides WITH the
       * answer rather than failing: the call is legal and that password is
       * genuinely what those parameters describe. */
      context: z.string().optional().default('').describe('v3 only: an optional extra secret mixed into the derivation as a third namespace axis (e.g. "work", "personal"). A SECOND SECRET — if you set it you must remember it exactly; it is not stored anywhere and cannot be recovered, and losing it loses every password it scoped. Ignored by v1 and v2. Empty is the default.'),
    },
    execute: async ({ master, service, identity, length, symbols, caps, emoji, symbolRatio, emojiRatio, version, context = '' }) => {
      if (!master) {
        return { content: [{ type: 'text', text: 'Error: master secret is required' }], isError: true }
      }
      try {
        const password = derivePassword({
          uri: service,
          user: identity,
          secret: master,
          lengthOption: length,
          useSymbols: symbols,
          useCapitalLetters: caps,
          useEmoji: emoji,
          symbolRatio: symbolRatio / 100,
          emojiRatio: emojiRatio / 100,
          version,
          /* WITHHELD on v1/v2, mirroring the app's `effectiveContext` and the
           * CLI. Passing it derives nothing different but WOULD change an
           * audit digest computed over the same options, reporting a parameter
           * difference that does not exist. */
          context: effectiveContext(context, version) ?? undefined,
        })
        /* A v1/v2 call cannot consume `context`. Returning the password alone
         * would let a caller believe a context took part in a derivation that
         * never saw it — the silent footgun this change exists to close. The
         * password stays the FIRST line so an existing caller's parse is
         * unaffected; the caveat is appended, never prepended. */
        const voided = context !== '' && version !== 3
        const body = voided
          ? `${password}\n\nWarning: context has no effect on v${version} (it is frozen and ignores the field). This password does not depend on your context.`
          : password
        return { content: [{ type: 'text', text: body }] }
      } catch (e) {
        return { content: [{ type: 'text', text: `Error: ${e.message}` }], isError: true }
      }
    },
  },

  {
    name: 'analyze_master_strength',
    description: 'Deep analysis of a master secret or password: Shannon entropy, pattern detection (dictionary words, keyboard walks, sequential digits, repeated characters, common passwords), strength classification, estimated crack time, and actionable recommendations. Phase 7 powered.',
    inputSchema: {
      secret: z.string().min(1).describe('Master secret or password to analyze deeply.'),
    },
    execute: async ({ secret }) => {
      try {
        const result = analyzeMasterStrength(secret)
        const lines = [
          `Strength: ${result.strengthClass}`,
          `Shannon entropy: ${result.shannonBits} bits`,
          `Pattern-adjusted: ${result.patternAdjustedBits} bits`,
          `Estimated crack time: ${formatCrackTime(result.estimatedCrackTimeSeconds)}`,
        ]
        if (result.warnings.length) {
          lines.push('', 'Warnings:')
          /* ⚠️ REDACTED AT THE MCP BOUNDARY — not in the analyzer.
           *
           * The analyzer's warnings quote the offending substring so a human at a
           * terminal can see WHAT tripped the check ("Contains common password:
           * \"letmein\""). That is genuinely useful there and genuinely harmful
           * here: an MCP response is persisted into the conversation transcript,
           * which is a less-protected surface than the derivation itself. The
           * secret never reached a hash this way, but it reached a log.
           *
           * The pattern TYPE and SEVERITY already carry every actionable part of
           * the finding — "a dictionary word was detected" is what the caller must
           * act on, and which word it was is the thing they already typed. So the
           * quotes are stripped here rather than in the analyzer, because the
           * analyzer is also the library API and a CLI caller reads its own
           * terminal. Same rule as the normalization fix: the policy lives at the
           * boundary that leaks, not in the engine both surfaces share.
           */
          const redact = (w) => w.replace(/"[^"]*"/g, '"<redacted>"')
          result.warnings.forEach(w => lines.push(`  • ${redact(w)}`))
        }
        if (result.patternsDetected.length) {
          lines.push('', 'Patterns detected:')
          result.patternsDetected.forEach(p => lines.push(`  • ${p.type} (${p.severity})`))
        }
        lines.push('', `Recommendation: ${result.recommendedAction}`)
        return { content: [{ type: 'text', text: lines.join('\n') }] }
      } catch (e) {
        return { content: [{ type: 'text', text: `Error: ${e.message}` }], isError: true }
      }
    },
  },

  {
    name: 'check_entropy',
    description: 'Estimate the entropy (strength) of a master secret or generated password. Returns bits of entropy and a human-readable classification. Legacy tool — use analyze_master_strength for deeper analysis.',
    inputSchema: {
      master: z.string().optional().describe('Master secret to evaluate. If provided, estimates its entropy.'),
      password: z.string().optional().describe('Generated password to evaluate. If provided, estimates its Shannon entropy.'),
    },
    execute: async ({ master, password }) => {
      const lines = []
      if (master) {
        const bits = estimateMasterEntropy(master)
        lines.push(`Master secret: ~${bits} bits (${classifyStrength(bits)})`)
      }
      if (password) {
        const bits = estimatePasswordEntropy(password)
        lines.push(`Password: ~${bits} bits (${classifyStrength(bits)})`)
      }
      if (!lines.length) {
        return { content: [{ type: 'text', text: 'Provide --master or --password to estimate entropy.' }], isError: true }
      }
      return { content: [{ type: 'text', text: lines.join('\n') }] }
    },
  },

  {
    name: 'audit_params',
    description: 'Generate a deterministic audit digest of derivation parameters. Used to debug "why is my password different on another device?" The digest excludes the master secret for privacy.',
    inputSchema: {
      service: z.string().default('service').describe('Service name.'),
      identity: z.string().default('user').describe('User identity.'),
      length: z.number().int().default(DEFAULT_WORD_LENGTH).describe('Password length.'),
      symbols: z.boolean().default(false).describe('Include symbols.'),
      caps: z.boolean().default(false).describe('Include caps.'),
      emoji: z.boolean().default(false).describe('Include emoji.'),
      symbolRatio: z.number().default(DEFAULT_SYMBOL_RATIO).describe('Symbol ratio %.'),
      emojiRatio: z.number().default(24).describe('Emoji ratio %.'),
      version: z.number().int().default(DEFAULT_VERSION).describe('Derivation version.'),
      /* Load-bearing, not cosmetic. `buildAuditDigest` hashes `context` since
       * 0.4.0, so without this field the digest is computed over an ALWAYS-
       * EMPTY context — and two devices using different contexts would report
       * identical digests, defeating the one question this tool answers. */
      context: z.string().optional().default('').describe('Optional extra secret mixed into the v3 derivation. Include it or the digest will not reflect it.'),
    },
    execute: async (params) => {
      const digest = buildAuditDigest({
        uri: params.service,
        user: params.identity,
        secret: '', // never included
        lengthOption: params.length,
        useSymbols: params.symbols,
        useCapitalLetters: params.caps,
        useEmoji: params.emoji,
        symbolRatio: params.symbolRatio / 100,
        emojiRatio: params.emojiRatio / 100,
        version: params.version,
        /* Same rule as `generate_password`: a v1/v2 digest must not hash a
         * context those versions cannot consume, or it reports a difference
         * the derivation does not have. */
        context: effectiveContext(params.context ?? '', params.version) ?? undefined,
      })
      return { content: [{ type: 'text', text: `Audit digest: ${digest}\nCompare this with another device using identical parameters. If the digest matches, every byte of input matches (except master secret, by design).` }] }
    },
  },

  {
    name: 'generate_seed_phrase',
    description: 'Generate a deterministic BIP-39 seed phrase from a master secret. Supports 12, 15, 18, 21, or 24 words. The phrase is reproducible: same master and wordCount always produce the same mnemonic.',
    inputSchema: {
      master: z.string().min(1).describe('Master secret (brain-wallet seed). This is the root of all derived phrases — keep it safe.'),
      wordCount: z.number().int().min(12).max(24).default(24).describe('Number of words: 12, 15, 18, 21, or 24.'),
    },
    execute: async ({ master, wordCount }) => {
      if (!master) {
        return { content: [{ type: 'text', text: 'Error: master secret is required' }], isError: true }
      }
      if (!BIP39_CONFIG[wordCount]) {
        return { content: [{ type: 'text', text: `Error: wordCount must be one of ${Object.keys(BIP39_CONFIG).join(', ')}` }], isError: true }
      }
      try {
        const phrase = generateSeedPhrase(master, wordCount)
        const bits = BIP39_CONFIG[wordCount].entropyBits
        return { content: [{ type: 'text', text: `${phrase}\n\n(${wordCount} words, ~${bits} bits from wordlist, capped by master entropy)` }] }
      } catch (e) {
        return { content: [{ type: 'text', text: `Error: ${e.message}` }], isError: true }
      }
    },
  },

  {
    name: 'generate_emoji_phrase',
    description: 'Generate a deterministic emoji phrase from a master secret using The Emoji Alphabet. Curated single-codepoint symbols organized in categories (nature, creatures, objects, places, remainder). Supports 1–64 symbols. An optional `context` is a SECOND SECRET mixed into the derivation: if you set one you must remember it exactly — it is not stored and cannot be recovered.',
    inputSchema: {
      master: z.string().min(1).describe('Master secret (brain-wallet seed).'),
      count: z.number().int().min(1).max(64).default(12).describe('Number of emoji symbols (1–64).'),
      /* Same axis as generate_password's `context`, same name at the tool
       * boundary. It is the generator's `salt` parameter — a SECOND SECRET.
       * If you set one you must remember it exactly: it is not stored, and a
       * lost context loses every phrase it scoped. */
      context: z.string().optional().default('').describe('Optional extra secret mixed into the derivation (a SECOND SECRET). Leave unset unless you have one. If you set it you must remember it exactly — it is not stored anywhere and cannot be recovered; losing it loses every phrase it scoped.'),
    },
    execute: async ({ master, count, context = '' }) => {
      if (!master) {
        return { content: [{ type: 'text', text: 'Error: master secret is required' }], isError: true }
      }
      try {
        /* 3rd arg is the symbol set; `undefined` keeps its default
         * (emoji-1024). The 4th is the domain-separating salt, which is this
         * tool's `context`. Passing it positionally keeps the CLI and this
         * server on ONE axis instead of two differently-named ones. */
        const phrase = generateEmojiPhrase(master, count, undefined, context)
        /* MEASURED entropy, never the label.
         *
         * This printed the label estimator, i.e. count x labelBits: 12 symbols
         * from the default emoji-1024 pool were reported as "~120 bits
         * theoretical". That pool holds only 645 DISTINCT glyphs, so the real
         * figure is 111.12 bits — a silent 8.88-bit overclaim, and a tool
         * output is a CLAIM a caller will act on.
         *
         * The label is still NAMED when it disagrees, so the discrepancy stays
         * visible instead of being quietly corrected out of existence. */
        const set = EMOJI_SETS['emoji-1024']
        const bits = measuredEmojiPhraseEntropy(count, 'emoji-1024')
        const label = count * set.labelBits
        /* Compare the QUANTITIES, never their formatted strings.
         *
         * The first version of this line compared `bits.toFixed(2)` against
         * `String(label)` — "96.00" versus "96" — so it read as a discrepancy
         * for emoji-256, which has none. It only escaped notice because this
         * tool hardcodes emoji-1024; the moment `count` is joined by a set
         * parameter it would start printing a warning about a set whose label
         * is correct. The CLI has always compared `labelBits` against
         * `measuredBitsPerSymbol`, which is the actual question. */
        const note =
          set.labelBits === set.measuredBitsPerSymbol
            ? `~${bits.toFixed(2)} bits`
            : `~${bits.toFixed(2)} bits measured (label says ${label}; only ${set.distinct} distinct glyphs in ${set.size} slots)`
        return { content: [{ type: 'text', text: `${phrase}\n\n(${count} symbols, ${note})` }] }
      } catch (e) {
        return { content: [{ type: 'text', text: `Error: ${e.message}` }], isError: true }
      }
    },
  },

  {
    name: 'generate_diceware_passphrase',
    description: 'Generate a Diceware passphrase using CSPRNG and the EFF 7776-word list. Each word is ~12.9 bits of entropy. Supports 6–10 words. NOT deterministic — each call produces a fresh random passphrase using crypto.randomInt(). For deterministic output, use the password generator instead.',
    inputSchema: {
      wordCount: z.number().int().min(6).max(10).default(8).describe('Number of words: 6–10 (default 8 = ~103 bits).'),
    },
    execute: async ({ wordCount }) => {
      try {
        const result = generateDicewareMaster(wordCount)
        return { content: [{ type: 'text', text: `${result.phrase}\n\n(${wordCount} words, ~${result.entropyBits} bits, ${result.strengthClass})` }] }
      } catch (e) {
        return { content: [{ type: 'text', text: `Error: ${e.message}` }], isError: true }
      }
    },
  },

  {
    name: 'check_master_breach',
    description: 'Check if a master secret has appeared in known data breaches using HaveIBeenPwned k-Anonymity API. Only the first 5 chars of the SHA-1 hash are sent to the API. Privacy-preserving.',
    inputSchema: {
      master: z.string().min(1).describe('Master secret to check against breach databases.'),
    },
    execute: async ({ master }) => {
      if (!master) {
        return { content: [{ type: 'text', text: 'Error: master secret is required' }], isError: true }
      }
      try {
        const result = await checkMasterPwned(master)
        if (result.breached) {
          return { content: [{ type: 'text', text: `⚠️ BREACHED: Found ${result.count.toLocaleString()} time(s) in known data breaches. \n\nThis password is COMPROMISED. Change it immediately everywhere it is used. Never reuse this password. Beware: attackers may have already targeted accounts associated with this password.` }] }
        }
        return { content: [{ type: 'text', text: `✅ Clean: Not found in any known data breaches via HaveIBeenPwned.\n\nYour password has not appeared in their corpus of ${result.totalInCorpus?.toLocaleString() || 'over 1 billion'} known leaked passwords. This does not guarantee safety — it only means no match in the known-leak database.` }] }
      } catch (e) {
        return { content: [{ type: 'text', text: `Error: ${e.message}` }], isError: true }
      }
    },
  },

  {
    name: 'get_diceware_wordlist_info',
    description: 'Get information about the EFF Large Wordlist used for Diceware passphrase generation. Returns word count and a sample of the first few words.',
    inputSchema: {},
    execute: async () => {
      try {
        const wl = loadDicewareWordlist()
        return { content: [{ type: 'text', text: `EFF Large Wordlist: ${wl.length} words loaded\nFirst 10: ${wl.slice(0, 10).join(', ')}\n\nEach word = ~12.9 bits of entropy.\n8 words = ~103 bits (very-strong).\n10 words = ~129 bits (cryptographic).` }] }
      } catch (e) {
        return { content: [{ type: 'text', text: `Error: ${e.message}` }], isError: true }
      }
    },
  },
]

// ── Server Startup ────────────────────────────────────
// Guard: only start server when run directly (isMain), not during dynamic import
const __ENTRY_PATH = import.meta.url ? new URL(import.meta.url).pathname : ''
const isMain = process.argv[1] && (__ENTRY_PATH.endsWith(process.argv[1]) || process.argv[1].endsWith('mcp-server.mjs'))

let server = null
if (isMain) {
  console.log(`[Passgen MCP] Transport: ${TRANSPORT}`)
  const serverConfig = buildServerConfig(TRANSPORT)
  serverConfig.tools = tools
  /* ⚠️ `@retiform/mcp-ai` calls `app.use(cors())` unconditionally, before any
   * middleware an embedder can supply, so `Access-Control-Allow-Origin: *`
   * cannot be configured away. It CAN be overridden by a later middleware, and
   * the effect worth killing is specific: a browser page the operator happens to
   * visit can POST to this loopback port and drive a derivation oracle.
   *
   * A CLI or agent MCP client never sends `Origin`; a browser always does for a
   * cross-origin request. Refusing any request that carries one removes the
   * entire browser class without touching legitimate clients. */
  const rejectBrowserOrigins = (req, res, next) => {
    if (req.headers.origin) {
      res.status(403).json({ error: 'Browser-originated requests are not accepted' })
      return
    }
    next()
  }

  /* ⚠️ THE PREFLIGHT IS NOT OURS TO REFUSE, and that is measured, not assumed.
   *
   * `cors()` answers OPTIONS itself at `entries/http.js:16` and ENDS the response
   * (`204` + `Access-Control-Allow-Origin: *`). Any `preRouteMiddleware` runs one
   * line later, so an OPTIONS handler there is unreachable — verified by adding
   * one and watching the preflight still return 204. Rather than ship a middleware
   * that never runs, this is recorded as what it is.
   *
   * The protection still holds where it matters: the POST that follows a
   * permissive preflight is refused with 403 and carries no CORS header, so the
   * calling page can neither complete a derivation nor read the refusal. A
   * permissive preflight with a refused request is an advertisement, not an
   * exposure. Removing the advertisement needs a change in the library, not here.
   */

  /* ⚠️ BEARER TOKEN — required whenever the bind leaves loopback.
   *
   * Loopback is shared across uids, so `127.0.0.1` defends against a web page but
   * NOT against another logged-in account on the same machine (measured:
   * `sudo -u <other> curl` returned HTTP 200). A non-loopback bind is worse — it
   * is reachable from the network. Both cases need the same answer: a secret the
   * caller must hold. `resolveToken` refuses to start a non-loopback listener
   * without one, so this middleware only ever enforces a token that exists.
   *
   * Comparison uses a length-independent constant-time fold rather than `===`
   * so the response time does not reveal how much of a guess was correct. */
  const createTokenGuard = (expected) => (req, res, next) => {
    if (expected === null) {
      next()
      return
    }
    const header = req.headers.authorization || ''
    const presented = header.startsWith('Bearer ') ? header.slice(7) : ''
    const a = Buffer.from(presented)
    const b = Buffer.from(expected)
    let diff = a.length ^ b.length
    for (let i = 0; i < Math.max(a.length, b.length); i++) {
      diff |= (a[i] ?? 0) ^ (b[i] ?? 0)
    }
    if (diff !== 0) {
      res.status(401).json({ error: 'Unauthorized: a bearer token is required' })
      return
    }
    next()
  }

  const token = resolveToken(resolveHost())
  server = createSimpleServer(serverConfig, {
    express: {
      preRouteMiddleware: [rejectBrowserOrigins, createTokenGuard(token)],
      // Bound the request body: `scrypt` is synchronous, so a huge payload is a
      // free denial of service on the event loop (10 MB measured 5.3 s).
      jsonBodyParser: { limit: '1mb' },
    },
  })
  await server.start()
  console.log(`[Passgen MCP] Ready — ${tools.length} tools loaded`)
  console.log(`[Passgen MCP] Tools: generate_password | generate_seed_phrase | generate_emoji_phrase | generate_diceware_passphrase | analyze_master_strength | check_entropy | check_master_breach | get_diceware_wordlist_info | audit_params`)
}

export { server, TRANSPORT, tools }
