/**
 * app.ts — the passgen web UI.
 *
 * TWO LAYERS, DELIBERATELY SEPARATED:
 *
 *   1. A PURE SURFACE (`derive`, the version table, the defaults) that touches
 *      no DOM and no platform global. It is built first and attached to a
 *      global so that the SHIPPED page can be tested from a bare JS context.
 *   2. THE DOM WIRING, which runs only when `document` exists.
 *
 * Why the split matters: the only honest test of a static page is a test of the
 * bytes that ship. The build emits one IIFE; test/ts-web.test.ts extracts that
 * exact script text out of web/index.html and runs it in `vm.runInNewContext`
 * with an empty sandbox. No document, no window, no fetch — and the corpus
 * vector still has to come out right. If the derivation were entangled with the
 * DOM, that test would be impossible and the artifact would go untested.
 *
 * The same property is what makes the page work from `file://` with the network
 * disabled: there is no document-scoped state the derivation depends on.
 */

import {
  DEFAULT_VERSION,
  DEFAULT_WORD_LENGTH,
  MIN_WORD_LENGTH,
  MAX_WORD_LENGTH,
  derivePassword,
  buildAuditDigest,
  type Version,
} from "../src/index.ts";

/* ------------------------------------------------------------- surface --- */

/** A derivation request as the page understands it. */
export interface DeriveRequest {
  readonly uri: string;
  readonly user: string;
  readonly secret: string;
  readonly length: number;
  readonly useSymbols: boolean;
  readonly useCapitalLetters: boolean;
  readonly useEmoji: boolean;
  readonly version: Version;
}

/** Result of a derivation attempt. `error` is user-facing prose, not a stack. */
export interface DeriveResult {
  readonly ok: boolean;
  readonly value: string;
  readonly error: string;
}

/**
 * The version selector's vocabulary.
 *
 * `hint` is shown inline, in the page, not buried in docs — a user upgrading
 * from 0.3.x has to be able to pin v2 without reading a changelog. The v1 and
 * v2 wording is deliberately blunt about the defect rather than tactful about
 * it: they are frozen because repairing them would rotate real passwords, and
 * that is the only reason they still exist.
 */
export const VERSIONS: ReadonlyArray<{
  readonly id: Version;
  readonly label: string;
  readonly hint: string;
}> = [
  {
    id: 3,
    label: "Version 3 (current)",
    hint: "Normalizes the inputs before hashing. Use this unless you must reproduce an old password.",
  },
  {
    id: 2,
    label: "Version 2 (legacy)",
    hint: "What 0.3.x produced by default. Frozen: pinned for people who already have passwords from it.",
  },
  {
    id: 1,
    label: "Version 1 (legacy)",
    hint: "The oldest scheme. Frozen for the same reason as version 2, and only if you know you need it.",
  },
];

/** Defaults the page opens with. Derived from the library, never re-typed. */
export const DEFAULTS = {
  length: DEFAULT_WORD_LENGTH,
  minLength: MIN_WORD_LENGTH,
  maxLength: MAX_WORD_LENGTH,
  version: DEFAULT_VERSION,
  useSymbols: false,
  useCapitalLetters: false,
  useEmoji: false,
} as const;

/**
 * Derive one password. The single place the page calls the library.
 *
 * Errors are caught and returned as prose because a thrown RangeError from
 * `resolveVersion` on a malformed request must not blank the page — and because
 * a stack trace in a password field is frightening and useless.
 */
export function derive(req: DeriveRequest): DeriveResult {
  const secret = req.secret;
  if (secret.length === 0) {
    return { ok: false, value: "", error: "Enter your master secret." };
  }
  if (req.uri.length === 0) {
    return { ok: false, value: "", error: "Enter the service name." };
  }
  try {
    const value = derivePassword({
      uri: req.uri,
      user: req.user,
      secret,
      lengthOption: req.length,
      useSymbols: req.useSymbols,
      useCapitalLetters: req.useCapitalLetters,
      useEmoji: req.useEmoji,
      version: req.version,
    });
    return { ok: true, value, error: "" };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return { ok: false, value: "", error: message };
  }
}

/**
 * The audit digest for the current parameters, secret excluded.
 *
 * Exposed on the page because "why is my password different on my phone" is the
 * question this tool exists to survive, and comparing two digests answers it
 * without either side revealing a master secret.
 */
export function auditDigest(req: Omit<DeriveRequest, "secret">): string {
  return buildAuditDigest({
    uri: req.uri,
    user: req.user,
    lengthOption: req.length,
    useSymbols: req.useSymbols,
    useCapitalLetters: req.useCapitalLetters,
    useEmoji: req.useEmoji,
    version: req.version,
  });
}

/* ----------------------------------------------------------------- DOM --- */

/**
 * Wire the page. Runs only in a browser.
 *
 * Every element lookup is guarded: this function is written to be callable from
 * a context that has a document but not necessarily every node (a stripped test
 * page), and a missing node must degrade one control rather than kill the page.
 */
function init(): void {
  const q = <T extends Element>(sel: string): T | null =>
    document.querySelector<T>(sel);

  const serviceEl = q<HTMLInputElement>("#f-service");
  const userEl = q<HTMLInputElement>("#f-user");
  const secretEl = q<HTMLInputElement>("#f-secret");
  const lengthEl = q<HTMLInputElement>("#f-length");
  const lengthOut = q<HTMLOutputElement>("#f-length-value");
  const symbolsEl = q<HTMLInputElement>("#f-symbols");
  const capsEl = q<HTMLInputElement>("#f-caps");
  const emojiEl = q<HTMLInputElement>("#f-emoji");
  const versionEl = q<HTMLSelectElement>("#f-version");
  const versionHint = q<HTMLElement>("#f-version-hint");
  const outEl = q<HTMLElement>("#out");
  const copyEl = q<HTMLButtonElement>("#copy");
  const copyState = q<HTMLElement>("#copy-state");
  const digestEl = q<HTMLElement>("#digest");

  /* The version list is rendered from VERSIONS so the labels and the hints live
     in one place. Written with textContent, never innerHTML. */
  if (versionEl) {
    for (const v of VERSIONS) {
      const opt = document.createElement("option");
      opt.value = String(v.id);
      opt.textContent = v.label;
      if (v.id === DEFAULTS.version) opt.selected = true;
      versionEl.appendChild(opt);
    }
    versionEl.value = String(DEFAULTS.version);
  }

  if (lengthEl) {
    lengthEl.min = String(DEFAULTS.minLength);
    lengthEl.max = String(DEFAULTS.maxLength);
    lengthEl.value = String(DEFAULTS.length);
  }

  let lastValue = "";

  const setCopyState = (text: string, cls: string, holdMs: number): void => {
    if (!copyState) return;
    copyState.textContent = text;
    copyState.className = cls;
    if (holdMs > 0 && typeof window !== "undefined") {
      window.setTimeout(() => {
        if (!copyState) return;
        copyState.textContent = "";
        copyState.className = "copy-state copy-state--idle";
      }, holdMs);
    }
  };

  const currentVersion = (): Version => {
    const raw = versionEl?.value ?? String(DEFAULTS.version);
    const n = Number.parseInt(raw, 10);
    return (n === 1 || n === 2 || n === 3 ? n : DEFAULTS.version) as Version;
  };

  const readRequest = (): DeriveRequest => ({
    uri: (serviceEl?.value ?? "").trim(),
    user: (userEl?.value ?? "").trim(),
    secret: secretEl?.value ?? "",
    length: Number.parseInt(lengthEl?.value ?? String(DEFAULTS.length), 10),
    useSymbols: symbolsEl?.checked === true,
    useCapitalLetters: capsEl?.checked === true,
    useEmoji: emojiEl?.checked === true,
    version: currentVersion(),
  });

  const updateHint = (): void => {
    if (!versionHint) return;
    const found = VERSIONS.find((v) => v.id === currentVersion());
    versionHint.textContent = found ? found.hint : "";
  };

  const render = (): void => {
    const req = readRequest();

    if (lengthOut) lengthOut.textContent = String(req.length);

    if (copyEl) copyEl.disabled = req.secret.length === 0;

    if (digestEl) {
      digestEl.textContent =
        req.uri.length === 0 ? "—" : auditDigest(req).slice(0, 16);
    }

    const result = derive(req);

    if (!outEl) return;

    if (!result.ok) {
      lastValue = "";
      outEl.textContent = result.value.length > 0 ? result.value : "—";
      outEl.classList.add("output-value--empty");
      setCopyState(result.error, "copy-state copy-state--error", 0);
      return;
    }

    lastValue = result.value;
    outEl.textContent = result.value;
    outEl.classList.remove("output-value--empty");

    /* The error slot is shared with "copied" — clear it on every good render so
       a stale validation message cannot sit under a valid password. */
    setCopyState("", "copy-state copy-state--idle", 0);
  };

  const onCopy = async (): Promise<void> => {
    if (lastValue.length === 0) return;
    try {
      /* navigator.clipboard is absent on file:// in some browsers, and it is
         the ONLY capability this page reaches for that is not pure DOM. It
         reads and writes nothing off-device and is not a network call. */
      if (typeof navigator !== "undefined" && navigator.clipboard) {
        await navigator.clipboard.writeText(lastValue);
      } else {
        /* Fallback for the file:// case: select the text so Ctrl/Cmd-C works. */
        const range = document.createRange();
        if (outEl) {
          range.selectNodeContents(outEl);
          const sel = window.getSelection();
          sel?.removeAllRanges();
          sel?.addRange(range);
        }
        throw new Error("Select and copy manually");
      }
      setCopyState("Copied", "copy-state", 2400);
    } catch {
      setCopyState("Copy failed — select the text", "copy-state copy-state--error", 3600);
    }
  };

  for (const el of [serviceEl, userEl, secretEl]) {
    el?.addEventListener("input", render);
  }
  for (const el of [symbolsEl, capsEl, emojiEl]) {
    el?.addEventListener("change", render);
  }
  lengthEl?.addEventListener("input", render);
  versionEl?.addEventListener("change", () => {
    updateHint();
    render();
  });
  copyEl?.addEventListener("click", () => {
    void onCopy();
  });

  updateHint();
  render();
}

/* ------------------------------------------------------------------ boot --- */

/** The pure surface, attached at module scope. */
export const surface = {
  derive,
  auditDigest,
  VERSIONS,
  DEFAULTS,
} as const;

/* Exposed for the test harness. Guarded so a non-DOM run is silent, not fatal. */
declare global {
  interface Window {
    __PASSGEN__?: typeof surface;
  }
}

if (typeof globalThis !== "undefined") {
  (globalThis as unknown as { __PASSGEN__?: typeof surface }).__PASSGEN__ = surface;
}

if (typeof document !== "undefined") {
  /* ⚠️ NO BLANKET try/catch AROUND init(), and that is a correction rather than
     an omission.
     An earlier draft wrapped this call so "a wiring failure must not blank the
     page". It DID swallow the failure — and it also made the failure
     unobservable, which is worse: the guard test asserting "the guarded lookups
     mean init() cannot throw" could then never go red, and a genuinely
     unguarded lookup would degrade the page in silence.
     The resilience belongs in the guards themselves — every element lookup is
     null-checked — not in a catch that hides whether they work. Verified by
     falsifier: unguarding any single lookup now turns that test red.
     Nothing is risked by removing it: __PASSGEN__ is assigned at module scope
     ABOVE this branch, so the derivation surface survives regardless, and the
     static content (the explanation, the verification notes) is untouched DOM
     that a JS error cannot remove. */
  const boot = (): void => {
    init();
  };
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot, { once: true });
  } else {
    boot();
  }
}
