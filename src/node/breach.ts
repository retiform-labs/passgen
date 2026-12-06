/**
 * HaveIBeenPwned k-Anonymity check — Node-only, outside the isomorphic surface.
 *
 * Reaches the network via `node:https`, so it cannot live in `src/index.ts`
 * without breaking the browser build. Not reachable from `index.ts`.
 *
 * PRIVACY: only the first five hex characters of the SHA-1 of the secret leave
 * the machine. The API returns every suffix sharing that prefix and the match
 * happens locally, so the service never learns the secret.
 */

import { createHash } from "node:crypto";
import { get } from "node:https";

/** Response shape. `breached` and `found` are ALWAYS equal. */
export interface BreachResult {
  /** True if the suffix appeared in the returned range. */
  readonly breached: boolean;
  /**
   * Legacy alias of {@link breached}, kept because the 0.3.x CLI-era callers
   * read `found`. Both keys are written on every path so the two spellings can
   * never disagree — see the module note on the historical defect.
   */
  readonly found: boolean;
  /** Number of breach occurrences. 0 when not found. */
  readonly count: number;
  /** The five-character prefix that was sent. */
  readonly prefix: string;
  /** True when the request failed and the result means nothing. */
  readonly offline?: boolean;
  /** Failure reason, present only when `offline` is true. */
  readonly error?: string;
}

/**
 * Build a result with both spellings in agreement.
 *
 * ⚠️ HISTORY, deliberately not repaired silently: in 0.3.x this function
 * returned `{ found }` while the MCP server read `result.breached`. `undefined`
 * is falsy, so `check_master_breach` reported "✅ Clean" for EVERY input,
 * including genuinely breached secrets. A security tool that cannot report a
 * hit is worse than no tool. Writing both keys makes the two call sites
 * unconditionally consistent.
 *
 * @param breached - Whether the secret was found.
 * @param count - Occurrence count.
 * @param prefix - The five-character prefix sent to the API.
 * @param failure - Present when the lookup itself failed.
 */
function result(breached: boolean, count: number, prefix: string): BreachResult {
  return { breached, found: breached, count, prefix };
}

/**
 * Check a secret against HaveIBeenPwned using k-Anonymity.
 *
 * Never throws: a network failure resolves to `offline: true` so the caller can
 * distinguish "not found" from "could not ask", which are very different claims.
 *
 * @param master - The secret to check.
 * @returns The lookup result; `offline` means the answer is unknown.
 */
export function checkMasterPwned(master: string): Promise<BreachResult> {
  return new Promise((resolve) => {
    const hash = createHash("sha1").update(master).digest("hex").toUpperCase();
    const prefix = hash.slice(0, 5);
    const suffix = hash.slice(5);

    try {
      const req = get(
        `https://api.pwnedpasswords.com/range/${prefix}`,
        { headers: { "User-Agent": "passgen-cli/1.0" }, timeout: 5000 },
        (res) => {
          let data = "";
          res.on("data", (chunk: Buffer) => {
            data += chunk.toString("utf8");
          });
          res.on("end", () => {
            for (const line of data.split(/\r?\n/)) {
              const [candidate, rawCount] = line.split(":");
              if (candidate === suffix) {
                resolve(result(true, parseInt(rawCount ?? "0", 10) || 0, prefix));
                return;
              }
            }
            resolve(result(false, 0, prefix));
          });
        },
      );
      req.on("error", (err: Error) =>
        resolve({ ...result(false, 0, prefix), offline: true, error: err.message }),
      );
      req.on("timeout", () => {
        req.destroy();
        resolve({ ...result(false, 0, prefix), offline: true, error: "timeout" });
      });
    } catch (err) {
      resolve({
        ...result(false, 0, prefix),
        offline: true,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  });
}
