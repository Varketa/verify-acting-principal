import { classify } from "./disposition.ts";

// The outbound HTTP shape the kit's calls to Varketa and the IdP use. The global fetch fits it; tests pass a fake.
// Every call passes `redirect: "error"`: a fetch you supply must honour it, and never follow a redirect.
export type HttpFetch = (
  url: string,
  init: { method: string; headers: Record<string, string>; body?: string; signal?: AbortSignal; redirect?: "error" },
) => Promise<{ status: number; headers: { get(name: string): string | null }; text: () => Promise<string> }>;

/** Which call failed: the adopter's subject token, Varketa's exchange for the backend or for the customer,
 * Varketa's token endpoint for the door's token, or the door itself. */
export type OnBehalfStep = "subject" | "backend" | "customer" | "door_token" | "door";

/** What a failure means, as a code. The words a person reads are the adopter's. `kit_defect`: the server refused
 * the kit's own request (its code is in `Disposition.code`), so retrying unchanged will not help. */
export type OnBehalfReason = "unavailable" | "sign_in_first" | "not_set_up" | "not_admitted" | "kit_defect";

/** A failed on-behalf call: its step, its status (0 when no answer), and the OAuth `error` and
 * `error_description` it sent, if any. */
export class OnBehalfError extends Error {
  readonly step: OnBehalfStep;
  readonly status: number;
  readonly code: string | null;
  readonly description: string | null;
  constructor(
    step: OnBehalfStep,
    status: number,
    code: string | null,
    more: { what?: string; description?: string | null; cause?: unknown } = {},
  ) {
    super(
      `${more.what ?? step} answered ${status}${code !== null ? ` ${code}` : ""}`,
      more.cause !== undefined ? { cause: more.cause } : undefined,
    );
    this.name = "OnBehalfError";
    this.step = step;
    this.status = status;
    this.code = code;
    this.description = more.description ?? null;
  }

  get reason(): OnBehalfReason {
    return classify(this).reason;
  }
}

export function parseJson(text: string): unknown {
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return null;
  }
}

// Loopback hosts, the only ones a URL may name over plain http (a local Varketa in development).
const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);

/** `value` as a URL the kit may send a credential to: https, or http to a loopback host only. Anything else is
 * refused before any call, so no token, proof or IdP token ever leaves in clear text. */
export function requireSecureUrl(name: string, value: string): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch (e) {
    throw new Error(`${name} is not a URL`, { cause: e });
  }
  if (url.protocol === "https:" || (url.protocol === "http:" && LOOPBACK.has(url.hostname))) return url;
  throw new Error(`${name} must be an https URL (plain http is accepted for localhost only)`);
}

/** How long one call to Varketa or the IdP may take, unless the adopter sets `timeoutMs`. */
export const DEFAULT_TIMEOUT_MS = 15_000;

export const globalFetch: HttpFetch = (url, init) => fetch(url, init) as unknown as ReturnType<HttpFetch>;

/** `work`'s result, or a TimeoutError once `ms` pass without one. The work is not cancelled: it is left to settle on
 * its own, and nothing waits on it. For the adopter's signer and subject token provider, which take no signal. */
export function withDeadline<T>(work: () => T | Promise<T>, ms: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    // Not unref'd: the deadline must fire even when nothing else keeps the process running, or a caller awaiting a
    // hung signer would be left pending as the process exits.
    const timer = setTimeout(() => reject(new DOMException(`no answer within ${ms} ms`, "TimeoutError")), ms);
    Promise.resolve()
      .then(work)
      .then(
        (v) => {
          clearTimeout(timer);
          resolve(v);
        },
        (e: unknown) => {
          clearTimeout(timer);
          reject(e);
        },
      );
  });
}

/** `f` with a timeout signal on every call. */
export function withTimeout(f: HttpFetch, timeoutMs: number): HttpFetch {
  return (url, init) => f(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
}
