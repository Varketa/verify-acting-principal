import type { BackendIdentity } from "./backend-identity.ts";
import { classify } from "./disposition.ts";
import { DpopKey } from "./dpop.ts";
import { OnBehalfError, parseJson, withDeadline, type HttpFetch, type OnBehalfStep } from "./http.ts";

/** ONE signed-in session of ONE customer. With `cache` on, `key` is the only thing that keeps customers' cached
 * credentials apart: take it from the adopter's verified session, never from request input, and never reuse it across
 * customers. */
export interface CustomerRef {
  key: string;
}

/** The customer's FRESH IdP token, minted server-side. Called once per attempt; the kit never caches it. */
export type SubjectTokenProvider = (c: CustomerRef) => Promise<string>;

/** A door token and its proof. The DPoP key stays inside the kit. */
export interface McpCredential {
  readonly accessToken: string;
  /** A DPoP proof for one request to the door, with `ath` bound to `accessToken`. */
  proof(method: string, url: string, o?: { nonce?: string }): string;
}

const TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
const JWT = "urn:ietf:params:oauth:token-type:jwt";
const ACCESS_TOKEN = "urn:ietf:params:oauth:token-type:access_token";
// A cached token is used only while it has this much life left.
const MARGIN_MS = 30_000;
// No token is held longer than this, whatever lifetime an answer claims.
const MAX_TTL_MS = 5 * 60_000;

interface Timed {
  token: string;
  expiresAt: number;
}

/** One customer's sign-in as this process knows it. `forget(c)` ends it, and with it everything minted under it and
 * every fetch made under it. It lives while something holds it: a credential, a fetch, a mint in flight. */
export interface Session {
  readonly ended: boolean;
}

interface Held {
  ended: boolean;
}

type Form = () => Promise<Record<string, string>>;

/**
 * The three hops:
 *  1. the backend's own session: its BackendIdentity assertion exchanged at `/login/token-exchange`;
 *  2. the customer's session: the same exchange, the customer's fresh IdP token as `subject_token` and the
 *     backend's session as `actor_token`;
 *  3. the door's token: `/oauth/token` with `resource` = the door's `/mcp`.
 * Every token is DPoP-bound to one in-memory key.
 */
export class OnBehalfTokenSource {
  readonly #origin: string;
  readonly #resource: string;
  readonly #backend: BackendIdentity;
  readonly #subject: SubjectTokenProvider;
  readonly #fetch: HttpFetch;
  // How long the backend's signer and the subject token provider may take; calls to Varketa carry their own signal.
  readonly #timeoutMs: number;
  readonly #now: () => number;
  readonly #maxCached: number;
  // Off: no customer's credential is kept or shared between calls, so nothing rests on CustomerRef.key alone.
  readonly #cache: boolean;
  readonly #key = DpopKey.generate();
  #actor: Timed | null = null;
  #actorInFlight: Promise<Timed> | null = null;
  // The newest DPoP-Nonce the authorization server sent, on every later proof (RFC 9449 §8).
  #nonce: string | undefined;
  // In insertion order: the first key is the earliest inserted.
  readonly #customers = new Map<string, Timed>();
  // Each mint in flight, with the session it was started under.
  readonly #inFlight = new Map<string, { p: Promise<Timed>; session: Held }>();
  // Each credential handed out, with its lifetime and its session, so a holder can ask whether it is still live.
  readonly #issued = new WeakMap<McpCredential, { t: Timed; session: Held }>();
  // Each customer's current session, held weakly: an entry lasts only while a credential, a fetch or a mint holds its
  // session, so a key signed out or simply abandoned leaves nothing behind.
  readonly #sessions = new Map<string, WeakRef<Held>>();
  readonly #collected = new FinalizationRegistry<{ key: string; ref: WeakRef<Held> }>(({ key, ref }) => {
    if (this.#sessions.get(key) === ref) this.#sessions.delete(key);
  });

  constructor(o: {
    varketaOrigin: string;
    mcpResource: string;
    backend: BackendIdentity;
    subjectToken: SubjectTokenProvider;
    fetch: HttpFetch;
    timeoutMs: number;
    now: () => number;
    maxCached: number;
    cache: boolean;
  }) {
    this.#origin = o.varketaOrigin.replace(/\/+$/, "");
    this.#resource = o.mcpResource;
    this.#backend = o.backend;
    this.#subject = o.subjectToken;
    this.#fetch = o.fetch;
    this.#timeoutMs = o.timeoutMs;
    this.#now = o.now;
    this.#maxCached = o.maxCached;
    this.#cache = o.cache;
  }

  #live(t: Timed | null | undefined): t is Timed {
    return t !== null && t !== undefined && t.expiresAt - MARGIN_MS > this.#now();
  }

  /** One grant. `form` runs afresh for each send, so no attempt re-presents an assertion or an IdP token: the
   * exchange spends their `jti` once, and a second send of one can only be refused. The nonce retry re-presents what
   * is not spent that way: hop 1's session as hop 2's actor, and hop 2's session as hop 3's subject. A nonce
   * challenge refuses the proof, not the grant (RFC 9449 §8). */
  async #grant(path: string, form: Form, what: string, step: OnBehalfStep): Promise<Timed> {
    const url = `${this.#origin}${path}`;
    const send = async () => {
      const body = new URLSearchParams(await form()).toString();
      const nonce = this.#nonce;
      let res: Awaited<ReturnType<HttpFetch>>;
      let text: string;
      try {
        res = await this.#fetch(url, {
          method: "POST",
          headers: {
            "content-type": "application/x-www-form-urlencoded",
            dpop: this.#key.proof("POST", url, nonce !== undefined ? { nonce } : {}),
          },
          body,
          // A redirect would re-send the form, its subject or actor token included, to another URL.
          redirect: "error",
        });
        text = await res.text();
      } catch (e) {
        // A network error or a timeout: no answer, status 0.
        throw new OnBehalfError(step, 0, null, { what, cause: e });
      }
      this.#nonce = res.headers.get("dpop-nonce") ?? this.#nonce;
      return {
        res,
        body: parseJson(text) as {
          access_token?: unknown;
          token_type?: unknown;
          expires_in?: unknown;
          error?: unknown;
          error_description?: unknown;
        } | null,
      };
    };
    let { res, body } = await send();
    // RFC 9449 §8: a server that wants a (new) nonce refuses with use_dpop_nonce; answer it once.
    if (res.status === 400 && body?.error === "use_dpop_nonce" && res.headers.get("dpop-nonce") !== null) {
      ({ res, body } = await send());
    }
    // Every token is DPoP-bound (RFC 9449 §5): one issued as anything else is refused, not cached.
    if (
      res.status !== 200 ||
      typeof body?.access_token !== "string" ||
      typeof body.expires_in !== "number" ||
      !Number.isFinite(body.expires_in) ||
      body.expires_in <= 0 ||
      typeof body.token_type !== "string" ||
      body.token_type.toLowerCase() !== "dpop"
    ) {
      throw new OnBehalfError(step, res.status, typeof body?.error === "string" ? body.error : null, {
        what,
        description: typeof body?.error_description === "string" ? body.error_description : null,
      });
    }
    return { token: body.access_token, expiresAt: this.#now() + Math.min(body.expires_in * 1000, MAX_TTL_MS) };
  }

  /** Hop 1, minted anew. It replaces the cached one, as the newer session. */
  #mintActor(): Promise<Timed> {
    return this.#grant(
      "/login/token-exchange",
      async () => ({
        grant_type: TOKEN_EXCHANGE,
        subject_token: await this.#assertion(),
        subject_token_type: JWT,
      }),
      "Varketa's exchange (backend)",
      "backend",
    ).then((t) => {
      this.#actor = t;
      return t;
    });
  }

  /** The backend's own session, shared by every customer's exchange while it lives. `fresh` mints it anew: a
   * customer session lives no longer than its actor, so a fresh credential never starts from a cached hop 1. */
  async #actorSession(fresh: boolean): Promise<Timed> {
    if (fresh) return this.#mintActor();
    if (this.#live(this.#actor)) return this.#actor;
    this.#actorInFlight ??= this.#mintActor().finally(() => {
      this.#actorInFlight = null;
    });
    return this.#actorInFlight;
  }

  /** Varketa reads the assertion's times against its own clock, so they come from the wall clock, as the proofs'
   * do; `now` only ages the cache. A signer that fails (a KMS outage) is step backend, status 0. */
  async #assertion(): Promise<string> {
    try {
      // A deadline: a hung signer would otherwise hold the shared hop 1 mint, and every call behind it, forever.
      return await withDeadline(() => this.#backend.assertion(Math.floor(Date.now() / 1000)), this.#timeoutMs);
    } catch (e) {
      throw new OnBehalfError("backend", 0, null, { what: "the backend's signer", cause: e });
    }
  }

  async #subjectToken(c: CustomerRef): Promise<string> {
    try {
      // A deadline, because a hung provider would otherwise hold a shared mint, and every call behind it, forever.
      return await withDeadline(() => this.#subject({ key: c.key }), this.#timeoutMs);
    } catch (e) {
      if (e instanceof OnBehalfError) throw e;
      throw new OnBehalfError("subject", 0, null, { what: "the subject token provider", cause: e });
    }
  }

  async #mint(c: CustomerRef, fresh = false): Promise<Timed> {
    const actor = await this.#actorSession(fresh);
    let customer: Timed;
    try {
      customer = await this.#grant(
        "/login/token-exchange",
        async () => ({
          grant_type: TOKEN_EXCHANGE,
          subject_token: await this.#subjectToken(c),
          subject_token_type: JWT,
          actor_token: actor.token,
          actor_token_type: ACCESS_TOKEN,
        }),
        "Varketa's exchange (customer)",
        "customer",
      );
    } catch (e) {
      // Only the refusal that names the backend's session drops it, and never a newer one.
      if (classify(e).dropActor && this.#actor === actor) this.#actor = null;
      throw e;
    }
    const door = await this.#grant(
      "/oauth/token",
      async () => ({
        grant_type: TOKEN_EXCHANGE,
        subject_token: customer.token,
        subject_token_type: ACCESS_TOKEN,
        resource: this.#resource,
      }),
      "Varketa's token endpoint",
      "door_token",
    );
    return { token: door.token, expiresAt: Math.min(door.expiresAt, customer.expiresAt) };
  }

  /** Inserts at the end. Expired entries go first, then the earliest inserted, until there is room. */
  #remember(key: string, t: Timed): void {
    this.#customers.delete(key);
    for (const [k, v] of this.#customers) if (!this.#live(v)) this.#customers.delete(k);
    while (this.#customers.size >= this.#maxCached) {
      const first = this.#customers.keys().next().value;
      if (first === undefined) break;
      this.#customers.delete(first);
    }
    this.#customers.set(key, t);
  }

  /** This customer's current session: the one something still holds, or a new one. */
  session(key: string): Session {
    return this.#held(key);
  }

  #held(key: string): Held {
    const current = this.#sessions.get(key)?.deref();
    if (current !== undefined) return current;
    const s: Held = { ended: false };
    const ref = new WeakRef(s);
    this.#sessions.set(key, ref);
    this.#collected.register(s, { key, ref });
    return s;
  }

  /** How many customers' sessions are tracked: those something still holds, until the collector reports the rest. */
  get trackedSessions(): number {
    return this.#sessions.size;
  }

  /** `session`: the one `t` was minted under; its sign-out makes the credential not live. */
  #credential(session: Held, t: Timed): McpCredential {
    const dpop = this.#key;
    const resource = new URL(this.#resource).href;
    const accessToken = t.token;
    const cred: McpCredential = Object.freeze({
      accessToken,
      proof(method: string, url: string, o: { nonce?: string } = {}): string {
        if (new URL(url).href !== resource) throw new Error("a door proof is made for the configured mcpResource only");
        const nonce = o.nonce !== undefined ? { nonce: o.nonce } : {};
        return dpop.proof(method.toUpperCase(), url, { accessToken, ...nonce });
      },
    });
    this.#issued.set(cred, { t, session });
    return cred;
  }

  /** Whether `cred` still has more than the margin of its life left, and its customer has not signed out since. */
  live(cred: McpCredential): boolean {
    const i = this.#issued.get(cred);
    return i !== undefined && !i.session.ended && this.#live(i.t);
  }

  /** Whether customers' credentials are cached between calls. */
  get caching(): boolean {
    return this.#cache;
  }

  async credentialFor(c: CustomerRef, o: { fresh?: boolean } = {}): Promise<McpCredential> {
    const key = c.key;
    if (typeof key !== "string" || key === "") throw new Error("CustomerRef.key must be a non-empty string");
    // With the cache off, each call mints its own credential: hops 2 and 3 always, hop 1 too when `fresh`. Nothing
    // is read from or written to the customer cache, and no mint is shared with another call under the same key.
    if (!this.#cache) {
      const session = this.#held(key);
      return this.#credential(session, await this.#mint({ key }, o.fresh === true));
    }
    // A fresh credential mints all three hops without reading the cache, then replaces this customer's cached
    // entry as the newer credential. A mint already in flight for the key is then left uncached, and a sign-out
    // during the mint leaves this one uncached.
    if (o.fresh === true) {
      const session = this.#held(key);
      const t = await this.#mint({ key }, true);
      if (!session.ended) {
        this.#inFlight.delete(key);
        this.#remember(key, t);
      }
      return this.#credential(session, t);
    }
    const cached = this.#customers.get(key);
    if (this.#live(cached)) return this.#credential(this.#held(key), cached);
    let pending = this.#inFlight.get(key);
    if (pending === undefined) {
      const p: Promise<Timed> = this.#mint({ key }).then(
        (t) => {
          // A forget() while this was in flight leaves it uncached.
          if (this.#inFlight.get(key)?.p === p) {
            this.#inFlight.delete(key);
            this.#remember(key, t);
          }
          return t;
        },
        (e: unknown) => {
          if (this.#inFlight.get(key)?.p === p) this.#inFlight.delete(key);
          throw e;
        },
      );
      pending = { p, session: this.#held(key) };
      this.#inFlight.set(key, pending);
    }
    return this.#credential(pending.session, await pending.p);
  }

  /** With no cause, drops this customer's credential (sign-out). With a cause, drops it only when the cause says
   * the credential was refused, and only the `refused` one, never a newer one cached since. A cause of `undefined`
   * or `null` is no cause: `forget(c, err)` with no error signs the customer out, as failing safe. */
  forget(c: CustomerRef, ...why: [] | [cause: unknown, refused?: McpCredential]): void {
    if (why.length > 0 && why[0] !== undefined && why[0] !== null) {
      const [cause, refused] = why;
      if (!classify(cause).dropCustomer) return;
      if (refused !== undefined && this.#customers.get(c.key)?.token !== refused.accessToken) return;
    } else {
      this.#inFlight.delete(c.key);
      // Ends the session everything for this customer was minted or made under. A key that nothing holds has no
      // session, and its sign-out leaves no record.
      const session = this.#sessions.get(c.key)?.deref();
      if (session !== undefined) session.ended = true;
      this.#sessions.delete(c.key);
    }
    this.#customers.delete(c.key);
  }
}
