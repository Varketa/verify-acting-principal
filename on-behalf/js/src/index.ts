// @varketa/mcp-on-behalf: call a Varketa tenant's MCP door as your signed-in customer, from your backend.
// Server only. See ../../README.md for what the adopter must supply.
import type { BackendIdentity, Jwk } from "./backend-identity.ts";
import { credentialBoundFetch, type DpopFetch, type NonceBox } from "./dpop-fetch.ts";
import { DEFAULT_TIMEOUT_MS, globalFetch, requireSecureUrl, withTimeout, type HttpFetch } from "./http.ts";
import {
  OnBehalfTokenSource,
  type CustomerRef,
  type McpCredential,
  type SubjectTokenProvider,
} from "./token-source.ts";

export { BackendIdentity, type Es256Signer, type Jwk } from "./backend-identity.ts";
export { classify, type Disposition } from "./disposition.ts";
export type { EcJwk } from "./dpop.ts";
export type { DpopFetch } from "./dpop-fetch.ts";
export { OnBehalfError, type HttpFetch, type OnBehalfReason, type OnBehalfStep } from "./http.ts";
export type { CustomerRef, McpCredential, SubjectTokenProvider } from "./token-source.ts";

export interface OnBehalfOptions {
  /** Serves /login/token-exchange and /oauth/token. https; plain http for localhost only. */
  varketaOrigin: string;
  /** The tenant door's /mcp URL. No door token or proof is sent anywhere else. https; plain http for localhost only. */
  mcpResource: string;
  backend: BackendIdentity;
  subjectToken: SubjectTokenProvider;
  /** For the calls to Varketa. Each call carries a timeout signal. */
  fetch?: HttpFetch;
  /** For the door, under fetchFor. The caller's own signal, if any, applies. */
  doorFetch?: DpopFetch;
  /** Ages the cache, in milliseconds. */
  now?: () => number;
  /** Per call to Varketa, to the backend's signer and to `subjectToken`; default 15 000. Door requests take the
   * caller's own signal. */
  timeoutMs?: number;
  /** Keep each customer's door credential between calls, keyed by `CustomerRef.key` alone; default off. Turn it on
   * only when `key` comes from your verified session and `subjectToken` mints for that key and nothing else: with it
   * on, two customers under one key share one door token for up to five minutes. */
  cache?: boolean;
  /** With `cache`: customers' credentials held at most; default 1000. */
  maxCached?: number;
}

export interface OnBehalf {
  /** This customer's door credential. With the cache off (the default), minted for this call; with `cache`, the
   * cached one. `fresh`: all three hops minted anew, which with `cache` also replaces the cached one. */
  credentialFor(c: CustomerRef, o?: { fresh?: boolean }): Promise<McpCredential>;
  /** A fetch for any MCP client that takes one. It adds this customer's door token and a fresh DPoP proof to each
   * request, refuses any URL but mcpResource, never follows a redirect, answers a door nonce once, and drops the
   * credential on a 401. With the cache off (the default) or `fresh`, the fetch keeps the credential it minted for
   * its own requests, and mints another when it expires or is refused. `fresh`: all three hops minted anew. After
   * `forget(c)`, the fetch refuses every request with code `signed_out`. */
  fetchFor(c: CustomerRef, o?: { fresh?: boolean }): Promise<DpopFetch>;
  /** The adopter's sign-out, in this process only. The kit drops this customer's cached credential, a mint in flight
   * is not cached, every credential already handed out reads as not live, and every fetch made for this customer
   * refuses its later requests. Nothing is revoked at Varketa: a door token already handed out stays valid there until
   * it expires (at most five minutes), and so does the customer's on-behalf session. */
  forget(c: CustomerRef): void;
  /** After a failed call: drops the `refused` credential if `cause` says it was refused. A `cause` of `undefined` or
   * `null` is no cause, so the call is a sign-out, as `forget(c)`. */
  forget(c: CustomerRef, cause: unknown, refused?: McpCredential): void;
  /** The backend's key set, to serve at its issuer's key URL. */
  jwks(): { keys: Jwk[] };
}

export function createOnBehalf(o: OnBehalfOptions): OnBehalf {
  requireSecureUrl("varketaOrigin", o.varketaOrigin);
  requireSecureUrl("mcpResource", o.mcpResource);
  const maxCached = o.maxCached ?? 1000;
  const timeoutMs = o.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1) throw new Error("timeoutMs must be a positive integer");
  if (!Number.isInteger(maxCached) || maxCached < 1) throw new Error("maxCached must be a positive integer");
  const source = new OnBehalfTokenSource({
    varketaOrigin: o.varketaOrigin,
    mcpResource: o.mcpResource,
    backend: o.backend,
    subjectToken: o.subjectToken,
    fetch: withTimeout(o.fetch ?? globalFetch, timeoutMs),
    timeoutMs,
    now: o.now ?? Date.now,
    maxCached,
    cache: o.cache === true,
  });
  const doorNonce: NonceBox = { value: undefined };
  const doorFetch: DpopFetch = o.doorFetch ?? ((url, init) => fetch(url, init));
  function forget(c: CustomerRef, ...why: [] | [cause: unknown, refused?: McpCredential]): void {
    source.forget(c, ...why);
  }
  return {
    credentialFor: (c, opts) => source.credentialFor(c, opts),
    fetchFor: (c, opts) =>
      credentialBoundFetch({
        source,
        customer: c,
        resource: o.mcpResource,
        hold: opts?.fresh === true || !source.caching,
        fresh: opts?.fresh === true,
        nonce: doorNonce,
        fetch: doorFetch,
      }),
    forget,
    jwks: () => o.backend.jwks(),
  };
}
