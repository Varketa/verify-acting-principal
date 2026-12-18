import { classify } from "./disposition.ts";
import { OnBehalfError } from "./http.ts";
import type { CustomerRef, McpCredential, Session } from "./token-source.ts";

/** The fetch shape MCP client transports take, the official SDK's StreamableHTTPClientTransport among them. */
export type DpopFetch = (url: string | URL, init?: RequestInit) => Promise<Response>;

/** The parts of the token source a credential-bound fetch uses. */
export interface CredentialSource {
  credentialFor(c: CustomerRef, o?: { fresh?: boolean }): Promise<McpCredential>;
  forget(c: CustomerRef, cause: unknown, refused?: McpCredential): void;
  live(cred: McpCredential): boolean;
  session(key: string): Session;
}

/** The newest DPoP-Nonce the door sent (RFC 9449 §9), shared by every fetch of one kit. */
export interface NonceBox {
  value: string | undefined;
}

/** The OAuth `error` a WWW-Authenticate challenge names (RFC 6750 §3, RFC 9449 §7.1), if any. */
export function challengeError(res: { headers: { get(name: string): string | null } }): string | null {
  return /\berror="([^"]*)"/.exec(res.headers.get("www-authenticate") ?? "")?.[1] ?? null;
}

// A body that can be sent twice, for the one nonce retry.
const resendable = (body: RequestInit["body"]) => body === undefined || body === null || typeof body === "string";

/** A fetch that sends only to `resource`, adding the customer's door token and a fresh proof to each request. It
 * answers a door nonce once and drops the credential on a 401. With `hold`, it keeps the credential it minted for
 * its own requests (`fresh`: all three hops, which with the cache on also replaces the cached one). When that
 * credential expires or the door refuses it, the next request mints another, with a fresh subject token. Without
 * `hold`, each request takes the cached credential. Once the customer signs out (`forget(c)`), every later request
 * is refused before anything is sent, with code `signed_out`: a fetch never outlives its customer's session. */
export async function credentialBoundFetch(o: {
  source: CredentialSource;
  customer: CustomerRef;
  resource: string;
  hold: boolean;
  fresh: boolean;
  nonce: NonceBox;
  fetch: DpopFetch;
}): Promise<DpopFetch> {
  const customer = { key: o.customer.key };
  const resource = new URL(o.resource).href;
  // The session this fetch was made under. Held here, so it lives as long as the fetch does.
  const session = o.source.session(customer.key);
  const open = () => {
    if (session.ended) {
      throw new OnBehalfError("subject", 0, "signed_out", { what: "the fetch, after its customer's sign-out" });
    }
  };
  const mint = () => o.source.credentialFor(customer, o.fresh ? { fresh: true } : {});
  // Minted now, so a refusal surfaces from fetchFor itself.
  let own: McpCredential | null = null;
  if (o.hold) own = await mint();
  else await o.source.credentialFor(customer);
  open();
  // One re-mint at a time: concurrent requests after an expiry or a refusal share it.
  let minting: Promise<McpCredential> | null = null;
  const credential = async (): Promise<McpCredential> => {
    open();
    if (!o.hold) {
      const cred = await o.source.credentialFor(customer);
      open();
      return cred;
    }
    if (own !== null && o.source.live(own)) return own;
    minting ??= mint().finally(() => {
      minting = null;
    });
    own = await minting;
    // A sign-out during the mint ends this fetch too.
    open();
    return own;
  };

  return async (url, init = {}) => {
    const href = new URL(url).href;
    if (href !== resource) throw new Error("the on-behalf fetch sends to the configured mcpResource only");
    const cred = await credential();
    const method = (init.method ?? "GET").toUpperCase();
    const send = () => {
      const headers = new Headers(init.headers);
      headers.set("authorization", `DPoP ${cred.accessToken}`);
      const nonce = o.nonce.value;
      headers.set("dpop", cred.proof(method, href, nonce !== undefined ? { nonce } : {}));
      // A redirect would re-send the door token, its proof and the request body to another URL.
      return o.fetch(href, { ...init, method, headers, redirect: "error" });
    };
    let res = await send();
    o.nonce.value = res.headers.get("dpop-nonce") ?? o.nonce.value;
    if (
      res.status === 401 &&
      res.headers.get("dpop-nonce") !== null &&
      challengeError(res) === "use_dpop_nonce" &&
      resendable(init.body)
    ) {
      await res.body?.cancel();
      // A sign-out during the first round trip ends the request here: the retry would send after it.
      open();
      res = await send();
      o.nonce.value = res.headers.get("dpop-nonce") ?? o.nonce.value;
    }
    if (res.status === 401) {
      const refusal = new OnBehalfError("door", 401, challengeError(res), { what: "the MCP door" });
      o.source.forget(customer, refusal, cred);
      if (own === cred && classify(refusal).dropCustomer) own = null;
    }
    return res;
  };
}
