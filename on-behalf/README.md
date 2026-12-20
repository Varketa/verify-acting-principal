# mcp-on-behalf

Call a Varketa tenant's MCP door as your signed-in customer, from your backend. `@varketa/mcp-on-behalf` runs the
three token hops, binds every token to one DPoP key, and gives any MCP client that takes a `fetch` a credential-bound
one. It caches customers' credentials only when you turn the cache on.

Not yet released: version `0.0.0`, and its fixture set (`fixtures/v0`) is provisional. Do not depend on it yet.

**It cannot reach the door today.** The kit gets through hops 1 and 2, where Varketa has turned acting for customers
on, and then gets no door token, because Varketa's server does not serve hop 3 for a customer's on-behalf session
yet: it answers `invalid_grant`. So no call to `/mcp` on a customer's behalf works with this version.

## Server only

Run it on your backend, never in a browser. Hop 1 signs with your backend's private key, and a browser token is
readable by any script on the page.

## The hops

1. Your backend's own session: an assertion signed by `BackendIdentity`, exchanged at `/login/token-exchange`.
2. The customer's session: the same exchange, with the customer's fresh IdP token as `subject_token` and hop 1's
   session as `actor_token`.
3. The door token: `/oauth/token` with `resource` set to the door's `/mcp` URL.

No hop has a refresh token. A token is held at most five minutes, and re-minted when it runs out.

## Use

```ts
import { BackendIdentity, createOnBehalf } from "@varketa/mcp-on-behalf";
import { clerkSubjectTokens } from "@varketa/mcp-on-behalf/clerk";

const backend = new BackendIdentity({
  issuer: "https://api.example.com",
  subject: "example-backend",
  audience: process.env.VARKETA_ADMISSION_AUDIENCE!,
  privateKeyPem: process.env.BACKEND_SIGNING_KEY!, // or `signer`, for a key in a KMS
});
const onBehalf = createOnBehalf({
  varketaOrigin: "https://app.varketa.ai",
  mcpResource: process.env.VARKETA_MCP_URL!, // the door's /mcp URL as Varketa gives it, compared exactly at hop 3
  backend,
  subjectToken: clerkSubjectTokens({ secretKey: process.env.CLERK_SECRET_KEY!, template: "varketa" }),
});

// Serve the key set at your backend issuer's key URL.
app.get("/.well-known/jwks.json", () => onBehalf.jwks());

// Any MCP client that takes a fetch, e.g. the official SDK's StreamableHTTPClientTransport.
const fetch = await onBehalf.fetchFor({ key: session.sid });

// On sign-out.
onBehalf.forget({ key: session.sid });
```

## What you must supply

- **`CustomerRef.key`**: one key per signed-in session of one customer, from your verified session (for Clerk, the
  session's `sid`). Never from request input, and never reused across customers. With `cache` on, it is the ONLY
  thing that keeps customers' cached credentials apart: the kit never reads a token's claims, so two customers under
  one key share one door token for up to five minutes.
- **`subjectToken`**: the signed-in customer's fresh IdP token, minted server-side. The kit calls it once per attempt
  and never caches it.
- **`forget(c)`** when the customer signs out. See [Sign-out](#sign-out) for what it does and does not end.
- **`jwks()`** served at your backend issuer's key URL. Pass `previousKeys` to keep serving a rotated-out key.

## What your API receives

When a tool call your customer makes through the door reaches your own API, its `Varketa-Acting-Principal`
assertion has `act_kind` `on_behalf`, at claim set 5 or later
([SPEC §4](https://github.com/Varketa/verify-acting-principal/blob/main/SPEC.md#4-use-the-identity)). `sub` and
`grant` are your customer's, and `act` names your backend as `{"sub": "<its admission id at Varketa>", "iss":
"<the issuer that admission asserts>"}`. `presence` is `delegated`, and there is no `run_id`. Varketa never signs an
`on_behalf` assertion below claim set 5, so your API needs a verifier that accepts it: 0.3.0 or later of
`@varketa/verify-acting-principal` or `varketa-verify-acting-principal`.

## Caching

The cache is off by default. Then no customer's credential is kept or shared between calls: each `credentialFor`
mints hops 2 and 3 for that call, with a fresh subject token, and only your backend's own session (hop 1) is reused
while it lives. Each `fetchFor` mints one credential and keeps it for that fetch's own requests. When that credential
expires mid-session or the door refuses it with a 401, the fetch mints another for the next request; concurrent
requests share that one mint. Nothing then rests on `CustomerRef.key` alone.

`cache: true` keeps each customer's door credential between calls, keyed by `CustomerRef.key`, for up to five
minutes (`maxCached` customers at most, default 1000), and concurrent calls under one key share one mint. It saves
two hops per call. Turn it on only when `key` comes from your verified session and your `subjectToken` mints for that
key and nothing else, never from ambient request state: a mistake there serves one customer another's credential.

## Fresh credentials

`credentialFor(c, { fresh: true })` and `fetchFor(c, { fresh: true })` mint all three hops anew, hop 1 included. A
fresh fetch keeps the credential it minted, and re-mints all three hops when it expires or is refused. With `cache`
on, a fresh credential is minted without reading the cache and replaces the cached hop 1 and this customer's cached
credential, as the newer one; without `fresh`, the cache is used.

## Sign-out

`forget(c)` acts in this process only. It drops this customer's cached credential, leaves a mint already in flight
uncached, and marks every credential the kit has handed out for this customer as no longer live. Every fetch made
for this customer before the sign-out then refuses its later requests, a request waiting on a mint included, with an
`OnBehalfError` whose `code` is `signed_out` (reason `sign_in_first`), and sends nothing, not even the retry of a
request whose door asked for a nonce. `forget(c, undefined)` and `forget(c, null)` are sign-outs too. A fetch from a
later `fetchFor` works as usual. A credential returned by a mint that was in flight during the sign-out is marked
not live, though its caller still receives it. A sign-out keeps no record once nothing made for that customer is
held.

It revokes nothing at Varketa. A door token already handed out, or copied, stays valid at the door until it expires,
at most five minutes after it was minted, and the customer's on-behalf session stays live at Varketa until it
expires. If you hold a credential from `credentialFor`, stop using it at sign-out yourself.

## Retries

No attempt re-presents an IdP token or an assertion: Varketa spends each once, even when it then answers 5xx. Each
attempt, the answer to a DPoP nonce challenge included, fetches a fresh IdP token and signs a fresh assertion. The
nonce retry re-presents only what Varketa does not spend that way: hop 1's session as hop 2's actor, and hop 2's
session as hop 3's subject, since a nonce challenge refuses the proof, not the grant. To retry after an outage, call
the kit again; it mints afresh.

## Failures

Each failed call to Varketa or to `subjectToken` is an `OnBehalfError` with its `step`, `status` (0 for a network
error, a timeout or a failing signer), `code` and `description`. `classify(e)` says what it drops:

- an outage (5xx, a timeout, a network error) or a rate limit (429) drops nothing;
- a nonce challenge left after the kit's one retry drops nothing;
- hop 2's `invalid_grant` `actor_token_not_usable` drops hop 1;
- a door 401 drops that customer's credential;
- `invalid_dpop_proof` drops nothing, with reason `kit_defect` and the server's code: the kit built its request wrong;
- hop 3's `invalid_scope` drops nothing, with reason `not_set_up`: no scope is set up for on-behalf calls;
- any other 4xx at hop 2 or 3 drops that customer's credential;
- a fetch's `signed_out` refusal drops nothing, with reason `sign_in_first`.

`reason` is a code. The words your customer reads are yours. Varketa's named refusals come in a later version.

Each call to Varketa, to your backend's `signer` and to `subjectToken` times out after `timeoutMs` (default 15 s),
so a hung KMS or IdP call fails that call instead of holding every call behind it. A timed-out signer or provider is
abandoned, not cancelled: give it a timeout of its own as well. Door requests through `fetchFor` carry the caller's
own signal instead, and the door's network errors reach your MCP client as your `fetch` raised them.

## The kit never

- sends a token, a proof or the IdP token over plain http: every URL must be https, except `http://localhost`,
  `http://127.0.0.1` and `http://[::1]` for development;
- follows a redirect: every call passes `redirect: "error"`, so a redirect fails the call instead of re-sending a
  token, a proof or a request body elsewhere. A `fetch` or `doorFetch` you supply must honour it;
- sends the IdP token anywhere but hop 2, or caches or logs it;
- sends hop 1's session as a bearer token;
- sends a door token or proof to any URL but `mcpResource` (`fetchFor` refuses before sending);
- falls back to calling as your backend itself, or to the frame exchange;
- exposes or persists its DPoP key.

## Fixtures

`fixtures/v<n>/` holds language-neutral recorded exchanges: each step's expected requests (form fields and DPoP
claims) and the server's answers. `fixtures/v0` is provisional and is replaced by Varketa's own set before a release.

## Releases

Tags `v-on-behalf-X.Y.Z`, published to npm from a signed tag by `.github/workflows/on-behalf-release.yml`.
