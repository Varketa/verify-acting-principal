// What keeps the kit answering and bounded: no hung signer or provider holds a shared mint, a fetch ends with its
// customer's sign-out, and a sign-out leaves no record behind.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createPrivateKey, sign } from "node:crypto";
import { setFlagsFromString } from "node:v8";
import { runInNewContext } from "node:vm";
import { BackendIdentity, classify, OnBehalfError } from "../src/index.ts";
import { OnBehalfTokenSource } from "../src/token-source.ts";
import { BACKEND, FakeVarketa, MCP, VARKETA } from "./fake/varketa.ts";
import { backendPem, hops, setup } from "./fake/setup.ts";

const A = { key: "sess_a" };
const B = { key: "sess_b" };
const rpc = { method: "POST", headers: { "content-type": "application/json" }, body: '{"jsonrpc":"2.0"}' };
const never = <T>() => new Promise<T>(() => {});

/** A KMS-style signer that hangs while `hung.now` is true. */
function hangingSigner(pem: string, hung: { now: boolean }) {
  const key = createPrivateKey(pem);
  const publicJwk = new BackendIdentity({ ...BACKEND, privateKeyPem: pem }).jwks().keys[0]!;
  return {
    publicJwk: { kty: publicJwk.kty, crv: publicJwk.crv, x: publicJwk.x, y: publicJwk.y },
    sign: (input: Uint8Array) =>
      hung.now ? never<Uint8Array>() : sign("sha256", input, { key, dsaEncoding: "ieee-p1363" }),
  };
}

test("a hung signer fails its call after timeoutMs, and the next call mints once the signer answers", async () => {
  const pem = backendPem();
  const hung = { now: true };
  const backend = new BackendIdentity({ ...BACKEND, signer: hangingSigner(pem, hung) });
  const { kit, fake } = setup({ pem, backend, cache: undefined, timeoutMs: 50 });
  // Two customers wait on the one shared hop 1 mint; both fail with it rather than waiting forever.
  const results = await Promise.allSettled([kit.credentialFor(A), kit.credentialFor(B)]);
  for (const r of results) {
    assert.equal(r.status, "rejected");
    const e = (r as PromiseRejectedResult).reason as OnBehalfError;
    assert.ok(e instanceof OnBehalfError);
    assert.equal(e.step, "backend");
    assert.equal(e.status, 0);
    assert.equal((e.cause as DOMException).name, "TimeoutError");
    assert.equal(classify(e).dropActor, false, "a timeout drops nothing");
  }
  hung.now = false; // the KMS recovers
  fake.log.length = 0;
  await kit.credentialFor(B);
  assert.deepEqual(hops(fake.log), ["as:backend", "subject:sess_b", "as:customer", "as:door_token"]);
  fake.done();
});

/** A kit whose subject token provider is the fake's, hanging while `hung.now` is true. */
function withHangingProvider(o: Parameters<typeof setup>[0], hung: { now: boolean }) {
  let fakeProvider: ((c: { key: string }) => Promise<string>) | null = null;
  const subjectToken = (c: { key: string }) => (hung.now ? never<string>() : fakeProvider!(c));
  const kit = setup({ ...o, subjectToken });
  fakeProvider = kit.fake.subjectToken;
  return kit;
}

test("a hung subject token provider fails its call after timeoutMs, and no shared mint stays held", async () => {
  const hung = { now: true };
  // The cache on, where calls under one key share one mint.
  const { kit, fake } = withHangingProvider({ timeoutMs: 50 }, hung);
  const both = await Promise.allSettled([kit.credentialFor(A), kit.credentialFor(A)]);
  for (const r of both) {
    assert.equal(r.status, "rejected");
    const e = (r as PromiseRejectedResult).reason as OnBehalfError;
    assert.equal(e.step, "subject");
    assert.equal((e.cause as DOMException).name, "TimeoutError");
  }
  hung.now = false;
  fake.log.length = 0;
  await kit.credentialFor(A);
  assert.deepEqual(hops(fake.log), ["subject:sess_a", "as:customer", "as:door_token"]);
  fake.done();
});

test("a hung provider during a held fetch's re-mint fails that request, and the next request mints", async () => {
  const hung = { now: false };
  const { kit, fake, advance } = withHangingProvider({ cache: undefined, timeoutMs: 50 }, hung);
  const f = await kit.fetchFor(A);
  advance(5 * 60_000);
  hung.now = true;
  await assert.rejects(f(MCP, rpc), { name: "OnBehalfError", step: "subject" });
  hung.now = false;
  assert.equal((await f(MCP, rpc)).status, 200);
  fake.done();
});

test("a fetch refused after sign-out says sign_in_first and drops nothing", () => {
  const e = new OnBehalfError("subject", 0, "signed_out");
  assert.deepEqual(classify(e), { dropActor: false, dropCustomer: false, reason: "sign_in_first" });
  assert.equal(e.reason, "sign_in_first");
});

test("a sign-out while a held fetch re-mints ends that request too: nothing reaches the door", async () => {
  const { kit, fake, advance } = setup({ cache: undefined });
  const f = await kit.fetchFor(A);
  advance(5 * 60_000);
  const request = f(MCP, rpc); // its credential expired, so this request re-mints first
  kit.forget(A); // the sign-out lands while that mint is in flight
  await assert.rejects(request, { name: "OnBehalfError", code: "signed_out" });
  assert.equal(fake.requests.filter((r) => r.step === "door").length, 0);
  fake.done();
});

test("with the cache on, a fetch also ends at sign-out", async () => {
  const { kit, fake } = setup();
  const f = await kit.fetchFor(A);
  assert.equal((await f(MCP, rpc)).status, 200);
  kit.forget(A);
  fake.log.length = 0;
  await assert.rejects(f(MCP, rpc), { code: "signed_out" });
  assert.deepEqual(fake.log, []);
  fake.done();
});

test("forget(c, undefined) and forget(c, null) sign out, as forget(c) does; a real cause does not", async () => {
  for (const why of [[undefined], [null], [undefined, "refused"], [null, "refused"]] as const) {
    const { kit, fake } = setup();
    const f = await kit.fetchFor(A);
    const cred = await kit.credentialFor(A);
    kit.forget(A, why[0], why[1] === "refused" ? cred : undefined);
    fake.log.length = 0;
    await assert.rejects(f(MCP, rpc), { code: "signed_out" }, String(why));
    assert.deepEqual(fake.log, [], String(why));
  }
  const { kit, fake } = setup();
  const f = await kit.fetchFor(A);
  const cred = await kit.credentialFor(A);
  kit.forget(A, new OnBehalfError("door", 401, "invalid_token", { what: "the MCP door" }), cred);
  assert.equal((await f(MCP, rpc)).status, 200); // the refused credential is replaced, and the fetch goes on
  fake.done();
});

test("a sign-out while the door answers with a nonce challenge ends that request before its retry", async () => {
  const sent: string[] = [];
  let signOut = () => {};
  const { kit } = setup({
    cache: undefined,
    doorFetch: async () => {
      sent.push("door");
      signOut(); // the customer signs out while the door is answering
      return new Response(null, {
        status: 401,
        headers: { "dpop-nonce": "n1", "www-authenticate": 'DPoP error="use_dpop_nonce"' },
      });
    },
  });
  const f = await kit.fetchFor(A);
  signOut = () => kit.forget(A);
  await assert.rejects(f(MCP, rpc), { name: "OnBehalfError", code: "signed_out" });
  assert.deepEqual(sent, ["door"]);
});

function source() {
  const backend = new BackendIdentity({ ...BACKEND, privateKeyPem: backendPem() });
  const fake = new FakeVarketa(() => backend.jwks());
  return new OnBehalfTokenSource({
    varketaOrigin: VARKETA,
    mcpResource: MCP,
    backend,
    subjectToken: fake.subjectToken,
    fetch: (url, init) => fake.fetch(url, { ...init, signal: AbortSignal.timeout(15_000) }),
    timeoutMs: 15_000,
    now: Date.now,
    maxCached: 1000,
    cache: false,
  });
}

test("a sign-out of a key nothing holds leaves no record", () => {
  const s = source();
  for (let i = 0; i < 1000; i++) s.forget({ key: `sess_${i}` });
  assert.equal(s.trackedSessions, 0);
});

test("a sign-out drops its session's record at once", async () => {
  const s = source();
  const held = await s.credentialFor(A);
  assert.equal(s.trackedSessions, 1);
  s.forget(A);
  assert.equal(s.trackedSessions, 0);
  assert.equal(s.live(held), false);
});

test("a session nothing holds any more is collected, so abandoned keys leave no record", async () => {
  setFlagsFromString("--expose-gc");
  const gc = runInNewContext("gc") as () => void;
  const s = source();
  for (let i = 0; i < 20; i++) await s.credentialFor({ key: `sess_${i}` }); // each credential dropped at once
  assert.equal(s.trackedSessions, 20);
  for (let round = 0; round < 50 && s.trackedSessions > 0; round++) {
    gc();
    await new Promise((r) => setImmediate(r));
  }
  assert.equal(s.trackedSessions, 0);
});
