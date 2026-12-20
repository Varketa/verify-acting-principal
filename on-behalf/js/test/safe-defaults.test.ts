// What a careless copy of the kit still gets right: credentials go over https only, no call follows a redirect, and
// with the cache off (the default) no customer's credential is kept or shared under CustomerRef.key.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { BackendIdentity, createOnBehalf, OnBehalfError } from "../src/index.ts";
import { clerkSubjectTokens } from "../src/clerk.ts";
import { BACKEND, MCP, VARKETA } from "./fake/varketa.ts";
import { backendPem, hops, setup } from "./fake/setup.ts";

const A = { key: "sess_a" };
const MINT_A = ["as:backend", "subject:sess_a", "as:customer", "as:door_token"];
const rpc = { method: "POST", headers: { "content-type": "application/json" }, body: '{"jsonrpc":"2.0"}' };

const kitAt = (varketaOrigin: string, mcpResource: string) =>
  createOnBehalf({
    varketaOrigin,
    mcpResource,
    backend: new BackendIdentity({ ...BACKEND, privateKeyPem: backendPem() }),
    subjectToken: async () => "idp-token",
  });

test("a URL that is not https is refused before any call, except plain http to localhost", () => {
  for (const bad of ["http://varketa.example", "ftp://varketa.example", "ws://varketa.example", "not a url"]) {
    assert.throws(() => kitAt(bad, MCP), /varketaOrigin/, bad);
    assert.throws(() => kitAt(VARKETA, bad.replace("varketa.example", "tenant.varketa.example/mcp")), /mcpResource/);
  }
  for (const local of ["http://localhost:8080", "http://127.0.0.1:8080", "http://[::1]:8080"]) {
    assert.doesNotThrow(() => kitAt(local, `${local}/mcp`), local);
  }
  assert.throws(() => kitAt("http://localhost.evil.example", MCP), /varketaOrigin/);
  assert.throws(
    () => clerkSubjectTokens({ secretKey: "sk_test_fake", template: "varketa", apiUrl: "http://clerk.example" }),
    /apiUrl/,
  );
  assert.doesNotThrow(() => clerkSubjectTokens({ secretKey: "sk_test_fake", template: "varketa" }));
});

/** A loopback server that answers `redirectPath` with a 307 to `/elsewhere`, and counts what reaches `/elsewhere`. */
async function redirector(redirectPath: string): Promise<{ origin: string; hits: () => number; close: () => void }> {
  let hits = 0;
  const server: Server = createServer((req, res) => {
    if (req.url === "/elsewhere") {
      hits++;
      res.writeHead(200, { "content-type": "application/json" }).end("{}");
    } else if (req.url === redirectPath) {
      res.writeHead(307, { location: "/elsewhere" }).end();
    } else {
      res.writeHead(404).end();
    }
  });
  await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
  const { port } = server.address() as AddressInfo;
  return { origin: `http://127.0.0.1:${port}`, hits: () => hits, close: () => server.close() };
}

test("a redirect from Varketa's exchange is not followed: the form is not re-sent, and the call fails", async () => {
  const r = await redirector("/login/token-exchange");
  try {
    const kit = kitAt(r.origin, `${r.origin}/mcp`); // the platform fetch
    await assert.rejects(kit.credentialFor(A), (e: unknown) => {
      assert.ok(e instanceof OnBehalfError);
      assert.equal(e.step, "backend");
      assert.equal(e.status, 0);
      return true;
    });
    assert.equal(r.hits(), 0, "nothing reached the redirect's target");
  } finally {
    r.close();
  }
});

test("a redirect from the Clerk API is not followed: the secret key is not re-sent", async () => {
  const r = await redirector("/v1/sessions/sess_a/tokens/varketa");
  try {
    const subject = clerkSubjectTokens({ secretKey: "sk_test_fake", template: "varketa", apiUrl: r.origin });
    await assert.rejects(subject(A));
    assert.equal(r.hits(), 0, "nothing reached the redirect's target");
  } finally {
    r.close();
  }
});

test("a redirect from the door is not followed: the door token, its proof and the body are not re-sent", async () => {
  const r = await redirector("/mcp");
  try {
    // The fake mints the credential; the door request itself goes to the loopback server with the platform fetch.
    const { kit } = setup({ doorFetch: (_url, init) => fetch(`${r.origin}/mcp`, init) });
    const f = await kit.fetchFor(A);
    await assert.rejects(f(MCP, rpc));
    assert.equal(r.hits(), 0, "nothing reached the redirect's target");
  } finally {
    r.close();
  }
});

test("by default no customer's credential is cached: each call mints hops 2 and 3, and hop 1 is reused", async () => {
  const { kit, fake } = setup({ cache: undefined });
  const first = await kit.credentialFor(A);
  assert.deepEqual(fake.log, MINT_A);
  fake.log.length = 0;
  const second = await kit.credentialFor({ key: "sess_a" });
  assert.notEqual(second.accessToken, first.accessToken);
  assert.deepEqual(fake.log, ["subject:sess_a", "as:customer", "as:door_token"]);
  fake.log.length = 0;
  await kit.credentialFor(A, { fresh: true });
  assert.deepEqual(fake.log, MINT_A, "fresh still mints hop 1 too");
  fake.done();
});

test("by default concurrent calls under one key never share a mint", async () => {
  const { kit, fake } = setup({ cache: undefined });
  const [x, y] = await Promise.all([kit.credentialFor(A), kit.credentialFor({ key: "sess_a" })]);
  assert.notEqual(x.accessToken, y.accessToken);
  assert.equal(fake.log.filter((l) => l === "as:customer").length, 2);
  // Each presented its own subject token.
  const subjects = fake.requests.filter((r) => r.step === "customer").map((r) => r.form?.subject_token);
  assert.equal(new Set(subjects).size, 2);
  fake.done();
});

test("by default a fetch keeps its own credential, re-mints it at expiry, and a sign-out ends it", async () => {
  const { kit, fake, advance } = setup({ cache: undefined });
  const f = await kit.fetchFor(A);
  assert.deepEqual(fake.log, MINT_A);
  fake.log.length = 0;
  await f(MCP, rpc);
  await f(MCP, rpc);
  assert.deepEqual(hops(fake.log), [], "two requests, one credential");
  const first = fake.requests.at(-1)?.headers.authorization;
  // Another fetch for the same key gets a credential of its own.
  const g = await kit.fetchFor(A);
  await g(MCP, rpc);
  assert.notEqual(fake.requests.at(-1)?.headers.authorization, first);
  fake.log.length = 0;
  advance(5 * 60_000);
  await f(MCP, rpc);
  assert.deepEqual(hops(fake.log), MINT_A);
  kit.forget(A);
  fake.log.length = 0;
  // Every fetch made under the signed-out session is refused, and sends nothing.
  await assert.rejects(f(MCP, rpc), { name: "OnBehalfError", code: "signed_out" });
  await assert.rejects(g(MCP, rpc), { name: "OnBehalfError", code: "signed_out" });
  assert.deepEqual(fake.log, []);
  // A fetch made after the sign-out (the customer's next sign-in) works.
  const h = await kit.fetchFor(A);
  assert.equal((await h(MCP, rpc)).status, 200);
  assert.deepEqual(hops(fake.log), ["subject:sess_a", "as:customer", "as:door_token"]);
  fake.done();
});

test("by default a door 401 ends the fetch's credential, and the next request mints another", async () => {
  const { kit, fake } = setup({ cache: undefined });
  const f = await kit.fetchFor(A);
  fake.once("door", { status: 401, headers: { "www-authenticate": 'DPoP error="invalid_token"' } });
  assert.equal((await f(MCP, rpc)).status, 401);
  fake.log.length = 0;
  assert.equal((await f(MCP, rpc)).status, 200);
  assert.deepEqual(hops(fake.log), ["subject:sess_a", "as:customer", "as:door_token"]);
  fake.done();
});
