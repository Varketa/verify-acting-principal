import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { join } from "node:path";
import { Verifier, InMemoryReplayStore, VerificationError, SUPPORTED_VERSIONS, type FetchedDocument } from "../src/index.ts";

const vectors = join(import.meta.dirname, "..", "..", "vectors");
// The current set, which the tests below the vectors also read.
const dir = join(vectors, "v6");
const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
// Each accepted claim-set version's set, and the cases a later version supersedes, each with its reason. A superseded
// case is not skipped: its refusal no longer holds, so its first step must now be accepted.
const SETS: { version: string; superseded: Record<string, string> }[] = [
  { version: "v6", superseded: {} },
  // Each set's unknown-ver presents the next version, unknown when that set was cut and accepted since: v3's ver 4,
  // v4's ver 5, v5's ver 6. v6's unknown-ver presents ver 7.
  { version: "v5", superseded: { "unknown-ver": "ver 6 is a known claim set since v6" } },
  { version: "v4", superseded: { "unknown-ver": "ver 5 is a known claim set since v5" } },
  { version: "v3", superseded: { "unknown-ver": "ver 4 is a known claim set since v4" } },
];

interface Step {
  now: number;
  request: { method: string; url: string; body_b64url: string };
  assertion: string;
  expect: { accept: boolean; code?: string; identity?: Record<string, unknown>; jwks_fetches?: number };
}
interface Case { name: string; fetches: Record<string, { status: number; cache_control?: string; body?: unknown }[]>; steps: Step[] }

function harness(c: Case, m = manifest, requestUrl?: (url: string) => string) {
  const counts = new Map<string, number>();
  let now = 0;
  const v = new Verifier({
    ...m.config,
    requestUrl,
    replayStore: new InMemoryReplayStore({ singleInstance: true }),
    clock: () => now,
    fetchDocument: async (url: string): Promise<FetchedDocument> => {
      const rs = c.fetches[url] ?? [];
      const i = counts.get(url) ?? 0;
      counts.set(url, i + 1);
      const r = rs[Math.min(i, rs.length - 1)];
      if (!r) throw new Error(`no scripted response for ${url}`);
      return { status: r.status, cacheControl: r.cache_control ?? null, body: r.body === undefined ? "" : JSON.stringify(r.body) };
    },
  });
  return { v, counts, setNow: (t: number) => { now = t; } };
}

test("the vector sets are the accepted claim sets, and package.json names them", () => {
  assert.deepEqual(SETS.map((s) => Number(s.version.slice(1))).sort(), [...SUPPORTED_VERSIONS].sort());
  const pkg = JSON.parse(readFileSync(join(import.meta.dirname, "..", "package.json"), "utf8"));
  assert.deepEqual(pkg.varketa, { claimSetVersions: [...SUPPORTED_VERSIONS], vectors: manifest.version });
});

// agents' generator (vectorJSON, agents#4248) writes every Unicode format character (category Cf, U+FEFF among them)
// as a lowercase \u escape, one above U+FFFF as its surrogate pair, and v4 to v6 are its bytes. A file that holds a
// raw Cf character, or spells an escape in uppercase, decodes alike but differs from agents' bytes and the set digest.
function spellingFaults(text: string): string[] {
  const faults = [...text.matchAll(/\p{Cf}/gu)].map((m) => `raw U+${m[0].codePointAt(0)?.toString(16).toUpperCase()}`);
  for (const m of text.matchAll(/(?<!\\)(?:\\\\)*\\u([0-9a-fA-F]{4})/g)) {
    const hex = m[1] ?? "";
    if (hex !== hex.toLowerCase()) faults.push(`escape \\u${hex} is not lowercase`);
  }
  return faults;
}

test("a format character is spelled as the lowercase escape agents' generator writes", () => {
  assert.deepEqual(spellingFaults('"a\ufeffb"'), ["raw U+FEFF"]);
  assert.deepEqual(spellingFaults('"a\u{e0001}b"'), ["raw U+E0001"]);
  assert.deepEqual(spellingFaults('"a\\uFEFFb"'), ["escape \\uFEFF is not lowercase"]);
  assert.deepEqual(spellingFaults('"a\\\\uFEFFb"'), []);
  assert.deepEqual(spellingFaults('"a\\ufeffb \\udb40\\udc01"'), []);
  assert.equal(JSON.parse('"\\udb40\\udc01"'), "\u{e0001}");
  let bom = 0;
  for (const name of readdirSync(vectors, { recursive: true }).map(String).filter((n) => n.endsWith(".json"))) {
    const text = readFileSync(join(vectors, name), "utf8");
    assert.deepEqual(spellingFaults(text), [], name);
    bom += text.split("\\ufeff").length - 1;
  }
  // Not vacuous: the seven byte-order-mark cases (v4, v5 and v6) hold the escape.
  assert.ok(bom >= 7, `${bom} byte-order-mark escape(s) in vectors/; want at least 7`);
});

for (const set of SETS) {
  const setDir = join(vectors, set.version);
  const setManifest = JSON.parse(readFileSync(join(setDir, "manifest.json"), "utf8"));

  test(`${set.version}: the case set is the manifest's`, () => {
    const files = readdirSync(join(setDir, "cases")).map((f) => f.replace(/\.json$/, "")).sort();
    assert.deepEqual(files, [...setManifest.cases].sort());
    assert.ok(setManifest.cases.length > 0, "an empty set proves nothing");
    assert.equal(`v${setManifest.claim_set_ver}`, set.version);
    for (const name of Object.keys(set.superseded)) assert.ok(setManifest.cases.includes(name), `${name} is not a ${set.version} case`);
  });

  for (const name of setManifest.cases as string[]) {
    const superseded = set.superseded[name];
    test(`${set.version}: vector ${name}${superseded ? ` (superseded: ${superseded})` : ""}`, async () => {
      const c: Case = JSON.parse(readFileSync(join(setDir, "cases", `${name}.json`), "utf8"));
      const h = harness(c, setManifest);
      if (superseded) {
        const s = c.steps[0];
        h.setNow(s.now);
        await h.v.verify({ method: s.request.method, url: s.request.url, body: Buffer.from(s.request.body_b64url, "base64url"), assertion: s.assertion });
        return;
      }
      for (const [i, s] of c.steps.entries()) {
        h.setNow(s.now);
        const req = { method: s.request.method, url: s.request.url, body: Buffer.from(s.request.body_b64url, "base64url"), assertion: s.assertion };
        let code = "";
        let identity: unknown;
        try {
          identity = await h.v.verify(req);
        } catch (e) {
          if (!(e instanceof VerificationError)) throw e;
          code = e.code;
        }
        if (s.expect.accept) {
          assert.equal(code, "", `step ${i} refused`);
          assert.deepEqual(identity, s.expect.identity, `step ${i} identity`);
        } else {
          assert.equal(code, s.expect.code, `step ${i} code`);
        }
        if (s.expect.jwks_fetches) {
          const jwks = `${setManifest.config.issuer}/.well-known/varketa-acting-principal/jwks.json`;
          assert.equal(h.counts.get(jwks), s.expect.jwks_fetches, `step ${i} key-set fetches`);
        }
      }
    });
  }
}

for (const scenario of [
  { name: "timely metadata and keys", metadataMs: 9999, keysMs: 9999, code: null, fetches: 2 },
  { name: "late metadata", metadataMs: 10001, keysMs: 0, code: "jwks_unavailable", fetches: 1 },
  { name: "keys at the deadline", metadataMs: 9999, keysMs: 10000, code: "jwks_unavailable", fetches: 2 },
]) {
  test(`default discovery completion: ${scenario.name}`, async (t) => {
    const c: Case = JSON.parse(readFileSync(join(dir, "cases", "good.json"), "utf8"));
    const step = c.steps[0];
    const metadata = `${manifest.config.issuer}/.well-known/varketa-acting-principal`;
    const jwks = `${metadata}/jwks.json`;
    let now = 0;
    let lastFetchStartedAt = 0;
    let replayAt: number | undefined;
    const urls: string[] = [];
    const options: (RequestInit | undefined)[] = [];
    const signals: boolean[] = [];
    t.mock.method(performance, "now", () => now);
    t.mock.method(globalThis, "fetch", async (url: string, init?: RequestInit) => {
      lastFetchStartedAt = now;
      urls.push(url);
      options.push(init);
      const response = c.fetches[url][0];
      const elapsed = url === metadata ? scenario.metadataMs : scenario.keysMs;
      const body = async function* () {
        yield Buffer.from(JSON.stringify(response.body));
        now += elapsed;
        signals.push(init?.signal?.aborted ?? true);
      };
      return { status: response.status, headers: { get: () => {
        // The promise consumer resumes late even though the full SDK document is ready on time.
        if (scenario.code === null) queueMicrotask(() => { now += 2; });
        return response.cache_control ?? null;
      } },
        body: body() } as unknown as Response;
    });
    const replay = new InMemoryReplayStore({ singleInstance: true });
    const v = new Verifier({
      ...manifest.config,
      clock: () => step.now,
      replayStore: { setIfAbsent: (...args) => {
        replayAt = now;
        return replay.setIfAbsent(...args);
      } },
    });
    const result = await v.verify({
      method: step.request.method, url: step.request.url,
      body: Buffer.from(step.request.body_b64url, "base64url"), assertion: step.assertion,
    }).catch((error: unknown) => {
      if (!(error instanceof VerificationError)) throw error;
      return error.code;
    });
    const replayElapsed = replayAt === undefined ? null : replayAt - lastFetchStartedAt;
    t.diagnostic(JSON.stringify({ result, urls, signals, replayElapsed }));
    assert.deepEqual(result, scenario.code ?? step.expect.identity);
    assert.deepEqual(urls, [metadata, jwks].slice(0, scenario.fetches));
    assert.deepEqual(options.map((init) => init?.redirect), Array(scenario.fetches).fill("error"));
    assert.deepEqual(signals, Array(scenario.fetches).fill(false));
    assert.equal(replayElapsed, scenario.code === null ? 10001 : null);
  });
}

for (const [elapsed, expected] of [
  [10000, []],
  [9999, ["timer:1", "metadata"]],
] as const) {
  test(`default discovery dispatch: ${elapsed} ms already elapsed`, async (t) => {
    const metadata = `${manifest.config.issuer}/.well-known/varketa-acting-principal`;
    const events: string[] = [];
    let reads = 0;
    t.mock.method(performance, "now", () => reads++ === 0 ? 0 : elapsed);
    t.mock.method(AbortSignal, "timeout", (ms: number) => {
      events.push(`timer:${ms}`);
      return new AbortController().signal;
    });
    t.mock.method(globalThis, "fetch", async (url: string) => {
      events.push(url === metadata ? "metadata" : url);
      throw new Error("inert transport failed");
    });
    const v = new Verifier({
      ...manifest.config,
      clock: () => 0,
      replayStore: { setIfAbsent: async () => assert.fail("discovery failure reached replay") },
    });
    const header = Buffer.from(JSON.stringify({ typ: "varketa-acting-principal+jwt", alg: "EdDSA", kid: "test" }));
    await assert.rejects(v.verify({
      method: "GET", url: manifest.config.audience, body: "", assertion: `${header.toString("base64url")}.e30.AAAA`,
    }), (error: unknown) => error instanceof VerificationError && error.code === "jwks_unavailable");
    t.diagnostic(JSON.stringify({ elapsed, events }));
    assert.deepEqual(events, expected);
  });
}

test("shared discovery and key boundaries", async (t) => {
  type DiscoveryStep = Pick<Step, "now"> & {
    label: string;
    input: string;
    expect: Step["expect"] & { fetch_counts: Record<string, number> };
  };
  type Response = Case["fetches"][string][number];
  const { inputs, responses, cases }: {
    inputs: Record<string, Pick<Step, "request" | "assertion">>;
    responses: Record<string, Response>;
    cases: { name: string; fetches: Record<string, string[]>; steps: DiscoveryStep[] }[];
  } = JSON.parse(readFileSync(join(vectors, "..", "testdata", "discovery-and-key-boundaries.json"), "utf8"));
  assert.ok(cases.length > 0);
  for (const c of cases) {
    await t.test(c.name, async () => {
      const fetches = Object.fromEntries(Object.entries(c.fetches).map(([url, names]) => [url, names.map((name) => {
        assert.ok(Object.hasOwn(responses, name), name);
        return responses[name];
      })]));
      const h = harness({ name: c.name, fetches, steps: [] });
      for (const step of c.steps) {
        h.setNow(step.now);
        assert.ok(Object.hasOwn(inputs, step.input), step.input);
        const { request: { method, url, body_b64url }, assertion } = inputs[step.input];
        const result = h.v.verify({ method, url, body: Buffer.from(body_b64url, "base64url"), assertion });
        if (step.expect.accept) {
          assert.deepEqual(await result, step.expect.identity, step.label);
        } else {
          await assert.rejects(result, { name: "VerificationError", code: step.expect.code }, step.label);
        }
        assert.deepEqual(Object.fromEntries(h.counts), step.expect.fetch_counts, step.label);
      }
    });
  }
});

test("with an atomic store, of two concurrent copies of one assertion exactly one is accepted", async () => {
  const c: Case = JSON.parse(readFileSync(join(dir, "cases", "good.json"), "utf8"));
  const h = harness(c);
  const s = c.steps[0];
  h.setNow(s.now);
  const req = { method: s.request.method, url: s.request.url, body: Buffer.from(s.request.body_b64url, "base64url"), assertion: s.assertion };
  const results = await Promise.allSettled([h.v.verify(req), h.v.verify(req)]);
  assert.equal(results.filter((r) => r.status === "fulfilled").length, 1);
  const refused = results.find((r) => r.status === "rejected") as PromiseRejectedResult;
  assert.equal((refused.reason as VerificationError).code, "replay");
  for (const n of h.counts.values()) assert.equal(n, 1, "concurrent cold requests share discovery");
});

test("the verifier refuses to start without its issuer, adopter, audience or replay store", () => {
  const store = new InMemoryReplayStore({ singleInstance: true });
  const ok = { ...manifest.config, replayStore: store };
  assert.doesNotThrow(() => new Verifier(ok));
  for (const k of ["issuer", "adopter", "audience", "replayStore"]) {
    assert.throws(() => new Verifier({ ...ok, [k]: k === "replayStore" ? undefined : "" }), new RegExp(k));
  }
  assert.throws(() => new InMemoryReplayStore({} as never), /single instance/);
  for (const issuer of ["http://api.varketa.ai", "https://api.varketa.ai/", "https://api.varketa.ai/x", "file:///etc/x"]) {
    assert.throws(() => new Verifier({ ...ok, issuer }), /https:\/\/ origin/, issuer);
  }
  for (const audience of ["http://api.example", "https://api.example/", "https://api.example/x", "https://user:pass@api.example", "https://api.example:99999",
    // Not an origin as written: an empty or default port, an uppercase host and a non-ASCII host each name an origin
    // spelled otherwise, which the aud Varketa signs never matches. Both libraries refuse the same set.
    "https://api.example:", "https://API.example", "https://api.example:443", "https://bücher.example"]) {
    assert.throws(() => new Verifier({ ...ok, audience }), /audience/, audience);
  }
});

test("the replay record lives through the last accepted second, a whole number of seconds", async () => {
  const c: Case = JSON.parse(readFileSync(join(dir, "cases", "exp-within-skew.json"), "utf8"));
  const calls: number[] = [];
  const counts = new Map<string, number>();
  const s = c.steps[0];
  const v = new Verifier({
    ...manifest.config,
    replayStore: { async setIfAbsent(_k: string, ttl: number) { calls.push(ttl); return true; } },
    clock: () => s.now,
    fetchDocument: async (url: string) => {
      const i = counts.get(url) ?? 0;
      counts.set(url, i + 1);
      const r = c.fetches[url][Math.min(i, c.fetches[url].length - 1)];
      return { status: r.status, cacheControl: r.cache_control ?? null, body: JSON.stringify(r.body) };
    },
  });
  await v.verify({ method: s.request.method, url: s.request.url, body: Buffer.from(s.request.body_b64url, "base64url"), assertion: s.assertion });
  assert.deepEqual(calls, [1]);
});

test("the in-memory replay store releases a key at its exclusive TTL boundary", async () => {
  const store = new InMemoryReplayStore({ singleInstance: true });
  assert.equal(await store.setIfAbsent("key", 2, 100), true);
  assert.equal(await store.setIfAbsent("key", 2, 101), false);
  assert.equal(await store.setIfAbsent("key", 2, 102), true);
});

for (const expired of ["metadata", "keys"] as const) {
  test(`expired ${expired} must be refreshed even while the other document is fresh`, async () => {
    const c: Case = JSON.parse(readFileSync(join(dir, "cases", "good.json"), "utf8"));
    const url = manifest.config.issuer + (expired === "metadata" ? "/.well-known/varketa-acting-principal" : "/.well-known/varketa-acting-principal/jwks.json");
    c.fetches[url][0].cache_control = "max-age=1";
    c.fetches[url].push({ status: 503 });
    const h = harness(c), s = c.steps[0];
    const req = { method: s.request.method, url: s.request.url, body: Buffer.from(s.request.body_b64url, "base64url"), assertion: s.assertion };
    h.setNow(s.now);
    await h.v.verify(req);
    // A distinct signed jti, at max-age rather than one second after it.
    const previous: Case = JSON.parse(readFileSync(join(dir, "cases", "previous-key.json"), "utf8"));
    h.setNow(s.now + 1);
    await assert.rejects(h.v.verify({ ...req, assertion: previous.steps[0].assertion }), (e) => e instanceof VerificationError && e.code === "jwks_unavailable");
    assert.equal(h.counts.get(url), 2);
  });
}

test("a JWS segment cannot hide a trailing newline or invalid base64url length", async () => {
  const c: Case = JSON.parse(readFileSync(join(dir, "cases", "good.json"), "utf8"));
  const s = c.steps[0], parts = s.assertion.split(".");
  for (const signature of [parts[2] + "\n", "A"]) {
    const h = harness(c);
    h.setNow(s.now);
    await assert.rejects(h.v.verify({ method: s.request.method, url: s.request.url, body: Buffer.from(s.request.body_b64url, "base64url"), assertion: `${parts[0]}.${parts[1]}.${signature}` }),
      (e) => e instanceof VerificationError && e.code === "malformed");
  }
});

test("check 6 judges a signature part that is not base64url before the key's type", async () => {
  // The current key is P-256; alg ES384 does not match it. A signature part that is not base64url is malformed even
  // so, as in the Python verifier: the same assertion gets the same code from both libraries.
  const c: Case = JSON.parse(readFileSync(join(dir, "cases", "good.json"), "utf8"));
  const s = c.steps[0], parts = s.assertion.split(".");
  const header = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
  const mismatched = Buffer.from(JSON.stringify({ ...header, alg: "ES384" })).toString("base64url");
  const h = harness(c);
  h.setNow(s.now);
  await assert.rejects(h.v.verify({ method: s.request.method, url: s.request.url, body: Buffer.from(s.request.body_b64url, "base64url"), assertion: `${mismatched}.${parts[1]}.A` }),
    (e) => e instanceof VerificationError && e.code === "malformed");
  await assert.rejects(h.v.verify({ method: s.request.method, url: s.request.url, body: Buffer.from(s.request.body_b64url, "base64url"), assertion: `${mismatched}.${parts[1]}.${parts[2]}` }),
    (e) => e instanceof VerificationError && e.code === "signature");
});

test("malformed UTF-8 in a header cannot be repaired into JSON", async () => {
  const c: Case = JSON.parse(readFileSync(join(dir, "cases", "good.json"), "utf8"));
  const h = harness(c);
  const header = Buffer.concat([Buffer.from('{"ignored":"'), Buffer.from([0xff]), Buffer.from('","typ":"varketa-acting-principal+jwt","alg":"none"}')]).toString("base64url");
  await assert.rejects(h.v.verify({ method: "GET", url: "https://example.invalid", body: "", assertion: `${header}.e30.AAAA` }),
    (e) => e instanceof VerificationError && e.code === "malformed");
});

for (const document of ["metadata", "keys"] as const) {
  // SPEC §2.3 "never past it": a clock earlier than the fetch cannot say how long the document has been held, so the
  // set (and a rotated-out key in it) is refetched rather than trusted for the length of the step.
  test(`a clock stepped back before the ${document} fetch keeps it fresh no longer`, async () => {
    const c: Case = JSON.parse(readFileSync(join(dir, "cases", "good.json"), "utf8"));
    const url = manifest.config.issuer + (document === "metadata" ? "/.well-known/varketa-acting-principal" : "/.well-known/varketa-acting-principal/jwks.json");
    c.fetches[url].push({ status: 503 });
    const h = harness(c), s = c.steps[0];
    const req = { method: s.request.method, url: s.request.url, body: Buffer.from(s.request.body_b64url, "base64url"), assertion: s.assertion };
    h.setNow(s.now);
    await h.v.verify(req);
    const previous: Case = JSON.parse(readFileSync(join(dir, "cases", "previous-key.json"), "utf8"));
    h.setNow(s.now - 5);
    await assert.rejects(h.v.verify({ ...req, assertion: previous.steps[0].assertion }), (e) => e instanceof VerificationError && e.code === "jwks_unavailable");
    assert.equal(h.counts.get(url), 2);
  });
}

test("discovery that expires during its fetch is unavailable", async () => {
  const c: Case = JSON.parse(readFileSync(join(dir, "cases", "good.json"), "utf8"));
  const s = c.steps[0];
  let now = s.now;
  const v = new Verifier({ ...manifest.config, clock: () => now,
    replayStore: new InMemoryReplayStore({ singleInstance: true }),
    fetchDocument: async (url) => {
      const r = c.fetches[url][0];
      if (url.endsWith("jwks.json")) now += 2;
      return { status: r.status, cacheControl: "max-age=1", body: JSON.stringify(r.body) };
    } });
  await assert.rejects(v.verify({ method: s.request.method, url: s.request.url, body: Buffer.from(s.request.body_b64url, "base64url"), assertion: s.assertion }),
    (e) => e instanceof VerificationError && e.code === "jwks_unavailable");
});

test("the default fetch refuses invalid UTF-8 and oversized documents, then recovers", async () => {
  const c: Case = JSON.parse(readFileSync(join(dir, "cases", "good.json"), "utf8"));
  const s = c.steps[0], originalFetch = globalThis.fetch;
  const req = { method: s.request.method, url: s.request.url, body: Buffer.from(s.request.body_b64url, "base64url"), assertion: s.assertion };
  const metadataUrl = manifest.config.issuer + "/.well-known/varketa-acting-principal";
  const malformedMetadata = Buffer.concat([Buffer.from('{"ignored":"'), Buffer.from([0xff]),
    Buffer.from('",' + JSON.stringify(c.fetches[metadataUrl][0].body).slice(1))]);
  try {
    for (const invalid of [malformedMetadata, new Uint8Array(65537)]) {
      let fail = true;
      globalThis.fetch = async (url, options) => {
        assert.equal(options?.redirect, "error");
        assert.ok(options?.signal);
        const r = c.fetches[String(url)][0];
        return new Response(fail && String(url) === metadataUrl ? invalid : JSON.stringify(r.body),
          { status: 200, headers: { "cache-control": "max-age=300" } });
      };
      // The recovery is past the failed discovery's 15 s floor (SPEC §2.3), inside the assertion's lifetime.
      let now = s.now;
      const v = new Verifier({ ...manifest.config, clock: () => now, replayStore: new InMemoryReplayStore({ singleInstance: true }) });
      await assert.rejects(v.verify(req), (e) => e instanceof VerificationError && e.code === "jwks_unavailable");
      fail = false;
      now = s.now + 15;
      assert.equal((await v.verify(req)).tenant, s.expect.identity?.tenant);
    }
  } finally { globalThis.fetch = originalFetch; }
});

const jwksUrl = `${manifest.config.issuer}/.well-known/varketa-acting-principal/jwks.json`;

test("assertion JSON scalar escapes use exact shared signed bytes", async () => {
  type ScalarCase = Omit<Case, "steps"> & { steps: (Step & { label: string })[] };
  const cases: ScalarCase[] = JSON.parse(readFileSync(join(vectors, "..", "testdata", "assertion-json-scalars.json"), "utf8"));
  for (const c of cases) {
    const h = harness(c);
    for (const step of c.steps) {
      h.setNow(step.now);
      const { method, url, body_b64url } = step.request;
      const req = { method, url, body: Buffer.from(body_b64url, "base64url"), assertion: step.assertion };
      const context = `${c.name}, ${step.label}`;
      if (step.expect.accept) {
        assert.deepEqual(await h.v.verify(req), step.expect.identity, context);
      } else {
        await assert.rejects(h.v.verify(req), (e) => e instanceof VerificationError && e.code === step.expect.code, context);
      }
      assert.equal(h.counts.get(jwksUrl) ?? 0, step.expect.jwks_fetches, context);
      if (step.expect.jwks_fetches === 0) assert.equal(h.counts.size, 0, context);
    }
  }
});

test("assertion JSON depth uses the exact shared signed bytes", async (t) => {
  type DepthCase = Omit<Case, "steps"> & { steps: (Step & { label: string })[] };
  const cases: DepthCase[] = JSON.parse(readFileSync(join(vectors, "..", "testdata", "assertion-json-depth.json"), "utf8"));
  for (const c of cases) {
    await t.test(c.name, async () => {
      const h = harness(c);
      for (const step of c.steps) {
        h.setNow(step.now);
        const { method, url, body_b64url } = step.request;
        const result = h.v.verify({ method, url, body: Buffer.from(body_b64url, "base64url"), assertion: step.assertion });
        if (step.expect.accept) {
          assert.deepEqual(await result, step.expect.identity, step.label);
        } else {
          await assert.rejects(result, (e) => e instanceof VerificationError && e.code === step.expect.code, step.label);
        }
        assert.equal(h.counts.get(jwksUrl) ?? 0, step.expect.jwks_fetches, step.label);
        if (step.expect.jwks_fetches === 0) assert.equal(h.counts.size, 0, step.label);
      }
    });
  }
});

test("approval chains use the exact shared signed bytes", async (t) => {
  type ApprovalCase = Omit<Case, "steps"> & { steps: (Step & { label: string })[] };
  const cases: ApprovalCase[] = JSON.parse(readFileSync(join(vectors, "..", "testdata", "approval-chains.json"), "utf8"));
  for (const c of cases) {
    await t.test(c.name, async () => {
      const h = harness(c);
      for (const step of c.steps) {
        h.setNow(step.now);
        const { method, url, body_b64url } = step.request;
        const result = h.v.verify({ method, url, body: Buffer.from(body_b64url, "base64url"), assertion: step.assertion });
        if (step.expect.accept) {
          assert.deepEqual(await result, step.expect.identity, step.label);
        } else {
          await assert.rejects(result, { name: "VerificationError", code: step.expect.code }, step.label);
        }
        assert.equal(h.counts.get(jwksUrl) ?? 0, step.expect.jwks_fetches, step.label);
      }
    });
  }
});

test("actor kinds respect the exact shared claim-set boundaries", async (t) => {
  type ActorCase = Omit<Case, "steps"> & { steps: (Step & { label: string })[] };
  const cases: ActorCase[] = JSON.parse(readFileSync(join(vectors, "..", "testdata", "actor-kind-versions.json"), "utf8"));
  for (const c of cases) {
    await t.test(c.name, async () => {
      const h = harness(c);
      for (const step of c.steps) {
        h.setNow(step.now);
        const { method, url, body_b64url } = step.request;
        const result = h.v.verify({ method, url, body: Buffer.from(body_b64url, "base64url"), assertion: step.assertion });
        if (step.expect.accept) {
          assert.deepEqual(await result, step.expect.identity, step.label);
        } else {
          await assert.rejects(result, { name: "VerificationError", code: step.expect.code }, step.label);
        }
        assert.equal(h.counts.get(jwksUrl) ?? 0, step.expect.jwks_fetches, step.label);
      }
    });
  }
});

// A throwaway Ed25519 key under kid: its JWK, and an assertion of claims it signs.
function signer(kid: string) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const enc = (v: unknown) => Buffer.from(JSON.stringify(v)).toString("base64url");
  return {
    jwk: { ...publicKey.export({ format: "jwk" }), kid },
    sign(claims: unknown): string {
      return this.signText(JSON.stringify(claims));
    },
    // An assertion whose claims are this JSON text as written, so a test can present a literal JSON.stringify does
    // not write.
    signText(claims: string): string {
      const signingInput = `${enc({ typ: "varketa-acting-principal+jwt", alg: "EdDSA", kid })}.${Buffer.from(claims).toString("base64url")}`;
      return `${signingInput}.${sign(null, Buffer.from(signingInput), privateKey).toString("base64url")}`;
    },
  };
}

test("clock samples and replay retention fail as operational errors", async (t) => {
  const c: Case = JSON.parse(readFileSync(join(dir, "cases", "good.json"), "utf8"));
  const s = c.steps[0];
  const claims = JSON.parse(Buffer.from(s.assertion.split(".")[1], "base64url").toString("utf8"));
  const key = signer("clock-boundary");
  const request = { method: s.request.method, url: s.request.url, body: Buffer.from(s.request.body_b64url, "base64url") };
  const make = (clock: () => number) => {
    const store = new InMemoryReplayStore({ singleInstance: true });
    const writes: [string, number, number][] = [];
    let fetches = 0;
    const v = new Verifier({
      ...manifest.config, clock,
      fetchDocument: async (url) => {
        fetches++;
        const r = c.fetches[url][0];
        const body = url === jwksUrl ? { keys: [key.jwk] } : r.body;
        return { status: r.status, cacheControl: r.cache_control ?? null, body: JSON.stringify(body) };
      },
      replayStore: {
        async setIfAbsent(k, ttl, at) {
          writes.push([k, ttl, at]);
          return store.setIfAbsent(k, ttl, at);
        },
      },
    });
    return { v, writes, fetchCount: () => fetches };
  };
  const operational = (message: RegExp) => (e: unknown) =>
    e instanceof Error && !(e instanceof VerificationError) && message.test(e.message);

  for (const [index, bad] of [String(s.now) as unknown as number, Infinity, NaN].entries()) {
    await t.test(`clock sample ${index + 1}`, async () => {
      let read = 0;
      const h = make(() => read++ === index ? bad : s.now);
      const signed = index === 2 ? { ...claims, iat: s.now - 180, exp: s.now - 61 } : claims;
      await assert.rejects(h.v.verify({ ...request, assertion: key.sign(signed) }), operational(/clock/));
      assert.equal(read, index + 1);
      assert.equal(h.fetchCount(), index === 0 ? 0 : 2);
      assert.deepEqual(h.writes, []);
    });
  }
  await t.test("clock exception is preserved", async () => {
    const failure = new Error("clock unavailable");
    const h = make(() => { throw failure; });
    await assert.rejects(h.v.verify({ ...request, assertion: key.sign(claims) }), (e) => e === failure);
    assert.deepEqual(h.writes, []);
  });
  await t.test("same-clock replay cutoff must have a representable later expiry", async () => {
    const limit = 2 ** 53;
    let now = limit;
    const h = make(() => now);
    const req = { ...request, assertion: key.sign({ ...claims, iat: limit - 120, exp: limit - 60 }) };
    const replies = [];
    for (let copy = 0; copy < 2; copy++) {
      const [reply] = await Promise.allSettled([h.v.verify(req)]);
      replies.push(reply);
    }
    assert.deepEqual(replies.map(({ status }) => status), ["rejected", "rejected"]);
    for (const reply of replies) {
      assert.ok(reply.status === "rejected" && operational(/replay expiry/)(reply.reason));
    }
    assert.deepEqual(h.writes, []);
    now = limit - 1;
    const usable = { ...request, assertion: key.sign({ ...claims, iat: now - 120, exp: now - 60 }) };
    assert.deepEqual(await h.v.verify(usable), s.expect.identity);
    assert.deepEqual(h.writes.map(([, ttl, at]) => [ttl, at]), [[1, now]]);
    await assert.rejects(h.v.verify(usable), { name: "VerificationError", code: "replay" });
  });
  await t.test("finite fractional clock preserves replay operands and behavior", async () => {
    const now = s.now + 0.25;
    let read = 0;
    const h = make(() => { read++; return now; });
    const req = { ...request, assertion: key.sign(claims) };
    assert.deepEqual(await h.v.verify(req), s.expect.identity);
    assert.equal(read, 3);
    assert.deepEqual(h.writes, [[`${manifest.config.issuer}\u0000${claims.jti}`, claims.exp + 60 - now + 1, now]]);
    await assert.rejects(h.v.verify(req), { name: "VerificationError", code: "replay" });
  });
});

test("caller body encoding preserves first refusal and exact bytes", async () => {
  const c: Case = JSON.parse(readFileSync(join(dir, "cases", "good.json"), "utf8"));
  const s = c.steps[0];
  const claims = JSON.parse(Buffer.from(s.assertion.split(".")[1], "base64url").toString("utf8"));
  const text = "\uFFFD\u{1F9EA}";
  claims.bdy = createHash("sha256").update(text, "utf8").digest("base64url");
  const key = signer("caller-body");
  (c.fetches[jwksUrl][0].body as { keys: unknown[] }).keys = [key.jwk];
  const binary = Uint8Array.of(0xff, 0);
  const alias = s.request.url + "/binary-alias";
  const h = harness(c, manifest, (url) => {
    if (url !== alias) return url;
    binary[0] = 0xfe;
    return s.request.url;
  });
  h.setNow(s.now);
  const req = { method: s.request.method, url: s.request.url, assertion: key.sign(claims) };
  const isCode = (code: string) => (err: unknown) => err instanceof VerificationError && err.code === code;

  for (const body of [String.fromCharCode(0xd800) + "\u{1F9EA}", String.fromCharCode(0xdc00) + "\u{1F9EA}"]) {
    await assert.rejects(h.v.verify({ ...req, body }), isCode("bdy"));
  }
  const body = String.fromCharCode(0xd800) + "\u{1F9EA}";
  await assert.rejects(h.v.verify({ ...req, body, url: req.url + "/wrong" }), isCode("htu"));
  await assert.rejects(h.v.verify({ ...req, body, assertion: key.sign({ ...claims, tenant: undefined }) }), isCode("bdy"));
  assert.equal((await h.v.verify({ ...req, body: text })).tenant, claims.tenant);

  const bdy = createHash("sha256").update(binary).digest("base64url");
  const assertion = key.sign({ ...claims, bdy, jti: claims.jti + "-binary" });
  assert.equal((await h.v.verify({ ...req, url: alias, body: binary, assertion })).tenant, claims.tenant);
  assert.deepEqual(binary, Uint8Array.of(0xfe, 0));
});

// good's first step, its claims changed by change and signed again under a key the case's key set then carries.
async function resigned(change: (claims: Record<string, unknown>) => void): Promise<{ code: string; identity?: Record<string, unknown> }> {
  const c: Case = JSON.parse(readFileSync(join(dir, "cases", "good.json"), "utf8"));
  const s = c.steps[0];
  const claims = JSON.parse(Buffer.from(s.assertion.split(".")[1], "base64url").toString("utf8"));
  change(claims);
  const k = signer("test");
  (c.fetches[jwksUrl][0].body as { keys: unknown[] }).keys = [k.jwk];
  const h = harness(c);
  h.setNow(s.now);
  try {
    const identity = await h.v.verify({ method: s.request.method, url: s.request.url, body: Buffer.from(s.request.body_b64url, "base64url"), assertion: k.sign(claims) });
    return { code: "", identity: identity as unknown as Record<string, unknown> };
  } catch (e) {
    if (!(e instanceof VerificationError)) throw e;
    return { code: e.code };
  }
}

// good's first step signed again with its claims' JSON text rewritten by rewrite; jwkChange edits the published key first.
async function resignedText(rewrite: (text: string) => string, jwkChange?: (jwk: Record<string, unknown>) => void): Promise<string> {
  const c: Case = JSON.parse(readFileSync(join(dir, "cases", "good.json"), "utf8"));
  const s = c.steps[0];
  const k = signer("test");
  const jwk = { ...k.jwk } as Record<string, unknown>;
  jwkChange?.(jwk);
  (c.fetches[jwksUrl][0].body as { keys: unknown[] }).keys = [jwk];
  const h = harness(c);
  h.setNow(s.now);
  const text = JSON.stringify(JSON.parse(Buffer.from(s.assertion.split(".")[1], "base64url").toString("utf8")));
  try {
    await h.v.verify({ method: s.request.method, url: s.request.url, body: Buffer.from(s.request.body_b64url, "base64url"), assertion: k.signText(rewrite(text)) });
    return "";
  } catch (e) {
    if (!(e instanceof VerificationError)) throw e;
    return e.code;
  }
}

test("NaN and Infinity are not JSON", async () => {
  // As in the Python verifier, whose json.loads would take them: a document carrying one is malformed, in the claims
  // and in the unsigned header alike.
  for (const literal of ["NaN", "Infinity", "-Infinity"]) {
    assert.equal(await resignedText((t) => `${t.slice(0, -1)},"extra":${literal}}`), "malformed", literal);
    const head = Buffer.from(`{"typ":"varketa-acting-principal+jwt","alg":"EdDSA","kid":"k","extra":${literal}}`).toString("base64url");
    const c: Case = JSON.parse(readFileSync(join(dir, "cases", "absent.json"), "utf8"));
    await assert.rejects(harness(c).v.verify({ method: "GET", url: "https://x", body: "", assertion: `${head}.e30.AAAA` }),
      (e) => e instanceof VerificationError && e.code === "malformed", literal);
  }
});

test("an integer too long for any number is absent, not malformed", async () => {
  // As in the Python verifier: a 5000-digit integer is Infinity here, so an unread member carrying one leaves the
  // assertion accepted, and exp carrying one is absent, so the refusal is expired.
  const huge = `1${"0".repeat(4999)}`;
  assert.equal(await resignedText((t) => `${t.slice(0, -1)},"extra":${huge}}`), "");
  assert.equal(await resignedText((t) => `${t.slice(0, -1)},"extra":-${huge}}`), "");
  assert.equal(await resignedText((t) => t.replace(/"exp":[0-9]+/, `"exp":${huge}`)), "expired");
});

test("a published key whose coordinate is not the curve's size is a signature failure", async () => {
  // As in the Python verifier: a coordinate that is padded, or one byte long or short, is no key. createPublicKey
  // alone takes some of these.
  const raw = (jwk: Record<string, unknown>) => Buffer.from(jwk.x as string, "base64url");
  const changes: Record<string, (jwk: Record<string, unknown>) => void> = {
    longer: (jwk) => { jwk.x = Buffer.concat([Buffer.from([0]), raw(jwk)]).toString("base64url"); },
    shorter: (jwk) => { jwk.x = raw(jwk).subarray(1).toString("base64url"); },
    padded: (jwk) => { jwk.x = `${jwk.x as string}=`; },
    "not a string": (jwk) => { jwk.x = 7; },
  };
  for (const [name, change] of Object.entries(changes)) {
    assert.equal(await resignedText((t) => t, change), "signature", name);
  }
  assert.equal(await resignedText((t) => t), "");
});

test("an EC key's coordinates are each the curve's size", async () => {
  // The same rule on a P-256 key, whose x and y are each 32 bytes: a leading zero byte leaves the number unchanged and
  // a padded one is the same bytes, so only this file's size and alphabet checks refuse them.
  const c: Case = JSON.parse(readFileSync(join(dir, "cases", "good.json"), "utf8"));
  const s = c.steps[0];
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const head = Buffer.from(JSON.stringify({ typ: "varketa-acting-principal+jwt", alg: "ES256", kid: "test-ec" })).toString("base64url");
  const signingInput = `${head}.${s.assertion.split(".")[1]}`;
  const assertion = `${signingInput}.${sign("sha256", Buffer.from(signingInput), { key: privateKey, dsaEncoding: "ieee-p1363" }).toString("base64url")}`;
  const verifyWith = async (change: (jwk: Record<string, unknown>) => void): Promise<string> => {
    const jwk = { ...publicKey.export({ format: "jwk" }), kid: "test-ec" } as Record<string, unknown>;
    change(jwk);
    const copy: Case = JSON.parse(JSON.stringify(c));
    (copy.fetches[jwksUrl][0].body as { keys: unknown[] }).keys = [jwk];
    const h = harness(copy);
    h.setNow(s.now);
    try {
      await h.v.verify({ method: s.request.method, url: s.request.url, body: Buffer.from(s.request.body_b64url, "base64url"), assertion });
      return "";
    } catch (e) {
      if (!(e instanceof VerificationError)) throw e;
      return e.code;
    }
  };
  for (const member of ["x", "y"]) {
    const longer = (jwk: Record<string, unknown>) => { jwk[member] = Buffer.concat([Buffer.from([0]), Buffer.from(jwk[member] as string, "base64url")]).toString("base64url"); };
    const padded = (jwk: Record<string, unknown>) => { jwk[member] = `${jwk[member] as string}=`; };
    assert.equal(await verifyWith(longer), "signature", `${member} longer`);
    assert.equal(await verifyWith(padded), "signature", `${member} padded`);
  }
  assert.equal(await verifyWith(() => {}), "");
});

test("a present sub_id is exactly iss_sub", async () => {
  // Shapes no vector carries: a fourth member, null, an array, a non-string subject. And one sub_id on ver 3, which is
  // judged as on ver 4.
  const good = { format: "iss_sub", iss: "https://idp.adopter.example", sub: "user-8812" };
  const cases: [unknown, number, string][] = [
    [{ ...good, email: "user@adopter.example" }, 4, "malformed"], [null, 4, "malformed"], [[good], 4, "malformed"],
    [{ ...good, sub: 8812 }, 4, "malformed"], [{ ...good, iss: "" }, 3, "malformed"], [good, 3, ""],
  ];
  for (const [subId, ver, want] of cases) {
    const got = await resigned((c) => { c.sub_id = subId; c.ver = ver; });
    assert.equal(got.code, want, JSON.stringify({ subId, ver }));
    if (!want) assert.deepEqual(got.identity?.sub_id, good);
  }
});

test("JSON nested past the parser's limit is malformed", async () => {
  const h = harness({ name: "", fetches: {}, steps: [] });
  const head = Buffer.from("[".repeat(100000)).toString("base64url");
  await assert.rejects(h.v.verify({ method: "GET", url: "https://x", body: "", assertion: `${head}.e30.AAAA` }),
    (e) => e instanceof VerificationError && e.code === "malformed");
});

test("a number past the safe integers is absent", async () => {
  // As in the Python verifier: 2^60 is not a safe integer, so exp is absent and the refusal is expired.
  assert.equal((await resigned((c) => { c.exp = 2 ** 60; })).code, "expired");
});

test("a request for a rotated-in kid waits for the refetch another request already started", async () => {
  // The cached set lacks the new kid; the second fetch of the key set carries it. Two requests under the new kid, with
  // distinct jtis, arrive together: the first starts the refetch, the second must wait for it rather than refuse kid.
  const c: Case = JSON.parse(readFileSync(join(dir, "cases", "good.json"), "utf8"));
  const s = c.steps[0];
  const k = signer("rotated-in");
  const first = c.fetches[jwksUrl][0] as { status: number; cache_control?: string; body: { keys: unknown[] } };
  c.fetches[jwksUrl] = [first, { ...first, body: { keys: [...first.body.keys, k.jwk] } }];
  const h = harness(c);
  h.setNow(s.now);
  const req = { method: s.request.method, url: s.request.url, body: Buffer.from(s.request.body_b64url, "base64url") };
  await h.v.verify({ ...req, assertion: s.assertion });
  const claims = JSON.parse(Buffer.from(s.assertion.split(".")[1], "base64url").toString("utf8"));
  const ids = await Promise.all(["jti-a", "jti-b"].map((jti) => h.v.verify({ ...req, assertion: k.sign({ ...claims, jti }) })));
  assert.equal(ids.length, 2);
  assert.equal(h.counts.get(jwksUrl), 2, "one refetch, shared");
});

test("an unknown kid's refetch floor is measured from after a load it waited on", async () => {
  // The cache is stale at the third request, and its expiry load takes 5 s. The floor is measured from the clock after
  // that load, as the Python verifier reads it under its lock: 17 s after the first unknown-kid refetch, so this
  // unknown kid refetches. Measured from the request's start, 12 s, it would not.
  const c: Case = JSON.parse(readFileSync(join(dir, "cases", "good.json"), "utf8"));
  for (const rs of Object.values(c.fetches)) for (const r of rs) r.cache_control = "max-age=12";
  const s = c.steps[0];
  const counts = new Map<string, number>();
  let now = s.now;
  const v = new Verifier({
    ...manifest.config, replayStore: new InMemoryReplayStore({ singleInstance: true }), clock: () => now,
    fetchDocument: async (url: string): Promise<FetchedDocument> => {
      const i = counts.get(url) ?? 0;
      counts.set(url, i + 1);
      if (url === jwksUrl && i === 2) now += 5;
      const rs = c.fetches[url], r = rs[Math.min(i, rs.length - 1)];
      return { status: r.status, cacheControl: r.cache_control ?? null, body: JSON.stringify(r.body) };
    },
  });
  const req = { method: s.request.method, url: s.request.url, body: Buffer.from(s.request.body_b64url, "base64url") };
  await v.verify({ ...req, assertion: s.assertion });
  const claims = JSON.parse(Buffer.from(s.assertion.split(".")[1], "base64url").toString("utf8"));
  const stranger = signer("never-published");
  now = s.now + 1;
  await assert.rejects(v.verify({ ...req, assertion: stranger.sign({ ...claims, jti: "jti-a" }) }), { code: "kid" });
  assert.equal(counts.get(jwksUrl), 2);
  now = s.now + 13;
  await assert.rejects(v.verify({ ...req, assertion: stranger.sign({ ...claims, jti: "jti-b" }) }), { code: "kid" });
  assert.equal(counts.get(jwksUrl), 4, "the expiry load, then a refetch measured from after it");
});

test("max-age follows HTTP's grammar: space or tab, ASCII digits", async () => {
  // A cacheable answer is fetched once for two assertions; an uncacheable one (max-age absent: 0) is fetched again.
  const previous: Case = JSON.parse(readFileSync(join(dir, "cases", "previous-key.json"), "utf8"));
  for (const [cacheControl, fetches] of [["no-cache, \tMAX-AGE=120", 1], ["max-age=\u0663\u0660\u0660", 2],
    ["no-cache,\x85max-age=120", 2], ["\xa0max-age=120", 2]] as const) {
    const c: Case = JSON.parse(readFileSync(join(dir, "cases", "good.json"), "utf8"));
    for (const rs of Object.values(c.fetches)) for (const r of rs) r.cache_control = cacheControl;
    const h = harness(c), s = c.steps[0];
    h.setNow(s.now);
    const req = { method: s.request.method, url: s.request.url, body: Buffer.from(s.request.body_b64url, "base64url") };
    await h.v.verify({ ...req, assertion: s.assertion });
    await h.v.verify({ ...req, assertion: previous.steps[0].assertion });
    assert.equal(h.counts.get(jwksUrl), fetches, JSON.stringify(cacheControl));
  }
});

test("an assertion refused for its sub_id leaves its jti unrecorded", async () => {
  // The sub_id check runs before the replay record: the same jti, well formed, is then accepted.
  const c: Case = JSON.parse(readFileSync(join(dir, "cases", "good.json"), "utf8"));
  const s = c.steps[0];
  const k = signer("test");
  (c.fetches[jwksUrl][0].body as { keys: unknown[] }).keys = [k.jwk];
  const h = harness(c);
  h.setNow(s.now);
  const claims = JSON.parse(Buffer.from(s.assertion.split(".")[1], "base64url").toString("utf8"));
  const req = { method: s.request.method, url: s.request.url, body: Buffer.from(s.request.body_b64url, "base64url") };
  await assert.rejects(h.v.verify({ ...req, assertion: k.sign({ ...claims, sub_id: { format: "email" } }) }),
    (e) => e instanceof VerificationError && e.code === "malformed");
  await h.v.verify({ ...req, assertion: k.sign(claims) });
});

test("a failed refetch keeps a fresh key set", async () => {
  // SPEC §2.3 refuses only after expiry: an unknown kid's refetch that fails (here a 503) answers that kid `kid`, and the
  // still-fresh set keeps verifying the kids it holds.
  const c: Case = JSON.parse(readFileSync(join(dir, "cases", "good.json"), "utf8"));
  c.fetches[jwksUrl].push({ status: 503 });
  const h = harness(c), s = c.steps[0];
  h.setNow(s.now);
  const req = { method: s.request.method, url: s.request.url, body: Buffer.from(s.request.body_b64url, "base64url") };
  await h.v.verify({ ...req, assertion: s.assertion });
  const unknown = Buffer.from(JSON.stringify({ typ: "varketa-acting-principal+jwt", alg: "EdDSA", kid: "rotated-in" })).toString("base64url");
  await assert.rejects(h.v.verify({ ...req, assertion: `${unknown}.e30.AAAA` }), (e) => e instanceof VerificationError && e.code === "kid");
  assert.equal(h.counts.get(jwksUrl), 2, "the unknown kid refetched once, and the refetch failed");
  const previous: Case = JSON.parse(readFileSync(join(dir, "cases", "previous-key.json"), "utf8"));
  await h.v.verify({ ...req, assertion: previous.steps[0].assertion });
});
