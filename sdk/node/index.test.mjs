import { generateKeyPairSync, sign } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import assert from "node:assert/strict";
import test from "node:test";
import { demoBackend } from "./index.mjs";

const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const config = { issuer: "http://127.0.0.1:8081/east", audience: "east-web" };
const jwk = { ...publicKey.export({ format: "jwk" }), kid: "local", alg: "RS256" };
const access = "a".repeat(43);
const encode = value => Buffer.from(JSON.stringify(value)).toString("base64url");
function token(claims = {}, header = {}) {
  const iat = Math.floor(Date.now() / 1000);
  const data = encode({ kid: "local", alg: "RS256", typ: "JWT", ...header }) + "." +
    encode({ iss: config.issuer, aud: config.audience, sub: "east-alice",
      iat, exp: iat + 120, nonce: "nonce", ...claims });
  return data + "." + sign("RSA-SHA256", Buffer.from(data), privateKey).toString("base64url");
}

test("shares key lookup, consumes a callback once and limits unknown keys", async t => {
  const fetch = t.mock.method(globalThis, "fetch", async url => {
    assert.equal(url, config.issuer + "/keys");
    return Response.json({ keys: [jwk] });
  });
  const client = demoBackend(config);
  const verify = client.callback("nonce");
  const signed = token();
  const result = await Promise.allSettled([verify(signed), verify(signed),
    client.callback("nonce")(signed)]);
  assert.deepEqual(result.map(r => r.status), ["fulfilled", "rejected", "fulfilled"]);
  assert.deepEqual(result[0].value, { issuer: config.issuer, sub: "east-alice" });
  await assert.rejects(client.callback("nonce")(token({}, { kid: "other" })), /rejected/);
  assert.equal(fetch.mock.callCount(), 1);
});

test("rejects foreign claims, invalid time, tampering and algorithm substitution", async t => {
  t.mock.method(globalThis, "fetch", async () => Response.json({ keys: [jwk] }));
  const client = demoBackend(config);
  const now = Math.floor(Date.now() / 1000);
  for (const invalid of [token({ aud: "west-web" }), token({ iss: config.issuer + "/" }),
    token({ nonce: "wrong" }), token({ exp: now }), token({ iat: now + 60 }),
    token({ sub: "west-alice" }), token({}, { alg: "none" }),
    token().split(".").slice(0, 2).join(".") + ".AAAA", access]) {
    await assert.rejects(client.callback("nonce")(invalid), /rejected/);
  }
  assert.throws(() => demoBackend({ ...config, audience: "west-web" }));
  assert.throws(() => demoBackend({ ...config, issuer: config.issuer + "/.." }));
});

test("pins UserInfo, suppresses extra fields and rejects foreign subjects", async t => {
  const fetch = t.mock.method(globalThis, "fetch", async () =>
    Response.json({ sub: "east-alice", extra: "private" }));
  const client = demoBackend(config);
  assert.deepEqual(await client.userInfo(access), { issuer: config.issuer, sub: "east-alice" });
  assert.deepEqual(fetch.mock.calls[0].arguments.slice(0, 1), [config.issuer + "/userinfo"]);
  assert.equal(fetch.mock.calls[0].arguments[1].redirect, "error");
  fetch.mock.mockImplementation(async () => Response.json({ sub: "west-alice" }));
  await assert.rejects(client.userInfo(access), /denied/);
  await assert.rejects(client.userInfo(token()), /denied/);
  assert.equal(fetch.mock.callCount(), 2);
});

test("rejects ambiguity, outage and auth failure without leaking credentials", async t => {
  const fetch = t.mock.method(globalThis, "fetch", async () => Response.json({ keys: [jwk, jwk] }));
  const client = demoBackend(config);
  await assert.rejects(client.callback("nonce")(token()), /rejected/);
  fetch.mock.mockImplementation(async () => new Response(access, { status: 401 }));
  await assert.rejects(client.userInfo(access), /denied/);
  fetch.mock.mockImplementation(async () => { throw new Error(access); });
  await assert.rejects(client.userInfo(access), { message: "UserInfo unavailable or denied" });
});

test("bounds both calls on timeout", async t => {
  t.mock.method(globalThis, "fetch", (_, { signal }) => delay(500, null, { signal }));
  const client = demoBackend({ ...config, timeoutMs: 10 });
  await assert.rejects(client.userInfo(access), /denied/);
  await assert.rejects(client.callback("nonce")(token()), /rejected/);
});
