import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { demoClient } from "./index.mjs";

async function setup(patch = {}) {
  const calls = [];
  const storage = {
    getItem() { return this.value ?? null; },
    setItem(key, value) { this.value = value; },
    removeItem() { delete this.value; },
  };
  const client = demoClient({
    realm: "east", storage,
    exchange(url, form) {
      calls.push({ url, form });
      return { id_token: "fixture", token_type: "Bearer", access_token: "opaque" };
    },
    verifyIdToken(token, { issuer, audience, nonce, algorithm }) {
      assert.equal(token, "fixture");
      assert.equal(algorithm, "RS256");
      return { iss: issuer, aud: audience, nonce, sub: "alice",
        exp: Math.floor(Date.now() / 1000) + 60, ...patch };
    },
  });
  const auth = new URL(await client.authorize());
  const params = auth.searchParams;
  const response = new URL(params.get("redirect_uri"));
  response.search = new URLSearchParams({
    code: "synthetic", state: params.get("state"), iss: "http://127.0.0.1:8081/east",
  });
  return { client, calls, params, href: response.href, storage };
}

test("S256 exchange and simultaneous callback rejection", async () => {
  const { client, calls, params, href } = await setup();
  const first = client.callback(href);
  await assert.rejects(client.callback(href));
  assert.deepEqual(await first, { subject: "alice", accessToken: "opaque" });
  assert.equal(calls.length, 1);
  const { url, form } = calls[0];
  assert.equal(url, "http://127.0.0.1:8081/east/token");
  assert.equal(form.get("client_id"), "east-web");
  assert.equal(form.get("redirect_uri"), "http://127.0.0.1:9000/callback");
  assert.equal(params.get("code_challenge_method"), "S256");
  assert.equal(createHash("sha256").update(form.get("code_verifier")).digest("base64url"),
    params.get("code_challenge"));
});

test("reject callback substitution and ambiguity before exchange", async () => {
  const { client, calls, href } = await setup();
  for (const bad of [href.replace("9000", "9001"), href.replace("callback", "callback/"),
    href.replace("east", "west"), href.replace("state=", "state=x"), href + "&code=other",
    href + "&state=other", href + "&iss=other", href + "&error=denied", href + "#fragment"]) {
    await assert.rejects(client.callback(bad));
  }
  assert.equal(calls.length, 0);
});

test("expired transaction cannot be exchanged", async () => {
  const { client, storage, calls, href } = await setup();
  storage.value = JSON.stringify({ ...JSON.parse(storage.value), issued: Date.now() - 60000 });
  await assert.rejects(client.callback(href));
  assert.equal(calls.length, 0);
});

test("trusted verification is mandatory and failed callbacks stay consumed", async () => {
  assert.throws(() => demoClient({ realm: "east", storage: {}, exchange() {} }));
  for (const patch of [{ iss: "other" }, { aud: "west-web" }, { exp: 0 }, { nonce: "other" }]) {
    const { client, calls, href } = await setup(patch);
    await assert.rejects(client.callback(href));
    await assert.rejects(client.callback(href));
    assert.equal(calls.length, 1);
  }
});
