import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { demoClient } from "./index.mjs";

async function setup(patch = {}, adapters = {}) {
  const calls = [];
  const storage = {
    getItem() { return this.value ?? null; },
    setItem(key, value) { this.value = value; },
    removeItem() { delete this.value; },
  };
  const client = demoClient({
    realm: "east", storage,
    userinfo: async () => ({ sub: "alice" }),
    revoke: async () => true,
    exchange(url, form) {
      calls.push({ url, form });
      if (form.get("grant_type") === "refresh_token") {
        return adapters.rotate(form);
      }
      return { refresh_token: "r1", id_token: "fixture", token_type: "Bearer", access_token: "opaque" };
    },
    verifyIdToken(token, { issuer, audience, nonce, algorithm }) {
      assert.equal(token, "fixture");
      assert.equal(algorithm, "RS256");
      return { iss: issuer, aud: audience, nonce, sub: "alice",
        exp: Math.floor(Date.now() / 1000) + 60, ...patch };
    },
    ...adapters,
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
  const session = await first;
  assert.equal(session.subject, "alice");
  assert.equal(session.accessToken, "opaque");
  assert.deepEqual(JSON.parse(JSON.stringify(session)), { subject: "alice" });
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

test("refresh races coalesce and the next exchange uses the rotated token", async () => {
  let index = 1;
  const { client, href, calls } = await setup({}, {
    rotate(form) {
      assert.equal(form.get("refresh_token"), "r" + index);
      index++;
      return { token_type: "Bearer", access_token: "a" + index, refresh_token: "r" + index };
    },
  });
  const session = await client.callback(href);
  assert.deepEqual(await Promise.all([session.refresh(), session.refresh()]), ["a2", "a2"]);
  assert.equal(await session.refresh(), "a3");
  assert.equal(calls.length, 3);
  assert.equal(await session.status(), true);
});

test("logout racing refresh revokes only the newest token and stays closed", async () => {
  const revoked = [];
  const { client, href } = await setup({}, {
    rotate: () => ({ token_type: "Bearer", access_token: "new", refresh_token: "r2" }),
    revoke(url, token) { revoked.push(token); return true; },
  });
  const session = await client.callback(href);
  const rotating = session.refresh();
  await Promise.all([assert.rejects(rotating), session.logout(), session.logout()]);
  assert.deepEqual(revoked, ["new"]);
  assert.equal(await session.status(), false);
  assert.equal(session.accessToken, undefined);
  await assert.rejects(session.refresh());
});

test("failed rotation never retries a potentially consumed token", async () => {
  for (const rotate of [() => { throw new Error("timeout"); },
    () => ({ token_type: "Bearer", access_token: "new", refresh_token: "r1" })]) {
    const { client, href, calls } = await setup({}, { rotate });
    const session = await client.callback(href);
    await assert.rejects(session.refresh());
    await assert.rejects(session.refresh());
    assert.equal(session.accessToken, undefined);
    assert.equal(calls.length, 2);
  }
});

test("wrong subject fails status and logout failure still clears credentials", async () => {
  const { client, href } = await setup({}, {
    userinfo: () => ({ sub: "bob" }), revoke: () => false,
  });
  const session = await client.callback(href);
  await assert.rejects(session.status());
  await assert.rejects(session.logout());
  assert.equal(session.accessToken, undefined);
  assert.equal(await session.status(), false);
});
