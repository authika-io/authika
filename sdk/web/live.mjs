// Test-only Node adapters for the loopback example. Never pass tokens in argv.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { demoClient } from "./index.mjs";

async function request(url, options = {}) {
  const response = await fetch(url, { redirect: "error", ...options });
  assert.equal(response.status, 200);
  return response.json();
}

for (const realm of ["east", "west"]) {
  const issuer = "http://127.0.0.1:8081/" + realm;
  const { keys } = await request(issuer + "/keys");
  assert.equal(keys.length, 1);
  const transactions = new Map();
  const client = demoClient({
    realm,
    storage: {
      getItem: key => transactions.get(key) ?? null,
      setItem: (key, value) => transactions.set(key, value),
      removeItem: key => transactions.delete(key),
    },
    exchange(url, body) {
      assert.equal(url, issuer + "/token");
      return request(url, { method: "POST", body });
    },
    async userinfo(url, access) {
      assert.equal(url, issuer + "/userinfo");
      return request(url, { headers: { Authorization: "Bearer " + access } });
    },
    async revoke(url, access) {
      assert.equal(url, issuer + "/logout");
      const response = await fetch(url, {
        method: "POST", headers: { Authorization: "Bearer " + access }, redirect: "error",
      });
      return response.status === 204;
    },
    verifyIdToken(token, expected) {
      const verifier = spawnSync("python3", ["-c", `
import json, sys, jwt
data = json.load(sys.stdin)
expected = data["expected"]
claims = jwt.decode(data["token"], jwt.PyJWK.from_dict(data["key"]).key,
                    algorithms=["RS256"], issuer=expected["issuer"],
                    audience=expected["audience"],
                    options={"require": ["exp", "iat", "sub", "nonce"]})
if claims["nonce"] != expected["nonce"]:
    raise ValueError("invalid nonce")
print(json.dumps(claims))
`], { input: JSON.stringify({ token, expected, key: keys[0] }), encoding: "utf8" });
      assert.equal(verifier.status, 0, "PyJWT failed to verify the demo token");
      return JSON.parse(verifier.stdout);
    },
  });
  const result = await fetch(await client.authorize(), { redirect: "manual" });
  assert.equal(result.status, 303);
  const callback = result.headers.get("location");
  const session = await client.callback(callback);
  await assert.rejects(client.callback(callback));
  assert.equal(session.subject, realm + "-alice");
  assert.equal(await session.status(), true);
  const old = session.accessToken;
  const [first, second] = await Promise.all([session.refresh(), session.refresh()]);
  assert.ok(first === second && first !== old);
  assert.equal(await session.status(), true);
  async function rejected(token) {
    const headers = { Authorization: "Bearer " + token };
    assert.equal((await fetch(issuer + "/userinfo", { headers, redirect: "error" })).status, 401);
  }
  await rejected(old);
  await session.logout();
  assert.equal(await session.status(), false);
  await assert.rejects(session.refresh());
  await rejected(first);
  console.log(realm + " callback, signature, replay, rotation, status and logout passed");
}
