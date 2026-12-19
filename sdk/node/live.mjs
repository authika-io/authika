import assert from "node:assert/strict";
import { demoBackend } from "./index.mjs";

let input = "";
for await (const chunk of process.stdin) input += chunk;
const { issuer, audience, nonce, id_token, access_token } = JSON.parse(input);
const client = demoBackend({ issuer, audience });
const verify = client.callback(nonce);
const identity = await verify(id_token);
assert.deepEqual(await client.userInfo(access_token), identity);
await assert.rejects(verify(id_token), /rejected/);
console.log("Node demo callback and UserInfo passed");
