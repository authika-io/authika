import { createPublicKey, verify } from "node:crypto";

function requireValid(condition) {
  if (!condition) throw new Error("invalid input");
}

function decode(segment) {
  const bytes = Buffer.from(segment, "base64url");
  requireValid(bytes.toString("base64url") === segment);
  return bytes;
}

function parse(bytes) {
  return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
}

async function request(url, timeoutMs, access) {
  const response = await fetch(url, {
    redirect: "error",
    signal: AbortSignal.timeout(timeoutMs),
    headers: access ? { authorization: "Bearer " + access } : {},
  });
  const chunks = [];
  let size = 0;
  try {
    requireValid(response.status === 200);
    for await (const chunk of response.body) {
      size += chunk.length;
      requireValid(size <= 16384);
      chunks.push(chunk);
    }
    return parse(Buffer.concat(chunks));
  } finally {
    if (!response.bodyUsed) await response.body?.cancel();
  }
}

function importSigningKey({ keys }) {
  requireValid(Array.isArray(keys) && keys.length === 1);
  const [key] = keys;
  requireValid(key.kty === "RSA" && key.alg === "RS256" &&
    (key.use === undefined || key.use === "sig") && key.d === undefined &&
    typeof key.kid === "string" && key.kid.length > 0);
  const publicKey = createPublicKey({ format: "jwk", key });
  requireValid(publicKey.asymmetricKeyDetails.modulusLength >= 2048);
  return { kid: key.kid, publicKey };
}

// One client per trusted realm. No endpoint or key comes from a token.
export function demoBackend({ issuer, audience, timeoutMs = 2000 }) {
  const realm = ["east", "west"].find(name => issuer === "http://127.0.0.1:8081/" + name);
  requireValid(realm && audience === realm + "-web" &&
    Number.isInteger(timeoutMs) && timeoutMs > 0 && timeoutMs <= 10000);

  let cached;
  let pending;
  let retryAfter = 0;
  async function signingKey(kid) {
    const now = performance.now();
    if (cached?.kid === kid && now < cached.until) return cached.publicKey;
    if (!pending) {
      requireValid(now >= retryAfter);
      retryAfter = now + 5000;
      pending = request(issuer + "/keys", timeoutMs)
        .then(data => { cached = { ...importSigningKey(data), until: now + 60000 }; })
        .finally(() => { pending = undefined; });
    }
    await pending;
    requireValid(cached.kid === kid);
    return cached.publicKey;
  }

  return Object.freeze({
    // Bind this closure to one server-side authorization transaction.
    callback(expectedNonce) {
      requireValid(typeof expectedNonce === "string" && expectedNonce.length > 0 &&
        expectedNonce.length <= 256);
      let consumed = false;
      return async token => {
        try {
          requireValid(!consumed);
          consumed = true;
          requireValid(typeof token === "string" && token.length <= 8192);
          const parts = token.split(".");
          requireValid(parts.length === 3);
          const [header, payload, signature] = parts;
          const h = parse(decode(header));
          requireValid(h.alg === "RS256" && h.typ === "JWT" &&
            typeof h.kid === "string" && h.kid.length > 0 &&
            Object.keys(h).length === 3);
          const key = await signingKey(h.kid);
          requireValid(verify("RSA-SHA256", Buffer.from(header + "." + payload),
            key, decode(signature)));
          const c = parse(decode(payload));
          const now = Math.floor(Date.now() / 1000);
          requireValid(c.iss === issuer && c.aud === audience && c.nonce === expectedNonce &&
            c.sub === realm + "-alice" && Object.keys(c).length === 6 &&
            Number.isSafeInteger(c.iat) && Number.isSafeInteger(c.exp) &&
            c.iat <= now && now < c.exp && c.exp - c.iat <= 120);
          return { issuer, sub: c.sub };
        } catch {
          throw new Error("ID token rejected");
        }
      };
    },

    async userInfo(access) {
      try {
        requireValid(typeof access === "string" && /^[A-Za-z0-9_-]{43}$/.test(access));
        const result = await request(issuer + "/userinfo", timeoutMs, access);
        requireValid(result.sub === realm + "-alice");
        return { issuer, sub: result.sub };
      } catch {
        throw new Error("UserInfo unavailable or denied");
      }
    },
  });
}
