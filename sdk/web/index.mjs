// Fixed loopback demo profile. Never derive endpoints from callback parameters.
const redirect = "http://127.0.0.1:9000/callback";
const lifetime = 60_000;

function check(condition) {
  if (!condition) throw new Error("Invalid demo authorization");
}

function encode(bytes) {
  return btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function random() {
  return encode(crypto.getRandomValues(new Uint8Array(32)));
}

export function demoClient({ realm, exchange, verifyIdToken, userinfo, revoke, storage = sessionStorage }) {
  check(["east", "west"].includes(realm));
  check(typeof exchange === "function" && typeof verifyIdToken === "function");
  check(typeof userinfo === "function" && typeof revoke === "function");
  const issuer = "http://127.0.0.1:8081/" + realm;
  const client = realm + "-web";
  const key = "authika.demo." + realm;

  async function authorize() {
    const verifier = random();
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
    const state = random();
    const nonce = random();
    const url = new URL(issuer + "/authorize");
    url.search = new URLSearchParams({
      client_id: client, redirect_uri: redirect, response_type: "code", scope: "openid",
      state, nonce, code_challenge_method: "S256", code_challenge: encode(new Uint8Array(digest)),
    });
    storage.setItem(key, JSON.stringify({ state, nonce, verifier, issued: Date.now() }));
    return url.href;
  }

  async function callback(href) {
    check(typeof href === "string" && href.startsWith(redirect + "?") && !href.includes("#"));
    const params = new URL(href).searchParams;
    for (const name of ["code", "state", "iss"]) {
      check(params.getAll(name).length === 1 && params.get(name));
    }
    check(!params.has("error") && params.get("iss") === issuer);
    const tx = JSON.parse(storage.getItem(key));
    check(tx && tx.state === params.get("state"));
    // Claim synchronously before any network call, even if exchange later fails.
    storage.removeItem(key);
    const age = Date.now() - tx.issued;
    check(Number.isSafeInteger(tx.issued) && age >= 0 && age < lifetime);
    for (const value of [tx.state, tx.nonce, tx.verifier]) {
      check(typeof value === "string" && /^[A-Za-z0-9_-]{43}$/.test(value));
    }
    const tokens = await exchange(issuer + "/token", new URLSearchParams({
      grant_type: "authorization_code", client_id: client, code: params.get("code"),
      code_verifier: tx.verifier, redirect_uri: redirect,
    }));
    check(typeof tokens?.id_token === "string" && tokens.id_token.length > 0);
    const claims = await verifyIdToken(tokens.id_token, {
      issuer, audience: client, nonce: tx.nonce, algorithm: "RS256",
    });
    check(claims?.iss === issuer && claims.aud === client && claims.nonce === tx.nonce);
    check(typeof claims.sub === "string" && claims.sub.length > 0);
    check(Number.isSafeInteger(claims.exp) && claims.exp > Date.now() / 1000);
    return session(claims.sub, tokens);
  }

  function session(subject, initial) {
    let access, renewal, rotating, closing;
    function install(tokens) {
      check(tokens?.token_type === "Bearer");
      check(typeof tokens.access_token === "string" && tokens.access_token.length > 0);
      check(typeof tokens.refresh_token === "string" && tokens.refresh_token.length > 0);
      check(tokens.refresh_token !== renewal && tokens.access_token !== access);
      access = tokens.access_token;
      renewal = tokens.refresh_token;
    }
    install(initial);

    function clear() {
      access = renewal = undefined;
    }

    async function refresh() {
      check(access && !closing);
      if (!rotating) {
        rotating = Promise.resolve().then(async () => {
          try {
            const tokens = await exchange(issuer + "/token", new URLSearchParams({
              grant_type: "refresh_token", client_id: client, refresh_token: renewal,
            }));
            install(tokens);
          } catch (error) {
            // An ambiguous outcome may already have consumed the old token.
            clear();
            throw error;
          } finally {
            rotating = undefined;
          }
        });
      }
      await rotating;
      check(access && !closing);
      return access;
    }

    async function status() {
      if (closing || !access) return false;
      if (rotating) await rotating;
      if (closing || !access) return false;
      const current = access;
      const profile = await userinfo(issuer + "/userinfo", current);
      if (closing || rotating || current !== access) return false;
      if (profile === null) return false; // An expired access token may still be renewed.
      check(profile?.sub === subject);
      return true;
    }

    function logout() {
      if (!closing) {
        closing = Promise.resolve().then(async () => {
          try {
            if (rotating) await rotating;
            check(access);
            check(await revoke(issuer + "/logout", access) === true);
          } finally {
            clear();
          }
        });
      }
      return closing;
    }

    const handle = { subject, refresh, status, logout };
    Object.defineProperty(handle, "accessToken", {
      get() { return closing || rotating ? undefined : access; },
    });
    return Object.freeze(handle);
  }

  return { authorize, callback };
}
