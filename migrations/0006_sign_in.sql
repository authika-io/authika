BEGIN;

-- Storage for interactive sign-in. docs/sign-in-service.md describes the flow.
-- Secrets are kept only as Argon2id verifiers or SHA-256 digests of 32 random
-- bytes. No role receives a grant here.
CREATE TABLE user_passwords (
    realm_id uuid NOT NULL,
    user_id uuid NOT NULL,
    revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
    minimum integer NOT NULL CHECK (minimum BETWEEN 15 AND 256),
    -- Current verifier first, then up to three earlier ones.
    hashes text[] NOT NULL CHECK (cardinality(hashes) BETWEEN 1 AND 4),
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (realm_id,user_id),
    FOREIGN KEY (realm_id,user_id) REFERENCES users(realm_id,id) ON DELETE CASCADE
);

-- One signed-in browser. Client sessions started from it are separate rows in
-- auth_sessions, linked through session_grants.
CREATE TABLE browser_sessions (
    realm_id uuid NOT NULL,
    browser_id uuid NOT NULL CHECK (browser_id <> '00000000-0000-0000-0000-000000000000'),
    user_id uuid NOT NULL,
    token_digest bytea NOT NULL CHECK (octet_length(token_digest) = 32),
    authenticated_at timestamptz NOT NULL CHECK (isfinite(authenticated_at)),
    last_activity timestamptz NOT NULL,
    idle_seconds integer NOT NULL CHECK (idle_seconds > 0),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at)),
    revoked boolean NOT NULL DEFAULT false,
    PRIMARY KEY (realm_id,browser_id),
    UNIQUE (realm_id,token_digest),
    FOREIGN KEY (realm_id,user_id) REFERENCES users(realm_id,id) ON DELETE CASCADE,
    CHECK (last_activity >= authenticated_at AND last_activity < expires_at)
);
CREATE INDEX browser_sessions_open_user ON browser_sessions (realm_id,user_id) WHERE NOT revoked;

-- One row per client session: its authorization code, the request the code is
-- bound to and the digest of the current access token.
CREATE TABLE session_grants (
    realm_id uuid NOT NULL,
    session_id uuid NOT NULL,
    browser_id uuid NOT NULL,
    client_id text COLLATE "C" NOT NULL,
    redirect_uri text COLLATE "C" NOT NULL,
    scope text NOT NULL CHECK (scope IN ('openid','openid profile')),
    nonce text CHECK (octet_length(nonce) BETWEEN 1 AND 512),
    challenge bytea NOT NULL CHECK (octet_length(challenge) = 32),
    code_digest bytea NOT NULL CHECK (octet_length(code_digest) = 32),
    issued_at timestamptz NOT NULL,
    redeemed boolean NOT NULL DEFAULT false,
    access_digest bytea CHECK (octet_length(access_digest) = 32),
    access_until timestamptz,
    PRIMARY KEY (realm_id,session_id),
    UNIQUE (realm_id,code_digest),
    UNIQUE (realm_id,access_digest),
    FOREIGN KEY (realm_id,session_id) REFERENCES auth_sessions(realm_id,session_id) ON DELETE CASCADE,
    FOREIGN KEY (realm_id,browser_id) REFERENCES browser_sessions(realm_id,browser_id) ON DELETE CASCADE,
    FOREIGN KEY (realm_id,client_id,redirect_uri)
        REFERENCES client_redirects(realm_id,client_id,redirect_uri),
    CHECK ((access_digest IS NULL) = (access_until IS NULL)),
    CHECK (access_digest IS NULL OR redeemed)
);
CREATE INDEX session_grants_browser ON session_grants (realm_id,browser_id);

-- Spent tokens stay until the session is deleted, so a replay is recognized.
CREATE TABLE refresh_tokens (
    realm_id uuid NOT NULL,
    token_digest bytea NOT NULL CHECK (octet_length(token_digest) = 32),
    session_id uuid NOT NULL,
    spent boolean NOT NULL DEFAULT false,
    PRIMARY KEY (realm_id,token_digest),
    FOREIGN KEY (realm_id,session_id) REFERENCES auth_sessions(realm_id,session_id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX refresh_tokens_current ON refresh_tokens (realm_id,session_id) WHERE NOT spent;
CREATE INDEX refresh_tokens_session ON refresh_tokens (realm_id,session_id);

-- Failure budgets. A login name maps to one of 4096 buckets, so unknown names
-- cannot grow this table and are treated like known ones.
CREATE TABLE sign_in_budgets (
    realm_id uuid NOT NULL REFERENCES realms(id),
    bucket integer NOT NULL CHECK (bucket BETWEEN 0 AND 4095),
    opened_at timestamptz NOT NULL,
    attempts integer NOT NULL CHECK (attempts BETWEEN 0 AND 10),
    PRIMARY KEY (realm_id,bucket)
);

-- Disabling an account already revokes its client sessions. Its browsers must
-- not survive a later reactivation either.
CREATE FUNCTION end_browser_sessions() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    UPDATE browser_sessions SET revoked = true
      WHERE realm_id = NEW.realm_id AND user_id = NEW.id AND NOT revoked;
    RETURN NULL;
END$$;
CREATE TRIGGER users_end_browser_sessions AFTER UPDATE OF state ON users
FOR EACH ROW WHEN (NEW.state = 'disabled' AND OLD.state <> 'disabled')
EXECUTE FUNCTION end_browser_sessions();

-- Revocation is final and the identity of a browser session never changes.
CREATE FUNCTION guard_browser_session() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF OLD.revoked
       OR (NEW.realm_id, NEW.browser_id, NEW.user_id, NEW.token_digest,
           NEW.authenticated_at, NEW.idle_seconds, NEW.expires_at)
          IS DISTINCT FROM
          (OLD.realm_id, OLD.browser_id, OLD.user_id, OLD.token_digest,
           OLD.authenticated_at, OLD.idle_seconds, OLD.expires_at)
       OR NEW.last_activity < OLD.last_activity THEN
        RAISE EXCEPTION 'invalid browser session update';
    END IF;
    RETURN NEW;
END$$;
CREATE TRIGGER browser_session_guard BEFORE UPDATE ON browser_sessions
FOR EACH ROW EXECUTE FUNCTION guard_browser_session();

REVOKE ALL ON FUNCTION end_browser_sessions(), guard_browser_session() FROM PUBLIC;
REVOKE ALL ON user_passwords, browser_sessions, session_grants, refresh_tokens, sign_in_budgets FROM PUBLIC;

COMMIT;
