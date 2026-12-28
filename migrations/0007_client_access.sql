BEGIN;

-- A client with a row here must authenticate at the token endpoint. The row is
-- never deleted, so a client cannot silently become public again.
CREATE TABLE client_secrets (
    realm_id uuid NOT NULL,
    client_id text COLLATE "C" NOT NULL,
    current_digest bytea NOT NULL CHECK (octet_length(current_digest) = 32),
    previous_digest bytea CHECK (octet_length(previous_digest) = 32),
    previous_until timestamptz CHECK (isfinite(previous_until)),
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (realm_id,client_id),
    FOREIGN KEY (realm_id,client_id) REFERENCES public_clients(realm_id,client_id),
    CHECK ((previous_digest IS NULL) = (previous_until IS NULL))
);

-- Where the browser may return after sign-out. The syntax is the same as for
-- callbacks in migration 0002.
CREATE TABLE client_logout_redirects (
    realm_id uuid NOT NULL,
    client_id text COLLATE "C" NOT NULL,
    redirect_uri text COLLATE "C" NOT NULL,
    PRIMARY KEY (realm_id,client_id,redirect_uri),
    FOREIGN KEY (realm_id,client_id) REFERENCES public_clients(realm_id,client_id),
    CONSTRAINT exact_logout_redirect CHECK (
        octet_length(redirect_uri) BETWEEN 1 AND 2048
        AND (
            redirect_uri ~ '^https://[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?([.][a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*[.][a-z]{2,63}/[a-zA-Z0-9._~/-]*$'
            OR (
                redirect_uri ~ '^http://127[.]0[.]0[.]1:[1-9][0-9]{0,4}/[a-zA-Z0-9._~/-]*$'
                AND substring(redirect_uri FROM '^http://127[.]0[.]0[.]1:([0-9]{1,5})/')::integer <= 65535
            )
        )
        AND redirect_uri !~ '/[.]{1,2}(/|$)'
    )
);

-- A refresh may ask for less than the grant (RFC 6749 section 6). Null means
-- that the current access token has the full granted scope.
ALTER TABLE session_grants ADD COLUMN access_scope text
    CHECK (access_scope IN ('openid','openid profile'));

REVOKE ALL ON client_secrets, client_logout_redirects FROM PUBLIC;

COMMIT;
