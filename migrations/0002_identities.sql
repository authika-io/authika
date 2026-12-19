BEGIN;

CREATE TABLE users (
    realm_id uuid NOT NULL REFERENCES realms(id),
    id uuid NOT NULL CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid),
    login text COLLATE "C" NOT NULL CHECK (login ~ '^[a-z0-9][a-z0-9._-]{0,62}$'),
    state text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'disabled')),
    PRIMARY KEY (realm_id, id),
    CONSTRAINT users_realm_login_key UNIQUE (realm_id, login)
);

CREATE TABLE public_clients (
    realm_id uuid NOT NULL REFERENCES realms(id),
    client_id text COLLATE "C" NOT NULL CHECK (client_id ~ '^[a-z0-9][a-z0-9._-]{0,62}$'),
    state text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'disabled')),
    PRIMARY KEY (realm_id, client_id)
);

CREATE TABLE client_redirects (
    realm_id uuid NOT NULL,
    client_id text COLLATE "C" NOT NULL,
    redirect_uri text COLLATE "C" NOT NULL,
    PRIMARY KEY (realm_id, client_id, redirect_uri),
    FOREIGN KEY (realm_id, client_id) REFERENCES public_clients(realm_id, client_id),
    -- Deliberately narrow callback syntax. Do not normalize on lookup.
    CONSTRAINT exact_callback CHECK (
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

-- A matching row is a registration check, never proof of authentication.
CREATE VIEW active_identities AS
SELECT r.id AS realm_id, u.id AS user_id, u.login, c.client_id, d.redirect_uri
FROM realms r
JOIN users u ON u.realm_id = r.id
JOIN public_clients c ON c.realm_id = r.id
JOIN client_redirects d ON d.realm_id = c.realm_id AND d.client_id = c.client_id
WHERE r.state = 'active' AND u.state = 'active' AND c.state = 'active';

COMMIT;
