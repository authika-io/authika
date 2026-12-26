-- Disposable fixture after migrations 0001-0003. No public grants.
BEGIN;
CREATE TABLE demo_registration (
    realm_id uuid PRIMARY KEY REFERENCES realms(id),
    registration_open boolean NOT NULL DEFAULT false,
    minimum integer NOT NULL CHECK (minimum BETWEEN 15 AND 256)
);
CREATE TABLE demo_accounts (
    realm_id uuid NOT NULL,
    user_id uuid NOT NULL,
    destination uuid NOT NULL CHECK (destination <> '00000000-0000-0000-0000-000000000000'),
    verified boolean NOT NULL DEFAULT false,
    revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
    minimum integer NOT NULL CHECK (minimum BETWEEN 15 AND 256),
    hashes text[] NOT NULL CHECK (cardinality(hashes) BETWEEN 1 AND 4),
    proof bytea CHECK (octet_length(proof)=32),
    issued_at timestamptz,
    CHECK ((proof IS NULL) = (issued_at IS NULL)),
    PRIMARY KEY (realm_id,user_id),
    UNIQUE (realm_id,destination),
    FOREIGN KEY (realm_id,user_id) REFERENCES users(realm_id,id)
);
REVOKE ALL ON demo_accounts, demo_registration FROM PUBLIC;
COMMIT;
