BEGIN;

-- Accounts that move from an old identity system when their owner signs in.
-- docs/first-login.md describes the flow. A realm accepts one source, and only
-- while its row here is enabled.
CREATE TABLE legacy_sources (
    realm_id uuid PRIMARY KEY REFERENCES realms(id),
    issuer text COLLATE "C" NOT NULL CHECK (issuer ~ '^https://' AND octet_length(issuer) <= 512),
    client_id text COLLATE "C" NOT NULL CHECK (octet_length(client_id) BETWEEN 1 AND 128),
    enabled boolean NOT NULL DEFAULT true
);

-- The permanent subject of the source selects the account, never a name.
CREATE TABLE legacy_links (
    realm_id uuid NOT NULL,
    issuer text COLLATE "C" NOT NULL,
    subject text COLLATE "C" NOT NULL CHECK (octet_length(subject) BETWEEN 1 AND 128),
    user_id uuid NOT NULL,
    linked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    -- Digest of a one-time secret for a person whose old password is too weak
    -- to keep. It lets them choose a new one right after the check.
    proof_digest bytea CHECK (octet_length(proof_digest) = 32),
    proof_until timestamptz,
    PRIMARY KEY (realm_id,issuer,subject),
    UNIQUE (realm_id,user_id),
    UNIQUE (realm_id,proof_digest),
    FOREIGN KEY (realm_id,user_id) REFERENCES users(realm_id,id) ON DELETE CASCADE,
    CHECK ((proof_digest IS NULL) = (proof_until IS NULL))
);

REVOKE ALL ON legacy_sources, legacy_links FROM PUBLIC;

COMMIT;
