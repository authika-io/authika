-- Disposable fixture after migrations 0001-0003. No public grants.
-- Proposed shape for a reviewed schema migration, never a production install.
BEGIN;
-- One duty per person and realm keeps proposal, review and operation separate.
CREATE TABLE demo_migration_operators (
    realm_id uuid NOT NULL,
    user_id uuid NOT NULL,
    duty text NOT NULL CHECK (duty IN ('propose', 'review', 'operate', 'audit')),
    PRIMARY KEY (realm_id, user_id),
    FOREIGN KEY (realm_id, user_id) REFERENCES users(realm_id, id)
);
CREATE TABLE demo_migration_jobs (
    realm_id uuid NOT NULL REFERENCES realms(id),
    id uuid NOT NULL CHECK (id <> '00000000-0000-0000-0000-000000000000'),
    issuer text COLLATE "C" NOT NULL,
    inventory bytea NOT NULL CHECK (octet_length(inventory) = 32),
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    state text NOT NULL DEFAULT 'proposed'
        CHECK (state IN ('proposed', 'approved', 'applied', 'rolled_back')),
    requester uuid NOT NULL,
    reviewer uuid CHECK (reviewer <> requester),
    -- Transaction that created every resource of this job.
    receipt bigint,
    CHECK ((state = 'proposed') = (reviewer IS NULL)),
    CHECK ((state IN ('applied', 'rolled_back')) = (receipt IS NOT NULL)),
    PRIMARY KEY (realm_id, id)
);
CREATE TABLE demo_migration_rows (
    realm_id uuid NOT NULL,
    job_id uuid NOT NULL,
    ordinal bigint NOT NULL,
    kind text COLLATE "C" NOT NULL CHECK (kind IN ('user', 'client')),
    source text COLLATE "C" NOT NULL,
    target text COLLATE "C" NOT NULL,
    value text COLLATE "C" NOT NULL,
    PRIMARY KEY (realm_id, job_id, ordinal),
    UNIQUE (realm_id, job_id, kind, source),
    UNIQUE (realm_id, job_id, kind, target),
    FOREIGN KEY (realm_id, job_id) REFERENCES demo_migration_jobs(realm_id, id)
);
-- The immutable source subject selects the account. A login never does.
CREATE TABLE demo_migration_links (
    realm_id uuid NOT NULL,
    issuer text COLLATE "C" NOT NULL,
    source text COLLATE "C" NOT NULL,
    user_id uuid NOT NULL,
    PRIMARY KEY (realm_id, issuer, source),
    UNIQUE (realm_id, user_id),
    FOREIGN KEY (realm_id, user_id) REFERENCES users(realm_id, id)
);
-- Missing or disabled means no first login can create an account.
CREATE TABLE demo_migration_jit (
    realm_id uuid PRIMARY KEY REFERENCES realms(id),
    issuer text COLLATE "C" NOT NULL,
    verifier uuid NOT NULL CHECK (verifier <> '00000000-0000-0000-0000-000000000000'),
    enabled boolean NOT NULL,
    reviewer uuid NOT NULL
);
-- Fixed vocabulary only. No source identifiers, logins, callbacks or digests.
CREATE TABLE demo_migration_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    realm_id uuid NOT NULL REFERENCES realms(id),
    at timestamptz NOT NULL DEFAULT clock_timestamp(),
    job_id uuid,
    actor uuid, -- Absent when the caller belongs to another realm.
    action text NOT NULL CHECK (action IN
        ('propose', 'view', 'approve', 'apply', 'rollback', 'history', 'configure', 'first_login')),
    outcome text NOT NULL CHECK (outcome IN
        ('committed', 'replayed', 'invalid', 'denied', 'stale', 'conflict', 'changed',
         'referenced', 'unavailable')),
    users integer NOT NULL DEFAULT 0 CHECK (users >= 0),
    clients integer NOT NULL DEFAULT 0 CHECK (clients >= 0)
);
CREATE INDEX demo_migration_events_realm ON demo_migration_events (realm_id, id);
CREATE FUNCTION demo_migration_events_append_only() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'Migration events are append only';
END$$;
CREATE TRIGGER append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON demo_migration_events
FOR EACH STATEMENT EXECUTE FUNCTION demo_migration_events_append_only();
REVOKE ALL ON demo_migration_operators, demo_migration_jobs, demo_migration_rows,
    demo_migration_links, demo_migration_jit, demo_migration_events FROM PUBLIC;
COMMIT;
