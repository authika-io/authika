-- Disposable fixture. Provision confidential registrations through a trusted operator.
BEGIN;
CREATE TABLE demo_confidential_clients (
    realm_id uuid NOT NULL REFERENCES realms(id),
    client_id uuid NOT NULL CHECK (client_id <> '00000000-0000-0000-0000-000000000000'),
    manager_id uuid NOT NULL,
    enabled boolean NOT NULL DEFAULT true,
    revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
    current_digest bytea CHECK (octet_length(current_digest) = 32),
    previous_digest bytea CHECK (octet_length(previous_digest) = 32),
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    previous_until timestamptz,
    PRIMARY KEY (realm_id,client_id),
    FOREIGN KEY (realm_id,manager_id) REFERENCES users(realm_id,id),
    CHECK ((previous_digest IS NULL) = (previous_until IS NULL)),
    CHECK (previous_until IS NULL OR (current_digest IS NOT NULL AND
           previous_until > changed_at AND previous_until <= changed_at + interval '300 seconds'))
);
CREATE TABLE demo_client_audit (
    realm_id uuid NOT NULL,
    client_id uuid NOT NULL,
    revision bigint NOT NULL,
    actor_id uuid NOT NULL,
    operation text NOT NULL CHECK (operation IN ('rotate','revoke')),
    occurred_at timestamptz NOT NULL,
    PRIMARY KEY (realm_id,client_id,revision),
    FOREIGN KEY (realm_id,client_id) REFERENCES demo_confidential_clients(realm_id,client_id)
);
REVOKE ALL ON demo_client_audit, demo_confidential_clients FROM PUBLIC;
CREATE FUNCTION demo_protect_audit() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'immutable demo audit';
END;
$$;
CREATE TRIGGER demo_audit_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON demo_client_audit
FOR EACH STATEMENT EXECUTE FUNCTION demo_protect_audit();
COMMIT;
