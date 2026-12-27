-- Disposable fixture. Revisions only grow and rows are never deleted, so a
-- cached value can be matched to exactly one published constraint.
CREATE TABLE demo_client_policies (
    realm_id uuid NOT NULL REFERENCES realms(id),
    client_id uuid NOT NULL CHECK (client_id <> '00000000-0000-0000-0000-000000000000'),
    minimum integer CHECK (minimum BETWEEN 15 AND 256),
    revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
    PRIMARY KEY (realm_id,client_id)
);
REVOKE ALL ON demo_client_policies FROM PUBLIC;
