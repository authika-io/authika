-- Disposable fixture. Apply after migrations 0001 through 0003.
BEGIN;
CREATE TABLE demo_organizations (
    realm_id uuid NOT NULL REFERENCES realms(id),
    id uuid NOT NULL CHECK (id <> '00000000-0000-0000-0000-000000000000'),
    slug text COLLATE "C" NOT NULL CHECK (slug ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
    administrator_id uuid NOT NULL,
    state text NOT NULL DEFAULT 'active' CHECK (state IN ('active','disabled')),
    version bigint NOT NULL DEFAULT 0 CHECK (version >= 0),
    PRIMARY KEY (realm_id,id),
    UNIQUE (realm_id,slug),
    FOREIGN KEY (realm_id,administrator_id) REFERENCES users(realm_id,id)
);
CREATE TABLE demo_organization_invitations (
    realm_id uuid NOT NULL,
    organization_id uuid NOT NULL,
    user_id uuid NOT NULL,
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (realm_id,organization_id,user_id),
    FOREIGN KEY (realm_id,organization_id) REFERENCES demo_organizations(realm_id,id),
    FOREIGN KEY (realm_id,user_id) REFERENCES users(realm_id,id),
    CHECK (expires_at > issued_at AND expires_at <= issued_at + interval '7 days')
);
CREATE TABLE demo_organization_members (
    realm_id uuid NOT NULL,
    organization_id uuid NOT NULL,
    user_id uuid NOT NULL,
    PRIMARY KEY (realm_id,organization_id,user_id),
    FOREIGN KEY (realm_id,organization_id) REFERENCES demo_organizations(realm_id,id),
    FOREIGN KEY (realm_id,user_id) REFERENCES users(realm_id,id)
);
CREATE TABLE demo_organization_roles (
    realm_id uuid NOT NULL,
    organization_id uuid NOT NULL,
    role_id uuid NOT NULL CHECK (role_id <> '00000000-0000-0000-0000-000000000000'),
    PRIMARY KEY (realm_id,organization_id,role_id),
    FOREIGN KEY (realm_id,organization_id) REFERENCES demo_organizations(realm_id,id)
);
-- A grant cannot outlive membership or name a role of another organization.
CREATE TABLE demo_organization_role_grants (
    realm_id uuid NOT NULL,
    organization_id uuid NOT NULL,
    role_id uuid NOT NULL,
    user_id uuid NOT NULL,
    PRIMARY KEY (realm_id,organization_id,role_id,user_id),
    FOREIGN KEY (realm_id,organization_id,role_id)
        REFERENCES demo_organization_roles(realm_id,organization_id,role_id),
    FOREIGN KEY (realm_id,organization_id,user_id)
        REFERENCES demo_organization_members(realm_id,organization_id,user_id) ON DELETE CASCADE
);
CREATE TABLE demo_organization_events (
    realm_id uuid NOT NULL,
    organization_id uuid NOT NULL,
    version bigint NOT NULL,
    operation text NOT NULL CHECK (operation IN ('invite','accept','cancel','remove',
        'define_role','grant_role','revoke_role')),
    actor_id uuid NOT NULL,
    target_id uuid,
    role_id uuid,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (realm_id,organization_id,version),
    FOREIGN KEY (realm_id,organization_id) REFERENCES demo_organizations(realm_id,id)
);
CREATE FUNCTION demo_protect_organization_events() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'immutable demo events';
END;
$$;
CREATE TRIGGER demo_organization_events_immutable
BEFORE UPDATE OR DELETE OR TRUNCATE ON demo_organization_events
FOR EACH STATEMENT EXECUTE FUNCTION demo_protect_organization_events();
REVOKE ALL ON demo_organizations, demo_organization_invitations, demo_organization_members,
    demo_organization_roles, demo_organization_role_grants, demo_organization_events FROM PUBLIC;
COMMIT;
