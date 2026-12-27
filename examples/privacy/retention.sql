-- Disposable fixture after migrations 0001-0003. No public grants.
-- Promote to a reviewed migration before any real identity is stored.
BEGIN;
CREATE TABLE privacy_policies (
    realm_id uuid PRIMARY KEY REFERENCES realms(id),
    session_days integer NOT NULL CHECK (session_days BETWEEN 1 AND 3650),
    grace_days integer NOT NULL CHECK (grace_days BETWEEN 1 AND 30)
);
CREATE TABLE privacy_erasures (
    realm_id uuid NOT NULL,
    user_id uuid NOT NULL,
    requested_by uuid NOT NULL CHECK (requested_by <> '00000000-0000-0000-0000-000000000000'),
    requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    due_at timestamptz NOT NULL CHECK (due_at > requested_at),
    PRIMARY KEY (realm_id,user_id),
    FOREIGN KEY (realm_id,user_id) REFERENCES users(realm_id,id)
);
-- Holds and tombstones outlive the account. They carry opaque identifiers only.
CREATE TABLE privacy_holds (
    realm_id uuid NOT NULL REFERENCES realms(id),
    hold_id uuid NOT NULL CHECK (hold_id <> '00000000-0000-0000-0000-000000000000'),
    user_id uuid NOT NULL,
    placed_by uuid NOT NULL,
    placed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    released_by uuid,
    released_at timestamptz,
    PRIMARY KEY (realm_id,hold_id),
    CHECK ((released_by IS NULL) = (released_at IS NULL)),
    CHECK (released_by <> placed_by)
);
CREATE INDEX privacy_active_holds ON privacy_holds (realm_id,user_id) WHERE released_at IS NULL;
CREATE TABLE privacy_tombstones (
    realm_id uuid NOT NULL REFERENCES realms(id),
    user_id uuid NOT NULL,
    erased_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (realm_id,user_id)
);
-- An import or replayed request must not bring an erased identifier back.
CREATE FUNCTION privacy_reject_reuse() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM privacy_tombstones
               WHERE realm_id = NEW.realm_id AND user_id = NEW.id) THEN
        RAISE EXCEPTION 'erased identifier';
    END IF;
    RETURN NEW;
END$$;
CREATE TRIGGER privacy_no_reuse BEFORE INSERT ON users
FOR EACH ROW EXECUTE FUNCTION privacy_reject_reuse();
REVOKE ALL ON privacy_policies, privacy_erasures, privacy_holds, privacy_tombstones FROM PUBLIC;
COMMIT;
