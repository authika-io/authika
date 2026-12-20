BEGIN;

-- Store internal identifiers only. No bearer credentials or refresh material.
CREATE TABLE auth_sessions (
    realm_id uuid NOT NULL,
    session_id uuid NOT NULL CHECK (session_id <> '00000000-0000-0000-0000-000000000000'),
    user_id uuid NOT NULL,
    client_id text COLLATE "C" NOT NULL,
    issued_at timestamptz NOT NULL CHECK (isfinite(issued_at)),
    last_activity timestamptz NOT NULL,
    idle_seconds integer NOT NULL CHECK (idle_seconds > 0),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at)),
    revoked boolean NOT NULL DEFAULT false,
    version bigint NOT NULL DEFAULT 0 CHECK (version >= 0),
    PRIMARY KEY (realm_id, session_id),
    FOREIGN KEY (realm_id, user_id) REFERENCES users(realm_id, id),
    FOREIGN KEY (realm_id, client_id) REFERENCES public_clients(realm_id, client_id),
    CHECK (last_activity >= issued_at AND last_activity < expires_at),
    CHECK (expires_at >= issued_at + idle_seconds * interval '1 second')
);

-- Statement-time eligibility for scoped reads. Never return credentials.
CREATE VIEW active_sessions AS
SELECT s.realm_id, s.session_id, s.user_id, s.client_id, s.version,
       least(s.expires_at, s.last_activity + s.idle_seconds * interval '1 second') AS valid_until
FROM auth_sessions s
JOIN realms r ON r.id = s.realm_id
JOIN users u ON u.realm_id = s.realm_id AND u.id = s.user_id
JOIN public_clients c ON c.realm_id = s.realm_id AND c.client_id = s.client_id
WHERE r.state = 'active' AND u.state = 'active' AND c.state = 'active'
  AND NOT s.revoked AND statement_timestamp() >= s.last_activity
  AND statement_timestamp() < s.expires_at
  AND statement_timestamp() < s.last_activity + s.idle_seconds * interval '1 second';

CREATE FUNCTION guard_session_update() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF OLD.revoked OR NEW.version <> OLD.version + 1
       OR (NEW.realm_id, NEW.session_id, NEW.user_id, NEW.client_id,
           NEW.issued_at, NEW.idle_seconds, NEW.expires_at)
          IS DISTINCT FROM
          (OLD.realm_id, OLD.session_id, OLD.user_id, OLD.client_id,
           OLD.issued_at, OLD.idle_seconds, OLD.expires_at)
       OR NEW.last_activity < OLD.last_activity
       OR (NEW.revoked AND NEW.last_activity <> OLD.last_activity)
       OR (NOT NEW.revoked AND
           (NEW.last_activity >= OLD.last_activity + OLD.idle_seconds * interval '1 second'
            OR NEW.last_activity > clock_timestamp())) THEN
        RAISE EXCEPTION 'Invalid session transition';
    END IF;
    RETURN NEW;
END$$;

CREATE TRIGGER session_transition BEFORE UPDATE ON auth_sessions
FOR EACH ROW EXECUTE FUNCTION guard_session_update();

-- A trusted caller supplies the complete authenticated binding. Lock the row
-- before sampling time so a delayed refresh cannot extend an expired session.
CREATE FUNCTION change_session(r uuid, sid uuid, u uuid, c text, expected bigint, invalidate boolean)
RETURNS boolean LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
DECLARE
    s auth_sessions%ROWTYPE;
    sampled timestamptz;
BEGIN
    SELECT * INTO s FROM auth_sessions
      WHERE realm_id = r AND session_id = sid AND user_id = u AND client_id = c
      FOR UPDATE;
    IF NOT FOUND OR invalidate IS NULL THEN RETURN false; END IF;
    IF invalidate THEN
        IF NOT s.revoked THEN
            UPDATE auth_sessions SET revoked = true, version = version + 1
              WHERE realm_id = r AND session_id = sid;
        END IF;
        RETURN true;
    END IF;
    IF s.revoked OR expected IS DISTINCT FROM s.version THEN RETURN false; END IF;
    PERFORM 1 FROM realms a
        JOIN users b ON b.realm_id = a.id
        JOIN public_clients d ON d.realm_id = a.id
        WHERE a.id = r AND b.id = u AND d.client_id = c
          AND a.state = 'active' AND b.state = 'active' AND d.state = 'active'
        FOR SHARE OF a, b, d;
    IF NOT FOUND THEN RETURN false; END IF;
    sampled := clock_timestamp();
    IF sampled < s.last_activity OR sampled >= s.expires_at
       OR sampled >= s.last_activity + s.idle_seconds * interval '1 second'
       THEN RETURN false; END IF;
    UPDATE auth_sessions SET last_activity = sampled, version = version + 1
      WHERE realm_id = r AND session_id = sid;
    RETURN true;
END$$;

REVOKE ALL ON FUNCTION change_session(uuid, uuid, uuid, text, bigint, boolean) FROM PUBLIC;

COMMIT;
