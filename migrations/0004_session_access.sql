BEGIN;

-- Bulk revocation and account disablement select one user's open sessions.
-- The predicate keeps ended sessions out. Refresh changes no indexed column,
-- so it stays eligible for a heap-only update.
CREATE INDEX auth_sessions_open_user ON auth_sessions (realm_id, user_id) WHERE NOT revoked;

-- Same contract as 0003 with one lock order everywhere: realm, user and client
-- first, then the session. The previous version locked the session first and
-- could deadlock with a transaction that locked the user, then its sessions.
CREATE OR REPLACE FUNCTION change_session(r uuid, sid uuid, u uuid, c text, expected bigint, invalidate boolean)
RETURNS boolean LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
DECLARE
    s auth_sessions%ROWTYPE;
    sampled timestamptz;
BEGIN
    IF invalidate IS NULL THEN RETURN false; END IF;
    -- Revocation must also work for disabled parents and needs no parent lock.
    IF NOT invalidate THEN
        PERFORM 1 FROM realms a
            JOIN users b ON b.realm_id = a.id
            JOIN public_clients d ON d.realm_id = a.id
            WHERE a.id = r AND b.id = u AND d.client_id = c
              AND a.state = 'active' AND b.state = 'active' AND d.state = 'active'
            FOR SHARE OF a, b, d;
        IF NOT FOUND THEN RETURN false; END IF;
    END IF;
    SELECT * INTO s FROM auth_sessions
      WHERE realm_id = r AND session_id = sid AND user_id = u AND client_id = c
      FOR UPDATE;
    IF NOT FOUND THEN RETURN false; END IF;
    IF invalidate THEN
        IF NOT s.revoked THEN
            UPDATE auth_sessions SET revoked = true, version = version + 1
              WHERE realm_id = r AND session_id = sid;
        END IF;
        RETURN true;
    END IF;
    IF s.revoked OR expected IS DISTINCT FROM s.version THEN RETURN false; END IF;
    -- Sample time after every lock so a delayed refresh cannot extend an
    -- expired session.
    sampled := clock_timestamp();
    IF sampled < s.last_activity OR sampled >= s.expires_at
       OR sampled >= s.last_activity + s.idle_seconds * interval '1 second'
       THEN RETURN false; END IF;
    UPDATE auth_sessions SET last_activity = sampled, version = version + 1
      WHERE realm_id = r AND session_id = sid;
    RETURN true;
END$$;

COMMIT;
