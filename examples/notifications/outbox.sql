-- Disposable contract fixture only. Apply after the identity schema.
BEGIN;
CREATE SCHEMA notice_demo;
CREATE TABLE notice_demo.logins (
    realm_id uuid NOT NULL,
    event_id uuid NOT NULL CHECK (event_id <> '00000000-0000-0000-0000-000000000000'),
    user_id uuid NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    PRIMARY KEY (realm_id, event_id),
    FOREIGN KEY (realm_id, user_id) REFERENCES public.users(realm_id, id)
);
CREATE TABLE notice_demo.outbox (
    realm_id uuid NOT NULL,
    event_id uuid NOT NULL,
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','unknown','accepted','failed')),
    PRIMARY KEY (realm_id, event_id),
    FOREIGN KEY (realm_id, event_id) REFERENCES notice_demo.logins(realm_id, event_id)
);

-- Only an authorized login processor supplies these IDs. No address or token is stored.
CREATE FUNCTION notice_demo.record_login(tenant uuid, subject uuid, event uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog AS $$
BEGIN
    PERFORM 1 FROM public.realms r JOIN public.users u ON u.realm_id = r.id
    WHERE r.id = tenant AND u.id = subject AND r.state = 'active' AND u.state = 'active'
    FOR SHARE OF r,u;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'inactive identity' USING ERRCODE = '42501';
    END IF;
    INSERT INTO notice_demo.logins(realm_id,event_id,user_id) VALUES (tenant,event,subject)
    ON CONFLICT DO NOTHING;
    IF NOT FOUND THEN
        IF NOT EXISTS (SELECT 1 FROM notice_demo.logins
                       WHERE realm_id = tenant AND event_id = event AND user_id = subject) THEN
            RAISE EXCEPTION 'event conflict' USING ERRCODE = '23505';
        END IF;
        RETURN false;
    END IF;
    INSERT INTO notice_demo.outbox(realm_id,event_id) VALUES (tenant,event);
    RETURN true;
END;
$$;

-- Commit this claim BEFORE sending. After worker failure, reconcile unknown
-- delivery by the same composite key. Never blindly resend an unknown attempt.
CREATE FUNCTION notice_demo.claim(tenant uuid)
RETURNS TABLE(event_id uuid, user_id uuid, occurred_at timestamptz)
LANGUAGE sql SECURITY INVOKER SET search_path = pg_catalog AS $$
    WITH candidate AS (
        SELECT l.event_id, l.user_id, l.occurred_at
        FROM notice_demo.outbox o JOIN notice_demo.logins l USING (realm_id,event_id)
        JOIN public.users u ON (u.realm_id,u.id) = (l.realm_id,l.user_id)
        JOIN public.realms r ON r.id = u.realm_id
        WHERE o.realm_id = tenant AND o.state = 'pending'
          AND r.state = 'active' AND u.state = 'active'
        ORDER BY l.occurred_at,l.event_id LIMIT 1
        FOR UPDATE OF o SKIP LOCKED
    )
    UPDATE notice_demo.outbox o SET state = 'unknown' FROM candidate c
    WHERE o.realm_id = tenant AND o.event_id = c.event_id
    RETURNING c.event_id,c.user_id,c.occurred_at
$$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA notice_demo FROM PUBLIC;
COMMIT;
