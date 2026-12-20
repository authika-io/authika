-- Disposable fixture. Retain one row for the two-connection race.
DO $$
DECLARE
    r uuid := '50000000-0000-4000-8000-000000000001';
    u uuid := '50000000-0000-4000-8000-000000000002';
    s uuid := '50000000-0000-4000-8000-000000000003';
    other uuid := gen_random_uuid();
    expired uuid := gen_random_uuid();
    sampled timestamptz := clock_timestamp();
BEGIN
    INSERT INTO realms (id,slug) VALUES (r,'session-east'),(other,'session-west');
    INSERT INTO users (realm_id,id,login) VALUES (r,u,'alice');
    INSERT INTO public_clients (realm_id,client_id) VALUES (r,'web'),(other,'web'),(r,'app');
    BEGIN
        INSERT INTO auth_sessions VALUES (other,s,u,'web',sampled,sampled,60,sampled+interval '1 hour');
        RAISE EXCEPTION 'foreign user accepted';
    EXCEPTION WHEN foreign_key_violation THEN NULL;
    END;
    INSERT INTO auth_sessions VALUES (r,s,u,'web',sampled,sampled,600,sampled+interval '1 hour');
    INSERT INTO auth_sessions VALUES (r,expired,u,'web',sampled-interval '2 hours',
        sampled-interval '2 hours',60,sampled+interval '1 hour');
    IF change_session(r,expired,u,'web',0,false) OR change_session(other,s,u,'web',0,true)
        OR change_session(r,s,u,'app',0,false) OR change_session(r,s,other,'web',0,true)
        OR change_session(r,s,u,'web',NULL,false) OR change_session(r,s,u,'web',0,NULL)
        THEN RAISE EXCEPTION 'invalid session accepted'; END IF;
    UPDATE users SET state='disabled' WHERE realm_id=r;
    IF change_session(r,s,u,'web',0,false) THEN RAISE EXCEPTION 'disabled user accepted'; END IF;
    UPDATE users SET state='active' WHERE realm_id=r;
    BEGIN
        UPDATE auth_sessions SET client_id='app',version=version+1 WHERE session_id=s;
        RAISE EXCEPTION 'binding changed';
    EXCEPTION WHEN raise_exception THEN
        IF SQLERRM <> 'Invalid session transition' THEN RAISE; END IF;
    END;
END $$;
