\set ON_ERROR_STOP on
BEGIN;
DO $$
DECLARE
    east CONSTANT uuid := gen_random_uuid();
    west CONSTANT uuid := gen_random_uuid();
    alice CONSTANT uuid := gen_random_uuid();
    callback CONSTANT text := 'https://app.example.test/Callback';
    bad text;
BEGIN
    INSERT INTO realms (id, slug) VALUES (east, east::text), (west, west::text);
    -- Reuse every local identifier. A missing realm predicate will leak or duplicate rows.
    INSERT INTO users (realm_id, id, login) VALUES (east, alice, 'alice'), (west, alice, 'alice');
    INSERT INTO public_clients (realm_id, client_id) VALUES (east, 'web'), (west, 'web'), (east, 'native');
    INSERT INTO client_redirects VALUES
        (east, 'web', callback),
        (west, 'web', 'https://other.example.test/Callback'),
        (east, 'native', 'http://127.0.0.1:9000/callback');

    BEGIN
        INSERT INTO users (realm_id, id, login) VALUES (east, gen_random_uuid(), 'alice');
        RAISE EXCEPTION 'duplicate login accepted';
    EXCEPTION WHEN unique_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO users (realm_id, id, login) VALUES (east, gen_random_uuid(), 'Alice');
        RAISE EXCEPTION 'noncanonical login accepted';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO public_clients (realm_id, client_id) VALUES (east, 'web');
        RAISE EXCEPTION 'duplicate client accepted';
    EXCEPTION WHEN unique_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO client_redirects VALUES (east, 'web', callback);
        RAISE EXCEPTION 'duplicate redirect accepted';
    EXCEPTION WHEN unique_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO client_redirects VALUES (west, 'native', callback);
        RAISE EXCEPTION 'foreign realm client accepted';
    EXCEPTION WHEN foreign_key_violation THEN NULL;
    END;

    FOREACH bad IN ARRAY ARRAY[
        'http://app.example.test/callback', 'https://*.example.test/callback',
        'https://user@app.example.test/callback', 'https://app.example.test/../callback',
        'http://127.0.0.1:65536/callback', 'http://127.0.0.1:0/callback',
        callback || '#fragment', callback || '?next=x', callback || '%2f', callback || chr(10)
    ] LOOP
        BEGIN
            INSERT INTO client_redirects VALUES (east, 'web', bad);
            RAISE EXCEPTION 'invalid redirect accepted: %', bad;
        EXCEPTION WHEN check_violation THEN NULL;
        END;
    END LOOP;

    IF (SELECT count(*) FROM active_identities WHERE realm_id = east AND user_id = alice
        AND client_id = 'web' AND redirect_uri = callback) <> 1
        OR EXISTS (SELECT FROM active_identities WHERE realm_id = west AND redirect_uri = callback)
        OR EXISTS (SELECT FROM active_identities WHERE realm_id = east AND client_id = 'web'
                   AND redirect_uri <> callback)
        OR EXISTS (SELECT FROM active_identities WHERE realm_id = east AND redirect_uri = lower(callback))
    THEN RAISE EXCEPTION 'expected exact realm and callback isolation'; END IF;

    UPDATE users SET state = 'disabled' WHERE realm_id = east AND id = alice;
    IF EXISTS (SELECT FROM active_identities WHERE realm_id = east)
    THEN RAISE EXCEPTION 'disabled user eligible'; END IF;
    UPDATE users SET state = 'active' WHERE realm_id = east AND id = alice;

    UPDATE public_clients SET state = 'disabled' WHERE realm_id = east AND client_id = 'web';
    IF EXISTS (SELECT FROM active_identities WHERE realm_id = east AND client_id = 'web')
        OR NOT EXISTS (SELECT FROM active_identities WHERE realm_id = east AND client_id = 'native')
    THEN RAISE EXCEPTION 'client disabled incorrectly'; END IF;

    UPDATE realms SET state = 'disabled' WHERE id = east;
    IF EXISTS (SELECT FROM active_identities WHERE realm_id = east)
        OR (SELECT count(*) FROM active_identities WHERE realm_id = west) <> 1
    THEN RAISE EXCEPTION 'realm disabled incorrectly'; END IF;
END $$;
ROLLBACK;
