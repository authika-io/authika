\set ON_ERROR_STOP on
BEGIN;
INSERT INTO realms (id, slug) VALUES ('10000000-0000-4000-8000-000000000001', 'test-realm');
DO $$
BEGIN
    BEGIN
        INSERT INTO realms (id, slug) VALUES ('10000000-0000-4000-8000-000000000002', 'test-realm');
        RAISE EXCEPTION 'duplicate slug accepted';
    EXCEPTION WHEN unique_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO realms (id, slug) VALUES ('10000000-0000-4000-8000-000000000003', 'Invalid/Slug');
        RAISE EXCEPTION 'invalid slug accepted';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    BEGIN
        UPDATE realms SET state = 'unknown' WHERE slug = 'test-realm';
        RAISE EXCEPTION 'invalid state accepted';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    BEGIN
        UPDATE realms SET version = -1 WHERE slug = 'test-realm';
        RAISE EXCEPTION 'negative version accepted';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO realms (id, slug) VALUES ('00000000-0000-0000-0000-000000000000', 'nil-id');
        RAISE EXCEPTION 'nil UUID accepted';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
END $$;
ROLLBACK;
