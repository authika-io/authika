BEGIN;

-- Email to account holders. docs/email-delivery.md describes the flow.
-- One sender per realm. Without an enabled row nothing is queued.
CREATE TABLE email_settings (
    realm_id uuid PRIMARY KEY REFERENCES realms(id),
    sender text COLLATE "C" NOT NULL CHECK (octet_length(sender) BETWEEN 3 AND 254),
    label text NOT NULL CHECK (octet_length(label) BETWEEN 1 AND 80),
    enabled boolean NOT NULL DEFAULT true
);

-- The address that an operator confirmed for an account. A change of address
-- gets a new destination, so messages for the old one are never sent.
CREATE TABLE user_contacts (
    realm_id uuid NOT NULL,
    user_id uuid NOT NULL,
    destination uuid NOT NULL CHECK (destination <> '00000000-0000-0000-0000-000000000000'),
    address text COLLATE "C" NOT NULL CHECK (octet_length(address) BETWEEN 3 AND 254),
    language text NOT NULL CHECK (language IN ('en','fr')),
    confirmed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (realm_id,user_id),
    UNIQUE (realm_id,destination),
    FOREIGN KEY (realm_id,user_id) REFERENCES users(realm_id,id) ON DELETE CASCADE
);

-- Outbox. It holds no address, subject or content. A worker marks a row as
-- unknown before it contacts the provider, so a crash never sends twice.
CREATE TABLE email_messages (
    realm_id uuid NOT NULL,
    message_id uuid NOT NULL CHECK (message_id <> '00000000-0000-0000-0000-000000000000'),
    user_id uuid NOT NULL,
    destination uuid NOT NULL,
    template text NOT NULL CHECK (template IN ('sign_in','password_changed','password_reset')),
    utc_hour smallint CHECK (utc_hour BETWEEN 0 AND 23),
    state text NOT NULL DEFAULT 'queued' CHECK (state IN
        ('queued','unknown','accepted','refused','exhausted','expired','cancelled')),
    attempts smallint NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 3),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    due_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    -- Digest of the 32 random bytes in a reset link. The worker creates them
    -- when it sends, so the link itself is never stored.
    proof_digest bytea CHECK (octet_length(proof_digest) = 32),
    proof_until timestamptz,
    PRIMARY KEY (realm_id,message_id),
    UNIQUE (realm_id,proof_digest),
    FOREIGN KEY (realm_id,user_id) REFERENCES users(realm_id,id) ON DELETE CASCADE,
    CHECK (expires_at > created_at),
    CHECK ((template = 'sign_in') = (utc_hour IS NOT NULL)),
    CHECK ((proof_digest IS NULL) = (proof_until IS NULL)),
    CHECK (proof_digest IS NULL OR template = 'password_reset')
);
CREATE INDEX email_messages_due ON email_messages (due_at) WHERE state = 'queued';
CREATE INDEX email_messages_user ON email_messages (realm_id,user_id,created_at);

-- Reset requests per login name, in the same kind of buckets as sign-in
-- failures. Every request writes here, whether the account exists or not.
CREATE TABLE email_budgets (
    realm_id uuid NOT NULL REFERENCES realms(id),
    bucket integer NOT NULL CHECK (bucket BETWEEN 0 AND 4095),
    opened_at timestamptz NOT NULL,
    requests integer NOT NULL CHECK (requests >= 0),
    PRIMARY KEY (realm_id,bucket)
);

-- What a message is and whom it is for never changes. A finished one stays
-- finished.
CREATE FUNCTION guard_email_message() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF (NEW.realm_id, NEW.message_id, NEW.user_id, NEW.destination, NEW.template,
        NEW.utc_hour, NEW.created_at, NEW.expires_at)
       IS DISTINCT FROM
       (OLD.realm_id, OLD.message_id, OLD.user_id, OLD.destination, OLD.template,
        OLD.utc_hour, OLD.created_at, OLD.expires_at)
       OR NEW.attempts < OLD.attempts
       OR (OLD.state NOT IN ('queued','unknown') AND NEW.state <> OLD.state) THEN
        RAISE EXCEPTION 'invalid email message update';
    END IF;
    RETURN NEW;
END$$;
CREATE TRIGGER email_message_guard BEFORE UPDATE ON email_messages
FOR EACH ROW EXECUTE FUNCTION guard_email_message();

REVOKE ALL ON FUNCTION guard_email_message() FROM PUBLIC;
REVOKE ALL ON email_settings, user_contacts, email_messages, email_budgets FROM PUBLIC;

COMMIT;
