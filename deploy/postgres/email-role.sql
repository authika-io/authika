-- Run as the migration owner after migration 0008 and app-role.sql. Create a
-- separate login role for the email worker. It reads addresses and records
-- results. It cannot read passwords or sessions, or queue a message.
-- Pass the role with: psql -v email=authika_email -f deploy/postgres/email-role.sql
BEGIN;
GRANT USAGE ON SCHEMA public TO :"email";
GRANT SELECT (id, slug, state) ON realms TO :"email";
GRANT SELECT (realm_id, id, state) ON users TO :"email";
-- A password change cancels older reset requests.
GRANT SELECT (realm_id, user_id, changed_at) ON user_passwords TO :"email";
GRANT SELECT ON user_contacts, email_settings, email_messages TO :"email";
GRANT UPDATE (state, attempts, due_at, proof_digest, proof_until) ON email_messages TO :"email";
COMMIT;
