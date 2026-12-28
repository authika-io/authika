-- Run as the migration owner after migrations 0001-0009. Create the login role
-- separately and set its password through your secret manager.
-- Pass the role with: psql -v app=authika_app -f deploy/postgres/app-role.sql
BEGIN;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO :"app";
GRANT SELECT, INSERT, UPDATE ON realms, users, auth_sessions TO :"app";
GRANT SELECT, INSERT ON public_clients, client_redirects TO :"app";
-- FOR SHARE and FOR UPDATE row locks need an update privilege.
GRANT UPDATE (state) ON public_clients TO :"app";
GRANT SELECT, INSERT, UPDATE ON user_passwords, browser_sessions, session_grants, refresh_tokens, sign_in_budgets TO :"app";
GRANT SELECT, INSERT, UPDATE ON client_secrets TO :"app";
GRANT SELECT, INSERT ON client_logout_redirects TO :"app";
GRANT SELECT, INSERT, UPDATE ON email_settings, user_contacts, email_budgets, legacy_sources, legacy_links TO :"app";
-- The web process queues messages and uses up reset links. It never sends.
GRANT SELECT, INSERT, UPDATE (proof_digest, proof_until) ON email_messages TO :"app";
GRANT SELECT ON active_identities, active_sessions TO :"app";
GRANT EXECUTE ON FUNCTION change_session(uuid, uuid, uuid, text, bigint, boolean) TO :"app";
COMMIT;
