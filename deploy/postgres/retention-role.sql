-- Run as the migration owner after migration 0005 and app-role.sql. Create a
-- separate login role for the scheduled retention run. The application role
-- must not have these privileges.
-- Pass the role with: psql -v retention=authika_retention -f deploy/postgres/retention-role.sql
BEGIN;
GRANT USAGE ON SCHEMA public TO :"retention";
GRANT SELECT, DELETE ON users, auth_sessions, privacy_erasures TO :"retention";
-- FOR UPDATE row locks need an update privilege.
GRANT UPDATE (state) ON users TO :"retention";
GRANT SELECT ON privacy_policies, privacy_schedulers, privacy_holds TO :"retention";
GRANT SELECT, INSERT ON privacy_tombstones TO :"retention";
-- Only where the demo account fixture is installed. Repeat this script after installing it.
SELECT format('GRANT SELECT, DELETE ON public.demo_accounts TO %I', :'retention')
WHERE to_regclass('public.demo_accounts') IS NOT NULL \gexec
COMMIT;
