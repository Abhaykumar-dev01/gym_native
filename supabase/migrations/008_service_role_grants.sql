-- PulseFit — migration 008: explicit table grants for service_role.
--
-- WHY THIS EXISTS
--   Supabase removed the automatic grants on new tables in `public`
--   (new projects from 30 May 2026; all projects from 30 Oct 2026).
--   Before that, every new table was automatically granted SELECT, INSERT,
--   UPDATE, DELETE to anon, authenticated and service_role. Now a new
--   table starts with NO Data API access at all until someone grants it
--   explicitly. The seed (Phase 7) proved it live: the seed Edge Function
--   (service_role key, which bypasses RLS) failed with
--   `permission denied for table gym_branches` (42501) on its very first
--   SELECT — because service_role had no grant on the table.
--
--   Grants and RLS are SEPARATE layers. RLS decides which rows a role
--   sees; a grant decides whether the role can touch the table at all.
--   Bypassing RLS (service_role does) does NOT grant table access, and no
--   policy can fix a missing grant. That is why 002's assumption
--   ("service_role bypasses RLS (Supabase default)") was not enough:
--   it never granted service_role anything on the gym tables.
--
--   This migration grants service_role SELECT, INSERT, UPDATE, DELETE on
--   every gym table. That is safe: the service_role key is server-side
--   only (Edge Functions), it never ships in the browser, and it already
--   bypasses RLS — the grant only lets it reach the tables it is meant
--   to administer. It does NOT grant to anon (never) and does NOT grant
--   ALL (no TRUNCATE / REFERENCES / TRIGGER). The authenticated grants in
--   002 are unchanged.
--
--   The ALTER DEFAULT PRIVILEGES at the end restores the old behaviour
--   for tables created by future migrations: any table `postgres`
--   creates in `public` from now on automatically grants to
--   service_role, so this bug cannot come back when a table is added.
--
-- Safe to re-run (GRANT is idempotent).

GRANT SELECT, INSERT, UPDATE, DELETE ON public.api_audit_logs TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.app_sessions TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.diet_charts TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.events TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.expiry_reminder_logs TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.guest_visits TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.gym_branches TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.gym_usage_logs TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.invoices TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.login_attempts TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.maintenance_notices TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.member_activity_logs TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.member_attendance_calendars TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.members TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.membership_plans TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.memberships TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.offers_promotions TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.platform_analytics TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.profiles TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.service_providers TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.whatsapp_messages TO service_role;

-- Future tables created by `postgres` (i.e. by later migrations) grant to
-- service_role automatically, so a new table never hits 42501 again.
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO service_role;
