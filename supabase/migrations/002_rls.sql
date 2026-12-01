-- PulseFit — migration 002: profiles table + Row Level Security
-- Run after 001_schema.sql. Safe to re-run: CREATE TABLE / CREATE POLICY
-- use IF NOT EXISTS / DROP POLICY IF EXISTS guards throughout.
--
-- SECURITY MODEL (default-deny, then grant narrowly)
--   * RLS is enabled on ALL 19 tables (the 18 from 001 + profiles),
--     plus login_attempts (the 20th table, enabled in 005 with NO
--     policies — deny-all for PostgREST; service_role Edge Functions
--     bypass RLS). NO table is left without RLS. There is no exception
--     to document.
--   * service_role bypasses RLS (Supabase default). The Edge Functions
--     (seed, qr-checkin, register-member, renew-member, messages,
--     invoice-view, nightly-job, command) run as service_role and are the
--     only writers for attendance, invoices, audit rows, and auth-adjacent
--     data. Authenticated app users (PostgREST / RPC callers) can only do
--     what a policy below explicitly allows.
--   * Roles live in public.profiles (id = auth.users id). The RPC layer
--     (003_rpc.sql) enforces role/permission checks again inside each
--     SECURITY DEFINER function; RLS is the second, independent layer, so
--     a bug in one layer cannot by itself leak another member's phone,
--     email, or dues.
--   * Members can read ONLY rows keyed to their own member_id. A member
--     has no policy at all on: service_providers (credential hashes),
--     platform_analytics, api_audit_logs, expiry_reminder_logs.
--   * Staff read branch-scoped data only: a row is visible to staff when
--     its branch (or its member's home branch) is in the staff member's
--     profiles.branch_ids. Staff write only where a permission flag
--     allows it (see the per-table notes); writes go through the command
--     Edge Function in practice, which runs as service_role.
--   * Owner (role = 'owner') has full read + write on every table. The
--     owner is a staff-type profile with all four permission flags true.
--   * Kiosk (role = 'kiosk') can read branch/plan/club-content
--     tables, nothing member-specific: SELECT on gym_branches (branch
--     name/code for the QR display), membership_plans,
--     offers_promotions, events and maintenance_notices (all public
--     club content, USING (true)). Check-in goes through the
--     qr-checkin Edge Function / q_kiosk_live RPC only; a kiosk login
--     cannot SELECT members, memberships, invoices, or logs — the five
--     log/membership SELECT policies additionally require
--     can_view_demographics, which no kiosk profile has.
--
-- TABLES THAT ARE service_role-ONLY FOR WRITES (by design, still
-- RLS-enabled with read policies where noted):
--   * api_audit_logs      — no authenticated INSERT/UPDATE/DELETE at all;
--                           rows are written only by SECURITY DEFINER RPCs
--                           (003) and service_role Edge Functions. Owner
--                           may SELECT; nobody else may read it.
--   * gym_usage_logs, member_activity_logs, member_attendance_calendars
--                           — no authenticated INSERT/UPDATE/DELETE; the
--                           qr-checkin / register-member Edge Functions
--                           write them as service_role.
--   * invoices, whatsapp_messages — no authenticated INSERT/UPDATE/DELETE;
--                           register-member / renew-member / messages Edge
--                           Functions write them as service_role.
--   * platform_analytics  — no authenticated writes; nightly-job only.
--   * profiles            — no authenticated INSERT/UPDATE/DELETE; the
--                           seed / register-member Edge Functions manage
--                           profiles as service_role.
--
-- KNOWN LIMITS OF WHAT RLS CANNOT DO HERE (see also the report):
--   1. members has no branch column, so staff visibility of a member row
--      is derived from that member's memberships (home_branch_id). A
--      member with NO membership is invisible to non-owner staff. The
--      owner sees every member row.
--   2. member_activity_logs, expiry_reminder_logs, whatsapp_messages and
--      diet_charts carry only a member_id, so their staff branch scope is
--      likewise derived from the member's memberships.
--   3. RLS cannot decrypt email_encrypted / phone_encrypted (AES-256-CBC,
--      key held by the Edge Functions). Policies therefore protect the
--      ciphertext and the hashes exactly like plaintext: a row you cannot
--      SELECT gives you neither. Decryption happens only in Edge Functions.
--   4. Events / offers / maintenance notices are public club content
--      (no PII): any authenticated role may SELECT them. If a future
--      offer ever carries member-specific data, add a branch/member
--      filter then — do not assume this stays true.
--
-- Helpers below are SECURITY DEFINER so they can read profiles without
-- tripping the profiles policies (no recursion: no profiles policy calls
-- a helper that reads profiles through RLS — the helpers run as the
-- table owner, for whom RLS does not apply). They are STABLE and locked
-- to search_path = public.

-- ---------------------------------------------------------------------------
-- 1. profiles table
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.profiles (
  id uuid PRIMARY KEY REFERENCES auth.users (id) ON DELETE CASCADE,
  role text NOT NULL CHECK (role IN ('owner', 'staff', 'member', 'kiosk')),
  permissions jsonb NOT NULL DEFAULT '{}'::jsonb,
  member_id uuid REFERENCES public.members (_id) ON DELETE SET NULL,
  provider_id uuid REFERENCES public.service_providers (_id) ON DELETE SET NULL,
  branch_ids jsonb NOT NULL DEFAULT '[]'::jsonb,
  -- H7 (audit fix): forced password rotation. Set true at seed/register
  -- for temporary passwords; cleared when the member changes it.
  must_change_password boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_profiles_member_id ON public.profiles (member_id);
CREATE INDEX IF NOT EXISTS idx_profiles_provider_id ON public.profiles (provider_id);
CREATE INDEX IF NOT EXISTS idx_profiles_role ON public.profiles (role);

-- Authenticated users need table privileges for RLS policies to matter;
-- RLS itself does the restricting.
GRANT SELECT, INSERT, UPDATE, DELETE ON public.profiles TO authenticated;

-- M8 (audit fix): explicit least-privilege table grants. PostgREST access
-- depends on these, NOT on Supabase platform defaults (Supabase has been
-- removing auto-grants on new public tables). The frontend uses RPC +
-- Edge Functions + Auth only — no direct .from() table calls — so the
-- only direct table reads it needs are the five public club-content
-- tables below (SELECT, authenticated only). No other table gets a
-- grant here: direct PostgREST reads of member data fail closed with
-- 42501, and all member/staff reads go through the SECURITY DEFINER
-- RPCs in 003 (which run as the table owner) or service_role Edge
-- Functions. EXECUTE on the 14 q_* RPCs is already granted in
-- 003_rpc.sql — it is NOT duplicated here. Never grant TO anon, never
-- grant ALL. Verify live with:
--   SELECT grantee, privilege_type FROM information_schema.role_table_grants
--   WHERE table_schema = 'public' ORDER BY table_name, grantee;
GRANT SELECT ON public.gym_branches TO authenticated;
GRANT SELECT ON public.membership_plans TO authenticated;
GRANT SELECT ON public.offers_promotions TO authenticated;
GRANT SELECT ON public.events TO authenticated;
GRANT SELECT ON public.maintenance_notices TO authenticated;

-- ---------------------------------------------------------------------------
-- 2. RLS helper functions (SECURITY DEFINER, STABLE)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public._caller_is_owner()
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = public AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.profiles p
    WHERE p.id = auth.uid() AND p.role = 'owner'
  );
$$;

CREATE OR REPLACE FUNCTION public._caller_role()
RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = public AS $$
  SELECT p.role FROM public.profiles p WHERE p.id = auth.uid();
$$;

CREATE OR REPLACE FUNCTION public._caller_member_id()
RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = public AS $$
  SELECT p.member_id FROM public.profiles p WHERE p.id = auth.uid();
$$;

CREATE OR REPLACE FUNCTION public._caller_has_perm(p_key text)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = public AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.profiles p
    WHERE p.id = auth.uid()
      AND (p.role = 'owner'
           OR COALESCE((p.permissions ->> p_key)::boolean, false))
  );
$$;

-- True when the caller is the owner, or when p_branch_id is listed in the
-- caller's profiles.branch_ids (stored as a JSON array of uuid strings).
CREATE OR REPLACE FUNCTION public._branch_in_scope(p_branch_id uuid)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = public AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.profiles p
    WHERE p.id = auth.uid()
      AND (p.role = 'owner'
           OR EXISTS (
             SELECT 1
             FROM jsonb_array_elements_text(COALESCE(p.branch_ids, '[]'::jsonb)) b
             WHERE b = p_branch_id::text
           ))
  );
$$;

-- True when the caller is the owner, or when the member holds at least one
-- membership whose home branch is in the caller's branch_ids.
CREATE OR REPLACE FUNCTION public._member_branch_in_scope(p_member_id uuid)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = public AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.profiles p
    WHERE p.id = auth.uid()
      AND (p.role = 'owner'
           OR EXISTS (
             SELECT 1 FROM public.memberships m
             WHERE m.member_id = p_member_id
               AND EXISTS (
                 SELECT 1
                 FROM jsonb_array_elements_text(COALESCE(p.branch_ids, '[]'::jsonb)) b
                 WHERE b = m.home_branch_id::text
               )
           ))
  );
$$;

-- Helpers are callable by authenticated users (policies run as the caller);
-- they only ever reveal facts about the caller themselves.
REVOKE ALL ON FUNCTION public._caller_is_owner() FROM PUBLIC;
REVOKE ALL ON FUNCTION public._caller_role() FROM PUBLIC;
REVOKE ALL ON FUNCTION public._caller_member_id() FROM PUBLIC;
REVOKE ALL ON FUNCTION public._caller_has_perm(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public._branch_in_scope(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION public._member_branch_in_scope(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public._caller_is_owner() TO authenticated;
GRANT EXECUTE ON FUNCTION public._caller_role() TO authenticated;
GRANT EXECUTE ON FUNCTION public._caller_member_id() TO authenticated;
GRANT EXECUTE ON FUNCTION public._caller_has_perm(text) TO authenticated;
GRANT EXECUTE ON FUNCTION public._branch_in_scope(uuid) TO authenticated;
GRANT EXECUTE ON FUNCTION public._member_branch_in_scope(uuid) TO authenticated;

-- ---------------------------------------------------------------------------
-- 3. Enable RLS on every table (18 from 001 + profiles = 19)
-- ---------------------------------------------------------------------------
ALTER TABLE public.gym_branches ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.membership_plans ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.service_providers ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.gym_usage_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.member_activity_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.member_attendance_calendars ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.guest_visits ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.offers_promotions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.maintenance_notices ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.diet_charts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.expiry_reminder_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.whatsapp_messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.platform_analytics ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.api_audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;

-- ---------------------------------------------------------------------------
-- 4. Policies
-- Conventions: one owner policy (FOR ALL) per table, then narrow
-- role policies. No policy mentions anon: anon gets nothing anywhere.
-- Kiosk has SELECT only on the branch/plan/club-content tables
-- (gym_branches, membership_plans, offers_promotions, events,
-- maintenance_notices) via USING (true); it has no policy at all on
-- any member-specific table.
-- ---------------------------------------------------------------------------

-- ---- profiles ------------------------------------------------------------
-- Own row readable by everyone authenticated; owner reads all. No
-- authenticated INSERT/UPDATE/DELETE: profiles are managed by Edge
-- Functions as service_role (seed / register-member).
DROP POLICY IF EXISTS profiles_owner_all ON public.profiles;
CREATE POLICY profiles_owner_all ON public.profiles
  FOR ALL TO authenticated
  USING (public._caller_is_owner())
  WITH CHECK (public._caller_is_owner());
DROP POLICY IF EXISTS profiles_select_own ON public.profiles;
CREATE POLICY profiles_select_own ON public.profiles
  FOR SELECT TO authenticated
  USING (id = auth.uid());

-- ---- gym_branches --------------------------------------------------------
-- Readable by every authenticated role (members need the branch name in
-- the portal; kiosk needs it for the QR display). Writes: owner only.
DROP POLICY IF EXISTS gym_branches_owner_all ON public.gym_branches;
CREATE POLICY gym_branches_owner_all ON public.gym_branches
  FOR ALL TO authenticated
  USING (public._caller_is_owner())
  WITH CHECK (public._caller_is_owner());
DROP POLICY IF EXISTS gym_branches_select_any_auth ON public.gym_branches;
CREATE POLICY gym_branches_select_any_auth ON public.gym_branches
  FOR SELECT TO authenticated USING (true);

-- ---- membership_plans ----------------------------------------------------
-- Readable by every authenticated role (portal shows active plans).
-- Writes: owner, or staff with can_manage_billing. Deletes: owner only.
DROP POLICY IF EXISTS membership_plans_owner_all ON public.membership_plans;
CREATE POLICY membership_plans_owner_all ON public.membership_plans
  FOR ALL TO authenticated
  USING (public._caller_is_owner())
  WITH CHECK (public._caller_is_owner());
DROP POLICY IF EXISTS membership_plans_select_any_auth ON public.membership_plans;
CREATE POLICY membership_plans_select_any_auth ON public.membership_plans
  FOR SELECT TO authenticated USING (true);
DROP POLICY IF EXISTS membership_plans_staff_write ON public.membership_plans;
CREATE POLICY membership_plans_staff_write ON public.membership_plans
  FOR INSERT TO authenticated
  WITH CHECK (public._caller_has_perm('can_manage_billing'));
DROP POLICY IF EXISTS membership_plans_staff_update ON public.membership_plans;
CREATE POLICY membership_plans_staff_update ON public.membership_plans
  FOR UPDATE TO authenticated
  USING (public._caller_has_perm('can_manage_billing'))
  WITH CHECK (public._caller_has_perm('can_manage_billing'));

-- ---- service_providers ---------------------------------------------------
-- Credential hashes live here (password_or_pin_hash, email_hash). Owner
-- only, all operations. Staff and members never read this table — the
-- login Edge Function runs as service_role. This is the one table with
-- no non-owner read policy at all.
DROP POLICY IF EXISTS service_providers_owner_all ON public.service_providers;
CREATE POLICY service_providers_owner_all ON public.service_providers
  FOR ALL TO authenticated
  USING (public._caller_is_owner())
  WITH CHECK (public._caller_is_owner());

-- ---- members -------------------------------------------------------------
-- Member: own row only. Staff (can_view_demographics): branch-scoped via
-- the member's memberships (see limit #1 in the header). Writes: owner,
-- or staff with can_manage_billing (registration is via the
-- register-member Edge Function as service_role in practice). Deletes:
-- owner only.
DROP POLICY IF EXISTS members_owner_all ON public.members;
CREATE POLICY members_owner_all ON public.members
  FOR ALL TO authenticated
  USING (public._caller_is_owner())
  WITH CHECK (public._caller_is_owner());
DROP POLICY IF EXISTS members_select_own ON public.members;
CREATE POLICY members_select_own ON public.members
  FOR SELECT TO authenticated
  USING (_id = public._caller_member_id());
DROP POLICY IF EXISTS members_select_staff_branch ON public.members;
CREATE POLICY members_select_staff_branch ON public.members
  FOR SELECT TO authenticated
  USING (public._caller_has_perm('can_view_demographics')
         AND public._member_branch_in_scope(_id));
DROP POLICY IF EXISTS members_staff_insert ON public.members;
CREATE POLICY members_staff_insert ON public.members
  FOR INSERT TO authenticated
  WITH CHECK (public._caller_has_perm('can_manage_billing'));
DROP POLICY IF EXISTS members_staff_update ON public.members;
CREATE POLICY members_staff_update ON public.members
  FOR UPDATE TO authenticated
  USING (public._caller_has_perm('can_manage_billing')
         AND public._member_branch_in_scope(_id))
  WITH CHECK (public._caller_has_perm('can_manage_billing')
              AND public._member_branch_in_scope(_id));

-- ---- memberships ---------------------------------------------------------
-- Member: own rows only. Staff: can_view_demographics AND
-- branch-scoped on home_branch_id (H3 fix — a plain branch check let
-- any member/kiosk with a branch_id read every row). Write needs
-- can_manage_billing + branch in scope.
DROP POLICY IF EXISTS memberships_owner_all ON public.memberships;
CREATE POLICY memberships_owner_all ON public.memberships
  FOR ALL TO authenticated
  USING (public._caller_is_owner())
  WITH CHECK (public._caller_is_owner());
DROP POLICY IF EXISTS memberships_select_own ON public.memberships;
CREATE POLICY memberships_select_own ON public.memberships
  FOR SELECT TO authenticated
  USING (member_id = public._caller_member_id());
DROP POLICY IF EXISTS memberships_select_staff_branch ON public.memberships;
CREATE POLICY memberships_select_staff_branch ON public.memberships
  FOR SELECT TO authenticated
  USING (public._caller_has_perm('can_view_demographics')
         AND public._branch_in_scope(home_branch_id));
DROP POLICY IF EXISTS memberships_staff_insert ON public.memberships;
CREATE POLICY memberships_staff_insert ON public.memberships
  FOR INSERT TO authenticated
  WITH CHECK (public._caller_has_perm('can_manage_billing')
              AND public._branch_in_scope(home_branch_id));
DROP POLICY IF EXISTS memberships_staff_update ON public.memberships;
CREATE POLICY memberships_staff_update ON public.memberships
  FOR UPDATE TO authenticated
  USING (public._caller_has_perm('can_manage_billing')
         AND public._branch_in_scope(home_branch_id))
  WITH CHECK (public._caller_has_perm('can_manage_billing')
              AND public._branch_in_scope(home_branch_id));

-- ---- gym_usage_logs ------------------------------------------------------
-- Member: own rows. Staff: can_view_demographics AND branch-scoped.
-- No authenticated writes
-- (qr-checkin Edge Function, service_role).
DROP POLICY IF EXISTS gym_usage_logs_owner_all ON public.gym_usage_logs;
CREATE POLICY gym_usage_logs_owner_all ON public.gym_usage_logs
  FOR ALL TO authenticated
  USING (public._caller_is_owner())
  WITH CHECK (public._caller_is_owner());
DROP POLICY IF EXISTS gym_usage_logs_select_own ON public.gym_usage_logs;
CREATE POLICY gym_usage_logs_select_own ON public.gym_usage_logs
  FOR SELECT TO authenticated
  USING (member_id = public._caller_member_id());
DROP POLICY IF EXISTS gym_usage_logs_select_staff_branch ON public.gym_usage_logs;
CREATE POLICY gym_usage_logs_select_staff_branch ON public.gym_usage_logs
  FOR SELECT TO authenticated
  USING (public._caller_has_perm('can_view_demographics')
         AND public._branch_in_scope(branch_id));

-- ---- member_activity_logs -----------------------------------------------
-- Member: own rows. Staff: can_view_demographics AND branch-scoped
-- via the member's memberships.
-- No authenticated writes (written by recordAttendance in Edge Funcs).
DROP POLICY IF EXISTS member_activity_logs_owner_all ON public.member_activity_logs;
CREATE POLICY member_activity_logs_owner_all ON public.member_activity_logs
  FOR ALL TO authenticated
  USING (public._caller_is_owner())
  WITH CHECK (public._caller_is_owner());
DROP POLICY IF EXISTS member_activity_logs_select_own ON public.member_activity_logs;
CREATE POLICY member_activity_logs_select_own ON public.member_activity_logs
  FOR SELECT TO authenticated
  USING (member_id = public._caller_member_id());
DROP POLICY IF EXISTS member_activity_logs_select_staff_branch ON public.member_activity_logs;
CREATE POLICY member_activity_logs_select_staff_branch ON public.member_activity_logs
  FOR SELECT TO authenticated
  USING (public._caller_has_perm('can_view_demographics')
         AND public._member_branch_in_scope(member_id));

-- ---- member_attendance_calendars ----------------------------------------
-- Member: own rows. Staff: can_view_demographics AND branch-scoped
-- via the calendar's membership.
-- No authenticated writes (qr-checkin Edge Function, service_role).
DROP POLICY IF EXISTS member_attendance_calendars_owner_all ON public.member_attendance_calendars;
CREATE POLICY member_attendance_calendars_owner_all ON public.member_attendance_calendars
  FOR ALL TO authenticated
  USING (public._caller_is_owner())
  WITH CHECK (public._caller_is_owner());
DROP POLICY IF EXISTS member_attendance_calendars_select_own ON public.member_attendance_calendars;
CREATE POLICY member_attendance_calendars_select_own ON public.member_attendance_calendars
  FOR SELECT TO authenticated
  USING (member_id = public._caller_member_id());
DROP POLICY IF EXISTS member_attendance_calendars_select_staff_branch ON public.member_attendance_calendars;
CREATE POLICY member_attendance_calendars_select_staff_branch ON public.member_attendance_calendars
  FOR SELECT TO authenticated
  USING (public._caller_has_perm('can_view_demographics')
         AND EXISTS (
    SELECT 1 FROM public.memberships m
    WHERE m._id = member_attendance_calendars.membership_id
      AND public._branch_in_scope(m.home_branch_id)
  ));

-- ---- invoices ------------------------------------------------------------
-- Member: own rows. Staff: can_manage_billing AND branch-scoped via the
-- invoice's membership home branch. No authenticated writes
-- (register-member / renew-member Edge Functions, service_role).
DROP POLICY IF EXISTS invoices_owner_all ON public.invoices;
CREATE POLICY invoices_owner_all ON public.invoices
  FOR ALL TO authenticated
  USING (public._caller_is_owner())
  WITH CHECK (public._caller_is_owner());
DROP POLICY IF EXISTS invoices_select_own ON public.invoices;
CREATE POLICY invoices_select_own ON public.invoices
  FOR SELECT TO authenticated
  USING (member_id = public._caller_member_id());
DROP POLICY IF EXISTS invoices_select_staff_branch ON public.invoices;
CREATE POLICY invoices_select_staff_branch ON public.invoices
  FOR SELECT TO authenticated
  USING (public._caller_has_perm('can_manage_billing')
         AND EXISTS (
           SELECT 1 FROM public.memberships m
           WHERE m._id = invoices.membership_id
             AND public._branch_in_scope(m.home_branch_id)
         ));

-- ---- guest_visits --------------------------------------------------------
-- Member: rows they host. Staff: branch-scoped, can_view_demographics.
-- Guest passes are minted server-side only via the command Edge
-- Function — there is deliberately NO direct INSERT policy here
-- (L7: the old guest_visits_member_insert let any member mint passes
-- with an arbitrary branch_id / pass_code). The DROP below is kept
-- (with no CREATE) so re-running this migration removes the policy
-- on databases where the old version created it. Redeem/update:
-- owner only for direct access (the kiosk redeem goes through its
-- Edge Function as service_role, so kiosk needs no policy here at
-- all).
DROP POLICY IF EXISTS guest_visits_member_insert ON public.guest_visits;
DROP POLICY IF EXISTS guest_visits_owner_all ON public.guest_visits;
CREATE POLICY guest_visits_owner_all ON public.guest_visits
  FOR ALL TO authenticated
  USING (public._caller_is_owner())
  WITH CHECK (public._caller_is_owner());
DROP POLICY IF EXISTS guest_visits_select_own ON public.guest_visits;
CREATE POLICY guest_visits_select_own ON public.guest_visits
  FOR SELECT TO authenticated
  USING (host_member_id = public._caller_member_id());
DROP POLICY IF EXISTS guest_visits_select_staff_branch ON public.guest_visits;
CREATE POLICY guest_visits_select_staff_branch ON public.guest_visits
  FOR SELECT TO authenticated
  USING (public._caller_has_perm('can_view_demographics')
         AND public._branch_in_scope(branch_id));

-- ---- offers_promotions / events / maintenance_notices --------------------
-- Public club content, no PII: any authenticated role may SELECT.
-- Writes: owner, or staff with can_manage_billing (branch-scoped).
-- Deletes: owner only.
DROP POLICY IF EXISTS offers_promotions_owner_all ON public.offers_promotions;
CREATE POLICY offers_promotions_owner_all ON public.offers_promotions
  FOR ALL TO authenticated
  USING (public._caller_is_owner())
  WITH CHECK (public._caller_is_owner());
DROP POLICY IF EXISTS offers_promotions_select_any_auth ON public.offers_promotions;
CREATE POLICY offers_promotions_select_any_auth ON public.offers_promotions
  FOR SELECT TO authenticated USING (true);
DROP POLICY IF EXISTS offers_promotions_staff_write ON public.offers_promotions;
CREATE POLICY offers_promotions_staff_write ON public.offers_promotions
  FOR INSERT TO authenticated
  WITH CHECK (public._caller_has_perm('can_manage_billing')
              AND public._branch_in_scope(branch_id));
DROP POLICY IF EXISTS offers_promotions_staff_update ON public.offers_promotions;
CREATE POLICY offers_promotions_staff_update ON public.offers_promotions
  FOR UPDATE TO authenticated
  USING (public._caller_has_perm('can_manage_billing')
         AND public._branch_in_scope(branch_id))
  WITH CHECK (public._caller_has_perm('can_manage_billing')
              AND public._branch_in_scope(branch_id));

DROP POLICY IF EXISTS events_owner_all ON public.events;
CREATE POLICY events_owner_all ON public.events
  FOR ALL TO authenticated
  USING (public._caller_is_owner())
  WITH CHECK (public._caller_is_owner());
DROP POLICY IF EXISTS events_select_any_auth ON public.events;
CREATE POLICY events_select_any_auth ON public.events
  FOR SELECT TO authenticated USING (true);
DROP POLICY IF EXISTS events_staff_write ON public.events;
CREATE POLICY events_staff_write ON public.events
  FOR INSERT TO authenticated
  WITH CHECK (public._caller_has_perm('can_manage_billing')
              AND public._branch_in_scope(branch_id));
DROP POLICY IF EXISTS events_staff_update ON public.events;
CREATE POLICY events_staff_update ON public.events
  FOR UPDATE TO authenticated
  USING (public._caller_has_perm('can_manage_billing')
         AND public._branch_in_scope(branch_id))
  WITH CHECK (public._caller_has_perm('can_manage_billing')
              AND public._branch_in_scope(branch_id));

DROP POLICY IF EXISTS maintenance_notices_owner_all ON public.maintenance_notices;
CREATE POLICY maintenance_notices_owner_all ON public.maintenance_notices
  FOR ALL TO authenticated
  USING (public._caller_is_owner())
  WITH CHECK (public._caller_is_owner());
DROP POLICY IF EXISTS maintenance_notices_select_any_auth ON public.maintenance_notices;
CREATE POLICY maintenance_notices_select_any_auth ON public.maintenance_notices
  FOR SELECT TO authenticated USING (true);
DROP POLICY IF EXISTS maintenance_notices_staff_write ON public.maintenance_notices;
CREATE POLICY maintenance_notices_staff_write ON public.maintenance_notices
  FOR INSERT TO authenticated
  WITH CHECK (public._caller_has_perm('can_manage_billing')
              AND public._branch_in_scope(branch_id));
DROP POLICY IF EXISTS maintenance_notices_staff_update ON public.maintenance_notices;
CREATE POLICY maintenance_notices_staff_update ON public.maintenance_notices
  FOR UPDATE TO authenticated
  USING (public._caller_has_perm('can_manage_billing')
         AND public._branch_in_scope(branch_id))
  WITH CHECK (public._caller_has_perm('can_manage_billing')
              AND public._branch_in_scope(branch_id));

-- ---- diet_charts ---------------------------------------------------------
-- Member: own rows. Staff: branch-scoped via the member's memberships,
-- gated on can_view_analytics (delete in the old code required
-- can_view_analytics; assign/read used the staff portal generally —
-- see report). Writes other than owner: staff with can_view_analytics,
-- branch-scoped.
DROP POLICY IF EXISTS diet_charts_owner_all ON public.diet_charts;
CREATE POLICY diet_charts_owner_all ON public.diet_charts
  FOR ALL TO authenticated
  USING (public._caller_is_owner())
  WITH CHECK (public._caller_is_owner());
DROP POLICY IF EXISTS diet_charts_select_own ON public.diet_charts;
CREATE POLICY diet_charts_select_own ON public.diet_charts
  FOR SELECT TO authenticated
  USING (member_id = public._caller_member_id());
DROP POLICY IF EXISTS diet_charts_select_staff_branch ON public.diet_charts;
CREATE POLICY diet_charts_select_staff_branch ON public.diet_charts
  FOR SELECT TO authenticated
  USING (public._caller_has_perm('can_view_analytics')
         AND public._member_branch_in_scope(member_id));
DROP POLICY IF EXISTS diet_charts_staff_insert ON public.diet_charts;
CREATE POLICY diet_charts_staff_insert ON public.diet_charts
  FOR INSERT TO authenticated
  WITH CHECK (public._caller_has_perm('can_view_analytics')
              AND public._member_branch_in_scope(member_id));
DROP POLICY IF EXISTS diet_charts_staff_update ON public.diet_charts;
CREATE POLICY diet_charts_staff_update ON public.diet_charts
  FOR UPDATE TO authenticated
  USING (public._caller_has_perm('can_view_analytics')
         AND public._member_branch_in_scope(member_id))
  WITH CHECK (public._caller_has_perm('can_view_analytics')
              AND public._member_branch_in_scope(member_id));
DROP POLICY IF EXISTS diet_charts_staff_delete ON public.diet_charts;
CREATE POLICY diet_charts_staff_delete ON public.diet_charts
  FOR DELETE TO authenticated
  USING (public._caller_has_perm('can_view_analytics')
         AND public._member_branch_in_scope(member_id));

-- ---- expiry_reminder_logs ------------------------------------------------
-- Staff only (can_view_analytics, branch-scoped via the membership).
-- Members have no access: rows contain staff notes / follow-up outcomes.
-- No authenticated UPDATE/DELETE except owner.
DROP POLICY IF EXISTS expiry_reminder_logs_owner_all ON public.expiry_reminder_logs;
CREATE POLICY expiry_reminder_logs_owner_all ON public.expiry_reminder_logs
  FOR ALL TO authenticated
  USING (public._caller_is_owner())
  WITH CHECK (public._caller_is_owner());
DROP POLICY IF EXISTS expiry_reminder_logs_select_staff_branch ON public.expiry_reminder_logs;
CREATE POLICY expiry_reminder_logs_select_staff_branch ON public.expiry_reminder_logs
  FOR SELECT TO authenticated
  USING (public._caller_has_perm('can_view_analytics')
         AND EXISTS (
           SELECT 1 FROM public.memberships m
           WHERE m._id = expiry_reminder_logs.membership_id
             AND public._branch_in_scope(m.home_branch_id)
         ));
DROP POLICY IF EXISTS expiry_reminder_logs_staff_insert ON public.expiry_reminder_logs;
CREATE POLICY expiry_reminder_logs_staff_insert ON public.expiry_reminder_logs
  FOR INSERT TO authenticated
  WITH CHECK (public._caller_has_perm('can_view_analytics')
              AND EXISTS (
                SELECT 1 FROM public.memberships m
                WHERE m._id = expiry_reminder_logs.membership_id
                  AND public._branch_in_scope(m.home_branch_id)
              ));

-- ---- whatsapp_messages ---------------------------------------------------
-- Member: own rows (their own generated messages). Staff:
-- can_view_demographics, branch-scoped via the member's memberships.
-- No authenticated writes (messages Edge Function, service_role).
DROP POLICY IF EXISTS whatsapp_messages_owner_all ON public.whatsapp_messages;
CREATE POLICY whatsapp_messages_owner_all ON public.whatsapp_messages
  FOR ALL TO authenticated
  USING (public._caller_is_owner())
  WITH CHECK (public._caller_is_owner());
DROP POLICY IF EXISTS whatsapp_messages_select_own ON public.whatsapp_messages;
CREATE POLICY whatsapp_messages_select_own ON public.whatsapp_messages
  FOR SELECT TO authenticated
  USING (member_id = public._caller_member_id());
DROP POLICY IF EXISTS whatsapp_messages_select_staff_branch ON public.whatsapp_messages;
CREATE POLICY whatsapp_messages_select_staff_branch ON public.whatsapp_messages
  FOR SELECT TO authenticated
  USING (public._caller_has_perm('can_view_demographics')
         AND public._member_branch_in_scope(member_id));

-- ---- platform_analytics --------------------------------------------------
-- Owner + staff with can_view_analytics only. No member/kiosk access.
-- No authenticated writes (nightly-job Edge Function, service_role).
DROP POLICY IF EXISTS platform_analytics_owner_all ON public.platform_analytics;
CREATE POLICY platform_analytics_owner_all ON public.platform_analytics
  FOR ALL TO authenticated
  USING (public._caller_is_owner())
  WITH CHECK (public._caller_is_owner());
DROP POLICY IF EXISTS platform_analytics_select_staff ON public.platform_analytics;
CREATE POLICY platform_analytics_select_staff ON public.platform_analytics
  FOR SELECT TO authenticated
  USING (public._caller_has_perm('can_view_analytics'));

-- ---- api_audit_logs ------------------------------------------------------
-- Owner SELECT only. No authenticated INSERT/UPDATE/DELETE: rows are
-- written only by SECURITY DEFINER RPCs (003_rpc.sql) and by Edge
-- Functions running as service_role.
DROP POLICY IF EXISTS api_audit_logs_owner_select ON public.api_audit_logs;
CREATE POLICY api_audit_logs_owner_select ON public.api_audit_logs
  FOR SELECT TO authenticated
  USING (public._caller_is_owner());
