-- PulseFit — migration 007: app_sessions (C1 session allowlist, phase 1)
-- Run after 004 (last in the order: 001 / 005 / 002 / 006 / 003 / 004 /
-- 007). Safe to re-run: CREATE TABLE / ADD COLUMN use IF NOT EXISTS,
-- the function is CREATE OR REPLACE.
--
-- C1 (audit fix): a direct POST /auth/v1/token?grant_type=password
-- with the public anon key returns a valid GoTrue JWT, bypassing the
-- login Edge Function (and its rate limit + lockout) entirely. The
-- paid Password Verification hook is not an option (no paid plans)
-- and Cloudflare Turnstile was rejected by the owner, so the app
-- tracks which sessions IT issued instead:
--
--   * the login Edge Function records every session it issues here
--     (user_id + the session_id claim from the minted access token);
--   * getCallerProfile (Edge Functions) and _rpc_profile() (RPCs,
--     003_rpc.sql) reject any JWT whose session_id is not in this
--     table — a direct-grant session was never recorded, so it 401s
--     even though the JWT is cryptographically valid.
--
-- Why session_id is a sound key (verified from the GoTrue source,
-- supabase/auth): access tokens carry a `session_id` claim, and it is
-- STABLE across refresh-token grants (RefreshTokenGrant reuses the
-- existing session row; no NewSession in the refresh path), so a
-- refreshed app token keeps working. GoTrue itself deletes the
-- session row on sign-out / password change, and its middleware
-- rejects JWTs whose session no longer exists — so a stale row here
-- can never resurrect a dead session; the table only has to reject
-- sessions GoTrue considers alive but the app never issued.
--
--   app_sessions columns:
--     session_id uuid PRIMARY KEY — the GoTrue session id (JWT claim);
--     user_id uuid NOT NULL REFERENCES public.profiles(id)
--       ON DELETE CASCADE — the Auth user id (== profiles.id);
--     issued_at timestamptz NOT NULL DEFAULT now();
--     issued_ip inet NULL — client IP at sign-in (audit aid only).
--
-- RLS: enabled with NO policies. Only the service-role Edge Functions
-- touch this table (service role bypasses RLS); anon/authenticated
-- get nothing, and nothing in the browser ever reads it.
--
--   prune_app_sessions() — SECURITY DEFINER, deletes rows whose
-- session_id no longer exists in auth.sessions (signed out / password
-- changed / expired server-side) plus rows older than 30 days as a
-- backstop, and returns the pruned count. Called by the nightly job
-- (executeNightlyJob in _shared/service.ts) via RPC; granted to
-- service_role only.
--
-- Phase 2 (NOT in this migration): PostgREST direct reads are not
-- gated by this table — a direct-grant session can still read its own
-- branch-scoped rows via PostgREST until the 62 RLS policies in
-- 002_rls.sql gain an app_session_allowed() check. The frontend never
-- reads tables directly (all data goes through RPCs + Edge Functions),
-- so phase 1 closes everything the app itself uses.

-- 1) The allowlist table.
CREATE TABLE IF NOT EXISTS public.app_sessions (
  session_id uuid PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
  issued_at timestamptz NOT NULL DEFAULT now(),
  issued_ip inet NULL
);

ALTER TABLE public.app_sessions ENABLE ROW LEVEL SECURITY;
-- No policies: service role only (RLS bypass); anon/authenticated denied.

-- 2) Nightly prune: drop rows for sessions GoTrue no longer has, plus
-- anything older than 30 days. Returns the pruned count.
CREATE OR REPLACE FUNCTION public.prune_app_sessions()
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public AS $$
DECLARE
  v_pruned integer;
BEGIN
  DELETE FROM public.app_sessions
  WHERE NOT EXISTS (
    SELECT 1 FROM auth.sessions s WHERE s.id = app_sessions.session_id
  )
  OR issued_at < now() - interval '30 days';
  GET DIAGNOSTICS v_pruned = ROW_COUNT;
  RETURN v_pruned;
END;
$$;

REVOKE ALL ON FUNCTION public.prune_app_sessions() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.prune_app_sessions() TO service_role;

-- MIGRATION ORDER: run last (001 / 005 / 002 / 006 / 003 / 004 / 007).
-- Depends only on profiles (001) and auth.sessions (built-in).
