-- PulseFit — migration snippet owned by the Edge Functions.
--
-- APPLY AS A MIGRATION (e.g. supabase/migrations/002_edge_functions.sql).
-- The functions in supabase/functions/_shared/ depend on everything below;
-- until it is applied, login rate limiting returns 500s and audit logging
-- falls back to a direct insert (see _shared/audit.ts).
--
-- 1) login_attempts — DB-backed login rate limiting (5 attempts / 15 min /
--    IP). Replaces the in-memory express-rate-limit middleware, which cannot
--    survive across Edge Function instances.
CREATE TABLE IF NOT EXISTS public.login_attempts (
  _id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  ip text NOT NULL,
  attempted_at timestamptz NOT NULL DEFAULT now(),
  success boolean NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS idx_login_attempts_ip_time
  ON public.login_attempts (ip, attempted_at);

-- 2) api_audit_logs sequence + defaults.
--    001_schema.sql declares seq bigint NOT NULL with no sequence and no
--    default; the Express draft used in-memory counters (reset on restart).
--    Edge Function instances are ephemeral, so the counters live in the DB:
--      seq      <- api_audit_logs_seq_seq (global run counter)
--      code_seq <- per-code counter, computed in log_api_audit()
--    The sequence is SHARED with 003_rpc.sql, which creates it under this
--    exact name (public.api_audit_logs_seq_seq) for its _audit_rpc().
--    CREATE SEQUENCE IF NOT EXISTS here makes the order of applying this
--    snippet vs 003 irrelevant; do NOT rename it — a second sequence
--    would split the audit trail's global counter in two.
CREATE SEQUENCE IF NOT EXISTS public.api_audit_logs_seq_seq AS bigint;
ALTER TABLE public.api_audit_logs
  ALTER COLUMN seq SET DEFAULT nextval('public.api_audit_logs_seq_seq');

-- 3) log_api_audit() — single-statement audit insert used by _shared/audit.ts.
--    code_seq is (max code_seq for this code) + 1. Callable by service_role
--    only (Edge Functions); revoked from PUBLIC so authenticated users
--    cannot write audit rows directly. 003's _audit_rpc() is the RPC
--    layer's own audit writer and stays separate — it is revoked from
--    PUBLIC too, so Edge Functions must use this function, not that one.
CREATE OR REPLACE FUNCTION public.log_api_audit(
  p_type text,
  p_code text,
  p_status_code integer,
  p_user_id uuid,
  p_timestamp timestamptz
)
RETURNS void
LANGUAGE sql
AS $$
  INSERT INTO public.api_audit_logs (seq, code_seq, type, code, status_code, user_id, timestamp)
  VALUES (
    nextval('public.api_audit_logs_seq_seq'),
    COALESCE((SELECT MAX(code_seq) FROM public.api_audit_logs WHERE code = p_code), 0) + 1,
    p_type,
    p_code,
    p_status_code,
    p_user_id,
    p_timestamp
  );
$$;
REVOKE ALL ON FUNCTION public.log_api_audit(text, text, integer, uuid, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.log_api_audit(text, text, integer, uuid, timestamptz) TO service_role;
