-- PulseFit — migration 004: nightly job via pg_cron -> nightly-job Edge Function
-- Run after 001–003. Safe to re-run: the job is unscheduled first if a
-- job of the same name already exists.
--
-- WHAT THIS DOES
--   Every night at 00:05 Asia/Kolkata, pg_cron POSTs to the nightly-job
--   Edge Function, which runs the old executeNightlyJob steps: expire
--   past-due memberships (strict `<` on expiry_date — the nightly job's
--   quirk, distinct from syncExpiredMemberStatuses' `<=`), sync member
--   statuses, upsert the daily platform_analytics snapshot, and prune
--   api_audit_logs older than 24h.
--
-- PREREQUISITES — DO NOT ASSUME THESE ARE ENABLED
--   1. pg_cron must be enabled in the Supabase dashboard:
--        Dashboard -> Database -> Extensions -> enable pg_cron.
--      The CREATE EXTENSION attempts below are best-effort: on hosted
--      Supabase they succeed only if the extension is allow-listed for
--      the project; if they fail, the DO blocks below only RAISE NOTICE
--      and this file still completes, but cron.schedule() afterwards
--      will fail — enable the extension in the dashboard first, then
--      re-run this file.
--   2. pg_net must be enabled the same way (Dashboard -> Database ->
--      Extensions -> pg_net). pg_cron calls net.http_post(); without
--      pg_net the job body fails at run time.
--   3. This file does NOT run the nightly logic in SQL. The logic lives
--      in the nightly-job Edge Function (another agent's file).
--
-- TIMEZONE — READ THIS
--   The old job ran at 00:05 Asia/Kolkata (node-cron, timezone option).
--   pg_cron has NO per-job timezone setting: its schedules run in the
--   database timezone, which is UTC on hosted Supabase. 00:05 IST is
--   18:35 UTC on the previous day, so the schedule below is
--   '35 18 * * *' (18:35 UTC = 00:05 IST next day). If the database
--   timezone is ever changed to Asia/Kolkata, change the schedule back
--   to '5 0 * * *'.
--
-- PLACEHOLDERS — FILL IN AFTER DEPLOYING THE EDGE FUNCTIONS
--   * <PROJECT_REF> : the real Supabase project ref (from the dashboard
--     URL / `supabase link`). The local placeholder below will 404.
--   * <NIGHTLY_JOB_SECRET> : the narrow nightly-job secret — it must
--     match the NIGHTLY_JOB_SECRET env var set on the nightly-job Edge
--     Function (which accepts it via the x-nightly-secret header).
--     NEVER paste the project's service_role key into this file
--     (M9 fix): the old version sent `Authorization: Bearer
--     <SERVICE_ROLE_KEY>`, and that key bypasses RLS entirely — it is
--     full database access, visible to anyone who can read cron.job.
--     The nightly secret can only trigger the nightly job. If the
--     secret ever leaks, rotate NIGHTLY_JOB_SECRET on the function
--     and update the scheduled job — the database itself stays safe.
--     As committed the placeholders are unfilled, so nothing real is
--     leaked in the repo; fill them by editing the scheduled job in
--     the dashboard, or by re-running this file with the values
--     substituted locally. NEVER commit a filled-in copy to git.
--
-- VERIFY AFTER APPLYING
--   SELECT jobid, jobname, schedule, command FROM cron.job;
--   -- and after 00:05 IST, check the Edge Function logs + confirm a
--   -- fresh platform_analytics row exists for yesterday. If the
--   -- nightly-job call fails (non-2xx / no response), the job raises
--   -- a WARNING — check the Postgres log and cron.job_run_details.

DO $$
BEGIN
  CREATE EXTENSION IF NOT EXISTS pg_cron;
EXCEPTION WHEN OTHERS THEN
  RAISE NOTICE 'pg_cron extension could not be created (enable it in the Supabase dashboard: Database -> Extensions): %', SQLERRM;
END
$$;

DO $$
BEGIN
  CREATE EXTENSION IF NOT EXISTS pg_net;
EXCEPTION WHEN OTHERS THEN
  RAISE NOTICE 'pg_net extension could not be created (enable it in the Supabase dashboard: Database -> Extensions): %', SQLERRM;
END
$$;

-- Remove a previous job of this name so re-running this file does not
-- create a duplicate (cron.schedule errors on a duplicate jobname).
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM cron.job WHERE jobname = 'pulsefit-nightly-job') THEN
    PERFORM cron.unschedule('pulsefit-nightly-job');
  END IF;
EXCEPTION WHEN OTHERS THEN
  RAISE NOTICE 'could not unschedule previous pulsefit-nightly-job (pg_cron may not be enabled yet): %', SQLERRM;
END
$$;

-- 00:05 Asia/Kolkata == 18:35 UTC (previous day). See TIMEZONE note above.
-- L11 (audit fix): the net.http_post response is captured and checked —
-- a non-2xx (or no response at all) raises a WARNING, so a failed
-- nightly run is visible in the Postgres log instead of failing
-- silently. The loud failure at cron.schedule itself is kept
-- (fail-closed): if pg_cron/pg_net is not enabled, this file still
-- errors there. A WARNING does not mark the cron run failed in
-- cron.job_run_details, so monitor the Postgres log too.
SELECT cron.schedule(
  'pulsefit-nightly-job',
  '35 18 * * *',
  $$
  DO $job$
  DECLARE
    v_req_id bigint;
    v_status integer;
    v_content text;
  BEGIN
    v_req_id := net.http_post(
      url := 'https://<PROJECT_REF>.supabase.co/functions/v1/nightly-job',
      headers := jsonb_build_object(
        'Content-Type', 'application/json',
        'x-nightly-secret', '<NIGHTLY_JOB_SECRET>'
      ),
      body := jsonb_build_object('trigger', 'pg_cron', 'job', 'pulsefit-nightly-job')
    );
    -- pg_net is async: poll briefly for the response, then warn on
    -- non-2xx. (net.http_collect_response returns no rows until the
    -- response has arrived.)
    FOR i IN 1..20 LOOP
      SELECT status_code, content INTO v_status, v_content
        FROM net.http_collect_response(v_req_id);
      EXIT WHEN FOUND;
      PERFORM pg_sleep(0.5);
    END LOOP;
    IF NOT FOUND THEN
      RAISE WARNING 'pulsefit-nightly-job: no HTTP response collected for request % after polling', v_req_id;
    ELSIF v_status < 200 OR v_status >= 300 THEN
      RAISE WARNING 'pulsefit-nightly-job: nightly-job returned HTTP %: %', v_status, left(COALESCE(v_content, ''), 500);
    END IF;
  EXCEPTION WHEN OTHERS THEN
    RAISE WARNING 'pulsefit-nightly-job: failed to check nightly-job response: %', SQLERRM;
  END
  $job$;
  $$
);

-- ---------------------------------------------------------------------------
-- ALTERNATIVE (commented out): call the nightly logic as SQL directly,
-- without pg_net / without an HTTP hop.
--   This is NOT runnable as written: there is no SQL implementation of
--   the nightly steps in migrations 001–003 (the nightly-job Edge
--   Function owns that logic: expire with strict `<`, sync member
--   statuses, upsert the daily platform_analytics snapshot, prune
--   api_audit_logs older than 24h). If pg_net is unavailable and a
--   SQL-only job is ever wanted, implement those four steps as a
--   SECURITY DEFINER function (e.g. public._nightly_job_sql()) in a
--   later migration, then uncomment and use:
--
--   SELECT cron.schedule(
--     'pulsefit-nightly-job-sql',
--     '35 18 * * *',
--     $$ SELECT public._nightly_job_sql(); $$
--   );
--
--   Until that function exists, keep the HTTP version above as the
--   only scheduled job.
-- ---------------------------------------------------------------------------
