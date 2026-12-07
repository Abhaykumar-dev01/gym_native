-- PulseFit — migration 003: read RPCs (Supabase RPC layer)
-- Run after 001_schema.sql and 002_rls.sql. Safe to re-run: every
-- function is CREATE OR REPLACE, the sequence is IF NOT EXISTS.
--
-- CONTRACT (shared with the Edge Functions agent):
--   * 14 public RPCs, all SECURITY DEFINER, all returning jsonb:
--       q_owner_dashboard, q_owner_console_init, q_retention_alerts,
--       q_expiring_memberships, q_recent_invoices, q_all_plans,
--       q_all_members, q_member_directory, q_member_portal,
--       q_member_calendar, q_member_invoices, q_active_plans,
--       q_all_branches, q_kiosk_live
--   * Every function except q_kiosk_live checks the caller's
--     public.profiles row FIRST (role + permissions jsonb, via
--     auth.uid()) and RAISE EXCEPTION 'Access denied. ...' on failure.
--     The same check also enforces profiles.must_change_password (N1):
--     a profile with the flag set gets
--     RAISE EXCEPTION 'password_change_required: ...' from
--     _rpc_profile() before any data is read, so a forced password
--     change cannot be bypassed by calling the RPCs directly.
--     q_kiosk_live is ANONYMOUS by design (the kiosk display page has
--     no session): it takes no auth, is granted to anon, and returns
--     only the public live summary (branch + today's check-in names).
--     Role/permission rules otherwise mirror the old QUERY_REGISTRY
--     exactly (see per-function notes).
--   * Every SUCCESSFUL call inserts exactly one row into
--     public.api_audit_logs (type 'rpc', code = function name,
--     status_code 200). This is the read-audit trail: the old
--     ExecutionLogService logged every query/command call the same way.
--     FAILED calls insert NOTHING here (H6 fix): the old claim that
--     "every call — success or failure — inserts exactly one row" was
--     false — an audit row written in an EXCEPTION handler is rolled
--     back when the function re-raises, so denied/probing calls left
--     no trace. Failures are logged OUT-OF-BAND by the frontend via
--     the audit-log Edge Function instead. Do NOT re-add an audit
--     insert to an EXCEPTION handler, and do NOT add dblink /
--     pg_background to work around it.
--   * seq comes from the Postgres sequence public.api_audit_logs_seq_seq
--     (created below). code_seq is the per-code running count
--     (MAX(code_seq)+1 for that code). DELIBERATE CHANGE vs the old code:
--     the old seq/code_seq were in-memory counters that RESET on every
--     server restart and were per-process; the sequence survives
--     restarts and is shared across instances. code_seq is computed as
--     MAX+1, so under heavy concurrent load two rows could in theory
--     share a code_seq — there is no UNIQUE constraint on it and the
--     audit log is append-only diagnostics, so this is accepted.
--     The audit insert never fails the read: it is wrapped so an audit
--     failure only raises a WARNING.
--   * Money columns return numeric, which PostgREST serialises as JSON
--     numbers — the frontend already parses them as floats, same as the
--     pg-based server did (AUDIT.md §4.1).
--   * Dates: all "today / this month / this quarter" boundaries are
--     computed in Asia/Kolkata (the gym's timezone, same as the old
--     node-cron job), not in the database timezone (UTC on Supabase).
--   * Timestamps in JSON serialise with a UTC offset (e.g. +00:00)
--     where the old normalize() produced trailing-Z ISO strings.
--     Frontend date parsing accepts both; only `updated_at` in the
--     dashboard is forced to the exact trailing-Z shape.
--   * Clamping (from QUERY_REGISTRY): retention days 1–365 default 14;
--     expiring days 1–90 default 7; recent-invoice limit 1–100
--     default 20; member/directory limit 1–200 default 50.
--
-- INTERNAL HELPERS (underscore-prefixed) do the real SQL with NO role
-- check and NO audit row; the 14 public RPCs check + audit, then call
-- them. The helpers are NOT callable by clients: EXECUTE is revoked
-- from PUBLIC at the end of this file (only the table/function owner
-- and service_role can run them; SECURITY DEFINER public RPCs call
-- them as the owner). Do not call a helper directly from the frontend.
--
-- DELIBERATE CHANGES vs the previous behaviour (see report for detail):
--   1. q_owner_dashboard drops the dead `recentSnapshots` read
--      (platform_analytics daily rows, fetched but never used).
--   2. q_member_portal cannot decrypt email/phone: the AES key lives in
--      Edge Functions, never in the database. It returns
--      email_encrypted / phone_encrypted plus email/phone = NULL; the
--      caller decrypts. (The old server decrypted in-process.)
--   3. q_kiosk_live is ANONYMOUS (granted to anon, no auth.uid()
--      check): the kiosk display page has no session and calls it with
--      only the anon key. It returns only the public live summary —
--      branch row + today's check-ins (names/codes only) — and no
--      member contact or dues data, so anonymous access leaks nothing
--      beyond what is already on the wall display.
--   4. q_expiring_memberships follows the registry (can_view_analytics);
--      the old REST /api/alerts/expiry route had no permission check.
--   5. q_member_portal picks the active membership with the latest
--      expiry_date when several exist (the old db.one() had no ORDER BY).
--   6. q_owner_console_init / q_member_portal / q_member_directory keep
--      the old "empty" fallbacks ({kpis:{}, members:[]} etc.) verbatim.

-- ---------------------------------------------------------------------------
-- 0. Audit sequence (the old in-memory counters reset on restart; a
--    Postgres sequence must NOT be copied from that behaviour)
-- ---------------------------------------------------------------------------
CREATE SEQUENCE IF NOT EXISTS public.api_audit_logs_seq_seq AS bigint;

-- ---------------------------------------------------------------------------
-- 1. Audit helper — one row per RPC call; never fails the read itself
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public._audit_rpc(p_code text, p_status_code integer)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public AS $$
DECLARE
  v_seq bigint;
  v_code_seq integer;
BEGIN
  -- M2 (audit fix): throttle ANONYMOUS audit rows. q_kiosk_live is
  -- granted to anon, so unauthenticated callers could otherwise flood
  -- api_audit_logs at will (one row per call, user_id NULL). An
  -- anonymous row for a given code is written at most once per
  -- 60 seconds; further anonymous calls for that code inside the
  -- window are silently skipped (no row, no sequence burn).
  -- Authenticated callers are NOT throttled — their rows carry a
  -- user_id and are attributable. The 24h nightly prune (retention
  -- cap) is unchanged.
  IF auth.uid() IS NULL AND EXISTS (
    SELECT 1 FROM public.api_audit_logs
     WHERE user_id IS NULL
       AND code = p_code
       AND timestamp > now() - interval '60 seconds'
  ) THEN
    RETURN;
  END IF;
  v_seq := nextval('public.api_audit_logs_seq_seq');
  SELECT COALESCE(MAX(code_seq), 0) + 1 INTO v_code_seq
    FROM public.api_audit_logs WHERE code = p_code;
  INSERT INTO public.api_audit_logs
    (seq, code_seq, type, code, status_code, user_id, timestamp)
  VALUES (v_seq, v_code_seq, 'rpc', p_code, p_status_code, auth.uid(), now());
EXCEPTION WHEN OTHERS THEN
  RAISE WARNING 'audit insert failed for %: %', p_code, SQLERRM;
END;
$$;

-- ---------------------------------------------------------------------------
-- 2. Caller-profile helpers for RPCs (SECURITY DEFINER; RLS does not
--    apply to the function owner, so these never recurse)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public._rpc_profile()
RETURNS public.profiles
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = public AS $$
DECLARE
  v_profile public.profiles;
BEGIN
  IF auth.uid() IS NULL THEN
    RAISE EXCEPTION 'Access denied. Not authenticated.';
  END IF;
  SELECT * INTO v_profile FROM public.profiles WHERE id = auth.uid();
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Access denied. No profile for this user.';
  END IF;
  -- C1 phase 1 (session allowlist, migration 007): the JWT must be
  -- one the app issued. A direct-grant session (POST /auth/v1/token
  -- with the public anon key) was never recorded in app_sessions, so
  -- it is rejected here even though the JWT is cryptographically
  -- valid. The session_id claim is stable across refresh grants
  -- (GoTrue reuses the session row), so refreshed app tokens keep
  -- working. A missing/malformed claim fails closed (NULL::uuid is
  -- NULL, so the EXISTS is false). q_kiosk_live is anonymous and
  -- never calls this function — unaffected.
  IF NOT EXISTS (
    SELECT 1 FROM public.app_sessions
    WHERE session_id = (auth.jwt()->>'session_id')::uuid
      AND user_id = auth.uid()
  ) THEN
    RAISE EXCEPTION 'Access denied. Session not issued by the app.';
  END IF;
  -- N1 (audit fix): server-side forced password change. Every
  -- authenticated q_* RPC resolves its caller through this function
  -- FIRST, so raising here blocks all of them for a profile whose
  -- temporary (registration OTP) password has not been changed yet.
  -- The frontend-only gate was bypassable by calling the RPCs
  -- directly. Anonymous callers never reach this function (auth.uid()
  -- IS NULL raises above), so q_kiosk_live is unaffected. The
  -- change-password path itself is an Edge Function, not an RPC, so
  -- a flagged user can still change their password; the flag is
  -- cleared server-side on success. The 'password_change_required:'
  -- prefix is the machine-readable code the frontend / Edge
  -- Functions match on (no such code existed before — new string).
  IF COALESCE(v_profile.must_change_password, false) THEN
    RAISE EXCEPTION 'password_change_required: You must change your temporary password before continuing.';
  END IF;
  RETURN v_profile;
END;
$$;

-- Owner passes every permission check (owner = staff-type profile with
-- all four flags true in the seed, but the role check makes this hold
-- even if a flag is ever missing). Compared as TEXT (L2 fix): casting
-- a non-boolean JSON value (e.g. "yes") to boolean raised a 500; a
-- missing key or non-'true' value is simply false.
CREATE OR REPLACE FUNCTION public._rpc_has_perm(p_profile public.profiles, p_key text)
RETURNS boolean
LANGUAGE sql IMMUTABLE SECURITY DEFINER
SET search_path = public AS $$
  SELECT (p_profile.role = 'owner')
      OR COALESCE((p_profile.permissions ->> p_key) = 'true', false);
$$;

CREATE OR REPLACE FUNCTION public._rpc_require_perm(p_profile public.profiles, p_key text)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public AS $$
BEGIN
  IF NOT public._rpc_has_perm(p_profile, p_key) THEN
    RAISE EXCEPTION 'Access denied. Missing required permission: %', p_key;
  END IF;
END;
$$;

CREATE OR REPLACE FUNCTION public._rpc_require_role(p_profile public.profiles, p_roles text[])
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public AS $$
BEGIN
  -- L1 fix: a NULL role used to yield NULL here, and IF NULL is false,
  -- so no exception was raised. Fail closed on a missing role.
  IF p_profile.role IS NULL OR NOT (p_profile.role = ANY (p_roles)) THEN
    RAISE EXCEPTION 'Access denied. Role % cannot call this query.', p_profile.role;
  END IF;
END;
$$;

-- H5 (audit fix): branch scope for the RPC layer. These helpers read
-- the CALLER's own profile (via auth.uid()). SECURITY DEFINER RPCs
-- bypass RLS, so without them a staff user assigned to one branch
-- could read every branch's members, invoices and revenue through
-- the internal JSON builders below.
--   * _rpc_caller_branch_ids() returns NULL for the owner (all
--     branches) and the caller's branch_ids array otherwise;
--     anonymous callers and callers with no profile get '{}' (no
--     branches). Callers use it as
--       (v_branch_ids IS NULL OR <branch> = ANY (v_branch_ids))
--     and, for members (which have no branch column), as an EXISTS
--     over memberships.home_branch_id.
--   * _rpc_caller_has_perm(p_key) mirrors _rpc_has_perm for the
--     caller (owner passes everything; no profile -> false). Used by
--     the internal builders for the M1 demographics gate.
CREATE OR REPLACE FUNCTION public._rpc_caller_branch_ids()
RETURNS uuid[]
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = public AS $$
DECLARE
  v_profile public.profiles;
BEGIN
  IF auth.uid() IS NULL THEN
    RETURN '{}'::uuid[];
  END IF;
  SELECT * INTO v_profile FROM public.profiles WHERE id = auth.uid();
  IF NOT FOUND THEN
    RETURN '{}'::uuid[];
  END IF;
  IF v_profile.role = 'owner' THEN
    RETURN NULL;
  END IF;
  RETURN COALESCE(ARRAY(
    SELECT (b)::uuid
      FROM jsonb_array_elements_text(COALESCE(v_profile.branch_ids, '[]'::jsonb)) AS b
  ), '{}'::uuid[]);
END;
$$;

CREATE OR REPLACE FUNCTION public._rpc_caller_has_perm(p_key text)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = public AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.profiles p
    WHERE p.id = auth.uid()
      AND (p.role = 'owner' OR (p.permissions ->> p_key) = 'true')
  );
$$;

-- ---------------------------------------------------------------------------
-- 3. Shared date helpers (Asia/Kolkata boundaries as timestamptz)
-- ---------------------------------------------------------------------------
-- Midnight at the start of "today" in Asia/Kolkata.
CREATE OR REPLACE FUNCTION public._ist_day_start(p_now timestamptz)
RETURNS timestamptz
LANGUAGE sql IMMUTABLE SECURITY DEFINER
SET search_path = public AS $$
  SELECT date_trunc('day', (p_now AT TIME ZONE 'Asia/Kolkata')) AT TIME ZONE 'Asia/Kolkata';
$$;

CREATE OR REPLACE FUNCTION public._ist_month_start(p_now timestamptz)
RETURNS timestamptz
LANGUAGE sql IMMUTABLE SECURITY DEFINER
SET search_path = public AS $$
  SELECT date_trunc('month', (p_now AT TIME ZONE 'Asia/Kolkata')) AT TIME ZONE 'Asia/Kolkata';
$$;

CREATE OR REPLACE FUNCTION public._ist_quarter_start(p_now timestamptz)
RETURNS timestamptz
LANGUAGE sql IMMUTABLE SECURITY DEFINER
SET search_path = public AS $$
  SELECT date_trunc('quarter', (p_now AT TIME ZONE 'Asia/Kolkata')) AT TIME ZONE 'Asia/Kolkata';
$$;

-- ---------------------------------------------------------------------------
-- 4. Internal JSON builders (no role check, no audit — callers do that)
-- ---------------------------------------------------------------------------

-- Quarterly retention, lifted from calculateQuarterlyRetention:
-- churned = memberships that expired inside the quarter window.
CREATE OR REPLACE FUNCTION public._quarterly_retention_json(p_active_members integer, p_now timestamptz)
RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = public AS $$
DECLARE
  v_branch_ids uuid[] := public._rpc_caller_branch_ids();
  v_q_start timestamptz := public._ist_quarter_start(p_now);
  v_prev_q_start timestamptz := v_q_start - interval '3 months';
  v_churned_this integer;
  v_churned_prev integer;
  v_rate numeric;
  v_prev_rate numeric;
BEGIN
  SELECT COUNT(*)::int INTO v_churned_this FROM public.memberships
    WHERE status = 'expired' AND expiry_date >= v_q_start AND expiry_date <= p_now
      AND (v_branch_ids IS NULL OR home_branch_id = ANY (v_branch_ids));
  SELECT COUNT(*)::int INTO v_churned_prev FROM public.memberships
    WHERE status = 'expired' AND expiry_date >= v_prev_q_start AND expiry_date < v_q_start
      AND (v_branch_ids IS NULL OR home_branch_id = ANY (v_branch_ids));

  v_rate := CASE WHEN (p_active_members + v_churned_this) > 0
    THEN ROUND((1 - v_churned_this::numeric / (p_active_members + v_churned_this)) * 100, 1)
    ELSE 100.0 END;
  v_prev_rate := CASE WHEN (p_active_members + v_churned_prev) > 0
    THEN ROUND((1 - v_churned_prev::numeric / (p_active_members + v_churned_prev)) * 100, 1)
    ELSE 100.0 END;

  RETURN jsonb_build_object(
    'retention_rate', v_rate,
    'retention_delta_pts', ROUND(v_rate - v_prev_rate, 1),
    'churned_this_quarter', v_churned_this,
    'churned_prev_quarter', v_churned_prev
  );
END;
$$;

-- getRetentionAlerts(days): active members silent for >= days.
CREATE OR REPLACE FUNCTION public._retention_alerts_json(p_days integer)
RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = public AS $$
DECLARE
  v_branch_ids uuid[] := public._rpc_caller_branch_ids();
  v_cutoff timestamptz := now() - make_interval(days => p_days);
  v_rows jsonb;
BEGIN
  -- M1 (audit fix): at-risk member identities (full_name, member_code,
  -- phone_last4) are demographics data. A caller with
  -- can_view_analytics but WITHOUT can_view_demographics gets the
  -- shape with an empty list, not every silent member's identity.
  IF NOT public._rpc_caller_has_perm('can_view_demographics') THEN
    RETURN jsonb_build_object(
      'threshold_days', p_days,
      'count', 0,
      'at_risk_members', '[]'::jsonb
    );
  END IF;
  SELECT COALESCE(jsonb_agg(to_jsonb(r)), '[]'::jsonb) INTO v_rows
    FROM (
      SELECT _id, full_name, member_code, phone_last4, last_checkin_at
        FROM public.members
       WHERE status = 'active'
         AND (last_checkin_at IS NULL OR last_checkin_at < v_cutoff)
         AND (v_branch_ids IS NULL OR EXISTS (
           SELECT 1 FROM public.memberships m
            WHERE m.member_id = members._id
              AND m.home_branch_id = ANY (v_branch_ids)
         ))
    ) r;
  RETURN jsonb_build_object(
    'threshold_days', p_days,
    'count', jsonb_array_length(v_rows),
    'at_risk_members', v_rows
  );
END;
$$;

-- getExpiringMemberships(windowDays): active memberships expiring in
-- [now, now + windowDays]. No ORDER BY in the original — kept.
CREATE OR REPLACE FUNCTION public._expiring_json(p_days integer)
RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = public AS $$
DECLARE
  v_branch_ids uuid[] := public._rpc_caller_branch_ids();
  v_now timestamptz := now();
  v_limit timestamptz := now() + make_interval(days => p_days);
  v_rows jsonb;
BEGIN
  -- M1 (audit fix): expiring member identities are demographics data —
  -- same gate as _retention_alerts_json (empty list, same shape).
  IF NOT public._rpc_caller_has_perm('can_view_demographics') THEN
    RETURN jsonb_build_object(
      'window_days', p_days,
      'count', 0,
      'expiring_memberships', '[]'::jsonb
    );
  END IF;
  SELECT COALESCE(jsonb_agg(to_jsonb(r)), '[]'::jsonb) INTO v_rows
    FROM (
      SELECT msub._id, msub.expiry_date, msub.auto_renew,
             COALESCE(p.name, 'Standard Plan') AS plan_name,
             jsonb_build_object(
               '_id', mem._id,
               'full_name', mem.full_name,
               'member_code', mem.member_code,
               'phone_last4', mem.phone_last4
             ) AS member
        FROM public.memberships msub
        JOIN public.members mem ON mem._id = msub.member_id
        LEFT JOIN public.membership_plans p ON p._id = msub.plan_id
       WHERE msub.status = 'active'
         AND msub.expiry_date >= v_now
         AND msub.expiry_date <= v_limit
         AND (v_branch_ids IS NULL OR msub.home_branch_id = ANY (v_branch_ids))
    ) r;
  RETURN jsonb_build_object(
    'window_days', p_days,
    'count', jsonb_array_length(v_rows),
    'expiring_memberships', v_rows
  );
END;
$$;

-- getInvoicesByFilter({memberId, status, limit}): mapped shape with the
-- nested member object (or null when the join finds nothing — the old
-- code returned member: null in that edge case; FKs make it
-- unreachable in practice). p_member_id NULL = all members.
CREATE OR REPLACE FUNCTION public._invoices_json(p_limit integer, p_status text, p_member_id uuid)
RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = public AS $$
DECLARE
  v_branch_ids uuid[] := public._rpc_caller_branch_ids();
  v_rows jsonb;
BEGIN
  SELECT COALESCE(jsonb_agg(to_jsonb(r)), '[]'::jsonb) INTO v_rows
    FROM (
      SELECT i._id, i.invoice_number, i.issued_at, i.paid_at, i.payment_mode,
             i.status, i.subtotal, i.tax_amount, i.total_amount, i.line_items,
             CASE WHEN m.full_name IS NOT NULL
               THEN jsonb_build_object('full_name', m.full_name, 'member_code', m.member_code)
               ELSE NULL END AS member
        FROM public.invoices i
        LEFT JOIN public.members m ON m._id = i.member_id
       WHERE (p_member_id IS NULL OR i.member_id = p_member_id)
         AND (p_status IS NULL OR i.status = p_status)
         -- H5: branch scope applies only to the staff path
         -- (p_member_id IS NULL). The member path (p_member_id set) is
         -- already scoped by the caller RPC to profiles.member_id, so
         -- a member's own invoices are never filtered by branch.
         AND (p_member_id IS NOT NULL
              OR v_branch_ids IS NULL
              OR EXISTS (
                SELECT 1 FROM public.memberships mm
                 WHERE mm._id = i.membership_id
                   AND mm.home_branch_id = ANY (v_branch_ids)
              ))
       ORDER BY i.issued_at DESC NULLS LAST
       LIMIT p_limit
    ) r;
  RETURN v_rows;
END;
$$;

-- getMemberDirectoryData(limit): KPIs + latest-membership directory rows.
CREATE OR REPLACE FUNCTION public._member_directory_json(p_limit integer)
RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = public AS $$
DECLARE
  v_branch_ids uuid[] := public._rpc_caller_branch_ids();
  v_now timestamptz := now();
  v_today timestamptz := public._ist_day_start(v_now);
  v_last_wd_start timestamptz := v_today - interval '7 days';
  v_last_wd_end timestamptz := v_last_wd_start + interval '1 day';
  v_month_start timestamptz := public._ist_month_start(v_now);
  v_cutoff timestamptz := v_now - interval '14 days';
  v_today_count integer;
  v_last_count integer;
  v_new_month integer;
  v_onboarded integer;
  v_at_risk integer;
  v_delta integer;
  v_weekday text;
  v_rows jsonb;
BEGIN
  -- H5: every count and every directory row is branch-scoped for
  -- non-owner staff (members have no branch column, so scope is via
  -- their memberships' home_branch_id; usage logs carry branch_id
  -- directly). Owner (v_branch_ids NULL) sees all branches.
  SELECT COUNT(*)::int INTO v_today_count FROM public.gym_usage_logs
    WHERE checkin_at >= v_today
      AND (v_branch_ids IS NULL OR branch_id = ANY (v_branch_ids));
  SELECT COUNT(*)::int INTO v_last_count FROM public.gym_usage_logs
    WHERE checkin_at >= v_last_wd_start AND checkin_at < v_last_wd_end
      AND (v_branch_ids IS NULL OR branch_id = ANY (v_branch_ids));
  SELECT COUNT(*)::int INTO v_new_month FROM public.members
    WHERE joined_at >= v_month_start
      AND (v_branch_ids IS NULL OR EXISTS (
        SELECT 1 FROM public.memberships m
         WHERE m.member_id = members._id
           AND m.home_branch_id = ANY (v_branch_ids)
      ));
  SELECT COUNT(*)::int INTO v_onboarded FROM public.members
    WHERE joined_at >= v_month_start AND last_checkin_at > joined_at
      AND (v_branch_ids IS NULL OR EXISTS (
        SELECT 1 FROM public.memberships m
         WHERE m.member_id = members._id
           AND m.home_branch_id = ANY (v_branch_ids)
      ));
  SELECT COUNT(*)::int INTO v_at_risk FROM public.members
    WHERE status = 'active'
      AND (last_checkin_at IS NULL OR last_checkin_at < v_cutoff)
      AND (v_branch_ids IS NULL OR EXISTS (
        SELECT 1 FROM public.memberships m
         WHERE m.member_id = members._id
           AND m.home_branch_id = ANY (v_branch_ids)
      ));

  v_delta := CASE WHEN v_last_count > 0
    THEN ROUND((v_today_count - v_last_count)::numeric / v_last_count * 100)::int
    WHEN v_today_count > 0 THEN 100 ELSE 0 END;
  v_weekday := trim(to_char(v_last_wd_start AT TIME ZONE 'Asia/Kolkata', 'Day'));

  SELECT COALESCE(jsonb_agg(to_jsonb(r)), '[]'::jsonb) INTO v_rows
    FROM (
      SELECT m._id, m.full_name, m.member_code, m.phone_last4, m.status,
             m.last_checkin_at, m.photo_path,
             COALESCE(p.name, 'No Active Plan') AS plan_name,
             sub._id AS membership_id, sub.status AS membership_status,
             sub.expiry_date
        FROM public.members m
        LEFT JOIN LATERAL (
          SELECT _id, plan_id, status, expiry_date FROM public.memberships
           WHERE member_id = m._id
           ORDER BY expiry_date DESC NULLS LAST LIMIT 1
        ) sub ON true
        LEFT JOIN public.membership_plans p ON p._id = sub.plan_id
       WHERE (v_branch_ids IS NULL OR EXISTS (
         SELECT 1 FROM public.memberships mm
          WHERE mm.member_id = m._id
            AND mm.home_branch_id = ANY (v_branch_ids)
       ))
       ORDER BY m.last_checkin_at DESC NULLS LAST
       LIMIT p_limit
    ) r;

  RETURN jsonb_build_object(
    'kpis', jsonb_build_object(
      'checked_in_today', v_today_count,
      'checkin_delta_pct', v_delta,
      'compared_weekday', v_weekday,
      'new_this_month', v_new_month,
      'completed_onboarding', v_onboarded,
      'at_risk_count', v_at_risk
    ),
    'members', v_rows
  );
END;
$$;

-- getClubOperationsHighlights: next 10 events, latest 10 offers,
-- latest 10 notices, latest 20 diet charts (member nested or null).
CREATE OR REPLACE FUNCTION public._operations_json()
RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = public AS $$
DECLARE
  v_branch_ids uuid[] := public._rpc_caller_branch_ids();
  v_events jsonb;
  v_offers jsonb;
  v_notices jsonb;
  v_charts jsonb;
BEGIN
  SELECT COALESCE(jsonb_agg(to_jsonb(r)), '[]'::jsonb) INTO v_events
    FROM (SELECT * FROM public.events
           WHERE (v_branch_ids IS NULL OR branch_id = ANY (v_branch_ids))
           ORDER BY event_date ASC NULLS FIRST LIMIT 10) r;
  SELECT COALESCE(jsonb_agg(to_jsonb(r)), '[]'::jsonb) INTO v_offers
    FROM (SELECT * FROM public.offers_promotions
           WHERE (v_branch_ids IS NULL OR branch_id = ANY (v_branch_ids))
           ORDER BY created_at DESC NULLS LAST LIMIT 10) r;
  SELECT COALESCE(jsonb_agg(to_jsonb(r)), '[]'::jsonb) INTO v_notices
    FROM (SELECT * FROM public.maintenance_notices
           WHERE (v_branch_ids IS NULL OR branch_id = ANY (v_branch_ids))
           ORDER BY published_at DESC NULLS LAST LIMIT 10) r;
  -- M1 (audit fix): diet charts name members, so the diet-chart
  -- section is gated on can_view_demographics as well as
  -- can_view_analytics (the caller RPCs only require analytics).
  -- Without demographics the section is an empty list; events,
  -- offers and notices are public club content and are unaffected.
  IF public._rpc_caller_has_perm('can_view_demographics') THEN
    SELECT COALESCE(jsonb_agg(to_jsonb(r)), '[]'::jsonb) INTO v_charts
      FROM (
        SELECT d._id, d.title, d.goal, d.daily_calories, d.meals, d.status,
               d.assigned_at,
               CASE WHEN m.full_name IS NOT NULL
                 THEN jsonb_build_object('_id', m._id, 'full_name', m.full_name, 'member_code', m.member_code)
                 ELSE NULL END AS member
          FROM public.diet_charts d
          LEFT JOIN public.members m ON m._id = d.member_id
         WHERE (v_branch_ids IS NULL OR EXISTS (
           SELECT 1 FROM public.memberships mm
            WHERE mm.member_id = d.member_id
              AND mm.home_branch_id = ANY (v_branch_ids)
         ))
         ORDER BY d.assigned_at DESC NULLS LAST LIMIT 20
      ) r;
  ELSE
    v_charts := '[]'::jsonb;
  END IF;
  RETURN jsonb_build_object(
    'events', v_events, 'offers', v_offers,
    'notices', v_notices, 'dietCharts', v_charts
  );
END;
$$;

-- getOwnerDashboard(ownerId): the owner row is looked up from the
-- caller's provider_id (service_providers), falling back to
-- {name: 'Club Owner'} exactly as the old code did. The dead
-- `recentSnapshots` read (daily platform_analytics rows, fetched but
-- never used) is NOT reproduced — deliberate change #1.
CREATE OR REPLACE FUNCTION public._owner_dashboard_json(p_provider_id uuid)
RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = public AS $$
DECLARE
  v_branch_ids uuid[] := public._rpc_caller_branch_ids();
  v_now timestamptz := now();
  v_today timestamptz := public._ist_day_start(v_now);
  v_7d_ago timestamptz := v_now - interval '7 days';
  v_3m_start timestamptz := public._ist_month_start(v_now) - interval '3 months';
  v_6m_start timestamptz := public._ist_month_start(v_now) - interval '6 months';
  v_12m_start timestamptz := public._ist_month_start(v_now) - interval '11 months';
  v_cur_month timestamptz := public._ist_month_start(v_now);
  v_prev_month timestamptz := v_cur_month - interval '1 month';
  v_last_year_start timestamptz := v_cur_month - interval '1 year';
  v_last_year_end timestamptz := v_last_year_start + interval '1 month';
  v_owner jsonb;
  v_active integer;
  v_joined_month integer;
  v_joined_prev integer;
  v_branches jsonb;
  v_recent jsonb;
  v_visits_today integer;
  v_visits_7d integer;
  v_visits_3m integer;
  v_visits_6m integer;
  -- Visit trend deltas (equal windows; see the delta block below).
  v_7d_cur integer;
  v_7d_prev integer;
  v_7d_pct numeric;
  v_7d_state text;
  v_3m_cur integer;
  v_3m_prev integer;
  v_3m_pct numeric;
  v_3m_state text;
  v_6m_cur integer;
  v_6m_prev integer;
  v_6m_pct numeric;
  v_6m_state text;
  v_label_7d_cur text;
  v_label_7d_prev text;
  v_label_3m_cur text;
  v_label_3m_prev text;
  v_label_6m_cur text;
  v_label_6m_prev text;
  v_visits_series jsonb;
  v_series jsonb;
  v_month_rev numeric;
  v_prev_rev numeric;
  v_last_year_rev numeric;
  v_retention jsonb;
  v_rev_growth numeric;
  v_yoy_pct numeric;
  v_member_growth numeric;
BEGIN
  SELECT CASE WHEN sp._id IS NOT NULL
           THEN jsonb_build_object('_id', sp._id, 'name', sp.name, 'role', sp.role)
           ELSE jsonb_build_object('name', 'Club Owner') END
    INTO v_owner
    FROM (SELECT p_provider_id AS _id) x
    LEFT JOIN public.service_providers sp ON sp._id = x._id;

  -- H5: every aggregate below is branch-scoped for non-owner staff
  -- (members via their memberships' home_branch_id, invoices via
  -- their membership, usage logs via branch_id). Owner
  -- (v_branch_ids NULL) sees all branches. _quarterly_retention_json
  -- applies the same scope to its churned counts internally.
  SELECT COUNT(*)::int INTO v_active FROM public.members WHERE status = 'active'
    AND (v_branch_ids IS NULL OR EXISTS (
      SELECT 1 FROM public.memberships m
       WHERE m.member_id = members._id
         AND m.home_branch_id = ANY (v_branch_ids)
    ));
  SELECT COUNT(*)::int INTO v_joined_month FROM public.members
    WHERE status = 'active' AND joined_at >= v_cur_month
      AND (v_branch_ids IS NULL OR EXISTS (
        SELECT 1 FROM public.memberships m
         WHERE m.member_id = members._id
           AND m.home_branch_id = ANY (v_branch_ids)
      ));
  SELECT COUNT(*)::int INTO v_joined_prev FROM public.members
    WHERE status = 'active' AND joined_at >= v_prev_month AND joined_at < v_cur_month
      AND (v_branch_ids IS NULL OR EXISTS (
        SELECT 1 FROM public.memberships m
         WHERE m.member_id = members._id
           AND m.home_branch_id = ANY (v_branch_ids)
      ));
  SELECT COALESCE(jsonb_agg(to_jsonb(r)), '[]'::jsonb) INTO v_branches
    FROM (SELECT * FROM public.gym_branches
           WHERE (v_branch_ids IS NULL OR _id = ANY (v_branch_ids))) r;
  SELECT COALESCE(jsonb_agg(to_jsonb(r)), '[]'::jsonb) INTO v_recent
    FROM (SELECT * FROM public.invoices WHERE status = 'paid'
           AND (v_branch_ids IS NULL OR EXISTS (
             SELECT 1 FROM public.memberships m
              WHERE m._id = invoices.membership_id
                AND m.home_branch_id = ANY (v_branch_ids)
           ))
           ORDER BY paid_at DESC NULLS LAST LIMIT 5) r;
  SELECT COUNT(*)::int INTO v_visits_today FROM public.gym_usage_logs
    WHERE checkin_at >= v_today
      AND (v_branch_ids IS NULL OR branch_id = ANY (v_branch_ids));
  SELECT COUNT(*)::int INTO v_visits_7d FROM public.gym_usage_logs
    WHERE checkin_at >= v_7d_ago
      AND (v_branch_ids IS NULL OR branch_id = ANY (v_branch_ids));
  SELECT COUNT(*)::int INTO v_visits_3m FROM public.gym_usage_logs
    WHERE checkin_at >= v_3m_start
      AND (v_branch_ids IS NULL OR branch_id = ANY (v_branch_ids));
  SELECT COUNT(*)::int INTO v_visits_6m FROM public.gym_usage_logs
    WHERE checkin_at >= v_6m_start
      AND (v_branch_ids IS NULL OR branch_id = ANY (v_branch_ids));

  -- Visit trend deltas: EQUAL windows only, so the comparison is honest.
  -- 7 days is rolling: two back-to-back 168-hour blocks. 3/6 months use
  -- COMPLETED calendar months (v_3m_start..v_cur_month), NOT the card's
  -- partial-month window (v_3m_start..now), which would compare a longer
  -- recent window against a shorter previous one.
  SELECT COUNT(*)::int INTO v_7d_cur FROM public.gym_usage_logs
    WHERE checkin_at >= v_7d_ago AND checkin_at < v_now
      AND (v_branch_ids IS NULL OR branch_id = ANY (v_branch_ids));
  SELECT COUNT(*)::int INTO v_7d_prev FROM public.gym_usage_logs
    WHERE checkin_at >= v_7d_ago - interval '7 days' AND checkin_at < v_7d_ago
      AND (v_branch_ids IS NULL OR branch_id = ANY (v_branch_ids));
  SELECT COUNT(*)::int INTO v_3m_cur FROM public.gym_usage_logs
    WHERE checkin_at >= v_3m_start AND checkin_at < v_cur_month
      AND (v_branch_ids IS NULL OR branch_id = ANY (v_branch_ids));
  SELECT COUNT(*)::int INTO v_3m_prev FROM public.gym_usage_logs
    WHERE checkin_at >= v_3m_start - interval '3 months' AND checkin_at < v_3m_start
      AND (v_branch_ids IS NULL OR branch_id = ANY (v_branch_ids));
  SELECT COUNT(*)::int INTO v_6m_cur FROM public.gym_usage_logs
    WHERE checkin_at >= v_6m_start AND checkin_at < v_cur_month
      AND (v_branch_ids IS NULL OR branch_id = ANY (v_branch_ids));
  SELECT COUNT(*)::int INTO v_6m_prev FROM public.gym_usage_logs
    WHERE checkin_at >= v_6m_start - interval '6 months' AND checkin_at < v_6m_start
      AND (v_branch_ids IS NULL OR branch_id = ANY (v_branch_ids));

  -- Short window labels, generated here so the frontend never hardcodes
  -- month names. 7d labels are date ranges; 3m/6m labels are month ranges.
  v_label_7d_cur := to_char(v_7d_ago, 'DD Mon') || '–' || to_char(v_now, 'DD Mon');
  v_label_7d_prev := to_char(v_7d_ago - interval '7 days', 'DD Mon') || '–' || to_char(v_7d_ago, 'DD Mon');
  v_label_3m_cur := to_char(v_3m_start, 'Mon') || '–' || to_char(v_cur_month - interval '1 month', 'Mon');
  v_label_3m_prev := to_char(v_3m_start - interval '3 months', 'Mon') || '–' || to_char(v_3m_start - interval '1 month', 'Mon');
  v_label_6m_cur := to_char(v_6m_start, 'Mon') || '–' || to_char(v_cur_month - interval '1 month', 'Mon');
  v_label_6m_prev := to_char(v_6m_start - interval '6 months', 'Mon') || '–' || to_char(v_6m_start - interval '1 month', 'Mon');

  -- pct is NULL when the previous window is empty: the frontend shows
  -- 'no earlier data' instead of a +100% fallback (the YoY revenue
  -- figure's 100.0 fallback is exactly the artifact this avoids).
  v_7d_pct := CASE WHEN v_7d_prev > 0 THEN ROUND((v_7d_cur - v_7d_prev)::numeric / v_7d_prev * 100, 1) ELSE NULL END;
  v_7d_state := CASE WHEN v_7d_prev = 0 THEN 'no_data' WHEN v_7d_cur > v_7d_prev THEN 'up' WHEN v_7d_cur < v_7d_prev THEN 'down' ELSE 'flat' END;
  v_3m_pct := CASE WHEN v_3m_prev > 0 THEN ROUND((v_3m_cur - v_3m_prev)::numeric / v_3m_prev * 100, 1) ELSE NULL END;
  v_3m_state := CASE WHEN v_3m_prev = 0 THEN 'no_data' WHEN v_3m_cur > v_3m_prev THEN 'up' WHEN v_3m_cur < v_3m_prev THEN 'down' ELSE 'flat' END;
  v_6m_pct := CASE WHEN v_6m_prev > 0 THEN ROUND((v_6m_cur - v_6m_prev)::numeric / v_6m_prev * 100, 1) ELSE NULL END;
  v_6m_state := CASE WHEN v_6m_prev = 0 THEN 'no_data' WHEN v_6m_cur > v_6m_prev THEN 'up' WHEN v_6m_cur < v_6m_prev THEN 'down' ELSE 'flat' END;

  SELECT COALESCE(jsonb_agg(to_jsonb(r)), '[]'::jsonb) INTO v_series
    FROM (
      SELECT EXTRACT(YEAR FROM paid_at)::int AS year,
             EXTRACT(MONTH FROM paid_at)::int AS month,
             SUM(total_amount) AS revenue
        FROM public.invoices
       WHERE status = 'paid' AND paid_at >= v_12m_start
         AND (v_branch_ids IS NULL OR EXISTS (
           SELECT 1 FROM public.memberships m
            WHERE m._id = invoices.membership_id
              AND m.home_branch_id = ANY (v_branch_ids)
         ))
       GROUP BY EXTRACT(YEAR FROM paid_at), EXTRACT(MONTH FROM paid_at)
       ORDER BY year, month
    ) r;

  -- Monthly visit counts per IST calendar month, last 12 months.
  -- generate_series keeps zero-visit months in the series (a plain
  -- GROUP BY would drop them, leaving gaps in the chart). Month
  -- extraction is in IST: m is an IST-midnight instant, and EXTRACT
  -- in the session timezone (UTC) would attribute it to the previous
  -- month.
  SELECT COALESCE(jsonb_agg(to_jsonb(r)), '[]'::jsonb) INTO v_visits_series
    FROM (
      SELECT EXTRACT(YEAR FROM (m AT TIME ZONE 'Asia/Kolkata'))::int AS year,
             EXTRACT(MONTH FROM (m AT TIME ZONE 'Asia/Kolkata'))::int AS month,
             COUNT(l._id)::int AS visits
        FROM generate_series(v_12m_start, v_cur_month, interval '1 month') AS m
        LEFT JOIN public.gym_usage_logs l
          ON l.checkin_at >= m AND l.checkin_at < m + interval '1 month'
         AND (v_branch_ids IS NULL OR l.branch_id = ANY (v_branch_ids))
       GROUP BY m
       ORDER BY m
    ) r;

  SELECT COALESCE(SUM(total_amount), 0) INTO v_month_rev FROM public.invoices
    WHERE status = 'paid' AND paid_at >= v_cur_month
      AND (v_branch_ids IS NULL OR EXISTS (
        SELECT 1 FROM public.memberships m
         WHERE m._id = invoices.membership_id
           AND m.home_branch_id = ANY (v_branch_ids)
      ));
  SELECT COALESCE(SUM(total_amount), 0) INTO v_prev_rev FROM public.invoices
    WHERE status = 'paid' AND paid_at >= v_prev_month AND paid_at < v_cur_month
      AND (v_branch_ids IS NULL OR EXISTS (
        SELECT 1 FROM public.memberships m
         WHERE m._id = invoices.membership_id
           AND m.home_branch_id = ANY (v_branch_ids)
      ));
  SELECT COALESCE(SUM(total_amount), 0) INTO v_last_year_rev FROM public.invoices
    WHERE status = 'paid' AND paid_at >= v_last_year_start AND paid_at < v_last_year_end
      AND (v_branch_ids IS NULL OR EXISTS (
        SELECT 1 FROM public.memberships m
         WHERE m._id = invoices.membership_id
           AND m.home_branch_id = ANY (v_branch_ids)
      ));

  v_retention := public._quarterly_retention_json(v_active, v_now);

  v_rev_growth := CASE WHEN v_prev_rev > 0
    THEN ROUND((v_month_rev - v_prev_rev) / v_prev_rev * 100, 1)
    WHEN v_month_rev > 0 THEN 100.0 ELSE 0.0 END;
  v_yoy_pct := CASE WHEN v_last_year_rev > 0
    THEN ROUND((v_month_rev - v_last_year_rev) / v_last_year_rev * 100, 1)
    WHEN v_month_rev > 0 THEN 100.0 ELSE 0.0 END;
  -- Old code: priorActiveBase = max(1, active - joinedThisMonth);
  -- growth = (joinedThisMonth - joinedPrevMonth) / priorActiveBase * 100.
  v_member_growth := ROUND(
    (v_joined_month - v_joined_prev)::numeric
    / GREATEST(1, v_active - v_joined_month) * 100, 1);

  RETURN jsonb_build_object(
    'updated_at', to_char(timezone('UTC', v_now), 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    'owner', v_owner,
    'branches', v_branches,
    'kpis', jsonb_build_object(
      'active_members', v_active,
      'active_members_growth_pct', v_member_growth,
      'monthly_revenue', v_month_rev,
      'monthly_revenue_growth_pct', v_rev_growth,
      'yoy_revenue_pct', v_yoy_pct,
      'retention_rate', v_retention -> 'retention_rate',
      'retention_delta_pts', v_retention -> 'retention_delta_pts'
    ),
    'visits', jsonb_build_object(
      'today', v_visits_today,
      'last_7_days', v_visits_7d,
      'last_3_months', v_visits_3m,
      'last_6_months', v_visits_6m,
      'deltas', jsonb_build_object(
        'last_7_days', jsonb_build_object(
          'current', v_7d_cur, 'previous', v_7d_prev, 'pct', v_7d_pct,
          'label_current', v_label_7d_cur, 'label_previous', v_label_7d_prev,
          'state', v_7d_state),
        'last_3_months', jsonb_build_object(
          'current', v_3m_cur, 'previous', v_3m_prev, 'pct', v_3m_pct,
          'label_current', v_label_3m_cur, 'label_previous', v_label_3m_prev,
          'state', v_3m_state),
        'last_6_months', jsonb_build_object(
          'current', v_6m_cur, 'previous', v_6m_prev, 'pct', v_6m_pct,
          'label_current', v_label_6m_cur, 'label_previous', v_label_6m_prev,
          'state', v_6m_state)
      )
    ),
    'yoy_chart_series', v_series,
    'visits_monthly_series', v_visits_series,
    'recent_transactions', v_recent
  );
END;
$$;

-- ---------------------------------------------------------------------------
-- 5. Public RPCs — staff / owner reads
-- Each follows the same shape: profile check -> permission check ->
-- internal builder -> audit (200) -> return; any failure re-raises
-- with NO audit row (H6: an in-transaction audit insert is rolled
-- back on error — failures are logged out-of-band by the frontend
-- via the audit-log Edge Function). Branch scoping for non-owner
-- staff lives in the internal builders (H5) via
-- _rpc_caller_branch_ids().
-- ---------------------------------------------------------------------------

-- Q_OWNER_DASHBOARD — staff, can_view_analytics.
CREATE OR REPLACE FUNCTION public.q_owner_dashboard()
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public AS $$
DECLARE
  v_profile public.profiles;
  v_result jsonb;
BEGIN
  v_profile := public._rpc_profile();
  PERFORM public._rpc_require_perm(v_profile, 'can_view_analytics');
  v_result := public._owner_dashboard_json(v_profile.provider_id);
  PERFORM public._audit_rpc('q_owner_dashboard', 200);
  RETURN v_result;
EXCEPTION WHEN OTHERS THEN
  -- H6: no audit insert here -- an in-transaction audit row is
  -- rolled back when the function re-raises, so it never
  -- survived. Failures are logged out-of-band by the frontend
  -- via the audit-log Edge Function; only success (200) rows are
  -- written, in _audit_rpc.
  RAISE;
END;
$$;

-- Q_OWNER_CONSOLE_INIT — staff, can_view_analytics. Sub-sections are
-- permission-gated exactly as getOwnerConsoleBundle did: invoices and
-- all-plans need can_manage_billing (else [] / active plans);
-- member directory needs can_view_demographics (else the empty
-- {kpis:{}, members:[]} fallback). Expiry/retention windows are 14 days.
-- M1: expiryAlerts, retentionAlerts and the diet-chart section of
-- operations are additionally gated on can_view_demographics inside
-- their builders (analytics-only callers get empty lists, same
-- shape). H5: dashboard, directory, invoices, alerts and operations
-- are branch-scoped for non-owner staff inside their builders; the
-- branches list below is scoped here.
CREATE OR REPLACE FUNCTION public.q_owner_console_init()
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public AS $$
DECLARE
  v_profile public.profiles;
  v_branch_ids uuid[] := public._rpc_caller_branch_ids();
  v_result jsonb;
  v_invoices jsonb;
  v_plans jsonb;
  v_directory jsonb;
BEGIN
  v_profile := public._rpc_profile();
  PERFORM public._rpc_require_perm(v_profile, 'can_view_analytics');

  v_invoices := CASE WHEN public._rpc_has_perm(v_profile, 'can_manage_billing')
    THEN public._invoices_json(10, NULL, NULL) ELSE '[]'::jsonb END;

  IF public._rpc_has_perm(v_profile, 'can_manage_billing') THEN
    SELECT COALESCE(jsonb_agg(to_jsonb(r)), '[]'::jsonb) INTO v_plans
      FROM (SELECT * FROM public.membership_plans ORDER BY price ASC) r;
  ELSE
    SELECT COALESCE(jsonb_agg(to_jsonb(r)), '[]'::jsonb) INTO v_plans
      FROM (SELECT * FROM public.membership_plans WHERE is_active = true) r;
  END IF;

  v_directory := CASE WHEN public._rpc_has_perm(v_profile, 'can_view_demographics')
    THEN public._member_directory_json(50)
    ELSE jsonb_build_object('kpis', '{}'::jsonb, 'members', '[]'::jsonb) END;

  v_result := jsonb_build_object(
    'dashboard', public._owner_dashboard_json(v_profile.provider_id),
    'expiryAlerts', public._expiring_json(14),
    'retentionAlerts', public._retention_alerts_json(14),
    'branches', (SELECT COALESCE(jsonb_agg(to_jsonb(r)), '[]'::jsonb)
                   FROM (SELECT * FROM public.gym_branches
                          WHERE (v_branch_ids IS NULL OR _id = ANY (v_branch_ids))) r),
    'recentInvoices', v_invoices,
    'plans', v_plans,
    'memberDirectory', v_directory,
    'operations', public._operations_json()
  );
  PERFORM public._audit_rpc('q_owner_console_init', 200);
  RETURN v_result;
EXCEPTION WHEN OTHERS THEN
  -- H6: no audit insert here -- an in-transaction audit row is
  -- rolled back when the function re-raises, so it never
  -- survived. Failures are logged out-of-band by the frontend
  -- via the audit-log Edge Function; only success (200) rows are
  -- written, in _audit_rpc.
  RAISE;
END;
$$;

-- Q_RETENTION_ALERTS — staff, can_view_analytics AND
-- can_view_demographics (M1: the alerts name members). days clamped
-- 1–365, default 14 (NULL/invalid -> 14).
CREATE OR REPLACE FUNCTION public.q_retention_alerts(p_days integer DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public AS $$
DECLARE
  v_profile public.profiles;
  v_days integer := GREATEST(1, LEAST(COALESCE(p_days, 14), 365));
  v_result jsonb;
BEGIN
  v_profile := public._rpc_profile();
  PERFORM public._rpc_require_perm(v_profile, 'can_view_analytics');
  PERFORM public._rpc_require_perm(v_profile, 'can_view_demographics');
  v_result := public._retention_alerts_json(v_days);
  PERFORM public._audit_rpc('q_retention_alerts', 200);
  RETURN v_result;
EXCEPTION WHEN OTHERS THEN
  -- H6: no audit insert here -- an in-transaction audit row is
  -- rolled back when the function re-raises, so it never
  -- survived. Failures are logged out-of-band by the frontend
  -- via the audit-log Edge Function; only success (200) rows are
  -- written, in _audit_rpc.
  RAISE;
END;
$$;

-- Q_EXPIRING_MEMBERSHIPS — staff, can_view_analytics AND
-- can_view_demographics (M1: the alerts name members). days clamped
-- 1–90, default 7. (Registry rule; the old REST /api/alerts/expiry
-- route had no permission check — deliberate change #4.)
CREATE OR REPLACE FUNCTION public.q_expiring_memberships(p_days integer DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public AS $$
DECLARE
  v_profile public.profiles;
  v_days integer := GREATEST(1, LEAST(COALESCE(p_days, 7), 90));
  v_result jsonb;
BEGIN
  v_profile := public._rpc_profile();
  PERFORM public._rpc_require_perm(v_profile, 'can_view_analytics');
  PERFORM public._rpc_require_perm(v_profile, 'can_view_demographics');
  v_result := public._expiring_json(v_days);
  PERFORM public._audit_rpc('q_expiring_memberships', 200);
  RETURN v_result;
EXCEPTION WHEN OTHERS THEN
  -- H6: no audit insert here -- an in-transaction audit row is
  -- rolled back when the function re-raises, so it never
  -- survived. Failures are logged out-of-band by the frontend
  -- via the audit-log Edge Function; only success (200) rows are
  -- written, in _audit_rpc.
  RAISE;
END;
$$;

-- Q_RECENT_INVOICES — staff, can_manage_billing. limit clamped 1–100,
-- default 20; status lower-cased/trimmed, empty -> no filter.
CREATE OR REPLACE FUNCTION public.q_recent_invoices(p_limit integer DEFAULT NULL, p_status text DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public AS $$
DECLARE
  v_profile public.profiles;
  v_limit integer := GREATEST(1, LEAST(COALESCE(p_limit, 20), 100));
  v_status text := NULLIF(lower(trim(COALESCE(p_status, ''))), '');
  v_result jsonb;
BEGIN
  v_profile := public._rpc_profile();
  PERFORM public._rpc_require_perm(v_profile, 'can_manage_billing');
  v_result := public._invoices_json(v_limit, v_status, NULL);
  PERFORM public._audit_rpc('q_recent_invoices', 200);
  RETURN v_result;
EXCEPTION WHEN OTHERS THEN
  -- H6: no audit insert here -- an in-transaction audit row is
  -- rolled back when the function re-raises, so it never
  -- survived. Failures are logged out-of-band by the frontend
  -- via the audit-log Edge Function; only success (200) rows are
  -- written, in _audit_rpc.
  RAISE;
END;
$$;

-- Q_ALL_PLANS — staff, can_manage_billing. All plans, price ASC.
-- Full rows (the old REST /api/plans returned active only; the CQRS
-- Q_ALL_PLANS returned all — this is the CQRS shape).
CREATE OR REPLACE FUNCTION public.q_all_plans()
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public AS $$
DECLARE
  v_profile public.profiles;
  v_result jsonb;
BEGIN
  v_profile := public._rpc_profile();
  PERFORM public._rpc_require_perm(v_profile, 'can_manage_billing');
  SELECT COALESCE(jsonb_agg(to_jsonb(r)), '[]'::jsonb) INTO v_result
    FROM (SELECT * FROM public.membership_plans ORDER BY price ASC) r;
  PERFORM public._audit_rpc('q_all_plans', 200);
  RETURN v_result;
EXCEPTION WHEN OTHERS THEN
  -- H6: no audit insert here -- an in-transaction audit row is
  -- rolled back when the function re-raises, so it never
  -- survived. Failures are logged out-of-band by the frontend
  -- via the audit-log Edge Function; only success (200) rows are
  -- written, in _audit_rpc.
  RAISE;
END;
$$;

-- Q_ALL_MEMBERS — staff, can_view_demographics. limit clamped 1–200,
-- default 50. Same column list as getAllMembers: no encrypted email /
-- phone columns are ever selected here.
CREATE OR REPLACE FUNCTION public.q_all_members(p_limit integer DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public AS $$
DECLARE
  v_profile public.profiles;
  v_branch_ids uuid[] := public._rpc_caller_branch_ids();
  v_limit integer := GREATEST(1, LEAST(COALESCE(p_limit, 50), 200));
  v_result jsonb;
BEGIN
  v_profile := public._rpc_profile();
  PERFORM public._rpc_require_perm(v_profile, 'can_view_demographics');
  SELECT COALESCE(jsonb_agg(to_jsonb(r)), '[]'::jsonb) INTO v_result
    FROM (
      SELECT _id, member_code, full_name, email_hash, phone_hash,
             phone_last4, status, joined_at, last_checkin_at, fitness_profile,
             photo_path
        FROM public.members
       -- H5: non-owner staff see only members with a membership at one
       -- of their branches (members have no branch column). A member
       -- with no membership is invisible to non-owner staff — same
       -- rule as the RLS members_select_staff_branch policy.
       WHERE (v_branch_ids IS NULL OR EXISTS (
         SELECT 1 FROM public.memberships m
          WHERE m.member_id = members._id
            AND m.home_branch_id = ANY (v_branch_ids)
       ))
       ORDER BY joined_at DESC NULLS LAST
       LIMIT v_limit
    ) r;
  PERFORM public._audit_rpc('q_all_members', 200);
  RETURN v_result;
EXCEPTION WHEN OTHERS THEN
  -- H6: no audit insert here -- an in-transaction audit row is
  -- rolled back when the function re-raises, so it never
  -- survived. Failures are logged out-of-band by the frontend
  -- via the audit-log Edge Function; only success (200) rows are
  -- written, in _audit_rpc.
  RAISE;
END;
$$;

-- Q_MEMBER_DIRECTORY — staff, can_view_demographics. limit clamped
-- 1–200, default 50.
CREATE OR REPLACE FUNCTION public.q_member_directory(p_limit integer DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public AS $$
DECLARE
  v_profile public.profiles;
  v_limit integer := GREATEST(1, LEAST(COALESCE(p_limit, 50), 200));
  v_result jsonb;
BEGIN
  v_profile := public._rpc_profile();
  PERFORM public._rpc_require_perm(v_profile, 'can_view_demographics');
  v_result := public._member_directory_json(v_limit);
  PERFORM public._audit_rpc('q_member_directory', 200);
  RETURN v_result;
EXCEPTION WHEN OTHERS THEN
  -- H6: no audit insert here -- an in-transaction audit row is
  -- rolled back when the function re-raises, so it never
  -- survived. Failures are logged out-of-band by the frontend
  -- via the audit-log Edge Function; only success (200) rows are
  -- written, in _audit_rpc.
  RAISE;
END;
$$;

-- ---------------------------------------------------------------------------
-- 6. Public RPCs — member portal
-- ---------------------------------------------------------------------------

-- Q_MEMBER_PORTAL — member role only, strictly scoped to the caller's
-- own member_id from profiles (the old Q_MEMBER_PORTAL handler used
-- user.id from the JWT the same way). Lifts getFullMemberPortalData.
-- DELIBERATE CHANGE #2: email/phone are returned as NULL plus the
-- ciphertext columns (email_encrypted / phone_encrypted). The AES-256
-- key is held by Edge Functions, never by the database, so SQL cannot
-- decrypt; the caller decrypts. Returning a masked value instead
-- would silently change the shape; NULL is honest about it.
CREATE OR REPLACE FUNCTION public.q_member_portal()
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public AS $$
DECLARE
  v_profile public.profiles;
  v_member_id uuid;
  v_member public.members;
  v_membership public.memberships;
  v_plan public.membership_plans;
  v_branch public.gym_branches;
  v_now timestamptz := now();
  v_month_start timestamptz := public._ist_month_start(v_now);
  v_q_start timestamptz := public._ist_quarter_start(v_now);
  v_prev_q_start timestamptz := v_q_start - interval '3 months';
  v_13mo_start timestamptz := public._ist_month_start(v_now) - interval '13 months';
  v_today date := (v_now AT TIME ZONE 'Asia/Kolkata')::date;
  v_result jsonb;
  v_logs jsonb;
  v_pulse jsonb;
  v_invoices jsonb;
  v_events jsonb;
  v_offers jsonb;
  v_notices jsonb;
  v_charts jsonb;
  v_this_month integer;
  v_this_quarter integer;
  v_prev_quarter integer;
  v_quarter_delta integer;
  v_goal_pace integer;
  v_days date[];
  v_day date;
  v_prev_day date := NULL;
  v_run integer := 0;
  v_best integer := 0;
  v_current integer := 0;
  v_subscription jsonb;
BEGIN
  v_profile := public._rpc_profile();
  PERFORM public._rpc_require_role(v_profile, ARRAY['member']);
  v_member_id := v_profile.member_id;
  IF v_member_id IS NULL THEN
    RAISE EXCEPTION 'Access denied. No member linked to this profile.';
  END IF;

  SELECT * INTO v_member FROM public.members WHERE _id = v_member_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Member not found.';
  END IF;

  -- Latest-expiring active membership (deliberate change #5: the old
  -- db.one() had no ORDER BY, so which row won was unspecified).
  SELECT * INTO v_membership FROM public.memberships
    WHERE member_id = v_member_id AND status = 'active'
    ORDER BY expiry_date DESC NULLS LAST LIMIT 1;

  IF v_membership._id IS NOT NULL THEN
    SELECT * INTO v_plan FROM public.membership_plans WHERE _id = v_membership.plan_id;
    SELECT * INTO v_branch FROM public.gym_branches WHERE _id = v_membership.home_branch_id;
  END IF;
  IF v_branch._id IS NULL THEN
    -- L3 fix: deterministic fallback (was LIMIT 1 with no ORDER BY).
    SELECT * INTO v_branch FROM public.gym_branches ORDER BY branch_code LIMIT 1;
  END IF;

  SELECT COUNT(*)::int INTO v_this_month FROM public.gym_usage_logs
    WHERE member_id = v_member_id AND checkin_at >= v_month_start;
  SELECT COUNT(*)::int INTO v_this_quarter FROM public.gym_usage_logs
    WHERE member_id = v_member_id AND checkin_at >= v_q_start;
  SELECT COUNT(*)::int INTO v_prev_quarter FROM public.gym_usage_logs
    WHERE member_id = v_member_id
      AND checkin_at >= v_prev_q_start AND checkin_at < v_q_start;

  v_quarter_delta := CASE WHEN v_prev_quarter > 0
    THEN ROUND((v_this_quarter - v_prev_quarter)::numeric / v_prev_quarter * 100)::int
    WHEN v_this_quarter > 0 THEN 100 ELSE 0 END;
  v_goal_pace := LEAST(100, ROUND(v_this_month::numeric / 15 * 100)::int);

  -- Visit-day streaks, computed from distinct IST calendar days.
  SELECT COALESCE(ARRAY_AGG(d ORDER BY d), '{}'::date[]) INTO v_days
    FROM (
      SELECT DISTINCT (checkin_at AT TIME ZONE 'Asia/Kolkata')::date AS d
        FROM public.gym_usage_logs
       WHERE member_id = v_member_id AND checkin_at >= v_13mo_start
    ) s;
  FOREACH v_day IN ARRAY v_days LOOP
    IF v_prev_day IS NOT NULL AND v_day = v_prev_day + 1 THEN
      v_run := v_run + 1;
    ELSE
      v_run := 1;
    END IF;
    IF v_run > v_best THEN v_best := v_run; END IF;
    v_prev_day := v_day;
  END LOOP;
  v_current := CASE WHEN v_prev_day = v_today OR v_prev_day = v_today - 1
    THEN v_run ELSE 0 END;

  SELECT COALESCE(jsonb_agg(to_jsonb(r)), '[]'::jsonb) INTO v_logs
    FROM (
      SELECT * FROM public.gym_usage_logs
       WHERE member_id = v_member_id AND checkin_at >= v_13mo_start
       ORDER BY checkin_at DESC NULLS LAST
    ) r;
  SELECT COALESCE(jsonb_agg(to_jsonb(r)), '[]'::jsonb) INTO v_pulse
    FROM (
      SELECT EXTRACT(YEAR FROM checkin_at)::int AS year,
             EXTRACT(MONTH FROM checkin_at)::int AS month,
             COUNT(*)::int AS visits
        FROM public.gym_usage_logs
       WHERE member_id = v_member_id AND checkin_at >= v_13mo_start
       GROUP BY EXTRACT(YEAR FROM checkin_at), EXTRACT(MONTH FROM checkin_at)
       ORDER BY year, month
    ) r;
  SELECT COALESCE(jsonb_agg(to_jsonb(r)), '[]'::jsonb) INTO v_invoices
    FROM (
      SELECT * FROM public.invoices
       WHERE member_id = v_member_id
       ORDER BY issued_at DESC NULLS LAST LIMIT 10
    ) r;
  SELECT COALESCE(jsonb_agg(to_jsonb(r)), '[]'::jsonb) INTO v_events
    FROM (
      SELECT * FROM public.events WHERE status = 'upcoming'
       ORDER BY event_date ASC NULLS FIRST LIMIT 5
    ) r;
  SELECT COALESCE(jsonb_agg(to_jsonb(r)), '[]'::jsonb) INTO v_offers
    FROM (
      SELECT * FROM public.offers_promotions WHERE is_active = true
       ORDER BY created_at DESC NULLS LAST LIMIT 5
    ) r;
  SELECT COALESCE(jsonb_agg(to_jsonb(r)), '[]'::jsonb) INTO v_notices
    FROM (
      SELECT * FROM public.maintenance_notices WHERE status = 'live'
       ORDER BY published_at DESC NULLS LAST LIMIT 5
    ) r;
  SELECT COALESCE(jsonb_agg(to_jsonb(r)), '[]'::jsonb) INTO v_charts
    FROM (
      SELECT * FROM public.diet_charts
       WHERE member_id = v_member_id AND status = 'active'
       ORDER BY assigned_at DESC NULLS LAST LIMIT 3
    ) r;

  v_subscription := CASE WHEN v_membership._id IS NOT NULL
    THEN jsonb_build_object(
      'membership_id', v_membership._id,
      'status', v_membership.status,
      'expiry_date', v_membership.expiry_date,
      'auto_renew', v_membership.auto_renew,
      'remaining_pt_sessions', v_membership.remaining_pt_sessions,
      'plan_name', COALESCE(v_plan.name, 'Standard Plan'),
      'plan_price', CASE WHEN v_plan.price IS NOT NULL THEN v_plan.price ELSE 0 END,
      'duration_type', COALESCE(v_plan.duration_type, 'monthly')
    ) ELSE NULL END;

  v_result := jsonb_build_object(
    'member', jsonb_build_object(
      '_id', v_member._id,
      'full_name', v_member.full_name,
      'member_code', v_member.member_code,
      'email', NULL::text,
      'phone', NULL::text,
      'email_encrypted', v_member.email_encrypted,
      'phone_encrypted', v_member.phone_encrypted,
      'phone_last4', v_member.phone_last4,
      'joined_at', v_member.joined_at,
      'fitness_profile', v_member.fitness_profile,
      'photo_path', v_member.photo_path
    ),
    'branch', CASE WHEN v_branch._id IS NOT NULL THEN to_jsonb(v_branch)
      ELSE jsonb_build_object('name', 'Gomti Nagar Flagship') END,
    'subscription', v_subscription,
    'kpis', jsonb_build_object(
      'this_month_visits', v_this_month,
      'monthly_goal', 15,
      'visits_to_goal', GREATEST(0, 15 - v_this_month),
      'this_quarter_visits', v_this_quarter,
      'quarter_delta_pct', v_quarter_delta,
      'goal_pace_pct', v_goal_pace,
      'best_streak', v_best,
      'current_streak', v_current
    ),
    'monthly_pulse', v_pulse,
    'attendance_logs', v_logs,
    'invoices', v_invoices,
    'events', v_events,
    'offers', v_offers,
    'notices', v_notices,
    'diet_charts', v_charts
  );
  PERFORM public._audit_rpc('q_member_portal', 200);
  RETURN v_result;
EXCEPTION WHEN OTHERS THEN
  -- H6: no audit insert here -- an in-transaction audit row is
  -- rolled back when the function re-raises, so it never
  -- survived. Failures are logged out-of-band by the frontend
  -- via the audit-log Edge Function; only success (200) rows are
  -- written, in _audit_rpc.
  RAISE;
END;
$$;

-- Q_MEMBER_CALENDAR — member role only. p_year_month must be YYYY-MM;
-- anything else (including NULL) falls back to the current IST month,
-- exactly as getMemberCalendarByMonth did. Returns the calendar row,
-- or the empty default object when no row exists for the month.
CREATE OR REPLACE FUNCTION public.q_member_calendar(p_year_month text DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public AS $$
DECLARE
  v_profile public.profiles;
  v_member_id uuid;
  v_target text := CASE WHEN p_year_month ~ '^\d{4}-(0[1-9]|1[0-2])$' THEN p_year_month
    ELSE to_char(now() AT TIME ZONE 'Asia/Kolkata', 'YYYY-MM') END;
  v_cal jsonb;
  v_result jsonb;
BEGIN
  v_profile := public._rpc_profile();
  PERFORM public._rpc_require_role(v_profile, ARRAY['member']);
  v_member_id := v_profile.member_id;
  IF v_member_id IS NULL THEN
    RAISE EXCEPTION 'Access denied. No member linked to this profile.';
  END IF;

  SELECT to_jsonb(c) INTO v_cal FROM public.member_attendance_calendars c
    WHERE member_id = v_member_id AND year_month = v_target;
  v_result := CASE WHEN v_cal IS NOT NULL THEN v_cal
    ELSE jsonb_build_object(
      'member_id', v_member_id,
      'year_month', v_target,
      'total_present_days', 0,
      'attendance_dict', '{}'::jsonb
    ) END;
  PERFORM public._audit_rpc('q_member_calendar', 200);
  RETURN v_result;
EXCEPTION WHEN OTHERS THEN
  -- H6: no audit insert here -- an in-transaction audit row is
  -- rolled back when the function re-raises, so it never
  -- survived. Failures are logged out-of-band by the frontend
  -- via the audit-log Edge Function; only success (200) rows are
  -- written, in _audit_rpc.
  RAISE;
END;
$$;

-- Q_MEMBER_INVOICES — member role only; the caller's own invoices,
-- limit 20, no status filter (Q_MEMBER_INVOICES in the registry).
CREATE OR REPLACE FUNCTION public.q_member_invoices()
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public AS $$
DECLARE
  v_profile public.profiles;
  v_result jsonb;
BEGIN
  v_profile := public._rpc_profile();
  PERFORM public._rpc_require_role(v_profile, ARRAY['member']);
  IF v_profile.member_id IS NULL THEN
    RAISE EXCEPTION 'Access denied. No member linked to this profile.';
  END IF;
  v_result := public._invoices_json(20, NULL, v_profile.member_id);
  PERFORM public._audit_rpc('q_member_invoices', 200);
  RETURN v_result;
EXCEPTION WHEN OTHERS THEN
  -- H6: no audit insert here -- an in-transaction audit row is
  -- rolled back when the function re-raises, so it never
  -- survived. Failures are logged out-of-band by the frontend
  -- via the audit-log Edge Function; only success (200) rows are
  -- written, in _audit_rpc.
  RAISE;
END;
$$;

-- ---------------------------------------------------------------------------
-- 7. Public RPCs — shared lookups (any authenticated profile; the old
--    registry left userType null for both, and the REST routes required
--    auth only)
-- ---------------------------------------------------------------------------

-- Q_ACTIVE_PLANS — any authenticated role. No ORDER BY in the original.
CREATE OR REPLACE FUNCTION public.q_active_plans()
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public AS $$
DECLARE
  v_profile public.profiles;
  v_result jsonb;
BEGIN
  v_profile := public._rpc_profile();
  SELECT COALESCE(jsonb_agg(to_jsonb(r)), '[]'::jsonb) INTO v_result
    FROM (SELECT * FROM public.membership_plans WHERE is_active = true) r;
  PERFORM public._audit_rpc('q_active_plans', 200);
  RETURN v_result;
EXCEPTION WHEN OTHERS THEN
  -- H6: no audit insert here -- an in-transaction audit row is
  -- rolled back when the function re-raises, so it never
  -- survived. Failures are logged out-of-band by the frontend
  -- via the audit-log Edge Function; only success (200) rows are
  -- written, in _audit_rpc.
  RAISE;
END;
$$;

-- Q_ALL_BRANCHES — any authenticated role. No ORDER BY in the original.
CREATE OR REPLACE FUNCTION public.q_all_branches()
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public AS $$
DECLARE
  v_profile public.profiles;
  v_result jsonb;
BEGIN
  v_profile := public._rpc_profile();
  SELECT COALESCE(jsonb_agg(to_jsonb(r)), '[]'::jsonb) INTO v_result
    FROM (SELECT * FROM public.gym_branches) r;
  PERFORM public._audit_rpc('q_all_branches', 200);
  RETURN v_result;
EXCEPTION WHEN OTHERS THEN
  -- H6: no audit insert here -- an in-transaction audit row is
  -- rolled back when the function re-raises, so it never
  -- survived. Failures are logged out-of-band by the frontend
  -- via the audit-log Edge Function; only success (200) rows are
  -- written, in _audit_rpc.
  RAISE;
END;
$$;

-- ---------------------------------------------------------------------------
-- 8. Public RPCs — kiosk
-- ---------------------------------------------------------------------------

-- Q_KIOSK_LIVE — ANONYMOUS (no auth.uid(), no profile, no role
-- check). The kiosk display page has no session and calls this RPC
-- with only the anon key, so it must work with auth.uid() NULL.
-- Granted to anon below (the only RPC granted to anon). Lifts
-- getKioskLiveSummary: branch by id (else first branch, else the
-- hardcoded fallback), today's check-ins (LIMIT 25, member nested or
-- null), today_count. Field names are the old ones (_id, checkin_at,
-- member_code, ...) — the kiosk page reads them. The audit row
-- is still written (user_id NULL for anonymous calls).
-- H4 (audit fix): the check-in list is filtered to the requested
-- branch (l.branch_id = v_branch._id). When p_branch_id names no
-- branch, v_branch is NULL, the comparison is NULL, and the list is
-- empty — an unknown branch id no longer returns every branch's
-- check-ins. full_name stays in the output: the kiosk lobby board
-- needs it, and the fix is the branch scoping.
CREATE OR REPLACE FUNCTION public.q_kiosk_live(p_branch_id uuid DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public AS $$
DECLARE
  v_branch public.gym_branches;
  v_today timestamptz := public._ist_day_start(now());
  v_logs jsonb;
  v_result jsonb;
BEGIN
  IF p_branch_id IS NOT NULL THEN
    SELECT * INTO v_branch FROM public.gym_branches WHERE _id = p_branch_id;
  ELSE
    SELECT * INTO v_branch FROM public.gym_branches LIMIT 1;
  END IF;

  SELECT COALESCE(jsonb_agg(to_jsonb(r)), '[]'::jsonb) INTO v_logs
    FROM (
      SELECT l._id, l.checkin_at, l.activity_type,
             CASE WHEN m.full_name IS NOT NULL
               THEN jsonb_build_object('full_name', m.full_name, 'member_code', m.member_code)
               ELSE NULL END AS member
        FROM public.gym_usage_logs l
        LEFT JOIN public.members m ON m._id = l.member_id
       WHERE l.checkin_at >= v_today
         AND l.branch_id = v_branch._id
       ORDER BY l.checkin_at DESC NULLS LAST
       LIMIT 25
    ) r;

  v_result := jsonb_build_object(
    'branch', CASE WHEN v_branch._id IS NOT NULL THEN to_jsonb(v_branch)
      ELSE jsonb_build_object('name', 'Gomti Nagar Flagship', 'branch_code', 'LKO-01') END,
    'today_count', jsonb_array_length(v_logs),
    'recent_checkins', v_logs
  );
  PERFORM public._audit_rpc('q_kiosk_live', 200);
  RETURN v_result;
EXCEPTION WHEN OTHERS THEN
  -- H6: no audit insert here -- an in-transaction audit row is
  -- rolled back when the function re-raises, so it never
  -- survived. Failures are logged out-of-band by the frontend
  -- via the audit-log Edge Function; only success (200) rows are
  -- written, in _audit_rpc.
  RAISE;
END;
$$;

-- ---------------------------------------------------------------------------
-- 9. Grants — public RPCs callable by any authenticated user (each
--    function enforces its own role/permission); internal helpers are
--    NOT callable by clients.
-- ---------------------------------------------------------------------------
REVOKE ALL ON FUNCTION public._audit_rpc(text, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public._rpc_profile() FROM PUBLIC;
REVOKE ALL ON FUNCTION public._rpc_has_perm(public.profiles, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public._rpc_require_perm(public.profiles, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public._rpc_require_role(public.profiles, text[]) FROM PUBLIC;
REVOKE ALL ON FUNCTION public._rpc_caller_branch_ids() FROM PUBLIC;
REVOKE ALL ON FUNCTION public._rpc_caller_has_perm(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public._ist_day_start(timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION public._ist_month_start(timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION public._ist_quarter_start(timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION public._quarterly_retention_json(integer, timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION public._retention_alerts_json(integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public._expiring_json(integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public._invoices_json(integer, text, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION public._member_directory_json(integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public._operations_json() FROM PUBLIC;
REVOKE ALL ON FUNCTION public._owner_dashboard_json(uuid) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.q_owner_dashboard() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.q_owner_console_init() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.q_retention_alerts(integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.q_expiring_memberships(integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.q_recent_invoices(integer, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.q_all_plans() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.q_all_members(integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.q_member_directory(integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.q_member_portal() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.q_member_calendar(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.q_member_invoices() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.q_active_plans() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.q_all_branches() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.q_kiosk_live(uuid) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION public.q_owner_dashboard() TO authenticated;
GRANT EXECUTE ON FUNCTION public.q_owner_console_init() TO authenticated;
GRANT EXECUTE ON FUNCTION public.q_retention_alerts(integer) TO authenticated;
GRANT EXECUTE ON FUNCTION public.q_expiring_memberships(integer) TO authenticated;
GRANT EXECUTE ON FUNCTION public.q_recent_invoices(integer, text) TO authenticated;
GRANT EXECUTE ON FUNCTION public.q_all_plans() TO authenticated;
GRANT EXECUTE ON FUNCTION public.q_all_members(integer) TO authenticated;
GRANT EXECUTE ON FUNCTION public.q_member_directory(integer) TO authenticated;
GRANT EXECUTE ON FUNCTION public.q_member_portal() TO authenticated;
GRANT EXECUTE ON FUNCTION public.q_member_calendar(text) TO authenticated;
GRANT EXECUTE ON FUNCTION public.q_member_invoices() TO authenticated;
GRANT EXECUTE ON FUNCTION public.q_active_plans() TO authenticated;
GRANT EXECUTE ON FUNCTION public.q_all_branches() TO authenticated;
GRANT EXECUTE ON FUNCTION public.q_kiosk_live(uuid) TO authenticated;
-- q_kiosk_live is the ONLY RPC granted to anon: the kiosk display page
-- has no session and calls it with only the anon key.
GRANT EXECUTE ON FUNCTION public.q_kiosk_live(uuid) TO anon;
