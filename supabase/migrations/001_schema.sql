-- PulseFit (gym_native) — Postgres schema, migration 001
-- Mirrors the 18 collections of branch `security-fixes-whatsapp`.
-- Run once against an empty database (Supabase SQL editor or psql):
--   psql "$DATABASE_URL" -f 001_schema.sql
-- Requires Postgres 13+ (gen_random_uuid() is built-in). Safe to re-run:
-- every statement uses IF NOT EXISTS.
--
-- Conventions carried over from the previous code:
--   * Primary keys are named `_id` (uuid) so every query and every JSON
--     response keeps the exact same field names as the previous version.
--   * Money is numeric(19,4) (was a document-database decimal). The app parses numeric
--     columns as JS floats (pg type parser for OID 1700).
--   * Flexible sub-documents (features, permissions, auth, fitness_profile,
--     location, zones, meals, line_items, attendance_dict, gym_usage,
--     member_metrics, revenue_metrics) are jsonb.
--   * Encrypted values (email_encrypted, phone_encrypted, ...) stay text in
--     the exact same `iv_hex:cipher_hex` AES-256-CBC format.
--   * UNIQUE constraints are NEW: the previous database enforced nothing; uniqueness used
--     to rely on app-level findOne checks. The seed upserts depend on
--     (email_hash) and (granularity, period_start) / (member_id,
--     membership_id, year_month) conflict targets below.

CREATE TABLE IF NOT EXISTS gym_branches (
  _id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  branch_code text NOT NULL UNIQUE,
  name text NOT NULL,
  status text NOT NULL DEFAULT 'open',
  location jsonb NOT NULL DEFAULT '{}'::jsonb,
  zones jsonb NOT NULL DEFAULT '[]'::jsonb
);

CREATE TABLE IF NOT EXISTS membership_plans (
  _id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL,
  duration_type text NOT NULL,
  price numeric(19,4) NOT NULL,
  is_active boolean NOT NULL DEFAULT true,
  features jsonb NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE IF NOT EXISTS service_providers (
  _id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  provider_code text NOT NULL UNIQUE,
  name text NOT NULL,
  role text NOT NULL,
  status text NOT NULL DEFAULT 'active',
  assigned_branch_ids jsonb NOT NULL DEFAULT '[]'::jsonb,
  email_encrypted text NOT NULL,
  email_hash text NOT NULL UNIQUE,
  password_or_pin_hash text NOT NULL,
  failed_attempts integer NOT NULL DEFAULT 0,
  last_login_at timestamptz,
  locked_until timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  permissions jsonb NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE IF NOT EXISTS members (
  _id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  member_code text NOT NULL UNIQUE,
  full_name text NOT NULL,
  email_encrypted text NOT NULL,
  email_hash text NOT NULL UNIQUE,
  phone_encrypted text NOT NULL,
  phone_hash text NOT NULL UNIQUE,
  phone_last4 text NOT NULL DEFAULT '',
  status text NOT NULL DEFAULT 'active',
  joined_at timestamptz NOT NULL DEFAULT now(),
  last_checkin_at timestamptz,
  auth jsonb NOT NULL DEFAULT '{}'::jsonb,
  fitness_profile jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS idx_members_status_last_checkin
  ON members (status, last_checkin_at);
CREATE INDEX IF NOT EXISTS idx_members_joined_at ON members (joined_at);

CREATE TABLE IF NOT EXISTS memberships (
  _id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  member_id uuid NOT NULL REFERENCES members (_id),
  plan_id uuid NOT NULL REFERENCES membership_plans (_id),
  home_branch_id uuid NOT NULL REFERENCES gym_branches (_id),
  start_date timestamptz NOT NULL,
  expiry_date timestamptz NOT NULL,
  status text NOT NULL DEFAULT 'active',
  auto_renew boolean NOT NULL DEFAULT true,
  remaining_pt_sessions integer NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_memberships_member_expiry
  ON memberships (member_id, expiry_date);
CREATE INDEX IF NOT EXISTS idx_memberships_status_expiry
  ON memberships (status, expiry_date);

CREATE TABLE IF NOT EXISTS gym_usage_logs (
  _id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  member_id uuid NOT NULL REFERENCES members (_id),
  membership_id uuid NOT NULL REFERENCES memberships (_id),
  branch_id uuid NOT NULL REFERENCES gym_branches (_id),
  activity_type text NOT NULL,
  checkin_at timestamptz NOT NULL,
  duration_mins integer NOT NULL DEFAULT 60,
  logged_by_provider_id uuid REFERENCES service_providers (_id)
);
CREATE INDEX IF NOT EXISTS idx_usage_member_checkin
  ON gym_usage_logs (member_id, checkin_at);
CREATE INDEX IF NOT EXISTS idx_usage_checkin_at ON gym_usage_logs (checkin_at);
-- M5 (audit fix): same-day duplicate check-in guard. The check-in flow
-- inserts one row per member per calendar day; a second insert for the
-- same member/day now fails with unique-violation 23505, which the
-- check-in Edge Function maps to `already_checked_in`. The day is the
-- IST calendar day: (checkin_at::date) cannot be used here — the
-- timestamptz-to-date cast depends on the session timezone, so Postgres
-- marks it STABLE and rejects it in an index expression (42P17, hit on
-- the first live deploy 2026-12-01). AT TIME ZONE with a literal zone
-- is IMMUTABLE, so the index uses ((checkin_at AT TIME ZONE
-- 'Asia/Kolkata')::date). The Edge Function fast-path guard still uses
-- its own start-of-day check; the index is authoritative and fail-safe
-- (any disagreement resolves to already_checked_in, never a duplicate).
CREATE UNIQUE INDEX IF NOT EXISTS gym_usage_logs_member_day_uidx
  ON gym_usage_logs (member_id, ((checkin_at AT TIME ZONE 'Asia/Kolkata')::date));

CREATE TABLE IF NOT EXISTS member_activity_logs (
  _id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  member_id uuid NOT NULL REFERENCES members (_id),
  activity_date timestamptz NOT NULL,
  source text
);
CREATE INDEX IF NOT EXISTS idx_activity_member
  ON member_activity_logs (member_id);

CREATE TABLE IF NOT EXISTS member_attendance_calendars (
  _id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  member_id uuid NOT NULL REFERENCES members (_id),
  membership_id uuid NOT NULL REFERENCES memberships (_id),
  year_month text NOT NULL,
  attendance_dict jsonb NOT NULL DEFAULT '{}'::jsonb,
  total_present_days integer NOT NULL DEFAULT 0,
  updated_at timestamptz,
  expires_at timestamptz,
  UNIQUE (member_id, membership_id, year_month)
);
CREATE INDEX IF NOT EXISTS idx_calendars_member_month
  ON member_attendance_calendars (member_id, year_month);

CREATE TABLE IF NOT EXISTS invoices (
  _id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  invoice_number text NOT NULL UNIQUE,
  member_id uuid NOT NULL REFERENCES members (_id),
  membership_id uuid NOT NULL REFERENCES memberships (_id),
  issued_at timestamptz NOT NULL,
  paid_at timestamptz,
  payment_mode text NOT NULL DEFAULT 'UPI',
  status text NOT NULL DEFAULT 'paid',
  subtotal numeric(19,4) NOT NULL,
  tax_amount numeric(19,4) NOT NULL,
  total_amount numeric(19,4) NOT NULL,
  line_items jsonb NOT NULL DEFAULT '[]'::jsonb
);
CREATE INDEX IF NOT EXISTS idx_invoices_member_issued
  ON invoices (member_id, issued_at);
CREATE INDEX IF NOT EXISTS idx_invoices_status_paid
  ON invoices (status, paid_at);

CREATE TABLE IF NOT EXISTS offers_promotions (
  _id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  branch_id uuid NOT NULL REFERENCES gym_branches (_id),
  title text NOT NULL,
  description text NOT NULL DEFAULT '',
  eligible_plan_name text NOT NULL DEFAULT 'All Plans',
  valid_until timestamptz NOT NULL,
  claims_count integer NOT NULL DEFAULT 0,
  is_active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_offers_branch
  ON offers_promotions (branch_id);

CREATE TABLE IF NOT EXISTS guest_visits (
  _id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  pass_code text NOT NULL UNIQUE,
  host_member_id uuid NOT NULL REFERENCES members (_id),
  branch_id uuid NOT NULL REFERENCES gym_branches (_id),
  offer_id uuid REFERENCES offers_promotions (_id),
  guest_name text NOT NULL,
  guest_phone_encrypted text NOT NULL,
  guest_phone_hash text NOT NULL,
  guest_phone_last4 text NOT NULL DEFAULT '',
  scheduled_date timestamptz,
  checked_in_at timestamptz,
  status text NOT NULL DEFAULT 'issued',
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_guest_host
  ON guest_visits (host_member_id);

CREATE TABLE IF NOT EXISTS events (
  _id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  branch_id uuid NOT NULL REFERENCES gym_branches (_id),
  title text NOT NULL,
  schedule_text text NOT NULL DEFAULT '',
  event_date timestamptz NOT NULL,
  zone text NOT NULL DEFAULT 'Main Studio',
  capacity integer NOT NULL DEFAULT 20,
  registered_count integer NOT NULL DEFAULT 0,
  status text NOT NULL DEFAULT 'upcoming',
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_events_branch_date
  ON events (branch_id, event_date);

CREATE TABLE IF NOT EXISTS maintenance_notices (
  _id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  branch_id uuid NOT NULL REFERENCES gym_branches (_id),
  title text NOT NULL,
  schedule_window text NOT NULL,
  affected_zone text NOT NULL DEFAULT 'General Floor',
  status text NOT NULL DEFAULT 'live',
  published_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_notices_branch
  ON maintenance_notices (branch_id);

CREATE TABLE IF NOT EXISTS diet_charts (
  _id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  member_id uuid NOT NULL REFERENCES members (_id),
  assigned_by_staff_id uuid NOT NULL REFERENCES service_providers (_id),
  title text NOT NULL,
  goal text NOT NULL DEFAULT 'General Fitness',
  daily_calories integer NOT NULL DEFAULT 2000,
  meals jsonb NOT NULL DEFAULT '[]'::jsonb,
  status text NOT NULL DEFAULT 'active',
  assigned_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_diet_member_assigned
  ON diet_charts (member_id, assigned_at);

CREATE TABLE IF NOT EXISTS expiry_reminder_logs (
  _id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  member_id uuid NOT NULL REFERENCES members (_id),
  membership_id uuid NOT NULL REFERENCES memberships (_id),
  handled_by_staff_id uuid NOT NULL REFERENCES service_providers (_id),
  channel text NOT NULL DEFAULT 'whatsapp',
  delivery_status text NOT NULL DEFAULT 'sent',
  follow_up_outcome text NOT NULL DEFAULT 'contacted',
  notes text NOT NULL DEFAULT '',
  trigger_window text NOT NULL DEFAULT '7_days',
  sent_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_reminders_member
  ON expiry_reminder_logs (member_id);

CREATE TABLE IF NOT EXISTS whatsapp_messages (
  _id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  member_id uuid REFERENCES members (_id),
  member_code text NOT NULL DEFAULT '',
  member_name text NOT NULL DEFAULT '',
  type text NOT NULL,
  message text NOT NULL DEFAULT '',
  whatsapp_url text NOT NULL DEFAULT '',
  invoice_id uuid REFERENCES invoices (_id),
  invoice_number text NOT NULL DEFAULT '',
  status text NOT NULL DEFAULT 'generated',
  created_at timestamptz NOT NULL DEFAULT now(),
  created_by uuid REFERENCES service_providers (_id),
  resent_count integer NOT NULL DEFAULT 0,
  last_resent_at timestamptz
);
CREATE INDEX IF NOT EXISTS idx_whatsapp_member_created
  ON whatsapp_messages (member_id, created_at);
CREATE INDEX IF NOT EXISTS idx_whatsapp_created
  ON whatsapp_messages (created_at);
CREATE INDEX IF NOT EXISTS idx_whatsapp_type
  ON whatsapp_messages (type);

CREATE TABLE IF NOT EXISTS platform_analytics (
  _id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  granularity text NOT NULL,
  year integer NOT NULL,
  period_number integer NOT NULL,
  period_start timestamptz NOT NULL,
  period_end timestamptz NOT NULL,
  snapshot_at timestamptz NOT NULL,
  gym_usage jsonb NOT NULL DEFAULT '{}'::jsonb,
  member_metrics jsonb NOT NULL DEFAULT '{}'::jsonb,
  revenue_metrics jsonb NOT NULL DEFAULT '{}'::jsonb,
  UNIQUE (granularity, period_start)
);

CREATE TABLE IF NOT EXISTS api_audit_logs (
  _id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  seq bigint NOT NULL,
  code_seq integer NOT NULL,
  type text NOT NULL,
  code text NOT NULL,
  status_code integer NOT NULL,
  user_id uuid,
  timestamp timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_timestamp
  ON api_audit_logs (timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_code_timestamp
  ON api_audit_logs (code, timestamp);
