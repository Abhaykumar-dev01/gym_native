# PulseFit — Supabase-native backend

No Express. No Render. No MongoDB. The whole backend is Supabase:
Postgres (tables + RLS + RPC) + Supabase Auth + Edge Functions (Deno).
The frontend is static HTML/JS and talks to Supabase directly.

> Status: **built, type-checked, not run against a live project.**
> `deno check` passes on all 17 function files, 11 Deno unit tests pass,
> but no migration has ever executed on real Postgres and no end-to-end
> call has ever been made. Do not treat this as production-ready until
> the verification steps in §7 are done on a throwaway project.

## 1. Architecture — what lives where

```
Browser (static frontend, Vercel or any static host)
  │  apikey + Authorization: Bearer <JWT>
  ▼
Supabase Auth ──► profiles table (role, permissions, member_id/provider_id)
  │
  ├─► PostgREST  /rest/v1/<table>          simple reads the RLS allows
  │     (branches, plans, member's own rows)
  ├─► RPC        /rest/v1/rpc/q_*          complex reads (13 query codes)
  │     SECURITY DEFINER, role-checked inside, audit-logged
  ├─► Edge Functions /functions/v1/<fn>   writes & custom logic
  │     seed, qr-checkin, qr-payload, register-member, renew-member,
  │     messages, invoice-view, nightly-job, command (generic dispatcher)
  └─► pg_cron ──► nightly-job function     00:05 IST daily
```

| Concern | Where | Why |
|---|---|---|
| Data | Postgres, 18 tables (`001_schema.sql`) | Same schema as the Express migration; `_id` uuid PKs, `numeric(19,4)` money, `jsonb` flexible fields |
| Row security | RLS (`002_rls.sql`, 63 policies) | Default-deny; members see only their own rows, staff branch-scoped, owner full, kiosk no direct table access |
| Complex reads | RPC (`003_rpc.sql`, 14 functions) | The old `QueryService` handlers as SQL; also the audit-logging point for reads |
| Writes & custom logic | Edge Functions (`supabase/functions/`) | Registration, renewal, QR, WhatsApp, invoices, seed, nightly job, generic commands |
| Identity | Supabase Auth (email/password) | Replaces custom JWT/bcrypt; `profiles` maps auth users to app roles |
| Scheduled work | pg_cron (`004_cron.sql`) → `nightly-job` | 00:05 IST: expiry, analytics snapshot, 24 h audit prune |
| Static frontend | Any static host (Vercel Hobby, free) | `frontend/` + `supabase-config.js` (URL + anon key) |

### Auth & roles

- Identity source: **Supabase Auth**, email/password. Four roles:
  `owner` | `staff` | `member` | `kiosk`.
- `public.profiles` (`id` FK → `auth.users`, `role`, `permissions` jsonb,
  `member_id`, `provider_id`, `branch_ids`) is the **backend source of
  truth**. RLS policies and RPCs read it — never the JWT metadata.
- The Auth user's **`app_metadata`** (`{role, userType, permissions}`) is
  a **routing cache for the frontend only** (`normalizeUser()` reads it to
  decide which dashboard to show). The `seed` function and
  `register-member` set it at user creation and refresh it on re-run.
  If metadata and `profiles` ever disagree, the backend wins and the
  frontend may route wrong — re-run the seed to resync.
- Old `userType` mapping: `owner`/`staff`/`kiosk` are all `userType:
  'staff'`; `member` is `userType: 'member'`. Permissions keep the old
  flag names (`can_view_analytics`, `can_manage_billing`,
  `can_view_demographics`, `can_log_kiosk_attendance`).
- Login rate limiting is **DB-backed** (`login_attempts` table,
  `supabase/functions/_shared/rate_limit_table.sql` — apply it as a
  migration): 5 attempts / 15 min / IP, same message as the old
  `express-rate-limit`. Account lockout lives on `members.auth` jsonb:
  5 failed attempts → locked 15 min, same semantics as before.
- The seed creates Auth users via the admin API (service_role) with the
  same passwords as the Express seed.

### Read-audit logging

- Every RPC call inserts one row into `api_audit_logs` (`type='rpc'`,
  `code`=function name, 200/403/500) via `_audit_rpc`, including failures.
- Every Edge Function call logs via `_shared/audit.ts` (`log_api_audit`,
  `type` = function name). The audit insert never fails the request.
- `seq` comes from the Postgres sequence `api_audit_logs_seq_seq`
  (survives restarts — the old in-memory counters reset on restart).
  `code_seq` is per-code `MAX+1` with a documented race caveat.
- Direct PostgREST reads are **not** audit-logged (triggers cannot see
  reads). Anything that must be audited goes through an RPC or a function.

### Rate limiting

- Login: DB-backed, 5/15 min/IP (`login_attempts` table).
- There is no platform-level rate limit on PostgREST/RPC. If abuse is a
  concern, put Cloudflare in front of the project URL.

## 2. Endpoint mapping — old Express route → new Supabase endpoint

Base: `<SUPABASE_URL>` = `https://<PROJECT_REF>.supabase.co`.

| Old Express route | New endpoint | Notes |
|---|---|---|
| `GET /api/health` | *(none)* | No equivalent. Check the project in the Supabase dashboard, or call `q_all_branches`. |
| `POST /api/auth/login` | `supabase.auth.signInWithPassword()` | DB-backed rate limit + lockout enforced in the login flow (see §1). |
| `GET /api/auth/me` | `supabase.auth.getUser()` + `profiles` row | Frontend `normalizeUser()` reads role from `app_metadata`. |
| `POST /api/auth/logout` | `supabase.auth.signOut()` | No cookies any more. |
| `POST /api/query {code}` | `POST /rest/v1/rpc/<q_name>` | See CQRS table below. |
| `POST /api/command {code}` | `POST /functions/v1/command {code, params}` | Same whitelist + validation. |
| `POST /api/seed` | `POST /functions/v1/seed` | Same `x-seed-token` gate. |
| `GET /api/branches` | `GET /rest/v1/gym_branches` or `q_all_branches` | RLS allows any authenticated role. |
| `GET /api/plans` | `GET /rest/v1/membership_plans` or `q_all_plans` | |
| `GET /api/members` | `POST /rest/v1/rpc/q_all_members` | Staff, `can_view_demographics`. |
| `POST /api/members` | `POST /functions/v1/register-member` | Same as `CMD_ADD_MEMBER`. |
| `POST /api/kiosk/checkin` | `POST /functions/v1/qr-checkin` | Unauthenticated — the QR token is the credential. |
| `GET /api/kiosk/live` | `POST /rest/v1/rpc/q_kiosk_live` | **Anonymous** (anon key only). |
| `POST /api/kiosk/guest-checkin` | `POST /functions/v1/command {code:'CMD_GUEST_CHECKIN'}` | Anonymous; pass code is the credential. |
| `GET /api/members/me/dashboard` | `POST /rest/v1/rpc/q_member_portal` | Member only. |
| `PUT /api/members/me/subscription` | `POST /functions/v1/command {code:'CMD_TOGGLE_AUTO_RENEW'}` | |
| `PUT /api/members/me/profile` | `POST /functions/v1/command {code:'CMD_UPDATE_MY_PROFILE'}` | |
| `GET /api/owner/dashboard` | `POST /rest/v1/rpc/q_owner_dashboard` | Staff, `can_view_analytics`. |
| `GET /api/branches/:id/qr-payload` | `GET /functions/v1/qr-payload?branch_id=...` | Anonymous. |
| `GET /api/invoices/:id/view` | `GET /functions/v1/invoice-view?invoice_id=...` | Returns the printable HTML page. |
| `GET /api/messages/recent` | `GET /functions/v1/messages?limit=&type=&member_id=` | Staff, `can_view_demographics`. |
| `POST /api/messages/:id/resend` | `POST /functions/v1/messages {action:'resend', id}` | Staff, `can_manage_billing`. |
| `POST /api/attendance/member-checkin` | `POST /functions/v1/qr-checkin {qr_token}` | Authenticated; member taken from the JWT. |
| `GET /api/alerts/retention` | `POST /rest/v1/rpc/q_retention_alerts` | |
| `GET /api/alerts/expiry` | `POST /rest/v1/rpc/q_expiring_memberships` | |
| `POST /api/alerts/expiry/log` | `POST /functions/v1/command {code:'CMD_LOG_EXPIRY_REMINDER'}` | |
| `PUT /api/plans/:planId` | `POST /functions/v1/command {code:'CMD_UPDATE_PLAN'}` | |
| `POST /api/admin/run-nightly-job` | `POST /functions/v1/nightly-job` | Requires service_role key or `x-nightly-secret`. |

### CQRS query codes → RPC

| Code | RPC | Params |
|---|---|---|
| `Q_OWNER_DASHBOARD` | `q_owner_dashboard` | — |
| `Q_OWNER_CONSOLE_INIT` | `q_owner_console_init` | — |
| `Q_RETENTION_ALERTS` | `q_retention_alerts` | `p_days` (1–365, default 14) |
| `Q_EXPIRING_MEMBERSHIPS` | `q_expiring_memberships` | `p_days` (1–90, default 7) |
| `Q_RECENT_INVOICES` | `q_recent_invoices` | `p_limit` (1–100, default 20), `p_status` |
| `Q_ALL_PLANS` | `q_all_plans` | — |
| `Q_ALL_MEMBERS` | `q_all_members` | `p_limit` (1–200, default 50) |
| `Q_MEMBER_DIRECTORY` | `q_member_directory` | `p_limit` (1–200, default 50) |
| `Q_MEMBER_PORTAL` | `q_member_portal` | — |
| `Q_MEMBER_CALENDAR` | `q_member_calendar` | `p_year_month` |
| `Q_MEMBER_INVOICES` | `q_member_invoices` | — |
| `Q_ACTIVE_PLANS` | `q_active_plans` | — |
| `Q_ALL_BRANCHES` | `q_all_branches` | — |
| *(REST route)* | `q_kiosk_live` | `p_branch_id` (anonymous) |

### CQRS command codes → Edge Function

| Code | Function | Notes |
|---|---|---|
| `CMD_ADD_MEMBER` | `register-member` | |
| `CMD_RENEW_MEMBERSHIP` | `renew-member` | |
| `CMD_MEMBER_CHECKIN` | `qr-checkin` | |
| `CMD_GUEST_CHECKIN` | `command` | Anonymous; redeems a guest pass by `pass_code`. |
| `CMD_CREATE_PLAN`, `CMD_UPDATE_PLAN`, `CMD_CLAIM_GUEST_PASS`, `CMD_DELETE_DIET_CHART`, `CMD_LOG_EXPIRY_REMINDER`, `CMD_REGISTER_EVENT`, `CMD_UPDATE_MY_PROFILE`, `CMD_CREATE_EVENT`, `CMD_CREATE_OFFER`, `CMD_CREATE_NOTICE`, `CMD_ASSIGN_DIET_CHART`, `CMD_TOGGLE_AUTO_RENEW`, `CMD_SYNC_EXPIRED_MEMBERS` | `command` | Same validation + permission checks as the old registry. |

## 3. Setup — from scratch

### 3a. Create the Supabase project

1. [supabase.com](https://supabase.com) → **New project**. Pick a name
   (e.g. `pulsefit`), a strong database password, and region **Mumbai
   (`ap-south-1`)** — closest to the gyms.
2. Note the **project ref** and the **API keys** (Project Settings → API):
   `SUPABASE_URL` (`https://<ref>.supabase.co`), `anon` key (public),
   `service_role` key (**secret — never put it in the frontend**).

### 3b. Run the migrations (SQL editor, in order)

1. `supabase/migrations/001_schema.sql` — 18 tables.
2. `supabase/functions/_shared/rate_limit_table.sql` — `login_attempts`
   table + `api_audit_logs_seq_seq` sequence (the rate limiter and the
   audit helper need them).
3. `supabase/migrations/002_rls.sql` — `profiles` table + RLS on all 19
   tables (63 policies).
4. `supabase/migrations/003_rpc.sql` — 14 RPC functions.
5. `supabase/migrations/004_cron.sql` — **after** deploying functions
   (see 3d): fill in `<PROJECT_REF>` and `<SERVICE_ROLE_KEY>`, then run.

### 3c. Deploy the Edge Functions

```bash
npx supabase login
npx supabase link --project-ref <PROJECT_REF>
npx supabase functions deploy seed qr-checkin qr-payload register-member \
  renew-member messages invoice-view nightly-job command
```

### 3d. Environment variables (Supabase dashboard → Edge Functions → Secrets)

| Variable | Value |
|---|---|
| `SUPABASE_URL` | `https://<ref>.supabase.co` |
| `SUPABASE_SERVICE_ROLE_KEY` | The `service_role` key |
| `SUPABASE_ANON_KEY` | The `anon` key |
| `ENCRYPTION_KEY` | **Exactly 32 characters** (same value as the Express version — encrypted phones/emails depend on it) |
| `SEED_TOKEN` | Random string — gates the seed function |
| `SEED_OWNER_PASSWORD` | 8+ chars — owner's login password |
| `SEED_KIOSK_PASSWORD` | 8+ chars — kiosk login password |
| `QR_TOKEN_TTL_SECONDS` | `600` (optional) |
| `PUBLIC_URL` | `https://<ref>.supabase.co` — invoice links point here |
| `FRONTEND_URL` | Your frontend URL — CORS origin for functions |
| `NIGHTLY_JOB_SECRET` | Random string — `x-nightly-secret` header for the nightly job (optional; without it only the service_role key can trigger it) |

### 3e. Enable pg_cron + pg_net (dashboard → Database → Extensions)

Enable `pg_cron` and `pg_net`, then run `004_cron.sql` with the real
project ref and service_role key. The cron fires at **18:35 UTC = 00:05
IST** (pg_cron has no per-job timezone).

### 3f. Frontend

1. Copy `frontend/supabase-config.example.js` to
   `frontend/supabase-config.js` and fill in the real
   `PULSEFIT_SUPABASE_URL` and `PULSEFIT_SUPABASE_ANON_KEY`.
   **Never commit `supabase-config.js` with real values.**
2. Host `frontend/` on any static host (Vercel Hobby, free — import the
   repo, root directory `frontend`, no build command).

### 3g. Seed and verify

```bash
curl -X POST https://<ref>.supabase.co/functions/v1/seed \
  -H "apikey: <anon key>" \
  -H "Authorization: Bearer <anon key>" \
  -H "x-seed-token: <SEED_TOKEN>"
```

Expect `201`. Run it twice — the second run must return the same counts.
Then sign in as `owner@gym.com` / `SEED_OWNER_PASSWORD` and check the
owner dashboard loads; open the kiosk page and confirm the QR code shows.

Seed accounts are the same as the Express version: owner `owner@gym.com`,
kiosk `kiosk@gym.com`, staff Alex Morgan `staff@gym.com` / `Staff@123`,
members Maya Thompson `member@gym.com` / `Member@123` (MEM-100001) and
Aarav Verma `aarav@gym.com` / `Member@123` (MEM-100002). Change the
staff/member passwords after first login — they are public defaults.

## 4. What it costs

| Item | Free tier | This app |
|---|---|---|
| Database | 500 MB | ~166 MB/year at max load (1,200 members daily) → ~3 years |
| Egress | 5 GB/month | ~0.24 GB/month at max load |
| Auth MAU | 50,000 | ~1,200 |
| Edge Function invocations | 500,000/month | ~60k/month at max load |
| **Total** | | **$0/month** |

Free projects pause after 1 week of inactivity (a working gym never
pauses in practice) and have no automatic backups — take a weekly
`pg_dump`. Pro ($25/month) removes the pause, adds backups, and lifts
the caps to 8 GB / 250 GB egress.

## 5. Deliberate changes vs the Express backend

1. **No cookies.** Auth is JWT in the `Authorization` header. A 401
   redirects to the login page (authenticated calls only).
2. **No `/api/health`.** Check the project in the dashboard instead.
3. **Money is a JSON number everywhere** (the Express REST routes returned
   `{"$numberDecimal": "..."}`; Postgres `numeric` parses as float).
4. **`q_member_portal` returns `email`/`phone` as NULL** plus the
   ciphertext columns — SQL cannot decrypt; the caller (Edge Function or
   frontend via a function) decrypts with `ENCRYPTION_KEY`.
5. **Kiosk QR-payload is now anonymous** (the old route required a
   session); the QR token itself is the credential for check-in.
6. **UNIQUE constraints + foreign keys are enforced** (MongoDB enforced
   none). A write that used to silently duplicate now fails.
7. **No transactions added** — registration, renewal, and attendance are
   still multi-statement flows, exactly as before. A failure midway still
   leaves partial writes. Wrapping them in transactions is a recommended
   follow-up.
8. **Read-then-write races kept** — the same-day duplicate guard and the
   event-capacity check are still read-then-write, as in the original.
9. **Nightly expiry uses strict `<`** while the sync uses `<=` — the old
   discrepancy is preserved deliberately, not fixed.
10. **Audit `seq` is now a real sequence** (survives restarts); `code_seq`
    is per-code `MAX+1` with a documented race caveat.
11. **Role routing depends on `app_metadata`** (see §1). If metadata is
    missing, the frontend falls through to the staff dashboard. The seed
    sets it; re-run the seed to resync.

## 6. Honest limitations — what was NOT verified

- **Nothing has run against a live Supabase project.** No migration has
  executed on real Postgres; no RPC, RLS policy, Edge Function, or
  frontend call has ever run end to end. `deno check` passes on all 17
  function files, 11 Deno unit tests pass (crypto round-trip, SHA-256
  vs Node, QR sign/verify/expired/no-exp), and `node --check` passes on
  all frontend files — but that is type-checking, not a live test.
- **RLS policies and PL/pgSQL bodies are validated by reading only.**
  `pg-mem` cannot parse `CREATE POLICY`, RLS, or PL/pgSQL, so the only
  thing it proved is that `001_schema.sql` loads (39/39 statements).
  Before relying on this: run 001–004 on a throwaway project, call each
  RPC as owner/staff/member/kiosk/anon, and confirm a member cannot see
  another member's rows and kiosk cannot SELECT members/invoices.
- **Staff visibility of members is derived from memberships.** `members`
  has no branch column, so a member with no membership is invisible to
  non-owner staff. Same derivation for `member_activity_logs`,
  `expiry_reminder_logs`, `whatsapp_messages`, `diet_charts`.
- **Events/offers/notices are treated as public club content** (any
  authenticated role may SELECT). Revisit if they ever carry
  member-specific data.
- **Diet-chart staff writes are gated on `can_view_analytics`** (the old
  delete command required it; assign/read permission was unspecified).
- **PostgREST reads are not audit-logged** (see §1). Only RPC and
  function calls are.
- **Edge Functions cold-start** (~100–500 ms on first call after idle).
  There is no Render-style 60-second sleep, but the first call of the day
  is slower than the rest.
- **No platform rate limit** on PostgREST/RPC (see §1).
