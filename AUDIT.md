# PulseFit — MongoDB → Postgres (Supabase) Migration Audit

- **Source:** `Abhaykumar-dev01/gym_native`, branch `security-fixes-whatsapp`, HEAD `d821ae4`
  ("Prune api_audit_logs older than 24h in nightly job").
- **Staging clone:** `~/workspace/gym_native_supabase/` — **not modified** (see §7).
- **Migration draft:** `~/workspace/gym_native_supabase_draft/` (this is what the
  branch would contain; copy it into the repo when the branch is created).
- **Inventory:** `~/workspace/gym_native_supabase_inventory.md` (read-only analysis
  of the original, 1,396 lines).
- **Date:** 2026-12-01. **Database state:** empty — no production data existed,
  so only code + seed were migrated.
- **Status: DRAFT — NOT VERIFIED.** `node --check`, `npm install`, the test
  suite, and the live boot/seed/curl checks could **not** be run: the runtime
  flagged the cloned repo content with an execution-risk check, and the
  instructions that come with it forbid running, installing, building,
  testing, or editing that content until the user explicitly approves.
  Everything in §6 is therefore **NOT RUN**, and nothing below should be
  read as "verified working".

## 1. Collection → table mapping (all 18)

All tables live in `backend/migrations/001_schema.sql`. Primary keys are
named `_id` (uuid, `gen_random_uuid()`), so every query and every JSON
response keeps the exact field names the MongoDB version used. Money is
`numeric(19,4)` (was Decimal128); flexible sub-documents are `jsonb`;
encrypted values stay `text` in the identical `iv_hex:cipher_hex`
AES-256-CBC format with the same `ENCRYPTION_KEY`.

| # | MongoDB collection | Postgres table | Key type changes |
|---|---|---|---|
| 1 | gym_branches | gym_branches | `location`, `zones` → jsonb; `branch_code` UNIQUE |
| 2 | membership_plans | membership_plans | `price` → numeric(19,4); `features` → jsonb |
| 3 | service_providers | service_providers | `assigned_branch_ids`, `permissions` → jsonb; `email_hash` UNIQUE |
| 4 | members | members | `auth`, `fitness_profile` → jsonb; `email_hash`, `phone_hash`, `member_code` UNIQUE |
| 5 | memberships | memberships | FKs → members / plans / branches |
| 6 | gym_usage_logs | gym_usage_logs | FKs → members / memberships / branches / providers |
| 7 | member_activity_logs | member_activity_logs | FK → members |
| 8 | member_attendance_calendars | member_attendance_calendars | `attendance_dict` → jsonb; UNIQUE (member_id, membership_id, year_month) |
| 9 | invoices | invoices | money → numeric(19,4); `line_items` → jsonb; `invoice_number` UNIQUE |
| 10 | guest_visits | guest_visits | `pass_code` UNIQUE; `offer_id` FK → offers_promotions |
| 11 | offers_promotions | offers_promotions | FK → branches |
| 12 | events | events | FK → branches |
| 13 | maintenance_notices | maintenance_notices | FK → branches |
| 14 | diet_charts | diet_charts | `meals` → jsonb; FKs → members / providers |
| 15 | expiry_reminder_logs | expiry_reminder_logs | FKs → members / memberships / providers |
| 16 | whatsapp_messages | whatsapp_messages | FKs → members / invoices / providers (all nullable) |
| 17 | platform_analytics | platform_analytics | `gym_usage`, `member_metrics`, `revenue_metrics` → jsonb; UNIQUE (granularity, period_start) |
| 18 | api_audit_logs | api_audit_logs | `seq` bigint, `code_seq` int, `user_id` uuid |

Indexes added for the query patterns: `members(status, last_checkin_at)`,
`members(joined_at)`, `memberships(member_id, expiry_date)`,
`memberships(status, expiry_date)`, `gym_usage_logs(member_id, checkin_at)`,
`gym_usage_logs(checkin_at)`, `member_activity_logs(member_id)`,
`member_attendance_calendars(member_id, year_month)`,
`invoices(member_id, issued_at)`, `invoices(status, paid_at)`,
`guest_visits(host_member_id)`, `offers_promotions(branch_id)`,
`events(branch_id, event_date)`, `maintenance_notices(branch_id)`,
`diet_charts(member_id, assigned_at)`, `expiry_reminder_logs(member_id)`,
`whatsapp_messages(member_id, created_at)`, `whatsapp_messages(created_at)`,
`whatsapp_messages(type)`, `api_audit_logs(timestamp)`,
`api_audit_logs(code, timestamp)`.

## 2. What was migrated (counts, verified by read-only grep)

| Item | Original (branch) | Migrated draft |
|---|---|---|
| `db.collection(...)` call sites | 142 | 0 — replaced by 146 `db.query` / `db.one` / `db.count` / `db.exec` calls (a few Mongo calls became two SQL statements) |
| `ObjectId` occurrences | 70 (64 code uses + import + comments) | 0 |
| `Decimal128` occurrences | 19 (18 uses + import) | 0 |
| `MongoClient` uses | 2 (server.js) + 1 (generate-qr-payload.js) | 0 |
| `mongodb` require | 1 (+1 in generate-qr-payload.js) | 0 — `pg` Pool instead |
| `express-mongo-sanitize` | 1 require + 3 call sites | 0 — replaced by an in-place key sanitizer (§5) |
| Aggregation pipelines | 9 | 9 — all rewritten as SQL (JOINs / GROUP BY / LATERAL) |
| `insertMany` | 2 (seed logs, seed invoices) | 0 — single multi-row INSERTs |
| `findOneAndUpdate` | 3 | 0 — `UPDATE ... RETURNING` (single-row sub-select where the filter was not unique) |
| `distinct` | 2 | 0 — `SELECT DISTINCT` |
| `updateMany` / `deleteOne` / `deleteMany` | 5 / 1 / 1 | `UPDATE` / `DELETE` with `rowCount` |
| `countDocuments` | 23 | `SELECT COUNT(*)::int` via `db.count()` |
| Upserts | 3 (staff force-reset, platform_analytics, attendance calendar) | 3 × `INSERT ... ON CONFLICT DO UPDATE` |
| Dynamic dotted key (`attendance_dict.<date>`) | 1 | `jsonb_set` / `jsonb_build_object` in the calendar upsert |

Files in the draft (`~/workspace/gym_native_supabase_draft/`):

| File | Change |
|---|---|
| `backend/server.js` (3,216 lines, CRLF) | Full rewrite: `pg` Pool, all data access as parameterized SQL (`$1, $2...`), no Mongo references. Class structure, every endpoint, every request/response JSON shape and status code preserved. |
| `backend/migrations/001_schema.sql` | New — 18 tables (see §1). |
| `backend/package.json` | `pg ^8.13.0` added; `mongodb` and `express-mongo-sanitize` removed; `pg-mem ^3.0.1` devDependency for the test fallback; `"test": "node --test tests/"`. |
| `backend/.env.example` | `DATABASE_URL` replaces `MONGO_URI`; `DB_NAME` removed (the database is in the URL). JWT_SECRET, ENCRYPTION_KEY, SEED_TOKEN, SEED_OWNER_PASSWORD, SEED_KIOSK_PASSWORD, QR_TOKEN_TTL_SECONDS, PUBLIC_URL, FRONTEND_URL kept. |
| `backend/generate-qr-payload.js` (91 lines, CRLF) | `MongoClient` → `pg` Pool lookup of the default branch; UUID validation; `DATABASE_URL`. QR signing/encryption unchanged. |
| `backend/tests/migration.test.js` (461 lines) | New — node:test suite (see §6). |
| `AUDIT.md` | This file. |

Frontend untouched. `gym_platform_db.json` (Mongo export at repo root) untouched —
it is a stale data artifact, not code.

## 3. Preserved-behaviour checklist

| Behaviour | Preserved? | How it is preserved in the draft |
|---|---|---|
| Seed gate (`x-seed-token`, 403 without / with wrong token, 403 if `SEED_TOKEN` unset) | Yes | Route code unchanged. |
| Seed owner/kiosk passwords from env | Yes | Same `SEED_OWNER_PASSWORD` / `SEED_KIOSK_PASSWORD` reads; server still refuses to start without them (≥8 chars). |
| Seed data + credentials scheme | Yes | Same branch (LKO-01), plan (Annual Pro ₹15,000), owner `owner@gym.com`, kiosk `kiosk@gym.com`, staff Alex Morgan `staff@gym.com` / `Staff@123`, members Maya Thompson MEM-100001 `member@gym.com` / `Member@123`, Aarav Verma MEM-100002 `aarav@gym.com` / `Member@123`; same 6 invoices, 79 usage logs. |
| Seed idempotency (run twice, same result) | Yes | Existence checks kept; mid-level staff uses `ON CONFLICT (email_hash) DO UPDATE` (was upsert). |
| QR payload `iat`/`exp` (default 600 s) | Yes | `generateBranchQrPayload` untouched; `QR_TOKEN_TTL_SECONDS` kept. |
| Tokens without `exp` rejected as expired | Yes | Same `typeof decrypted.exp !== 'number'` check in `verifyQrAndCheckIn`. |
| Same-day duplicate check-in guard | Yes | Same `checkin_at >= startOfToday` lookup in `verifyQrAndCheckIn` and `kioskFastCheckIn`; returns `{already_checked_in: true, ...}`. |
| Login rate limit (5 / 15 min / IP) | Yes | Same `express-rate-limit` config on `POST /api/auth/login`. |
| Account lockout (5 failed attempts → 15 min) | Yes | Same counters; `auth` jsonb rewritten whole instead of dotted `$set`. |
| WhatsApp registration flow (wa.me prefill + invoice link) | Yes | Same message text (incl. temporary password), same invoice URL, same `whatsapp: {url, message}` response shape. |
| WhatsApp renewal flow (no credentials) | Yes | Same message text, same decrypt-or-`whatsapp: null` fallback. |
| Recent-messages log + resend | Yes | Same `whatsapp_messages` fields; resend rebuilds the URL from the member's current phone, falls back to stored digits, increments `resent_count`. Status stays `'generated'` (delivery can never be confirmed). |
| Printable invoice page | Yes | Same route, same HTML, same `getInvoiceForView` mapping. |
| Nightly job (00:05 Asia/Kolkata) | Yes | Same steps: expire past-due memberships, sync member statuses, upsert daily `platform_analytics` snapshot, prune `api_audit_logs` older than 24 h. |
| Nightly `$lt` vs sync `$lte` discrepancy | Yes — preserved deliberately | The nightly job uses strict `<` on `expiry_date`; `syncExpiredMemberStatuses` uses `<=`. Both kept exactly as written (the difference is a latent quirk, not a bug I was asked to fix). |
| Audit logging (`seq` / `code_seq`) | Yes | Same in-memory counters (reset on restart), same fire-and-forget insert, same columns. |
| Encryption scheme (AES-256-CBC, `iv_hex:cipher_hex`) | Yes | `CryptoService` byte-for-byte unchanged; same `ENCRYPTION_KEY`. |
| All endpoints, response shapes, status codes | Yes | Routes copied verbatim except the `ObjectId` → UUID validation swap; see §5 for the two deliberate shape changes. |
| CRLF line endings in server.js | Yes | Draft `server.js` is 3,216 lines, all CRLF (verified). |

## 4. Deliberate behaviour changes (there are a few — read these)

1. **Money on REST routes is now a JSON number.** The old code returned
   `Decimal128` fields raw on REST routes, which serialize as
   `{"$numberDecimal": "15000.00"}` (e.g. `GET /api/plans`). CQRS routes
   already normalized them to numbers via `QueryService.normalize`. The
   Postgres version parses `numeric` as a JS float, so **every** route now
   returns plain numbers — the CQRS shape everywhere. This is a change to
   the REST payloads, but it unifies them on the shape the frontend already
   handles on CQRS routes.
2. **UNIQUE constraints and foreign keys are new.** MongoDB enforced no
   schema and no uniqueness (the inventory confirmed: no indexes anywhere in
   the code). Postgres now enforces `email_hash` / `phone_hash` /
   `member_code` / `invoice_number` / `pass_code` uniqueness and referential
   integrity. A write that used to silently create a duplicate now fails
   with a constraint error (400/500 via the existing route handlers).
3. **`member` in `$lookup` projections is `null` when the join finds
   nothing.** MongoDB would omit the field (or leave it empty) in that edge
   case; the SQL mapping returns `member: null`. Unreachable in practice
   now that foreign keys guarantee the joined row exists.
4. **`updateMemberSubscription` updates exactly one row.** The old
   `findOneAndUpdate` updated the first matching document; the SQL version
   uses a single-row sub-select so it cannot update two active memberships
   if the one-active invariant ever breaks.
5. **Provider lockout write is unconditional.** The old code only set
   `locked_until` when the attempt threshold was reached; the new code
   always writes `locked_until` (NULL when not locking). Outcome-identical:
   a stale past `locked_until` never blocks a login either way.
6. **Server module no longer auto-starts on require.** `node server.js`
   still starts it, but requiring the file (tests) only exports the classes.
   Additive: `GymPlatformServer.stop()` and an optional `dbManagerOverride`
   constructor argument exist for tests.
7. **`checkHealth` counts tables instead of Mongo stats.** Returns
   `{status, database, collections}` with `collections` = number of base
   tables in the `public` schema (18 after the migration).
8. **Numbers are floats, not decimals.** `numeric(19,4)` is parsed as a JS
   float on read. Money math in this app was already float math
   (`toFixed(2)` in JS), so no result changes; exact-decimal arithmetic
   is not preserved.

## 5. Test cases (`backend/tests/migration.test.js`, node:test, no framework)

Run with `TEST_DATABASE_URL=postgresql://... npm test` (real Postgres,
preferred) or plain `npm test` (pg-mem fallback, best-effort — see §6).
Setup drops the `public` schema and re-creates it from `001_schema.sql`,
so **never point `TEST_DATABASE_URL` at a database with data you care about**.

| # | Test | What it checks | Expected | Actual |
|---|---|---|---|---|
| 1 | Seed idempotency | Run `seedInitialData()` twice | Same branch/plan/member ids; counts: branches 1, plans 1, providers 3, members 2, memberships 2, invoices 6, usage logs 79 | **NOT RUN** |
| 2 | Login success (owner) | `AuthService.login('owner@gym.com', SEED_OWNER_PASSWORD)` | Token returned; `userType: 'staff'`, `can_manage_billing: true` | **NOT RUN** |
| 3 | Login success (member) | `AuthService.login('member@gym.com', 'Member@123')` | Token returned; `userType: 'member'` | **NOT RUN** |
| 4 | Wrong password + lockout | 5 wrong logins on a disposable member, then a correct one | First 5 throw `Invalid credentials.`; 6th throws `Account temporarily locked`; `auth.failed_attempts = 5`, `locked_until` set | **NOT RUN** |
| 5 | QR check-in valid | Fresh QR payload for Aarav → `verifyQrAndCheckIn` | Returns `checkin_at` + `membership_id`; one usage log for today | **NOT RUN** |
| 6 | QR same-day duplicate | Same token twice | 2nd call returns `already_checked_in: true`, `member_code: MEM-100002`; still one log today | **NOT RUN** |
| 7 | QR expired token | Token with `exp` in the past | Throws `QR code expired...` | **NOT RUN** |
| 8 | QR token without `exp` | Token with no `exp` field | Throws `QR code expired...` | **NOT RUN** |
| 9 | Registration WhatsApp + invoice | `createMemberWithMembership` for a new member | Returns `whatsapp.url` matching `https://wa.me/91...`, message contains `/api/invoices/<id>/view` and the invoice number; one `whatsapp_messages` row, type `registration`, status `generated` | **NOT RUN** |
| 10 | Renewal WhatsApp + invoice | `renewMemberSubscription` for Aarav | Returns non-null `whatsapp` with wa.me URL + invoice link; one `whatsapp_messages` row, type `renewal` | **NOT RUN** |
| 11 | Nightly job — expiry | Member whose only membership expired yesterday → `executeNightlyJob` | Membership and member status become `expired`; `expired_memberships_updated >= 1` | **NOT RUN** |
| 12 | Nightly job — audit prune | One audit row 25 h old + one fresh → `executeNightlyJob` | Old row deleted (`audit_logs_pruned >= 1`), fresh row survives; daily `platform_analytics` snapshot exists | **NOT RUN** |
| 13 | Health | `GET /api/health` | 200, `status: 'healthy'`, `collections: 18` | **NOT RUN** |
| 14 | Seed gate | `POST /api/seed` with no header / wrong token / right token | 403 / 403 / 201 | **NOT RUN** |
| 15 | Invoice view page | `GET /api/invoices/:id/view` (valid + random uuid) | 200 HTML containing `PulseFit` + invoice number; 404 for unknown id | **NOT RUN** |
| 16 | Recent messages | `GET /api/messages/recent` (owner cookie) | 200 array containing `registration` and `renewal` entries; `?type=renewal` returns only renewals | **NOT RUN** |
| 17 | Resend | `POST /api/messages/:id/resend` twice | 200, URL rebuilt as `https://wa.me/91...`, `resent_count` increments by 1 each time | **NOT RUN** |
| 18 | HTTP login rate limit | 6 wrong-password `POST /api/auth/login` on a dedicated server instance | Statuses `[401, 401, 401, 401, 401, 429]` | **NOT RUN** |

Test count: 18 tests. **Passed: 0 (not run). Failed: 0 (not run).**

Notes on the test design: the rate-limit test uses its own server instance
(port 3200) because `express-rate-limit` is in-memory per process and the
other HTTP tests also log in; the login lockout test uses a disposable member
so seeded accounts are never locked; the QR valid test uses Aarav because
Maya already has a check-in today from the seed data.

## 6. Known limitations / not verified

- **NOTHING was executed.** No `node --check`, no `npm install`, no test run,
  no server boot, no seed-via-curl, no QR check-in via curl, no Postgres
  install. All of these are blocked until the user approves processing the
  cloned content (see the status line at the top). The draft is therefore
  **uncompiled, uninstalled, untested code** — review it, then run the
  verification steps below before creating the branch.
- **The schema file was never run.** It should create 18 tables cleanly on
  an empty database, but a typo'd column or a bad FK target would only show
  up at run time. Run it first (`psql "$DATABASE_URL" -f
  backend/migrations/001_schema.sql`).
- **The 146 SQL call sites were translated by hand from a full read of the
  original.** A missed edge is possible, particularly: (a) the three
  `$lookup` projections that nest `member.*` (rebuilt in JS — shape checked
  by reading, not by running); (b) sort-order NULL handling (`DESC NULLS
  LAST` chosen to match the old engine's nulls-last-on-descending);
  (c) `getOwnerDashboard`'s dead `recentSnapshots` read (kept, still unused).
- **pg-mem fallback is best-effort and unverified.** The tests use it only
  when `TEST_DATABASE_URL` is unset. pg-mem may not support every construct
  used here (`jsonb_set`, `ON CONFLICT`, `EXTRACT`, `ANY($1::uuid[])`,
  `gen_random_uuid` is registered manually in the test setup). If pg-mem
  chokes, that is a test-environment limitation, not necessarily an app bug —
  use real Postgres.
- **Money is float, not exact decimal** (see §4.8). Fine for this app's
  existing `toFixed(2)` math, but do not present it as exact-decimal.
- **No transactions were added.** The original performed multi-write flows
  (registration, renewal, attendance) as separate statements, and the
  migration keeps that. A failure midway still leaves partial writes, exactly
  as before. Wrapping registration/renewal/attendance in a transaction is a
  recommended follow-up, not part of this migration.
- **Concurrency:** the same-day duplicate guard and the event-capacity check
  are still read-then-write (a race exists in the original too). A
  `UNIQUE (member_id, checkin_at::date)` guard or `UPDATE ... WHERE
  registered_count < capacity` would harden both; not added here.
- **The two write-only collections** (`member_activity_logs`,
  `expiry_reminder_logs`) are written but never read by any endpoint — same
  as the original; the tables exist for completeness.
- **Inventory correction:** the inventory subagent reported that
  `backend/package.json` and `backend/.env.example` do not exist. That was
  wrong — it inspected `~/workspace/gym_native_audit_prune/backend/` (which
  holds only `server.js`). Both files **do** exist in the clone and were used
  as the base for the draft versions.
- **Original counts (for reconciliation):** 142 `db.collection` sites;
  `ObjectId` 70 occurrences (64 code uses + import + 2 comment-only);
  `Decimal128` 19 occurrences (18 uses + import); `MongoClient` 2 in
  `server.js` (+1 in `generate-qr-payload.js`); `mongodb` required twice;
  `mongo-sanitize` 5 occurrences; aggregates 9; `insertMany` 2;
  `findOneAndUpdate` 3; `distinct` 2; `countDocuments` 23.

## 7. How to finish this (after user approval)

1. Approve processing the cloned content (the execution-risk check).
2. `cd ~/workspace/gym_native_supabase_draft/backend && npm install`
   (installs `pg`, drops `mongodb` / `express-mongo-sanitize`).
3. `node --check server.js` and `node --check generate-qr-payload.js`.
4. Install Postgres locally (or use a throwaway Supabase project) and run
   `psql "$TEST_DATABASE_URL" -f backend/migrations/001_schema.sql`.
5. `TEST_DATABASE_URL=<test-db> npm test` — expect 18 passing.
6. Boot the server, seed via curl with `x-seed-token`, exercise login +
   one QR check-in via curl, and record the outputs here.
7. Copy the draft files into `~/workspace/gym_native_supabase/` (overwriting
   `backend/server.js`, `backend/package.json`, `backend/.env.example`,
   `backend/generate-qr-payload.js`; adding `backend/migrations/`,
   `backend/tests/`, `AUDIT.md`), create the new branch, and push.
   Do **not** touch `main` or `security-fixes-whatsapp`.

## 8. Supabase-native backend rewrite (no Express, no Render, no MongoDB)

- **Date:** 2026-12-01. **Staging:** `~/workspace/gym_native_supabase_full/`
  (full repo tree for branch `postgres-supabase`).
- **Status: BUILT, TYPE-CHECKED, NOT RUN LIVE.** `deno check` passes on all
  17 function files, 11 Deno unit tests pass, `node --check` passes on all
  7 frontend files. No migration has executed on real Postgres; no RPC,
  RLS policy, Edge Function, or frontend call has run end to end. See §8.5.
- **Design doc:** `SUPABASE_BACKEND.md` (architecture, full endpoint
  mapping, setup steps, limitations). `FRONTEND_MIGRATION_NOTES.md` covers
  the frontend changes. This section records the decisions, the test
  results, and what is still unverified.

### 8.1 Decisions

| Decision | Why |
|---|---|
| Express deleted; backend = PostgREST + RPC + Edge Functions | User asked for no Render. The 3,220-line Express app becomes 9 Edge Functions + 14 RPCs + RLS. |
| Supabase Auth replaces custom JWT/bcrypt | Password reset, session handling, and `auth.users` come free; the old login semantics (lockout, rate limit) are re-implemented on top. |
| `profiles` table is the backend source of truth for roles | RLS policies and RPCs read `profiles` (never JWT metadata). |
| `app_metadata` `{role, userType, permissions}` is a frontend routing cache | The frontend's `normalizeUser()` reads metadata, not `profiles`. Seed + register-member set it at user creation and refresh it on re-run. |
| Reads are audit-logged in RPCs and Edge Functions only | Postgres triggers cannot see reads, so direct PostgREST reads are not logged. Anything that must be audited goes through an RPC or a function. |
| `seq` is a real Postgres sequence (`api_audit_logs_seq_seq`) | The old in-memory counters reset on restart; the sequence survives. One sequence only — an early draft created a second (`api_audit_logs_seq`) and it was removed. |
| Rate limiting is DB-backed (`login_attempts` table) | `express-rate-limit` was in-memory per process; Edge Functions are stateless, so the counter has to live in Postgres. Same 5/15 min/IP semantics. |
| Cron at 18:35 UTC = 00:05 IST | pg_cron has no per-job timezone and runs in DB time (UTC on Supabase). |
| Kiosk QR-payload + `q_kiosk_live` are anonymous | The kiosk page has no session; the QR token (check-in) and pass code (guest) are the credentials. |
| `command` Edge Function keeps the CQRS whitelist | The 16 `CMD_*` codes + `CMD_GUEST_CHECKIN` run through one dispatcher with the same validation and permission checks as the old registry. Dedicated functions exist for register/renew/QR-checkin. |

### 8.2 Endpoint mapping (summary — full table in SUPABASE_BACKEND.md §2)

- 28 old Express routes → Supabase equivalents. All mapped except
  `GET /api/health`, which has no equivalent (check the dashboard).
- 13 `Q_*` query codes → 14 RPCs (`q_*`, plus anonymous `q_kiosk_live`).
- 17 command codes (`CMD_*` + `CMD_GUEST_CHECKIN`) → `register-member`,
  `renew-member`, `qr-checkin`, or the generic `command` function.
- Frontend calls verified by grep: every endpoint the old frontend called
  has a new equivalent; old routes with no frontend call site
  (`/api/members/me/*`, `/api/owner/dashboard`, `/api/alerts/*`,
  `/api/health`, `/api/seed`) are mapped in the doc anyway.

### 8.3 Test results (verified by the parent, 2026-12-01)

| Check | Result |
|---|---|
| `deno check` on all 17 `.ts` files (`_shared/*`, all 9 functions) | **PASS** |
| `deno test` (`_shared/crypto.test.ts`, `_shared/qr.test.ts`) | **11 passed, 0 failed** — encrypt/decrypt round-trip in `iv_hex:cipher_hex`, SHA-256 vs Node, QR sign/verify, tampered/expired/no-exp rejection |
| `deno lint` | Clean |
| `node --check` on all 7 frontend JS files | **PASS** |
| Grep: `express`/`mongo`/`render.com`/`localhost` in code | **Zero functional references.** Remaining matches are comments explaining the port + the `http://localhost:5173` CORS fallback default in `_shared/http.ts`. |
| Grep: `CMD_GUEST_CHECKIN` in `command/index.ts` | Present (4 matches). |
| Grep: `GRANT EXECUTE ... TO anon` for `q_kiosk_live` | Present (`003_rpc.sql:1198`). |
| Grep: RLS enabled / policies | 19 `ENABLE ROW LEVEL SECURITY`, 63 `CREATE POLICY`. |
| pg-mem load of `001_schema.sql` | 39/39 statements OK. 002/003/004 cannot load in pg-mem (no RLS/PL/pgSQL/pg_cron support) — test-environment limit, not a bug signal. |

### 8.4 Fixes made during verification (by the parent)

1. **Auth metadata gap (real bug, fixed).** The seed and
   `createMemberAuthUser` created Auth users with only
   `user_metadata: {full_name}` — but the frontend routes on
   `app_metadata` (`role`/`userType`/`permissions`). Without the fix,
   every seeded user would fall through to the staff dashboard. Fixed in
   `supabase/functions/seed/index.ts` (new `appMeta` param on
   `ensureAuthUser`, set on create AND refreshed via `updateUserById` on
   re-run) and `supabase/functions/_shared/service.ts`
   (`createMemberAuthUser`). Re-verified: `deno check` + `deno lint`
   clean, 11/11 tests still pass.
2. **Audit-sequence conflict (fixed by the Edge Functions agent).**
   Two sequences (`api_audit_logs_seq` vs `api_audit_logs_seq_seq`)
   would have split the audit counter. Unified on
   `api_audit_logs_seq_seq`; `rate_limit_table.sql` uses
   `CREATE SEQUENCE IF NOT EXISTS`.
3. **`npm test` script fixed** (Express migration, §5): `node --test
   tests/` could not resolve the folder; now
   `node --test tests/migration.test.js`.

### 8.5 What could NOT be verified

- No live Supabase project exists, so: no migration has run on real
  Postgres; RLS policies and PL/pgSQL bodies are validated by reading
  only; no sign-in, RPC, Edge Function, or frontend render has been
  tested end to end.
- The pg-mem test run for the Express migration (parent's session) was
  still in flight when this rewrite superseded it — ignored per
  instructions, neither waited on nor killed.
- Before relying on this: run 001–004 (+ `rate_limit_table.sql`) on a
  throwaway project, call each RPC as owner/staff/member/kiosk/anon,
  confirm a member cannot see another member's rows, confirm kiosk
  cannot SELECT members/invoices, run the seed twice, and sign in as
  each seeded user to confirm the frontend routes to the right dashboard.
- Known limitations carried from §6 (no transactions, read-then-write
  races, money as float, `q_member_portal` email/phone NULL + ciphertext)
  plus Supabase-specific ones in SUPABASE_BACKEND.md §6 (RLS derivation
  limits, public events/offers/notices, PostgREST reads not audited,
  Edge Function cold starts, no platform rate limit on PostgREST/RPC).
