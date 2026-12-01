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
| Seed data + credentials scheme | Yes | Same branch (LKO-01), plan (Annual Pro ₹15,000), owner `owner@gym.com`, kiosk `kiosk@gym.com`, staff Alex Morgan `staff@gym.com` (password from `SEED_STAFF_PASSWORD`), members Maya Thompson MEM-100001 `member@gym.com` and Aarav Verma MEM-100002 `aarav@gym.com` (passwords from `SEED_MEMBER_PASSWORD`); same 6 invoices, 79 usage logs. All seeded users have `must_change_password=true` (patch §9). |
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
| 3 | Login success (member) | `AuthService.login('member@gym.com', SEED_MEMBER_PASSWORD)` | Token returned; `userType: 'member'` | **NOT RUN** |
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
| `deno check` on all 26 `.ts` files (`_shared/*`, all 11 functions) | **PASS** (patch §9) |
| `deno test` (`_shared/*.test.ts`) | **43 passed, 0 failed** (patch §9) — the original 11 (crypto 6 + QR 5) plus 32 new: login 12, guest-pass 7, qr-checkin 7, security-fixes 6. Tests run with NO live DB via an in-memory fake client (`_shared/test_fake.ts`). |
| `deno lint` | Clean |
| `node --check` on all 10 frontend JS files (7 pages + 3 vendored) | **PASS** (patch §9) |
| Grep: `express`/`mongo`/`render.com`/`localhost` in code | **Zero functional references.** Remaining matches are comments explaining the port + the `http://localhost:5173` CORS fallback default in `_shared/http.ts`. |
| Grep: `CMD_GUEST_CHECKIN` in `command/index.ts` | Present (4 matches). |
| Grep: `GRANT EXECUTE ... TO anon` for `q_kiosk_live` | Present (`003_rpc.sql:1198`). |
| Grep: RLS enabled / policies | 20 `ENABLE ROW LEVEL SECURITY` (19 in 002 + `login_attempts` in 005), 62 `CREATE POLICY` (63 → 62 is the L7 fix: `guest_visits_member_insert` dropped — see §9). |
| pg-mem load of `001_schema.sql` | 39/39 statements OK. 002/003/004 cannot load in pg-mem (no RLS/PL/pgSQL/pg_cron support) — test-environment limit, not a bug signal. 005 loads except `ENABLE ROW LEVEL SECURITY` / `log_api_audit` (`void`) / REVOKE/GRANT, which are documented pg-mem gaps. |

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
   `api_audit_logs_seq_seq`; `supabase/migrations/005_login_attempts.sql`
   (moved from the deleted `supabase/functions/_shared/rate_limit_table.sql`
   in patch §9) uses `CREATE SEQUENCE IF NOT EXISTS`.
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
- Before relying on this: run 001–005 on a
  throwaway project, call each RPC as owner/staff/member/kiosk/anon,
  confirm a member cannot see another member's rows, confirm kiosk
  cannot SELECT members/invoices, run the seed twice, and sign in as
  each seeded user to confirm the frontend routes to the right dashboard.
- Known limitations carried from §6 (no transactions, read-then-write
  races, money as float, `q_member_portal` email/phone NULL + ciphertext)
  plus Supabase-specific ones in SUPABASE_BACKEND.md §6 (RLS derivation
  limits, public events/offers/notices, PostgREST reads not audited,
  Edge Function cold starts, no platform rate limit on PostgREST/RPC).

## 9. Security-audit patch record (2026-12-01)

All 42 findings from the security audit (`pulsefit-supabase-security-audit.md`, 1 Critical, 12 High, 10 Medium, 19 Low, plus the seed re-run correction) were patched in this tree by three agents (SQL migrations, Edge Functions, frontend), coordinated by the parent, who verified the combined result: `deno check` on all 26 `.ts` files **PASS**, `deno lint` **clean**, `deno test` **43 passed, 0 failed** (11 original + 32 new), `node --check` on all 10 frontend JS files **PASS**. Grep-verified: zero hardcoded seed passwords anywhere in this tree (code + docs); zero plaintext password lines in any stored message (only the transient WhatsApp message carries one); zero `service_role` in the frontend (only pre-existing warning comments); zero localhost API-base references. Nothing in this patch was run against a live Supabase project — see "Still needs a live project" below.

Counts after the patch: **62** `CREATE POLICY` (63 → 62 is the L7 fix — `guest_visits_member_insert` dropped — not a regression); **20** tables with RLS enabled (19 in 002 + `login_attempts` in 005); **14** `q_*` RPCs (unchanged); **31** functions in 003 (29 + 2 new H5 helpers); **17** command codes (unchanged); **11** Edge Functions (9 + new `login` + new `audit-log`); **5** least-privilege grants added in 002.

| Finding | Files / lines changed | What was done | How verified |
|---|---|---|---|
| C1 | New `supabase/functions/login/index.ts`; new `supabase/functions/_shared/login_flow.ts`; `supabase/functions/_shared/auth.ts` (rate-limit/lockout section rewritten); `frontend/supabase-client.js` (`signIn()` rewritten); `frontend/login.js` (`postLogin()`/`authenticate()`/`loginErrorMessage()`) | Login Edge Function: POST `{email, password}` → rate-limit check → identity lookup (members, then service_providers, by email hash) → lockout check → anon `signInWithPassword` → generic 401 `"Invalid email or password."` on any failure, 403 with `{locked_until}` while locked, 429 with `{retry_after_ms}`, success returns `{access_token, refresh_token, user, profile}` (profile incl. `must_change_password`) and resets lockout + clears only that identity's `(ip, email)` rows. POST `{action:'change-password', new_password}` verifies the JWT, updates the password via the admin client, clears `must_change_password`, returns `{ok:true}`. Helper nits fixed: `getClientIp` prefers `cf-connecting-ip`/`x-real-ip`, else LAST `x-forwarded-for` hop; `retryAfterMs` = time until the oldest in-window attempt ages out; success clears only `(ip, email)` rows. Frontend routes sign-in through the function and calls `client.auth.setSession()` with the returned tokens. `ApiError` gained optional `details` merged into error bodies. | 12 tests in `_shared/login.test.ts` (IP parsing incl. multi-hop, retry-after math, per-identity clearing, mocked-flow 429/401-generic/403-locked/success/change-password). `node --check` passes; grep: zero live `signInWithPassword` calls in the login flow (mentions remain only in comments). Live round-trip still needs a project. |
| H1 | `supabase/functions/seed/index.ts` (~14–16, 160–176, 250–300, 356, 461, 500, handler); `AUDIT.md:103` + `SUPABASE_BACKEND.md:225–227` (doc values scrubbed) | `SEED_STAFF_PASSWORD` + `SEED_MEMBER_PASSWORD` read from env, fail closed if unset/<8 chars like owner/kiosk. All hardcoded staff/member seed passwords replaced (including the test hash vector, rotated to a new value with a recomputed hash so the tree grep is literally zero). | Grep: zero hardcoded seed passwords in the whole tree. Live seed run still needs a project. |
| H2 | `supabase/functions/_shared/service.ts` (`createMemberWithMembership`); `supabase/functions/register-member/index.ts`; `frontend/owner_dashboard.js:1094, 1116–1119` | Server generates a random 12-char temporary password via `crypto.getRandomValues` when the request supplies none; a supplied password is still used. Frontend removed the prefilled default password value (and `required`) from Initial Password; empty field sends NO password (server generates); a typed password is sent as before. `CMD_ADD_MEMBER` validation (password required) preserved untouched. | Tests: temp-password format/uniqueness. Grep: zero hardcoded seed passwords in `frontend/`. Full registration write is reading-verified (no live DB). |
| H3 | `supabase/migrations/002_rls.sql` (five `*_select_staff_branch` policies); `supabase/functions/seed/index.ts`; `supabase/functions/_shared/service.ts:400` | Each of the five policies now requires `public._caller_has_perm('can_view_demographics')` AND the existing branch-scope check (mirrors `members_select_staff_branch`). Owner still passes both helpers. `branch_ids` default to `[]` for `member`/`kiosk` profiles in seed and in `service.ts:400`. No reliance on seed data. | Re-read all five policies; grep confirms all five contain `can_view_demographics`. Live negative test (Maya → Aarav's rows = zero rows) still needs a project. |
| H4 | `supabase/migrations/003_rpc.sql:1423` (`q_kiosk_live`) | Added `AND l.branch_id = v_branch._id` to the logs query; unknown `p_branch_id` → `v_branch` NULL → comparison NULL → empty logs. `full_name` kept (the kiosk lobby board needs it; the fix is the branch scoping). Header comment updated. | Re-read; logic follows from NULL comparison semantics. Needs a live 2-branch test. |
| H5 | `supabase/migrations/003_rpc.sql` — 2 new helpers (`_rpc_caller_branch_ids()` ~:203, `_rpc_caller_has_perm(text)` ~:227) + branch filters in 7 internal builders + `q_all_members` + `q_owner_console_init` branches list | Helpers read the caller's own profile via `auth.uid()`: owner → NULL (all branches), staff → their `branch_ids` array, anonymous/profile-less → `'{}'` (no branches). Filters use `(v_branch_ids IS NULL OR <branch> = ANY(v_branch_ids))`, and for member-derived rows an `EXISTS` over `memberships.home_branch_id`. Applied in `_quarterly_retention_json`, `_retention_alerts_json`, `_expiring_json`, `_invoices_json` (staff path only — member-own path with `p_member_id` set is exempt), `_member_directory_json`, `_operations_json`, `_owner_dashboard_json`, `q_all_members` rows, `q_owner_console_init` branches list. Deliberately unchanged: `q_all_plans` (plans are global, no branch column) and `q_all_branches` (branch metadata, already SELECT-able via RLS). Both helpers added to the REVOKE list. | Re-read every changed builder/RPC; 9 `v_branch_ids` declarations confirmed by grep. No live execution — needs a 2-branch fixture test. |
| H6 | `supabase/migrations/003_rpc.sql` header (:21–29), section-5 comment, all 14 RPC `EXCEPTION` handlers; new `supabase/functions/audit-log/index.ts`; `frontend/supabase-client.js` (`reportRpcFailure()`, `query()`, `command()`) | Removed the audit `PERFORM _audit_rpc(...)` from all 14 `EXCEPTION` handlers (handlers now only `RAISE`); header states the truth (only success rows are written in-transaction). Failures are logged out-of-band: new `audit-log` Edge Function (POST `{type, code, status, message?}`, JWT required, inserts ONE row into `api_audit_logs` via `recordAudit`, `message` deliberately ignored) + frontend `query()`/`command()` wrappers fire-and-forget POST to it on any 403/500, wrapped in try/catch, never blocking/throwing, never sending bodies/phones/passwords/tokens/keys, skipped with no session. No dblink/pg_background (no new extension required). | Grep: exactly 14 `_audit_rpc(..., 200)` success calls remain, 0 in exception handlers. `node --check` passes. Live behaviour (denied call → audit row) still needs a project. |
| H7 | `supabase/functions/_shared/service.ts` (registration section, `logWhatsappMessage`, `getRecentWhatsappMessages`, `resendWhatsappMessage`, `createMemberAuthUser`); `supabase/functions/messages/index.ts`; `supabase/migrations/002_rls.sql:95` (`profiles.must_change_password`); `frontend/login.js` (full flow rewrite); `frontend/supabase-client.js` (`fetchProfile()`, `mustChangePassword()`, `changePassword()`); `frontend/owner_dashboard.js`, `staff_dashboard.js`, `member_dashboard.js` (`init()`) | Registration builds TWO messages: full (with temp password, transient — wa.me URL + API response only) and redacted (`Password: (sent in WhatsApp — change it on first login)`), and ONLY the redacted message + redacted URL are stored. `getRecent…` returns only stored (redacted) text, plus read-time re-redaction of pre-fix rows (and blanks the stored wa.me URL when redaction changed the text). Resend returns only `{ok:true, url}`. Renewal messages verified password-free. `must_change_password=true` set at seed (all 5 users) and at register; cleared by the login change-password action. Frontend: after sign-in, `must_change_password === true` blocks the dashboard and shows a change-password screen (new + confirm, min 8 chars); each dashboard's `init()` re-checks and redirects to `./index.html?change_password=1` if set (no loop — the param is handled first). Flow documented in a comment in `login.js` and at the top of the registration section in `service.ts`. | Tests: redaction helper. Grep: only `Password: ${tempPassword}` occurrence is the transient message (`service.ts:424`), never stored. `node --check` passes. Live flow still needs a project. |
| H8 | `supabase/migrations/001_schema.sql` (`whatsapp_messages.phone_digits` column dropped); `supabase/functions/_shared/service.ts` (`logWhatsappMessage`, `resendWhatsappMessage`, both log call sites) | All `phone_digits` writes/reads removed (only a comment mention remains). Resend decrypts `members.phone_encrypted` only and fails cleanly (`"No phone number available for this member."`) if undecryptable/absent. | Grep: zero `phone_digits` code refs. pg-mem insert without the column succeeds. Live resend still needs a project. |
| H9 | `supabase/functions/_shared/service.ts` (`claimMemberGuestPass`/`redeemGuestPass`); `supabase/functions/_shared/crypto.ts` (`generateGuestPassCode`, `hashGuestPassCode`); `supabase/functions/command/index.ts`; `supabase/migrations/002_rls.sql:464–471` | Codes are 16 random bytes (≥128-bit) → `GP-` + 32 uppercase hex chars; ONLY the SHA-256 hash is stored; plaintext returned once. Redeem hashes the presented code, enforces the scheduled-date window (redeemable only on the UTC calendar day of `scheduled_date`), and redeems via atomic conditional UPDATE (`pass_code`=hash AND `status='issued'` AND date window — 0 rows fails). Anonymous `CMD_GUEST_CHECKIN` rate-limited per IP (`login_attempts`, purpose `guest-checkin`, 5/15 min, 429). Direct member INSERT on `guest_visits` revoked (policy dropped; `DROP POLICY IF EXISTS` kept so re-running the migration removes it on DBs where the old version created it). | 7 tests in `_shared/guest-pass.test.ts` (format/entropy, hash verify, claim stores hash-only, redeem success, double-redeem fails, unknown code fails, wrong-day fails). True concurrent double-redeem is reading-verified (atomic UPDATE), not observable against the fake. Parent-verified by reading `redeemGuestPass`/`claimMemberGuestPass`: stored `pass_code` is the hash in both write paths; the two `pass_code: code` hits are RETURN values, not stores. |
| H10 | `supabase/functions/qr-checkin/index.ts` + new `supabase/functions/_shared/qr_checkin_flow.ts` | Token verified FIRST (real `verifyQrPayload`); ONE generic 400 `"Check-in failed."` for token failure, member-not-found, and missing identifier; per-IP rate limit (purpose `qr-checkin`, 5/15 min, 429); `recordAudit` on every attempt (success + failure). 10-min expiry / no-exp rejection unchanged. | 7 tests in `_shared/qr-checkin.test.ts` (missing token 400, token-first with zero member lookups on bad token, identical error for expired token vs unknown member, 429 at limit). |
| H11 | `supabase/functions/qr-payload/index.ts`; `supabase/config.toml` (see L15) | `requireStaff`/`getCallerProfile` removed — the endpoint is anonymous and the 10-minute signed QR token is the credential. Header comment updated; branch UUID validation + token generation unchanged. `verify_jwt = false` added for `qr-payload` (see L15 note). Frontend `qrPayload()` stays `anon: true`. | Reading only (needs live gateway + kiosk page). |
| H12 | `supabase/functions/qr-checkin/index.ts` / `_shared/qr_checkin_flow.ts`; `frontend/kisok.js` (`currentQrToken`, `submitCheckIn()`); `frontend/staff_dashboard.js` (scan submit); `frontend/member_dashboard.js` (`handleDecodedQr()`) | One contract: kiosk sends `{qr_token, member_code}` (token = the currently displayed QR token, stored on refresh; no token → "QR not ready — please wait", no API call) or `{qr_token, phone}`; staff fetches `qrPayload(branchId)` first, then sends `{qr_token, member_code}` or `{qr_token, phone}`; member sends `{qr_token}` only, authenticated — server resolves the member from the JWT via `getCallerProfile` → `profiles.member_id` when no identifier is supplied (non-UUID `member_id` is also tried as a member code, for the old kiosk payload). Order: verify token → resolve member → `verifyQrAndCheckIn`. `already_checked_in` handling kept in all three paths; kiosk/staff no longer send `member_id`/`branch_id`/`activity_type`. | 7 tests in `_shared/qr-checkin.test.ts` (member_code 201 path, JWT member-scan path, no-JWT 400, no JWT fallback when an identifier was supplied but not found). `node --check` passes; each call site re-read. Live round-trip still needs a project. |
| M1 | `supabase/migrations/003_rpc.sql` — `_retention_alerts_json` (:319), `_expiring_json` (:360), `_operations_json` diet-chart section (:561), `q_retention_alerts` / `q_expiring_memberships` | Builders return the same shape with empty lists (`count` 0) when the caller lacks `can_view_demographics`; `_operations_json` returns `dietCharts: []` while events/offers/notices are unaffected. Standalone RPCs now `require_perm` for BOTH `can_view_analytics` AND `can_view_demographics` (403, not empty). `q_owner_console_init`'s `memberDirectory` gate untouched. | Re-read builders; grep confirms 4 `require_perm(..., 'can_view_demographics')` calls. |
| M2 | `supabase/migrations/003_rpc.sql:105–121` (`_audit_rpc`) | Anonymous calls (`auth.uid() IS NULL`) insert only if no anonymous row for the same code exists in the last 60 s (`EXISTS` on `user_id IS NULL AND code AND timestamp > now() - 60s`); otherwise early `RETURN` (no sequence burn). Authenticated callers unthrottled. Throttle documented in a comment; 24 h prune untouched. | Re-read function. Live flood behaviour still needs a project. |
| M3 | `supabase/functions/{seed,register-member,renew-member,qr-checkin,qr-payload,messages,invoice-view,nightly-job,login}/index.ts` (+ `audit-log` is itself the logger) | `recordAudit` added in every function (success + failure, function name, outcome, acting user where known; never secrets/PII). Command already had it. | Reading only (audit rows need a live DB). |
| M4 | `supabase/functions/_shared/service.ts` (`resendWhatsappMessage`); `supabase/functions/messages/index.ts` | Resend scoped to the caller's `branch_ids` via the message member's memberships (owner bypasses; out-of-scope → 404, same as not-found, so no oracle). Returns only `{ok:true, url}`. `messages/index.ts` passes the caller profile through and added the `{action:'resend', id}` POST body route the frontend's `resendMessage` actually uses (in addition to `POST /<id>/resend`). | Reading only (needs live DB + two branches). |
| M5 | `supabase/migrations/001_schema.sql:114`; `supabase/functions/_shared/service.ts` (`recordAttendance`/`verifyQrAndCheckIn`) | Unique expression index `gym_usage_logs_member_day_uidx ON gym_usage_logs (member_id, ((checkin_at AT TIME ZONE 'Asia/Kolkata')::date))` (columns verified in 001). `gym_usage_logs` insert runs first; PostgREST 23505 is caught and returns `already_checked_in` (re-reads today's row for `checkin_at`); fast-path guard kept. New exported `isUniqueViolation` helper. **Correction 2026-12-01 (first live deploy):** the index was written as `(checkin_at::date)` and real Postgres rejected it with 42P17 — the timestamptz-to-date cast is STABLE, not IMMUTABLE. The index now uses the IST date, which is also the correct business rule (a check-in just after IST midnight is the new gym day). | Functionally verified under pg-mem: same member + same day → rejected; next day → allowed; different member same day → allowed. Tests: 23505 detection helper. End-to-end race is reading-verified (needs live concurrency). |
| M6 | `supabase/functions/_shared/service.ts` (`invoiceViewUrl`, now async); `supabase/functions/_shared/crypto.ts` (`hmacSha256Hex`, `getInvoiceSigningKey`, `signInvoiceLink`); `supabase/functions/invoice-view/index.ts`; `frontend/supabase-client.js` (dead `invoiceViewUrl` helper removed by the parent) | Links are `…/functions/v1/invoice-view?invoice_id=<uuid>&exp=<unix>&sig=<hmac>`, `sig`=HMAC-SHA-256(key, `id.exp`), key=`INVOICE_LINK_SECRET` else `ENCRYPTION_KEY` (fallback documented in code), `exp`=now+7d. Invoice-view verifies with constant-time compare + expiry (403 bad/expired), 404 only for a truly-missing invoice, 500 for DB errors. The frontend's old unsigned `invoiceViewUrl()` helper was dead code (no call sites in JS or HTML) and is removed — only server-built signed links work. | Tests: HMAC sign/verify + tamper-fails, `invoiceViewUrl` builds a signed 7-day link. Live rendering is reading-verified. |
| M7 | Created `supabase/migrations/005_login_attempts.sql`; deleted `supabase/functions/_shared/rate_limit_table.sql` | Moved verbatim (table, index, sequence + `ALTER ... SET DEFAULT`, `log_api_audit` + its REVOKE/GRANT), plus `email text` (nullable) and `purpose text NOT NULL DEFAULT 'login'`, and `ALTER TABLE public.login_attempts ENABLE ROW LEVEL SECURITY` with **no** policies (deny-all; service_role bypasses). Order verified: 003 creates the same sequence with `IF NOT EXISTS` and only calls `nextval()` at execution time, so 005 may run before or after 003; hard requirement is 001 first (the `ALTER` on `api_audit_logs`). Stale comment refs in `_shared/auth.ts:17` and `_shared/audit.ts:6` updated to the new path. | pg-mem: CREATE TABLE / INDEX / SEQUENCE / ALTER-DEFAULT load fine; `ENABLE RLS`, `log_api_audit` (`void`), REVOKE/GRANT fail in pg-mem only (documented pg-mem gaps — valid Postgres). File deletion confirmed. |
| M8 | `supabase/migrations/002_rls.sql:105–125` | Added `GRANT SELECT` on `gym_branches`, `membership_plans`, `offers_promotions`, `events`, `maintenance_notices` TO `authenticated`, with a comment block explaining the least-privilege rationale. No RPC EXECUTE grants added — 003 already grants all 14 `q_*` RPCs to `authenticated` (verified, not duplicated). No grants TO anon, no `GRANT ALL`. Frontend has no direct `.from()` table calls (only `Array.from` DOM calls), so nothing else needs a grant. | Grep: 5 new grants; 0 `GRANT ALL`; only pre-existing anon grant is `q_kiosk_live` EXECUTE in 003 (by design). Live check with `SELECT grantee, privilege_type FROM information_schema.role_table_grants` still needed. |
| M9 + L16 | `supabase/migrations/004_cron.sql` (:36–55 placeholders, :100–145 schedule); `supabase/functions/nightly-job/index.ts` | Cron job sends `x-nightly-secret: <NIGHTLY_JOB_SECRET>` instead of `Authorization: Bearer <SERVICE_ROLE_KEY>`; comments rewritten so the service_role key is never pasted into this file. `nightly-job` accepts ONLY `x-nightly-secret` (constant-time compare); unset secret → nothing accepted (fail closed). The `cron.schedule` command runs a `DO $job$` block that captures `net.http_post`'s request id, polls `net.http_collect_response` (up to 20 × 0.5 s), and `RAISE WARNING`s (with status/body) on no-response or non-2xx. Loud failure at `cron.schedule` kept (fail-closed). | Re-read; grep confirms zero `SERVICE_ROLE_KEY`/`Authorization` in 004 (only a comment explaining why the old header was removed). Caveat: `net.http_collect_response` column names (`status_code`, `content`) are from pg_net docs, not live-verified — a mismatch surfaces as a WARNING via the EXCEPTION handler, not silence. |
| M10 | `frontend/login.js:4–9`; `frontend/kisok.js` (2× `assign('./index.html')`); `frontend/owner_dashboard.js`, `staff_dashboard.js`, `frontend/member_dashboard.js` (all `/index.html` → `./index.html`); `frontend/supabase-client.js` 401 handler → `./index.html` | All `../` redirects removed; every redirect in the login flow and dashboards is now `./`-relative, matching a static host with `frontend/` as root. | Grep: zero `../` in `login.js`; zero `../` in any redirect/ref across `*.js`/`*.html`; zero remaining `'/index.html'` absolute redirects. |
| L1 | `supabase/migrations/003_rpc.sql:182` | `_rpc_require_role`: `IF p_profile.role IS NULL OR NOT (p_profile.role = ANY (p_roles)) THEN RAISE …`. | Grep-confirmed. |
| L2 | `supabase/migrations/003_rpc.sql:161` | `_rpc_has_perm`: `(p_profile.permissions ->> p_key) = 'true'` wrapped in `COALESCE(..., false)` — never raises on non-boolean JSON, never returns NULL. | Grep-confirmed. |
| L3 | `supabase/migrations/003_rpc.sql:1116` | `q_member_portal` branch fallback now `ORDER BY branch_code LIMIT 1`. | Grep-confirmed. |
| L4 | `supabase/migrations/003_rpc.sql:1264` | `q_member_calendar` regex tightened to `^\d{4}-(0[1-9]\|1[0-2])$`. | Grep-confirmed. |
| L5 | `supabase/functions/_shared/http.ts` (`corsHeaders`/`handleOptions`) | Non-allowed `Origin` gets NO CORS headers; preflight from an untrusted origin → 403. No-`Origin` requests (curl/server) still get the allowed-origin headers. | Reading only. Note: Supabase dashboard test-invokes from a browser will now get no CORS headers. |
| L6 | `frontend/supabase-client.js` (`setRememberMe()`, `sb()` auth options, `_sessionStorageAdapter`); `frontend/login.js` (checkbox read) | **Deliberate deviation from the letter of the fix — see "Decisions" below.** Explicit auth options; the Remember-me checkbox (read at sign-in, persisted as non-secret preference `pulsefit_remember_me`) selects the storage backend: unchecked (default) → `sessionStorage` adapter (tab-scoped, dies with the tab); checked → default `localStorage`. `sessionStorage pulsefit_user` caching unchanged (holds no secret). | `node --check` passes; options + adapter code re-read. |
| L7 | `supabase/migrations/002_rls.sql:464–471` | `guest_visits_member_insert` CREATE removed; `DROP POLICY IF EXISTS` kept (with a comment) so re-running the migration removes the policy on DBs where the old version created it. Passes are minted server-side only. | Grep: 0 CREATE for it; policy count 63 → 62 as expected. |
| L8 | `supabase/migrations/002_rls.sql` (`members_staff_update`) | `WITH CHECK` now adds `AND public._member_branch_in_scope(_id)`, matching `memberships_staff_update` / `diet_charts_staff_update`. | Re-read policy. |
| L9 | `supabase/migrations/002_rls.sql:36–44` + section-4 convention comment | Header now reads "kiosk can read branch/plan/club-content tables, nothing member-specific". The five `USING (true)` club-content policies untouched (public club content by design). | Re-read. |
| L10 | `supabase/config.toml` | `enable_signup = false`, `enable_confirmations = true` (both `[auth]` and `[auth.email]`), plus a comment that `site_url`/`additional_redirect_urls` must be set to the real frontend URL before any prod push. | Config read only — gateway behaviour needs a live deploy. |
| L11 | `supabase/migrations/004_cron.sql` (:100–145) | `net.http_post` result is now checked (see M9): request id captured, `net.http_collect_response` polled, `RAISE WARNING` on no-response or non-2xx. Monitor `cron.job_run_details` after the first 00:05 IST run. | Reading only (see M9 caveat). |
| L12 | `supabase/functions/_shared/crypto.ts` (`timingSafeEqual`); `supabase/functions/seed/index.ts` (`x-seed-token`); `supabase/functions/nightly-job/index.ts`; `supabase/functions/invoice-view/index.ts` (HMAC) | SHA-256-digest + XOR-accumulation constant-time compare used for seed token, nightly secret, and invoice HMAC. | Tests: `timingSafeEqual` equal/different/empty cases. |
| L13 | `supabase/functions/_shared/service.ts` (`getInvoiceForView`); `supabase/functions/invoice-view/index.ts` | `quantity` parsed with `parseInt` and escaped in the template; invoice-view returns 500 for non-"not found" errors. | Reading only. |
| L14 | `supabase/functions/_shared/service.ts` (`updateMemberProfile`) | Phone now stripped with `replace(/\D/g,"")`, exactly as registration. | Reading only. |
| L15 | `supabase/config.toml` | `verify_jwt = false` for **seven** functions, not three — see "Decisions" below: `qr-checkin`, `invoice-view`, `command` (as decided) PLUS `login`, `seed`, `nightly-job`, `qr-payload`. Every other function keeps the default (JWT verification ON). | Config read only — gateway behaviour needs a live deploy. |
| L16 | `supabase/functions/nightly-job/index.ts` | Bearer service-key path dropped (see M9). | Reading only. |
| L17 | New root `.gitignore` (parent) | Contains `frontend/supabase-config.js`, `supabase/.branches/`, `supabase/.temp/`. | File present. |
| L18 | All 5 HTML files; new `frontend/vendor/` (3 files) | Chart.js pinned `4.6.2`, Iconify already `3.0.0`, qrcodejs already `1.0.0` — all stay on CDN with `integrity="sha384-…"` + `crossorigin="anonymous"`. Tailwind (`@4` → `4.3.5`), supabase-js (`@2` → the `2.119.2` it actually serves), jsQR (`1.4.0`) are **vendored locally** under `frontend/vendor/` — jsDelivr serves all three as dynamically generated files and its own docs say not to use SRI with those; the bytes aren't stable enough to hash reliably. Vendored copies are the exact bytes the pages loaded before, frozen locally. | Fresh re-downloads of the three pinned CDN files produce SHA-384s identical to the `integrity` values in the HTML; vendored file hashes match the original downloads exactly; all 3 vendor files pass `node --check`; every referenced local file exists; no unversioned CDN script remains. |
| L19 | `frontend/login.js:89–95` (`resolveRouteForUser`); `frontend/index.html` (forgot-password button) | Dead `'kiosk_terminal'` check → real `'kiosk'` role (also accepts `userType === 'kiosk'`), so kiosk users land on `kisok_attendance.html`. Forgot password **wired, not removed** — calls `supabase.auth.resetPasswordForEmail(entered email)` and shows "If an account exists for …, a reset link has been sent" (never confirms/denies the account); empty email prompts for one first. | `node --check` passes; grep: `kiosk_terminal` appears only in an explanatory comment. |
| Seed re-run | `supabase/functions/seed/index.ts` | Staff row insert-if-absent (password hash set only on create; never resets `failed_attempts`/`locked_until` on re-run). Branch lookup scoped by `branch_code="LKO-01"`, plan by `name="Annual Pro"`; only remaining `limit(1)` is Maya's membership lookup, already scoped by `member_id`. | Reading only (needs live seed re-run). |

### Decisions made during the patch (deviations / judgement calls)

- **L15 extended (parent-verified):** the audit listed only three anonymous functions, but four more are anonymous too — the parent verified in `frontend/supabase-client.js` `authHeaders()` that anonymous calls carry the `apikey` header only, NO `Authorization` header, so the gateway would 401 them before any code runs. That includes the login function itself (the caller has no session yet by definition) and the nightly job (pg_cron sends only `x-nightly-secret`). `verify_jwt = false` was therefore added for `login`, `seed`, `nightly-job`, and `qr-payload` as well (7 total). Each of the seven enforces its own auth (seed token / nightly secret / QR token / login rate limit), so the gateway check adds nothing for them. Authenticated functions keep the default ON.
- **L6 deviation (frontend agent, endorsed by the parent's verification):** literal `persistSession: false` was NOT implemented — with it, supabase-js keeps the session in memory only, so it would not survive the login → dashboard page navigation and every default sign-in would bounce back to the login page. Instead the security property L6 wants ("no session beyond the tab unless the user asked to be remembered") is enforced via the storage backend: unchecked (default) → `sessionStorage` adapter (tab-scoped, dies with the tab); checked → default `localStorage`. `persistSession` stays explicitly `true` so the session survives navigation. If the literal flag is wanted instead, that needs a session-restore design (e.g. re-`setSession` from tab-scoped storage).
- **H4:** `full_name` kept in `q_kiosk_live` output — the kiosk lobby board needs names; the fix is the branch scoping, not removing names.
- **H9:** guest passes are redeemable only on the UTC calendar day of `scheduled_date` (matches how `scheduled_date` is stored at 00:00 UTC). Rate limiting counts only FAILED attempts for qr-checkin/guest-checkin (a busy kiosk's successful check-ins never throttle; brute force is all failures, so an attacker is still throttled).
- **M6:** invoice HMAC key is `INVOICE_LINK_SECRET` env var if set, else `ENCRYPTION_KEY` (fallback documented in code).
- **H7:** pre-existing `whatsapp_messages` rows written before this patch still contain plaintext passwords in the DB. Reads are now safe (stored-redacted + read-time re-redaction + tainted-URL blanking), but the rows themselves should be scrubbed by a data migration (not done here).
- **H9 legacy:** guest passes issued before this patch store plaintext codes and will NOT redeem under hash-only lookup — accepted breakage (old codes were 16-bit); no migration of old codes was done.
- **Frontend `invoiceViewUrl()` helper removed by the parent** — it was dead code (no call sites in JS or HTML) building unsigned links that would now 403; only server-built signed links work.
- **M2 throttle:** anonymous audit rows are throttled per code per 60 s (not sampled randomly) — deterministic and auditable.

### Still needs a live project (after the patch)

Everything above is verified by execution only for type-checks, unit tests, hashes, greps, and pg-mem loads; **no flow has run against a real Supabase project** (none exists). Live checks still needed: full migration run 001–005 on a throwaway project; as-role tests (Maya/kiosk negative SELECTs on the five H3 tables; 2-branch fixture for H5 RPC scoping and H4 kiosk scoping; `information_schema.role_table_grants` check for M8); login round-trip + rate-limit/lockout behaviour; seed + re-run (staff password must NOT reset); registration/renewal WhatsApp flow + resend branch scoping; QR check-in end to end on all three paths incl. the M5 race; invoice-link rendering + expiry; nightly job first 00:05 IST run + `cron.job_run_details`; gateway `verify_jwt` behaviour for the seven anonymous functions; CORS in a real browser; the `net.http_collect_response` column-shape assumption (M9/L11); the failure-audit path (one denied RPC call, then check `api_audit_logs`).

## 10. Member-auth change set (OTP, forgot password, DOB, sign out) — 2026-12-01

User-requested change, implemented after the §9 patch. OTP replaces the random temporary password on registration; forgot password is phone + DOB (no email); DOB lives in `members.fitness_profile`; every dashboard's last panel has a Sign out button.

### What changed

| # | Change | Files / lines | Verification |
|---|---|---|---|
| 1 | **Registration OTP.** When no password is supplied, `createMemberWithMembership` generates a 6-digit numeric OTP server-side (`generateRegistrationOtp()`, `crypto.getRandomValues`, 100000–999999). The OTP IS the temporary Supabase Auth password (bcrypt hash + Auth user, exactly as the old temp password was) and stays valid until first login + password reset — **no expiry timer**. A password supplied explicitly by staff is used as-is instead. | `supabase/functions/_shared/crypto.ts:126` (`generateRegistrationOtp`); `supabase/functions/_shared/service.ts:355–370` (OTP/temp-password selection), `:484` (WhatsApp line); `supabase/functions/register-member/index.ts:17–18` (header) | Deno tests: OTP shape/range/uniqueness; registration stores OTP as temp password, transient message carries it. |
| 2 | **WhatsApp message carries the OTP, stored message redacted.** Transient message line is now `Your login OTP: <otp>` (or `Password: <pw>` when staff supplied one). `redactWhatsappPassword` also redacts `Your login OTP:` lines, so no credential persists in `whatsapp_messages` — same function covers the read path (`getRecentWhatsappMessages` re-redacts and drops a tainted stored URL). | `supabase/functions/_shared/service.ts:117–135` (redaction), `:484–515` (transient vs stored message); `supabase/functions/_shared/service.ts:120` header | Deno tests: redaction of OTP + Password lines; read-path re-redaction + URL drop; registration stored message redacted. |
| 3 | **Forgot password (phone + DOB, no email).** New `forgot-password` action on the login function: `POST {phone, date_of_birth}` → member by `phone_hash`, DOB strict-compared to `fitness_profile.date_of_birth` → match returns `200 {reset_token, expires_in_seconds: 900}`; any mismatch (unknown phone, wrong DOB, malformed input) returns ONE generic 400 `"No member matches that phone number and date of birth."` Rate-limited per IP under purpose `'forgot-password'` (5 failed / 15 min → 429 with `retry_after_ms`); only mismatches consume budget. | `supabase/functions/login/index.ts:33–44, 86–97`; `supabase/functions/_shared/login_flow.ts:159–342` (`processForgotPassword`, `issuePasswordResetToken`); `supabase/functions/_shared/auth.ts:150` (purpose) | Deno tests: correct → token; wrong DOB / unknown phone / malformed → same generic error + failure rows recorded; 429 at 5 failures. |
| 4 | **Reset token.** Stateless: `<member_uuid>.<exp_unix>.<hmac_hex>`, `hmac = HMAC-SHA-256(key, "pwd-reset:<member_uuid>.<exp_unix>")`, 15-min TTL. Signing key is `getInvoiceSigningKey()` (`INVOICE_LINK_SECRET` or `ENCRYPTION_KEY`) — no new secret; the `pwd-reset:` domain prefix prevents cross-use with invoice links. Verified with `timingSafeEqual`. | `supabase/functions/_shared/login_flow.ts:191–252` (`issuePasswordResetToken`, `verifyPasswordResetToken`); `supabase/functions/_shared/crypto.ts` (`hmacSha256Hex`, `timingSafeEqual`) | Deno tests: valid token verifies; expired/tampered/malformed → generic 400 with zero admin calls. |
| 5 | **Reset password.** New `reset-password` action: `POST {token, new_password}` → verify token + expiry, update Auth password via `admin.updateUserById` (Auth user found via `profiles.member_id`), clear `must_change_password` → `200 {ok: true}`. Min 8 chars. | `supabase/functions/login/index.ts:45–51, 98–104`; `supabase/functions/_shared/login_flow.ts` (`processResetPassword`) | Deno tests: valid token → admin call + flag cleared; invalid tokens rejected. |
| 6 | **First login with OTP → password reset dialog (reused, not rebuilt).** Login via the login Edge Function returns `must_change_password=true`; `login.js` shows the existing change-password screen instead of redirecting; submitting a new password via the `change-password` action clears the flag. Verified by reading the chain (signIn mapping, authenticate(), checkExistingSession(), dashboard enforcement) — no fix needed, no second screen built. | `frontend/login.js:205, 229–279`; `frontend/supabase-client.js:365–384` (`signIn` mapping) | Reading only (needs a live sign-in round-trip). |
| 7 | **Forgot-password UI.** Login page dialog (`#pf-forgot-password`, same card styling as the change-password screen) with exactly two fields — phone (10 digits) and DOB (date input, future dates rejected) — plus "Back to sign in". On success it reuses `showChangePasswordScreen({mode:'reset', resetToken, expiresInSeconds})`; submit calls `resetPassword(token, newPw)`; on success it restores the sign-in form with "Password updated. Please sign in with your new password." (no dashboard redirect, no session created). Errors are one generic message. Old `resetPasswordForEmail` flow removed. | `frontend/login.js:36–53` (header), `:136–213` (dialog), `:314–424` (`showChangePasswordScreen` reset mode); `frontend/supabase-client.js:402–437` (`forgotPassword`, `resetPassword` wrappers, `anon: true`) | `node --check` passes; grep: no `resetPasswordForEmail` in frontend code (only inside the vendored supabase-js SDK itself). |
| 8 | **DOB field.** `members.fitness_profile.date_of_birth`, ISO `"YYYY-MM-DD"`, validated by `validateDateOfBirth()` (strict format + real calendar date + strictly in the past; "today" computed in Asia/Kolkata). No migration (jsonb). Registration accepts it (invalid → 400, nothing stored); profile update merges it. Owner Add Member form has a DOB date input (optional; blank is omitted from params). Member profile modal shows DOB next to Height/Weight, editable. | `supabase/functions/_shared/service.ts:146` (validator), `:360–366, 390–395` (registration), `:1383, 1396–1398, 1433` (profile update); `supabase/functions/command/index.ts` (CMD_ADD_MEMBER + CMD_UPDATE_MY_PROFILE plumbing); `supabase/functions/register-member/index.ts:73–75`; `frontend/owner_dashboard.js:1094, 1125`; `frontend/member_dashboard.js:182, 221` | Deno tests: valid/bad/impossible/future/today DOB; registration + profile-update merge. `node --check` passes. |
| 9 | **Seed DOBs.** Maya `1998-05-14`, Aarav `2001-09-02` (in `fitness_profile`). Forgot-password is testable with the seed accounts. | `supabase/functions/seed/index.ts:357, 517` | Reading only (needs a live seed run). |
| 10 | **Sign out buttons on the last page of all dashboards.** Last panel by document order, consistent label "Sign out", behaviour `PulseFit.signOut()` + sessionStorage cleanup + redirect to `./index.html`. Owner (memberships panel): button already existed (`logout-btn`, wired to `this.logout()`), label normalised to "Sign out" — verified only. Staff (notices panel): new button `staff-sign-out-btn` appended as the last element, bound in `bindActions()` (`lower === 'sign out'`). Member (profile panel): existing button kept, duplicated id fixed to `member_sign_out_btn`, handler rewired from legacy `callRest('/auth/logout')` to `PulseFit.signOut()`. | `frontend/owner_dashboard.html` (label), `frontend/owner_dashboard.js:1035–1038, 44–48`; `frontend/staff_dashboard.html` (new button), `frontend/staff_dashboard.js:327–338`; `frontend/member_dashboard.html` (id fix), `frontend/member_dashboard.js:842–853` | Containment verified programmatically (button id + "Sign out" text inside each last panel's `<section>`); `node --check` passes. |

### Fix applied during verification (coordinator)

- **CMD_ADD_MEMBER required a password.** The `command` dispatcher (the path the owner dashboard actually calls — `apiCommand('CMD_ADD_MEMBER')`) rejected a blank password with 400 (`!cleanData.password`), so the OTP flow would never have run from the owner dashboard, and registration with a blank password would have failed outright. Fixed: password is now optional in `CMD_ADD_MEMBER` (`supabase/functions/command/index.ts`); a missing password falls through to `createMemberWithMembership`, which generates the OTP. The dedicated `register-member` function already behaved this way. This also means the §9 H2 fix (random temp password) only ever applied to the REST path, never to the dashboard path — the OTP change closes that gap for both paths.

### Decisions made during this change set

- **Reset-token signing key:** reused `getInvoiceSigningKey()` (`INVOICE_LINK_SECRET` || `ENCRYPTION_KEY`) — no dedicated `RESET_TOKEN_SECRET`, so no new secret to provision; rotating the invoice key also rotates reset tokens. The `pwd-reset:` domain prefix keeps a reset token from ever verifying as an invoice link.
- **Reset token is replayable within its 15-minute window** (stateless, no revocation list) — same trade-off as invoice links; documented in `login_flow.ts`. The frontend comment originally said "single-use"; corrected to "short-lived (15 minutes), replayable within its window".
- **Registration OTP has no expiry timer** (per the brief) — a member may take days to log in; it dies on first login + password reset.
- **DOB "today" is computed in Asia/Kolkata**, not UTC — UTC would wrongly reject a yesterday-IST birthdate in the early-morning IST hours.
- **Blank DOB is omitted** from `CMD_ADD_MEMBER` params (same pattern as blank password) — an empty-string date could fail backend parsing. A member without a DOB cannot use phone+DOB reset until one is set (stated in the form helper text).
- **Reset-password itself is not separately rate-limited** (only forgot-password is, per the brief).
- **Reset token does not update the legacy `members.auth` bcrypt hash** (same as `processChangePassword`) — Supabase Auth is the source of truth.
- **The dead `callRest('/auth/logout')` shim** in `member_dashboard.js` was left in place — no longer called by sign-out, harmless.

### Verification (coordinator, after both halves)

- `deno check` on all TS files: **PASS** · `deno lint`: **clean** (27 files) · `deno test`: **57 passed, 0 failed** (43 pre-existing + 14 new in `_shared/member-auth.test.ts`: OTP shape/range/uniqueness; OTP + Password redaction; read-path re-redaction + URL drop; DOB valid/bad/impossible/future/today; registration OTP-in-transient + DOB stored + stored message redacted; supplied-password path; invalid-DOB registration rejected with nothing stored; profile-update DOB merge; forgot correct/wrong/unknown/malformed → same generic error + failure rows; forgot 429 at 5 failures; reset valid → admin call + flag cleared; expired/tampered/malformed tokens rejected with zero admin calls; token for member with no profiles row rejected generically).
- `node --check` on all frontend JS files: **PASS** (login.js, supabase-client.js, member_dashboard.js, owner_dashboard.js, staff_dashboard.js, kisok.js, vendor files).
- Greps: **0** `Member@123`/`Staff@123` anywhere in the tree; **0** `resetPasswordForEmail` in frontend code (one occurrence inside the vendored supabase-js SDK, unavoidable); **0** `service_role` in frontend code paths (only pre-existing warning comments); no OTP/password in any stored message path (redaction covers the new OTP line in both the registration store path and the read path).
- Contract check: frontend `forgotPassword`/`resetPassword` call shapes match the backend actions exactly (`{action:'forgot-password', phone, date_of_birth}` → `{reset_token, expires_in_seconds}`; `{action:'reset-password', token, new_password}` → `{ok:true}`).
- The `must_change_password` first-login chain was verified by reading only (see item 6 above) — needs a live sign-in round-trip.

### Still needs a live project (after this change set)

- End-to-end HTTP calls to the login/register functions; real Supabase Auth user creation and password update; seed run with real env passwords (Maya/Aarav DOBs + OTP registration).
- Forgot-password round-trip live (correct phone+DOB → token; wrong DOB → same generic error; reset → sign-in with the new password).
- OTP registration live from the owner dashboard (blank password → OTP in WhatsApp → sign-in with OTP → forced password-change screen → dashboard).
- `Q_MEMBER_PORTAL` returning `fitness_profile.date_of_birth`; profile DOB edit round-trip.
- Sign-out buttons live on all three dashboards (redirect to `./index.html`, session cleared).
- Schema risk checked statically, not live: `supabase/migrations/005_login_attempts.sql:36` defines `purpose text NOT NULL DEFAULT 'login'` with **no CHECK constraint**, so `'forgot-password'` is accepted as written — no migration needed.

---

## 11. Independent re-audit (2026-12-01) — branch `postgres-supabase` @ `74d4b967`

Four independent readers (SQL/RLS, RPC, Edge Functions, frontend/secrets) re-read the current code fresh, using the original audit only as a checklist; the §9/§10 patch records were not treated as evidence. The coordinator re-ran the test suite and spot-verified the two Highs and the Medium reopeneds. Tree confirmed identical to the branch head (no drift). Full document: `workspace/goals/gym-management-app-for-local-gyms/files/pulsefit-supabase-audit-deploy/pulsefit-supabase-security-audit-v2.md`.

**Verdict: DEPLOY WITH CONDITIONS.** No Critical remains; the core holds (RLS genuinely role-gated, check-in contract works on all three paths, no secret in code). But two Highs share one attack surface (unauthenticated password guessing) and six Mediums remain. Conditions: (1) fix the two Highs — OTP expiry + server-side `must_change_password` enforcement, and close or verify the direct-grant path; (2) fix the credential/PII Mediums — resend redaction and messages scoping; (3) fix or explicitly accept the rest. Until then: staging/throwaway project only.

**Counts — original 42: 32 fixed, 10 partial, 0 fully reopened.** Partials: C1 (High residual), H5 (Low), H6 (Medium), H7 (Medium), H10 (Medium), M1 (Low), M3 (Low), M4 (Medium), M5 (Medium), L4 (Low). **New findings: 1 High, 1 Medium, 13 Low, 1 Info.**

- **N1 (High) — registration OTP never expires; forced change is frontend-only.** No expiry field anywhere (`crypto.ts:125-139` comment states it); `must_change_password` is returned with the session but never enforced server-side (only read in `auth.ts:84, 100`, enforced in `frontend/login.js:276, 436`). An OTP holder can sign in directly and use the app indefinitely.
- **N2 (Medium) — forgot/reset token replayable in-window; reset-password un-rate-limited.** Token is stateless (`login_flow.ts:175-183` admits it); `login/index.ts:98-103` has no rate limit on `reset-password`; DOB is low-entropy behind a per-IP bucket only.
- **Reopened Mediums:** C1 — direct GoTrue password grant bypasses the login function (zero Auth-hook/grant controls in `config.toml`); H6 — RPC failure rows never exist in-DB, frontend-only out-of-band logging; H7 — `resendWhatsappMessage` rebuilds the URL from the unredacted stored message (`service.ts:290`) and persists it (`:295-297`); H10 — successes never rate-limited, success-vs-failure is the oracle, remote mass check-in feasible; M4 — GET recent-messages unscoped (`messages/index.ts:53-67`); M5 — all races except duplicate check-in preserved.
- **New Lows (13):** N3 `_caller_has_perm` boolean cast (`002:157-163`); N4 `login_attempts` no pruning; N5 anon `q_kiosk_live` query un-rate-limited; N6 staff RPCs never check role; N7 corrupt `branch_ids` 500s (`003:222`); N8 phone in `whatsapp_url`; N9 `.gitignore` no `.env*` coverage; N10 stale remembered refresh token survives Remember-me off / sign-out; N11 no client-side DOB sanity check; N12 owner-typed passwords min 6 chars; N13 seed still assigns `branch_ids` to member/kiosk profiles; N14 no defensive `REVOKE`, broad `profiles` grant; N15 DOB in `q_all_members` `fitness_profile` (confirm intended). **N16 (Info):** demo avatars from `randomuser.me`.

**Verification (coordinator):** `deno check` PASS · `deno lint` clean (27 files) · `deno test` **57 passed, 0 failed** (in-memory fake client, not a live DB) · `node --check` on all frontend JS PASS. Counts re-verified: 62 policies, 20/20 tables with RLS, 14 `q_*` RPCs, 11 Edge Functions.

**Still not verified live:** everything in the v2 doc's "Not verified live" section — migrations on real Postgres, as-role tests, login round-trip + lockout + direct-grant behaviour and GoTrue platform throttling, OTP registration live, forgot-password round-trip, QR check-in on all three paths, invoice rendering/expiry, first cron run, gateway `verify_jwt` behaviour, client-IP detection behind Supabase's edge, the `net.http_collect_response` column-shape assumption.

---

## 12. Static check-in QR (owner decision) — 2026-12-01

The owner asked for the check-in QR to be STATIC: it does not expire and does not rotate. This change set replaces the 10-minute rotating token (the §9 H10/H11/H12 fixes) with a deterministic per-branch token. The old MongoDB branch (`security-fixes-whatsapp`) keeps its expiring QR and is out of scope.

**What changed (per file):**

- `supabase/functions/_shared/crypto.ts` — `signQrPayload` now mints a DETERMINISTIC token: payload `{branch_id, activity_type, sig}` (no `iat`, no `exp`); the AES-CBC IV is fixed per branch (first 16 bytes of SHA-256(`PULSEFIT_QR_IV:${branchId}`)), so repeated calls return a byte-identical token. `verifyQrPayload` no longer checks expiry and accepts tokens without `exp`; legacy tokens minted before this change (which carry `iat`/`exp`) still verify — those fields are ignored. `qrTokenTtlSeconds()` and the `QR_TOKEN_TTL_SECONDS` env var are REMOVED (nothing else used them). The signature scheme is unchanged: `sig` = SHA-256(`PULSEFIT_QR:${branchId}`), so arbitrary/garbage tokens are still rejected.
- `supabase/functions/qr-payload/index.ts` — header rewritten: static, deterministic, printable; handler unchanged.
- `supabase/functions/qr-checkin/index.ts` — header rewritten: no expiry, no no-exp rejection; handler unchanged. `qr_checkin_flow.ts` needed no code change (it calls `verifyQrPayload`).
- `supabase/functions/_shared/service.ts` — `verifyQrAndCheckIn` comment updated (decrypt + signature, no expiry). Token-first verification, the single generic error, per-IP rate limiting, and the same-day duplicate guard are UNCHANGED.
- `frontend/kisok.js` — rotation removed: `refreshQrCode()` → `loadQrCode()` (fetch once on load), `startQrRotation()` + the 4-minute `setInterval` deleted. `frontend/kisok_attendance.html` — caption now reads "Same code every day — scan it at the entrance."
- `supabase/functions/_shared/qr.test.ts` — rewritten to the static contract: sign → verify with no `iat`/`exp` keys; NEW test that two consecutive `signQrPayload` calls are byte-identical (and a different branch mints a different token); legacy token with an expired `exp` still verifies; tampered-branch and corrupted-token tests kept; the two expiry-rejection tests removed.
- `supabase/functions/_shared/qr-checkin.test.ts` — the expired-token case replaced with a garbage-token case (same generic error as unknown member); `expiredToken()` helper removed.
- `SUPABASE_BACKEND.md` — QR endpoint row now says STATIC; `QR_TOKEN_TTL_SECONDS` removed from the env table. Goal-files deploy doc — env row removed, Phase 8 checklist updated ("same token on every load, printable, never expires"), top update note added. `AUDIT.md` §3's `QR_TOKEN_TTL_SECONDS` rows are left as-is: they are the historical record of what the migration did, not current state.

**Trade-off (owner chose this knowingly):** a static QR can be photographed or shared, so a member can check in from outside the gym. The remaining guards are the one-check-in-per-member-per-day duplicate guard (unique `(member_id, day)` index) and the per-IP check-in rate limit (5 failed attempts / 15 min). The H10 residual from the v2 re-audit (success-vs-failure oracle, remote mass check-in feasible) now applies more directly, since the token never changes.

**Verification:** `deno check` PASS · `deno lint` clean · `deno test` 58 passed, 0 failed (57 pre-existing + 1 net-new: `qr.test.ts` went from 5 to 6 tests with the byte-identical determinism test; `qr-checkin.test.ts` count unchanged, one test reworked from expired-token to garbage-token; in-memory fake client, not a live DB) · `node --check` on all frontend JS PASS. Greps: zero `QR_TOKEN_TTL_SECONDS` / `qrTokenTtlSeconds` / `setInterval` in the QR path (the one remaining `QR_TOKEN_TTL_SECONDS` hit is the historical §3 row, left intentionally); zero `exp` handling in `qr-payload`/`qr-checkin` (the only `exp` left in the tree is the invoice-link expiry, which is unrelated).

**Still needs a live project (after this change set):** the static QR end to end — `qr-payload` returns the same token on repeated live calls; a printed copy of that token checks a member in; a second check-in the same day returns `already_checked_in`; a garbage token is rejected with the generic error.

## 13. N1 fix — registration OTP expiry + server-side forced password change (2026-12-01)

Fixes v2 re-audit finding N1 (High): the 6-digit registration OTP never expired, and `must_change_password` was enforced only in the browser. This is the free-tier substitute for the paid Password Verification hook (Teams/Enterprise-only) — see "Remaining C1 residual" below.

**Design decisions:**

- TTL **7 days (604800 s)**, env-overridable via `REGISTRATION_OTP_TTL_SECONDS` (missing/unparsable/≤0 → default). Seven days gives a member a full week to first log in; the owner re-issues after that.
- Expiry lives on `profiles.otp_expires_at` (new migration `006_otp_expiry.sql`), NULL = no OTP expiry (owner-supplied passwords, seeded env-password accounts). Seed leaves it NULL for everyone.
- Login rejects an expired OTP with 403 `otp_expired` and no session (tokens from the successful sign-in are dropped, never returned). No failure is recorded — the password was correct.
- Nightly neutralisation: accounts with `must_change_password=true` and `otp_expires_at < now` get a random unusable Auth password within 24h, so the direct grant dies too. Count reported as `expired_otps_neutralised` in the nightly summary.
- Enforcement: `getCallerProfile` (Edge Functions) and `_rpc_profile()` (all 13 authenticated RPCs). Exemptions, exactly two: the login `change-password` action (otherwise the flag could never clear) and `audit-log` (write-only telemetry whose failures the frontend already swallows — blocking it would erase the audit trail for exactly the failures it records, including the 403 itself).
- Seeded owner/staff/kiosk accounts carry `must_change_password=true` with NULL expiry: they sign in fine but 403 on every authenticated Edge/RPC call except change-password/audit-log until they change their password — the frontend already routed them to the change screen on first login, so this matches existing behaviour.

**What changed (per file):**

- `supabase/migrations/006_otp_expiry.sql` (new) — `ALTER TABLE public.profiles ADD COLUMN IF NOT EXISTS otp_expires_at timestamptz;` (after 002; no RLS change — profiles policies are row-level, no column references).
- `supabase/migrations/003_rpc.sql` — `_rpc_profile()` now raises `password_change_required: You must change your temporary password before continuing.` when the profile is flagged. All 13 authenticated `q_*` call `_rpc_profile()` directly as their first body statement (verified by body-scoped grep); `q_kiosk_live` is anonymous and never calls it. No individual `q_*` body was hand-edited.
- `supabase/functions/_shared/auth.ts` — `CallerProfile.otp_expires_at` (selected in `getProfileByAuthUserId`); `getCallerProfile(req, { allowMustChangePassword })` + `enforceNoPendingPasswordChange()` (403 `password_change_required`); `setOtpExpiry()` (best-effort, never throws); `clearForcedPasswordChange()` (clears flag + expiry, falls back to flag-only if the combined update fails, e.g. pre-006 DB); `RateLimitPurpose` += `"reissue-otp"`.
- `supabase/functions/_shared/login_flow.ts` — OTP expiry check in `processLogin` after successful sign-in (flag + expiry set + past → 403 `otp_expired`); `processChangePassword` + `processResetPassword` now use `clearForcedPasswordChange()` (both paths clear flag AND expiry).
- `supabase/functions/_shared/service.ts` — `REGISTRATION_OTP_TTL_SECONDS_DEFAULT = 604800`, `getRegistrationOtpTtlSeconds()`, `computeRegistrationOtpExpiresAt()`; registration persists the expiry in the profiles upsert via `createMemberAuthUser` (which now takes the passed service client instead of calling `getServiceClient()` internally — same object in production, and it makes the persisted expiry unit-testable); new `reissueMemberOtp()`; nightly step 5 neutralisation (`expired_otps_neutralised`).
- `supabase/functions/_shared/crypto.ts` — OTP doc corrected (was "NO expiry timer"); new `generateUnusablePassword()` (32 random bytes → 64 hex chars, never stored).
- `supabase/functions/command/index.ts` — `CMD_REISSUE_MEMBER_OTP` (permission `can_manage_billing`, rate-limit purpose `reissue-otp`, 5/15-min/IP, failures only); returns `{ ok, otp, otp_expires_at }`; fresh OTP kills the old one, expiry refreshes, lockout resets, legacy bcrypt hash updated; no Auth user/profile → 404, not 500.
- `supabase/functions/login/index.ts` — change-password exemption + header docs. `supabase/functions/audit-log/index.ts` — exemption + comment. `supabase/functions/_shared/qr_checkin_flow.ts` — member-scan JWT path rethrows the 403 instead of folding it into the generic check-in error, and that 403 consumes no rate-limit budget.
- `supabase/functions/_shared/member-auth.test.ts` — 11 new N1 tests (OTP expiry rejection: expired vs valid vs NULL-expiry owner-supplied password; nightly neutralisation; re-issue; enforcement 403 / exemption / cleared-then-succeeds). `supabase/functions/_shared/test_fake.ts` — `upsert()`, `.not(col, "in", "(…)")`, `admin.createUser`/`listUsers` for the new tests.
- Frontend: `frontend/owner_dashboard.js` — "Re-issue OTP" button on every member row (same pill styling as follow-up), confirm modal + result modal with Copy OTP and Copy WhatsApp message; `frontend/supabase-client.js` — `reissueMemberOtp(memberId)` wrapper, `err.code` attached from the error body (`err.details.code` fallback), `isPasswordChangeRequired(err)` helper, `fetchProfile()`/`mustChangePassword()` re-throw on that code (all four call sites redirect to `./index.html?change_password=1`); `frontend/login.js` — OTP-expired sign-in shows the backend's message (fallback text if the code is absent), stale sessions route to the existing change-password screen. `member_dashboard.js` / `staff_dashboard.js` — same init guard as the owner dashboard.

**Verification:** `deno check` PASS · `deno lint` clean (27 files) · `deno test` **69 passed, 0 failed** (58 pre-existing + 11 new; in-memory fake client, not a live DB) · `node --check` on all frontend JS PASS. Greps (coordinator re-ran): exactly 2 OTP mint sites (`createMemberWithMembership`, `reissueMemberOtp`, both set expiry); all 8 `getCallerProfile` call sites accounted for (6 enforced, 2 explicitly exempt); `errorResponse` merges `details` at the top level of the error body, so `code: "password_change_required"` reaches the frontend as `data.code` (and `err.details.code` as fallback). Contract cross-check: the login function returns `code: "otp_expired"` for expired OTPs, which is exactly what the frontend's `isOtpExpiredError` matches (with a message-text fallback). `deno fmt --check` fails on the touched files — and on untouched files too; the tree was never fmt-clean, so nothing was reformatted.

**Known limitation (frontend routing):** the RPC raise carries the `password_change_required:` prefix in its exception message, but the frontend matches on `err.code`/`err.details.code`, which PostgREST RPC errors do not carry — so an RPC-raised 403 surfaces as a generic error. This is a backstop only: every dashboard's `init()` reads the flag and redirects to `?change_password=1` before calling any RPC, so the routing path does not depend on the RPC raise.

**Remaining C1 residual:** direct `POST /auth/v1/token?grant_type=password` still bypasses the login function for NON-OTP passwords (owner-supplied and already-changed passwords). Supabase's own limit there is 150 requests / 5 min / IP, with no per-account lockout. Only the paid Password Verification hook (Teams/Enterprise) closes it. Direct PostgREST table reads are also unenforced (RLS is row-scoped; touching all 62 policies was out of scope) — the RPC/Edge paths are the app's paths.

**Still needs a live project (after this change set):** migration 006 on real Postgres; OTP registration → expiry → login 403 → re-issue → login → change → dashboard end to end; the nightly neutralisation run; as-role tests with a flagged account.

## 14. N2 fix — single-use reset tokens + reset-password rate limit (2026-12-01)

**Finding:** v2 re-audit N2 (Medium): the forgot-password reset token was replayable inside its 15-minute window, and reset-password had no rate limit.

**Anchor choice — bcrypt hash, NOT a version counter:** the token is bound to the member's current bcrypt hash (`members.auth.password_hash`). The hash is present for every member (set at registration, re-issue, and seed) and is maintained at write time on every credential-issuing path, so no new table and no new migration were needed. (The task brief's "service_providers.password_hash" wording does not match the code — `service_providers` has no `auth` jsonb; the member hash lives in `members.auth`. Providers carry a `password_or_pin_hash` column, which is now rotated too — see below.)

**What changed (per file):**

- `supabase/functions/_shared/login_flow.ts` — `issuePasswordResetToken(memberId, ttlSeconds, credentialAnchor)` (anchor mixed into the HMAC: `pwd-reset:<member>.<exp>.<anchor>`; token format unchanged, still `<member_uuid>.<exp>.<hmac>`); `verifyPasswordResetToken(service, token)` (re-reads the member row and recomputes the HMAC against the CURRENT anchor; missing member → generic 400); new `rotateLegacyPasswordHash()` (bcrypt of the new password merged into `members.auth` — or `service_providers.password_or_pin_hash` for providers — plus `failed_attempts` 0 / `locked_until` null, exactly as staff re-issue does); `processChangePassword` + `processResetPassword` rotate the hash after the Auth update and before clearing the flag/expiry; `processResetPassword(service, token, newPassword, ip)` — new `ip` parameter, rate-limited under purpose `reset-password` (5 failed verifications / 15 min / IP → 429 with `{ retry_after_ms }`; only failed verifications consume budget, a short new password after a valid token does not); doc comments rewritten (single-use, rate limit, legacy-hash statement corrected).
- `supabase/functions/_shared/auth.ts` — `RateLimitPurpose` += `"reset-password"`. No schema change needed: `005_login_attempts.sql` has no CHECK constraint on `purpose` (verified by reading).
- `supabase/functions/login/index.ts` — reset-password action passes `getClientIp(req)`; header docs updated.
- `supabase/functions/_shared/member-auth.test.ts` — fixture member now carries a real bcrypt hash (plaintext "OldPass123!"); 6 new N2 tests (single-use; dies after change-password; dies after re-issue; member hash rotation; provider hash rotation; reset rate limit 429 + success consumes no budget); existing token tests updated to the new signatures (verify takes the service client; reset takes the IP; the short-password check uses a fresh token since the first reset consumed the old one; the malformed-token loop uses one IP per attempt so it tests token rejection, not the new limiter).

**Verification:** `deno check` PASS · `deno lint` clean (27 files) · `deno test` **75 passed, 0 failed** (69 pre-existing + 6 new; in-memory fake client, not a live DB) · `node --check` on all frontend JS PASS (no frontend changes — token format and error messages unchanged). Greps: only the new 3-part HMAC format remains in the tree; reset-password rate-limit call present; every issue/verify call site passes the anchor.

**Known limitation:** the nightly neutralisation (N1) randomises the Auth password of expired-OTP accounts WITHOUT rotating the legacy hash — deliberate: an outstanding reset token remains usable after neutralisation, which is the documented recovery path for an expired OTP ("the member must use the forgot-password flow instead"). After that reset, the hash rotates and the token is single-use as normal.

**Still needs a live project (after this change set):** forgot-password → reset → reuse-rejected end to end on real Postgres; reset-password 429 under real load; change-password hash rotation against a real member row.

## 15. C1 fix (phase 1) — session allowlist, no external service (2026-12-01)

**Finding:** v2 re-audit C1 residual (High): a direct `POST /auth/v1/token?grant_type=password` with the public anon key returns a valid GoTrue JWT, bypassing the login function (and its rate limit + lockout) entirely. The paid Password Verification hook is not an option (no paid plans). The Cloudflare Turnstile fix was investigated first (see `~/workspace/c1-mitigation-plan.md` — CAPTCHA is viable on the free tier) and **rejected by the owner**: no Cloudflare dependency. The alternative investigated in `~/workspace/c1-alternatives.md` and built here is the **session allowlist**: the app records every session it issues and rejects any JWT whose session was never recorded.

**Why session_id is a sound key (verified from the GoTrue source, `supabase/auth`, not assumed):** access tokens carry a `session_id` claim (`GenerateAccessToken`), and it is STABLE across refresh-token grants (`RefreshTokenGrant` reuses the existing session row — no `NewSession` in the refresh path), so a refreshed app token keeps working. GoTrue deletes the session row on sign-out / password change (`Logout` / `UpdatePassword`) and its middleware rejects JWTs whose session no longer exists — so a stale allowlist row can never resurrect a dead session; the table only has to reject sessions GoTrue considers alive but the app never issued.

**What changed (per file):**

- `supabase/migrations/007_app_sessions.sql` (new, run LAST: 001 / 005 / 002 / 006 / 003 / 004 / 007) — `public.app_sessions` (`session_id uuid PRIMARY KEY`, `user_id uuid NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE`, `issued_at timestamptz NOT NULL DEFAULT now()`, `issued_ip inet NULL`); RLS enabled with NO policies (service role only; anon/authenticated denied; nothing in the browser reads it). `public.prune_app_sessions()` (SECURITY DEFINER, `service_role` only): deletes rows whose `session_id` no longer exists in `auth.sessions`, plus rows older than 30 days; returns the pruned count.
- `supabase/functions/_shared/auth.ts` — new helpers: `decodeJwtSessionId(token)` (pure base64url payload decode, no signature check — callers only decode tokens GoTrue minted in the same request, or tokens `getUser()` already verified; null for non-JWT / missing claim); `recordAppSession(service, userId, sessionId, ip)` (upsert on `session_id`, so a retry is a no-op; throws 500 on DB error — a session that is not recorded is useless, so a missing table must surface at login; the IP is stored only when it parses as an IP, since the inet column rejects the `"unknown"` fallback); `assertAppSession(service, userId, sessionId)` (401 `"Access denied. Session not issued by the app."` when the claim is missing or no row exists for the pair; DB error is a 500, never fail-open); `revokeAppSessions(service, userId)` (best-effort delete, never throws — GoTrue is the authoritative revocation); `getCallerProfile` now calls `assertAppSession` after `getUser()` succeeds, before the profile lookup. This covers all 7 callers (command, messages ×2, register-member, renew-member, qr-checkin member-scan, login change-password, audit-log) — verified by grep. The login sign-in action never calls `getCallerProfile`, so issuing is unaffected; anonymous paths (qr-payload, q_kiosk_live) never call it — unaffected. A direct-grant holder who tries change-password is rejected and must sign in through the app first — intended.
- `supabase/functions/_shared/login_flow.ts` — `processLogin` records the issued session AFTER the OTP-expiry check (an expired OTP's tokens are dropped before any session is recorded): `decodeJwtSessionId(data.session.access_token)` → `recordAppSession(service, data.user.id, sessionId, ip)`; a token without the claim is skipped with a `console.error` (defensive only — GoTrue always issues `session_id`). `processChangePassword` + `processResetPassword` both call `revokeAppSessions(service, authUserId)` after rotating the legacy hash and before clearing the flag/expiry — the N2 behaviour (hash rotation + flag/expiry clear) is unchanged.
- `supabase/migrations/003_rpc.sql` — `_rpc_profile()` now raises `'Access denied. Session not issued by the app.'` unless an `app_sessions` row exists for `(auth.jwt()->>'session_id')::uuid AND user_id = auth.uid()` (a missing/malformed claim fails closed — `NULL::uuid` is NULL, so the EXISTS is false). All 13 authenticated `q_*` RPCs call `_rpc_profile()` first (verified: 13 call sites, 14 `q_*` functions total); `q_kiosk_live` is anonymous and does not call it — unaffected.
- `supabase/functions/login/index.ts` — new `revoke-session` action: `getCallerProfile(req, { allowMustChangePassword: true })` (a must-change user must always be able to sign out) → `revokeAppSessions(service, profile.id)` → 200 `{ ok: true }`. A direct-grant session 401s here, which the frontend ignores.
- `frontend/supabase-client.js` — `signOut()` now POSTs `revoke-session` BEFORE `client.auth.signOut()`, best-effort and fail-open (a failure — dead session, offline — is swallowed; GoTrue kills the session regardless and the nightly prune cleans the row). Note `api()` redirects to the sign-in page on a 401 before throwing; for a sign-out call that end state is correct anyway.
- `supabase/functions/_shared/service.ts` — `executeNightlyJob` step 6: `db.rpc("prune_app_sessions")`, best-effort (a pre-007 database must never abort the nightly job), reported as `app_sessions_pruned` alongside `audit_logs_pruned` / `expired_otps_neutralised`.
- `supabase/functions/_shared/app_sessions.test.ts` (new, 11 tests) — JWT decode (valid / missing claim / non-JWT / non-string); login records the session (user, session, IP); login with a claim-less token still succeeds and records nothing; record idempotency; allowlist check passes for a recorded pair and 401s for an unrecorded session, a missing claim, and a row owned by another user; revoke deletes only the user's rows; change-password revokes AND still clears flag/expiry AND rotates the hash (N2 intact); reset-password revokes AND still returns ok and clears the flag; nightly job reports `app_sessions_pruned`.

**Verification:** `deno check` PASS on all 11 function entry files · `deno lint` clean (28 files) · `deno test` **86 passed, 0 failed** (75 pre-existing + 11 new; in-memory fake client, not a live DB) · `node --check` on all frontend JS PASS. Greps: exactly ONE real `signInWithPassword` call site (`login_flow.ts:142`; all other hits are test stubs or comments; the vendored supabase-js library is not app code); `setSession` is called only in `signIn()` with tokens from the login function; all 8 `getCallerProfile` call sites flow through the single checked function; 13 `_rpc_profile()` call sites = the 13 authenticated RPCs; `q_kiosk_live` has 0.

**Known limits (do not hide):**

- **Phase 2 is NOT done — PostgREST direct reads are still ungated.** A direct-grant session can still read its own branch-scoped rows via PostgREST (the H3-limited blast radius: own data only, no other members' data). Phase 2 is a mechanical second step: add `public.app_session_allowed()` (`EXISTS` on `app_sessions` for the current `session_id` + `auth.uid()`) to each of the 62 RLS policies in `002_rls.sql`. It was deliberately left out of this change set — 62 edits that cannot be verified by the Deno suite and need a live project.
- **The `_rpc_profile` EXISTS check and `prune_app_sessions()` against `auth.sessions` have never run on real Postgres** — the Deno suite cannot execute SQL. They are in the §1.4 live checklist below (items 3–7).
- A password guessed **through the login function** still yields a recorded, valid session — by design. The login function's own rate limit (5 failed / 15 min / IP) + per-account lockout is the guard on that path. The allowlist does not stop guessing; it makes guessed sessions useless unless they came through the rate-limited front door.
- The `/auth/v1/token` endpoint still exists. An attacker can still burn GoTrue's platform rate-limit budget (150/5 min/IP), but that budget is the platform's, and the app's data stays shut.
- **Dashboard step the user must do (not code):** Authentication → Sign In / Providers → Email → minimum password length **12** + require upper + lower + digit + symbol (free tier; leaked-password protection is Pro-only). The owner account is the highest-value target — long unique password, no expiry. See the deploy doc Phase 1.

**Still needs a live project (before C1 is called closed):** the §1.4 checklist from `~/workspace/c1-alternatives.md` — (1) sign in through the app → dashboards, RPCs, Edge Functions work; (2) `curl` a direct password grant → token returned → call any `q_*` RPC and any Edge Function with it → **401**; (3) with the app session, force `refreshSession()` (or wait past the 1-hour JWT expiry) → the refreshed token still works (same `session_id`); (4) sign out, reuse the copied pre-sign-out access token against an Edge Function → **401** (GoTrue kills it); against PostgREST → readable until JWT expiry (phase 2 not done — document which); (5) change password → old session dead everywhere; sign in again → works; (6) nightly prune runs; `app_sessions` row count stays proportional to active sessions; (7) `prune_app_sessions()` returns the pruned count and the nightly summary carries `app_sessions_pruned`.

## 16. Deploy fix — 001 unique index rejected by real Postgres (2026-12-01)

**Error on the first live deploy:** `ERROR: 42P17: functions in index expression must be marked IMMUTABLE`, from `001_schema.sql:115` — the M5 unique index `gym_usage_logs_member_day_uidx ON gym_usage_logs (member_id, (checkin_at::date))`. The `checkin_at` column is `timestamptz`, and the timestamptz-to-date cast depends on the session timezone, so Postgres marks it STABLE, not IMMUTABLE — and index expressions require IMMUTABLE. pg-mem never caught this (it is lenient here); no migration had ever run on real Postgres before this deploy.

**Fix (same day, pushed):** the index now reads `(member_id, ((checkin_at AT TIME ZONE 'Asia/Kolkata')::date))` — `AT TIME ZONE` with a literal zone is IMMUTABLE. This also fixes the business rule the old comment flagged: the duplicate-check day is now the IST calendar day, not the UTC day, so a check-in just after IST midnight is correctly the new gym day. The Edge Function fast-path guard is unchanged (it is only a fast path; the index is authoritative and fail-safe — any disagreement resolves to `already_checked_in`, never a duplicate row). No other migration contains an expression index (verified by grep); the M5 row in §9 is corrected above.

**For the deploy:** `001_schema.sql` is safe to re-run (everything is `IF NOT EXISTS`) — re-running it completes the tables after the failed index and creates the fixed index. Then continue with the remaining migrations in order.
