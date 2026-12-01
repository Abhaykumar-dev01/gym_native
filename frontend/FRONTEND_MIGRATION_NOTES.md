# PulseFit frontend — Supabase migration notes

The five frontend pages now talk to Supabase (Auth + PostgREST RPC + Edge
Functions) instead of the old Express API. No page logic, DOM id, or
rendering code was changed — only the transport layer.

## What the user must fill in

1. Copy `supabase-config.example.js` to `supabase-config.js` in this same
   folder and fill in the two values:
   - `window.PULSEFIT_SUPABASE_URL` — Supabase dashboard → Project
     Settings → API → **Project URL**
     (e.g. `https://abcdefghijklm.supabase.co`)
   - `window.PULSEFIT_SUPABASE_ANON_KEY` — same page → **anon public** key.
2. Do **not** commit `supabase-config.js` (add it to `.gitignore` once this
   folder is under git — note: this folder is currently not a git repo).
   Never paste the `service_role` key here; it bypasses Row Level Security.
3. Until `supabase-config.js` exists, every page throws a clear
   "Supabase is not configured yet…" error instead of failing silently.

## New files

- **`supabase-config.example.js`** — placeholders + where to get the values.
  `supabase-config.js` itself was deliberately **not** created (no real
  values exist yet).
- **`supabase-client.js`** — the only file that knows about Supabase. Plain
  classic script, no modules. Exposes `window.PulseFit`:
  `sb()`, `authHeaders()`, `api(path, opts)`, `query(code, params)`,
  `command(code, params)`, `currentUser()`, `signIn()`, `signOut()`,
  `kioskLive()`, `qrCheckin(payload, opts)`, `guestCheckin(passCode)`,
  `qrPayload(branchId)`, `recentMessages(limit)`, `resendMessage(id)`,
  `invoiceViewUrl(id)`.
  - Auth: Supabase Auth session JWT as `Authorization: Bearer <token>` plus
    `apikey: <anon key>` on every authenticated call. No cookies.
  - `api()` redirects to `/index.html` on a 401 for authenticated calls.
  - Kiosk calls (`kioskLive`, `qrCheckin` with `{auth:false}`, `qrPayload`,
    `guestCheckin`) send the apikey only — **no `Authorization` header** —
    because the kiosk page has no signed-in user.
  - `query()` maps the 13 `Q_*` codes to RPC functions
    (`QUERY_RPC_MAP` in the file) and translates params to the contract
    argument names (`limit` → `p_limit`, `days` → `p_days`,
    `status` → `p_status`, `year_month` → `p_year_month`,
    `branch_id` → `p_branch_id`); only those five are sent, since
    PostgREST rejects unknown RPC arguments.
  - `command()` sends everything to `functions/v1/command`, except
    `CMD_ADD_MEMBER` → `register-member`, `CMD_RENEW_MEMBERSHIP` →
    `renew-member`, `CMD_MEMBER_CHECKIN` → `qr-checkin`. It unwraps a
    `{success, data}` envelope when the function returns one, and otherwise
    returns the function result as-is, so callers that read
    `result.whatsapp.url` keep working.
  - `currentUser()` flattens the Supabase Auth user into the shape the old
    `/api/auth/me` returned (`{id, email, userType, role, permissions,
    branch_id}`), reading `userType`/`user_type`, `role`, `permissions` from
    `app_metadata` first, then `user_metadata`.

## Changed files (minimal diffs — transport only)

- **`login.js`** — removed the `localhost` base URL; `postLogin()` now
  calls `PulseFit.signIn()` (Supabase `signInWithPassword`) and
  `checkExistingSession()` calls `PulseFit.currentUser()` (`getUser`).
  The `userType` argument to `postLogin` is now unused (it was always
  `null` from this page); the role comes from user metadata.
- **`kisok.js`** — removed the base URL; `loadLiveSummary()` →
  `PulseFit.kioskLive()` (anonymous), QR refresh →
  `PulseFit.qrPayload(branchId)` (anonymous), keypad check-in →
  `PulseFit.qrCheckin(..., {auth:false})` (anonymous), guest pass →
  `PulseFit.guestCheckin(code)` (anonymous).
- **`member_dashboard.js`** — removed the base URL; `executeQuery()` →
  `PulseFit.query()`, `executeCommand()` → `PulseFit.command()`,
  `callRest()` now routes `/auth/me` → `currentUser()`, `/auth/logout` →
  `signOut()`, `/attendance/member-checkin` → `qrCheckin({qr_token})`
  (authenticated; member taken from the JWT). Four comments that said
  "MongoDB" now say "the database".
- **`owner_dashboard.js`** — constructor no longer takes a base URL
  (the `window.PULSEFIT_API_URL` fallback is gone); `enforceAuth()` →
  `currentUser()`, `apiQuery()` → `PulseFit.query()`, `apiCommand()` →
  `PulseFit.command()`, `logout()` → `signOut()`, recent messages →
  `PulseFit.recentMessages(20)`, resend → `PulseFit.resendMessage(id)`.
- **`staff_dashboard.js`** — same constructor / `enforceAuth` / `apiQuery` /
  `apiCommand` changes as owner; `callRest()` now routes `/kiosk/live` →
  `kioskLive()` and `/kiosk/checkin` → `qrCheckin(body)` — note this is the
  **staff-authenticated** scan (staff are signed in), unlike the anonymous
  kiosk page; end-shift → `signOut()`.
- **`index.html`, `kisok_attendance.html`, `member_dashboard.html`,
  `owner_dashboard.html`, `staff_dashboard.html`** — each now loads, in
  this order, before its page script: `supabase-config.js`,
  the supabase-js UMD build from jsDelivr, `supabase-client.js`. (The
  config script 404s harmlessly until the user creates it; the helper
  then reports "not configured".)

## Endpoint mapping (old → new)

| Old (Express) | New (Supabase) |
|---|---|
| `POST /api/auth/login` | `supabase.auth.signInWithPassword()` |
| `GET /api/auth/me` | `supabase.auth.getUser()` + `normalizeUser()` |
| `POST /api/auth/logout` | `supabase.auth.signOut()` |
| `POST /api/query {code, params}` | `POST /rest/v1/rpc/<q_name>` (map below) |
| `POST /api/command {code, params}` | `POST /functions/v1/command {code, params}` |
| `CMD_ADD_MEMBER` | `POST /functions/v1/register-member` |
| `CMD_RENEW_MEMBERSHIP` | `POST /functions/v1/renew-member` |
| `CMD_MEMBER_CHECKIN` | `POST /functions/v1/qr-checkin` |
| `GET /api/kiosk/live` | `POST /rest/v1/rpc/q_kiosk_live` (anonymous) |
| `POST /api/kiosk/checkin` | `POST /functions/v1/qr-checkin` (anonymous from kiosk page; authenticated from staff scan) |
| `POST /api/kiosk/guest-checkin` | `POST /functions/v1/command {code:'CMD_GUEST_CHECKIN'}` (anonymous — see caveat) |
| `GET /api/branches/:id/qr-payload` | `GET /functions/v1/qr-payload?branch_id=...` (anonymous) |
| `GET /api/messages/recent?limit=20` | `GET /functions/v1/messages?limit=20` |
| `POST /api/messages/:id/resend` | `POST /functions/v1/messages {action:'resend', id}` |
| `POST /api/attendance/member-checkin` | `POST /functions/v1/qr-checkin {qr_token}` (authenticated) |
| `GET /api/invoices/:id/view` | `GET /functions/v1/invoice-view?invoice_id=...` (returns HTML; open in a new tab — no page calls it directly today, the WhatsApp messages carry the link) |

Query-code → RPC map: `Q_OWNER_DASHBOARD` → `q_owner_dashboard`,
`Q_OWNER_CONSOLE_INIT` → `q_owner_console_init`,
`Q_RETENTION_ALERTS` → `q_retention_alerts`,
`Q_EXPIRING_MEMBERSHIPS` → `q_expiring_memberships`,
`Q_RECENT_INVOICES` → `q_recent_invoices`, `Q_ALL_PLANS` → `q_all_plans`,
`Q_ALL_MEMBERS` → `q_all_members`,
`Q_MEMBER_DIRECTORY` → `q_member_directory`,
`Q_MEMBER_PORTAL` → `q_member_portal`,
`Q_MEMBER_CALENDAR` → `q_member_calendar`,
`Q_MEMBER_INVOICES` → `q_member_invoices`,
`Q_ACTIVE_PLANS` → `q_active_plans`, `Q_ALL_BRANCHES` → `q_all_branches`,
plus `q_kiosk_live` for the kiosk. Every `Q_*`/`CMD_*` code the pages
actually call is covered (verified by grep: 5 query codes and 12 command
codes in use, all mapped).

## Deliberate behaviour changes vs the old frontend

1. **No cookies, no `credentials:include`.** Auth is the Supabase JWT in
   the `Authorization` header. Anyone with a stale `pulsefit_user` entry
   in `sessionStorage` is unaffected — the dashboards re-check the live
   session via `getUser()` on every load.
2. **401 → redirect to `/index.html`** from the shared `api()` helper
   (authenticated calls only; anonymous kiosk calls never redirect).
3. **Role routing now depends on user metadata.** The old JWT carried
   `userType`/`role`/`permissions`; the new `normalizeUser()` reads them
   from `app_metadata`/`user_metadata`. If the seed/auth flow does not
   put them there, `userType` is `null` and the login page routes
   everyone to the staff dashboard, and the owner/staff guards redirect
   back to sign-in. **The auth/seed agent must set these fields.**
4. **Owner `logout()` now redirects even if sign-out fails** (it
   `.catch(() => {})`s, matching the staff/member sign-out buttons; the
   old version would have thrown and stayed on the page).
5. **RPC results are returned unwrapped.** The old gateway wrapped
   everything in `{success, data}`; PostgREST returns the function result
   directly. The page gateway methods (`executeQuery`, `apiQuery`, …)
   now return that result directly, and `command()` unwraps a
   `{success, data}` envelope when present — so all existing render code
   sees the same payloads as before, provided the RPCs/functions return
   the old field names (see "Assumptions" below).
6. **Kiosk QR payload is now anonymous.** The old route required a
   signed-in session (`auth` middleware + `credentials:include`); the new
   `qr-payload` function is called with the anon key only, per the shared
   contract for the unauthenticated kiosk page.

## Assumptions the backend must satisfy (not verified here)

- RPCs return the **old field names** the pages render (`_id`,
  `member_code`, `checkin_at`, `branch.name`, `recent_checkins`,
  `today_count`, `whatsapp.url`, etc.). If an RPC returns Postgres-style
  `id` instead of `_id`, the dashboards will silently render empty.
- The `command` Edge Function handles every `CMD_*` code the pages send,
  **including `CMD_GUEST_CHECKIN`** (guest-pass redemption) — there is no
  dedicated guest-checkin function in the shared contract, so this code
  was routed through the generic `command` function and the backend must
  implement it there.
- `qr-checkin` accepts both `{member_id, branch_id, activity_type}`
  (kiosk/staff) and `{qr_token}` (member QR scan, member from JWT).
- `qr-payload`, `q_kiosk_live` and `qr-checkin` (kiosk use) are callable
  with the **anon key only** (RLS/policies allow it); everything else
  requires a valid JWT.
- Auth users carry `userType`/`role`/`permissions` in metadata (see
  change 3 above).

## What could NOT be verified

- **No live Supabase project exists**, so no end-to-end run was possible:
  no sign-in, no RPC call, no Edge Function invocation, and no page
  render against real data was tested. Nothing was pushed and no
  Supabase project/account was created.
- Verified instead, statically: `node --check` passes on all 7 JS files
  (5 edited + 2 new); `grep -i` for `localhost`, `express`, `render.com`,
  `mongodb` returns **zero** matches across the frontend; no
  `API_BASE_URL` / `apiBaseUrl` / `PULSEFIT_API_URL` / `credentials`
  references remain in the page scripts; all 5 HTML files load
  `supabase-config.js` → supabase-js UMD → `supabase-client.js` before
  their page script; every endpoint the old frontend called has a new
  equivalent in the mapping above (the only one needing backend work is
  `CMD_GUEST_CHECKIN`).
- Old server routes that the frontend never called (`/api/members/me/*`,
  `/api/owner/dashboard`, `/api/alerts/*`, `/api/health`, `/api/seed`)
  were intentionally **not** mapped — they have no call site.
