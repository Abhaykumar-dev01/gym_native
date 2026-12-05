/**
 * ============================================================================
 * PulseFit — Supabase client + API helper (shared by all frontend pages)
 * ============================================================================
 * Plain classic script (no modules, no bundler). Depends only on:
 *   - window.PULSEFIT_SUPABASE_URL / window.PULSEFIT_SUPABASE_ANON_KEY
 *     (set by supabase-config.js — see supabase-config.example.js), and
 *   - window.supabase from the supabase-js UMD build
 *     (vendored locally: frontend/vendor/supabase-js-2.119.2.min.js —
 *     the jsDelivr copy is dynamically generated, so it is vendored
 *     rather than SRI-pinned; see L18)
 *
 * Load order in every HTML page:
 *   supabase-config.js -> supabase-js UMD -> supabase-client.js -> page script
 *
 * What this replaces (old backend):
 *   POST /api/auth/login        -> sb().auth.signInWithPassword()
 *   GET  /api/auth/me           -> sb().auth.getUser() (+ normalizeUser)
 *   POST /api/auth/logout       -> sb().auth.signOut()
 *   POST /api/query {code}      -> POST /rest/v1/rpc/<q_name>   (see QUERY_RPC_MAP)
 *   POST /api/command {code}    -> POST /functions/v1/command   (with the
 *                                  register-member / renew-member / qr-checkin
 *                                  special cases below)
 *   GET  /api/kiosk/live        -> POST /rest/v1/rpc/q_kiosk_live (anonymous)
 *   POST /api/kiosk/checkin     -> POST /functions/v1/qr-checkin
 *   POST /api/kiosk/guest-checkin -> POST /functions/v1/command
 *                                  {code:'CMD_GUEST_CHECKIN'} (anonymous;
 *                                  no dedicated function exists in the shared
 *                                  contract — the command function must handle it)
 *   GET  /api/branches/:id/qr-payload -> GET /functions/v1/qr-payload?branch_id=
 *                                  (anonymous)
 *   GET  /api/messages/recent   -> GET  /functions/v1/messages?limit=
 *   POST /api/messages/:id/resend -> POST /functions/v1/messages {action:'resend', id}
 *   POST /api/attendance/member-checkin (member QR scan)
 *                               -> POST /functions/v1/qr-checkin {qr_token}
 *                                  (authenticated; member taken from the JWT)
 *   GET  /api/invoices/:id/view -> signed link from the server (see
 *   service.ts invoiceViewUrl) — open in a new tab
 *
 * Auth model: the Supabase session JWT goes out as
 *   Authorization: Bearer <token>  +  apikey: <anon key>
 * on every authenticated call. There are no cookies any more.
 * Kiosk calls (kioskLive / qrCheckin with {auth:false} / qrPayload /
 * guestCheckin) send the apikey only — NO Authorization header — because the
 * kiosk page has no signed-in user; the QR token is the credential there.
 *
 * Response shapes: the old gateway wrapped reads/writes in
 * {success, data}. PostgREST RPCs return the function result directly, so
 * query() returns the RPC result as-is (the page's old gateway methods
 * returned `json.data`, i.e. the same payload). command() unwraps a
 * {success, data} envelope when the function returns one, and otherwise
 * returns the function result as-is. Page code that used to read
 * `result.whatsapp.url`, `data.member_name`, etc. is unchanged.
 *
 * Role routing depends on the Supabase user carrying its role in metadata:
 * normalizeUser() reads userType/user_type, role and permissions from
 * app_metadata, then user_metadata. The auth/seed flow must put those
 * fields there (see FRONTEND_MIGRATION_NOTES.md) or every signed-in user
 * falls through to the staff dashboard.
 */
(function () {
  'use strict';

  var SUPABASE_URL = window.PULSEFIT_SUPABASE_URL || '';
  var SUPABASE_ANON_KEY = window.PULSEFIT_SUPABASE_ANON_KEY || '';

  // Old CQRS read code -> PostgREST RPC function name (exact shared contract).
  var QUERY_RPC_MAP = {
    Q_OWNER_DASHBOARD: 'q_owner_dashboard',
    Q_OWNER_CONSOLE_INIT: 'q_owner_console_init',
    Q_RETENTION_ALERTS: 'q_retention_alerts',
    Q_EXPIRING_MEMBERSHIPS: 'q_expiring_memberships',
    Q_RECENT_INVOICES: 'q_recent_invoices',
    Q_ALL_PLANS: 'q_all_plans',
    Q_ALL_MEMBERS: 'q_all_members',
    Q_MEMBER_DIRECTORY: 'q_member_directory',
    Q_MEMBER_PORTAL: 'q_member_portal',
    Q_MEMBER_CALENDAR: 'q_member_calendar',
    Q_MEMBER_INVOICES: 'q_member_invoices',
    Q_ACTIVE_PLANS: 'q_active_plans',
    Q_ALL_BRANCHES: 'q_all_branches'
  };

  // Commands that do NOT go through the generic `command` function.
  var COMMAND_FN_MAP = {
    CMD_ADD_MEMBER: 'register-member',
    CMD_RENEW_MEMBERSHIP: 'renew-member',
    CMD_MEMBER_CHECKIN: 'qr-checkin'
  };

  function isConfigured() {
    return (
      !!SUPABASE_URL &&
      !!SUPABASE_ANON_KEY &&
      SUPABASE_URL.indexOf('YOUR_PROJECT_REF') === -1 &&
      SUPABASE_ANON_KEY.indexOf('YOUR_ANON_KEY') === -1
    );
  }

  function notConfiguredError() {
    return new Error(
      'Supabase is not configured yet. Copy frontend/supabase-config.example.js ' +
        'to supabase-config.js and fill in your project URL and anon key.'
    );
  }

  var _client = null;

  // L6 — "Remember me" storage choice. The choice is a non-secret
  // preference kept in localStorage ('pulsefit_remember_me' = '1'/'0',
  // default off). It is read here at client creation time so every page
  // (login + all dashboards) uses the same storage.
  //
  // Why a storage adapter instead of literal `persistSession: false`:
  // with persistSession false, supabase-js keeps the session in memory
  // only, so it would not survive the login -> dashboard navigation and
  // every sign-in would bounce straight back to the login page. The
  // security property L6 wants is "no session beyond the tab unless the
  // user asked to be remembered", and the storage backend is what
  // enforces that: unchecked -> sessionStorage (tab-scoped, dies with
  // the tab); checked -> the default localStorage (survives tab close).
  // persistSession therefore stays true so the session survives
  // navigation; the Remember-me checkbox selects the storage. See
  // setRememberMe() below.
  var _rememberMe = false;
  try {
    _rememberMe = window.localStorage.getItem('pulsefit_remember_me') === '1';
  } catch (e) {
    _rememberMe = false;
  }

  // sessionStorage-backed storage adapter for supabase-js (tab-scoped).
  var _sessionStorageAdapter = {
    getItem: function (key) {
      try {
        return window.sessionStorage.getItem(key);
      } catch (e) {
        return null;
      }
    },
    setItem: function (key, value) {
      try {
        window.sessionStorage.setItem(key, value);
      } catch (e) {}
    },
    removeItem: function (key) {
      try {
        window.sessionStorage.removeItem(key);
      } catch (e) {}
    }
  };

  // L6: record the user's Remember-me choice (call before sign-in).
  // Drops the cached client so the next sb() call recreates it with the
  // matching storage. Safe to call pre-login (no live session exists
  // yet at that point); dashboards never call it.
  function setRememberMe(remember) {
    _rememberMe = !!remember;
    try {
      window.localStorage.setItem('pulsefit_remember_me', _rememberMe ? '1' : '0');
    } catch (e) {}
    _client = null;
  }

  // The lazily-created supabase-js client (null when not configured).
  function sb() {
    if (_client) return _client;
    if (!isConfigured()) return null;
    if (!window.supabase || typeof window.supabase.createClient !== 'function') {
      throw new Error('Supabase JS library failed to load. Check your connection and reload the page.');
    }
    // L6: explicit auth options. persistSession stays true (see note
    // above); the Remember-me choice selects the storage backend.
    var authOptions = { persistSession: true, autoRefreshToken: true };
    if (!_rememberMe) authOptions.storage = _sessionStorageAdapter;
    _client = window.supabase.createClient(SUPABASE_URL, SUPABASE_ANON_KEY, { auth: authOptions });
    return _client;
  }

  function requireClient() {
    var client = sb();
    if (!client) throw notConfiguredError();
    return client;
  }

  async function getSession() {
    var client = requireClient();
    var res = await client.auth.getSession();
    if (res.error) throw new Error(res.error.message || 'Could not read session.');
    return res.data.session || null;
  }

  // apikey always; Authorization only when a session exists and the call is
  // not explicitly anonymous. Anonymous calls carry NO Authorization header.
  async function authHeaders(opts) {
    opts = opts || {};
    var headers = { apikey: SUPABASE_ANON_KEY };
    if (opts.anon) return headers;
    var session = await getSession();
    if (session && session.access_token) {
      headers.Authorization = 'Bearer ' + session.access_token;
    }
    return headers;
  }

  /**
   * fetch wrapper for PostgREST (/rest/v1/...) and Edge Functions
   * (/functions/v1/...). `path` may be a path (joined to the project URL)
   * or a full URL. opts: {method, body, headers, anon, expect}
   *  - anon: true  -> apikey only, no Authorization, no login redirect.
   *  - expect: 'json' (default) | 'text' | 'none'.
   * A 401 on an authenticated call means the session is dead -> back to
   * the sign-in page (unless already there).
   */
  async function api(path, opts) {
    opts = opts || {};
    requireClient();
    var url = path.indexOf('http') === 0 ? path : SUPABASE_URL + path;
    var headers = { 'Content-Type': 'application/json' };
    var auth = await authHeaders(opts);
    Object.keys(auth).forEach(function (k) {
      headers[k] = auth[k];
    });
    if (opts.headers) {
      Object.keys(opts.headers).forEach(function (k) {
        headers[k] = opts.headers[k];
      });
    }

    var res = await fetch(url, {
      method: opts.method || 'GET',
      headers: headers,
      body: opts.body !== undefined ? (typeof opts.body === 'string' ? opts.body : JSON.stringify(opts.body)) : undefined
    });

    if (res.status === 401 && !opts.anon) {
      if (!window.location.pathname.endsWith('/index.html')) {
        window.location.replace('./index.html');
      }
      throw new Error('Your session has expired. Please sign in again.');
    }

    if (opts.expect === 'text') {
      if (!res.ok) {
        var textErr = new Error('Request failed (' + res.status + ')');
        textErr.status = res.status;
        throw textErr;
      }
      return res.text();
    }
    if (opts.expect === 'blob') {
      if (!res.ok) {
        var blobErr = new Error('Request failed (' + res.status + ')');
        blobErr.status = res.status;
        throw blobErr;
      }
      return res.blob();
    }
    if (opts.expect === 'none') {
      if (!res.ok) {
        var noneErr = new Error('Request failed (' + res.status + ')');
        noneErr.status = res.status;
        throw noneErr;
      }
      return null;
    }

    var data = await res.json().catch(function () {
      return {};
    });
    if (!res.ok) {
      // H6 / C1: keep the HTTP status and the response body on the
      // error so callers can react (login rate-limit/lockout handling)
      // and so query()/command() can report failures to the audit log.
      var httpErr = new Error((data && (data.message || data.error)) || 'Request failed (' + res.status + ')');
      httpErr.status = res.status;
      httpErr.details = data;
      // N1: surface a machine-readable error code (e.g.
      // 'password_change_required', 'otp_expired') on the thrown
      // error itself, so callers can branch on it without digging
      // into details. command()/query() re-throw this same error
      // object, so the code stays reachable from any failed call.
      if (data && typeof data.code === 'string') httpErr.code = data.code;
      throw httpErr;
    }
    return data;
  }

  // H6 — failure audit, frontend side. The RPC failure rows the SQL
  // `_audit_rpc` handler writes are rolled back when the RPC re-raises,
  // so the frontend reports failed RPC/function calls out-of-band to the
  // audit-log Edge Function (POST /functions/v1/audit-log, sibling-owned).
  // Fire-and-forget: never blocks, never throws, and never sends request
  // bodies, phones, passwords, tokens, or keys — only {type, code,
  // status}. Skipped silently when there is no session (an anonymous
  // caller has nothing to attribute the row to, and the call itself
  // would fail auth). Uses raw fetch, not api(), so a failure here can
  // never recurse into itself.
  function reportRpcFailure(code, status) {
    try {
      if (!isConfigured() || typeof status !== 'number' || status < 400) return;
      var client = sb();
      if (!client) return;
      client.auth
        .getSession()
        .then(function (res) {
          var session = res && res.data && res.data.session;
          if (!session || !session.access_token) return null;
          return fetch(SUPABASE_URL + '/functions/v1/audit-log', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              apikey: SUPABASE_ANON_KEY,
              Authorization: 'Bearer ' + session.access_token
            },
            body: JSON.stringify({ type: 'rpc', code: code, status: status })
          });
        })
        .catch(function () {});
    } catch (e) {}
  }

  // Flatten a Supabase Auth user into the shape the old /api/auth/me
  // returned: {id, email, userType, role, permissions, branch_id}.
  // The role fields must live in app_metadata (preferred) or user_metadata.
  function normalizeUser(u) {
    if (!u) return null;
    var md = {};
    if (u.app_metadata) {
      Object.keys(u.app_metadata).forEach(function (k) {
        md[k] = u.app_metadata[k];
      });
    }
    if (u.user_metadata) {
      Object.keys(u.user_metadata).forEach(function (k) {
        md[k] = u.user_metadata[k];
      });
    }
    return {
      id: u.id,
      email: u.email || '',
      userType: md.userType || md.user_type || null,
      role: md.role || null,
      permissions: md.permissions || {},
      branch_id: md.branch_id || null,
      // H7: carried through when the auth/login flow puts it in metadata
      // (the profiles-row value is fetched separately via fetchProfile()).
      must_change_password: md.must_change_password === true
    };
  }

  // Replaces GET /api/auth/me. Returns the normalized user, or null when
  // there is no signed-in session (old behaviour: {user: null}).
  async function currentUser() {
    var client = requireClient();
    var res = await client.auth.getUser();
    if (res.error) return null;
    return normalizeUser(res.data.user);
  }

  // Replaces POST /api/auth/login. Returns the normalized user.
  //
  // C1: sign-in goes through the login Edge Function
  // (POST /functions/v1/login {email, password}), NOT through
  // client.auth.signInWithPassword() directly — the function enforces
  // the rate limit + account lockout that the old direct call bypassed.
  // Contract (sibling-owned function): 200 returns
  // {access_token, refresh_token, user, profile}; the tokens are handed
  // to client.auth.setSession() and the flow then proceeds exactly as
  // the old direct sign-in did. Errors keep their HTTP status on the
  // thrown error (see api()): 429 rate-limited (details may carry
  // retry_after_ms), 403 locked (details may carry locked_until),
  // 401 invalid credentials.
  //
  // The returned user carries two extra fields for the H7 forced-change
  // flow: `profile` (the profiles row the function returned) and
  // `mustChangePassword` (profile.must_change_password === true).
  // login.js checks mustChangePassword before redirecting anywhere.
  async function signIn(email, password) {
    requireClient();
    var res = await api('/functions/v1/login', {
      method: 'POST',
      body: { email: email, password: password },
      anon: true
    });
    if (!res || !res.access_token || !res.refresh_token || !res.user) {
      throw new Error('Authentication failed.');
    }
    var client = requireClient();
    var sessionRes = await client.auth.setSession({
      access_token: res.access_token,
      refresh_token: res.refresh_token
    });
    if (sessionRes.error) throw new Error(sessionRes.error.message || 'Authentication failed.');
    var user = normalizeUser(res.user);
    if (!user) throw new Error('Authentication failed.');
    user.profile = res.profile || null;
    user.mustChangePassword = !!(res.profile && res.profile.must_change_password === true);
    return user;
  }

  // H7: change the signed-in user's password via the login Edge
  // Function (same function, change-password action; the session token
  // is sent as Authorization by api()). 200 returns {ok: true}.
  // The function clears profiles.must_change_password on success.
  async function changePassword(newPassword) {
    requireClient();
    var res = await api('/functions/v1/login', {
      method: 'POST',
      body: { action: 'change-password', new_password: newPassword }
    });
    if (res && res.ok === false) throw new Error(res.error || 'Could not change password.');
    return res;
  }

  // Forgot password via phone + date of birth (no email involved).
  // Anonymous call: the user has no session in this flow. The login
  // Edge Function verifies phone + date_of_birth against the member's
  // fitness_profile and, on a match, returns
  // {reset_token, expires_in_seconds}. The token is short-lived
  // (15 minutes) and stateless — replayable within its window, like
  // the invoice link (see login_flow.ts); login.js hands it to
  // resetPassword() below. On a
  // non-match the function returns a generic error — this wrapper does
  // not distinguish which field was wrong, and neither does the UI.
  async function forgotPassword(phone, dateOfBirth) {
    requireClient();
    var res = await api('/functions/v1/login', {
      method: 'POST',
      body: { action: 'forgot-password', phone: phone, date_of_birth: dateOfBirth },
      anon: true
    });
    if (res && res.ok === false) throw new Error(res.error || 'Could not verify those details.');
    if (!res || !res.reset_token) throw new Error('Could not verify those details.');
    return res;
  }

  // Complete a phone + DOB password reset. Anonymous call: exchanges
  // the single-use reset_token from forgotPassword() for a new
  // password. 200 returns {ok: true}. The caller (login.js) does NOT
  // create a session from this — the user signs in afterwards with the
  // new password.
  async function resetPassword(token, newPassword) {
    requireClient();
    var res = await api('/functions/v1/login', {
      method: 'POST',
      body: { action: 'reset-password', token: token, new_password: newPassword },
      anon: true
    });
    if (res && res.ok === false) throw new Error(res.error || 'Could not reset password.');
    return res;
  }

  // N1: true when a failed api()/command() call was rejected because
  // the caller still has must_change_password set (403 with
  // code 'password_change_required' in the error body). The code is
  // attached to the thrown error by api() (err.code) and also lives
  // on err.details.code; check both so callers never depend on which
  // one they got. login.js and the dashboard inits use this to route
  // to the change-password screen instead of a dashboard.
  function isPasswordChangeRequired(err) {
    if (!err) return false;
    if (err.code === 'password_change_required') return true;
    return !!(err.details && err.details.code === 'password_change_required');
  }

  // H7: fetch the signed-in user's own profiles row (the own-row SELECT
  // policy permits this; no other member's row is readable). Returns
  // {must_change_password, ...} or null when there is no session, no
  // row, or the read fails. Never throws — except for a
  // password_change_required 403, which is re-thrown (see below):
  // callers treat "unknown" as "no forced change" so a profiles-read
  // outage cannot lock every dashboard out (the login flow itself
  // already enforces the flag).
  async function fetchProfile() {
    try {
      var session = await getSession();
      if (!session || !session.user || !session.user.id) return null;
      var rows = await api(
        '/rest/v1/profiles?select=must_change_password,role&id=eq.' +
          encodeURIComponent(session.user.id),
        { method: 'GET' }
      );
      if (Array.isArray(rows) && rows.length > 0) return rows[0];
      return null;
    } catch (e) {
      // N1: never swallow the forced-change enforcement signal. A
      // 403 password_change_required here means the flag was set
      // after this session started; the caller must route to the
      // change-password screen, not treat it as "no forced change".
      if (isPasswordChangeRequired(e)) throw e;
      return null;
    }
  }

  // H7: dashboard-load enforcement. Returns true when the signed-in
  // user must change their password before using a dashboard; callers
  // redirect to the change-password screen (index.html?change_password=1)
  // and return early. Never throws — except for a
  // password_change_required 403, which is re-thrown so the caller
  // can route to the change-password screen on it (see fetchProfile).
  async function mustChangePassword() {
    try {
      var profile = await fetchProfile();
      return !!(profile && profile.must_change_password === true);
    } catch (e) {
      if (isPasswordChangeRequired(e)) throw e;
      return false;
    }
  }

  // Replaces POST /api/auth/logout.
  //
  // C1 phase 1 (session allowlist): before GoTrue signs the session
  // out, tell the login function to drop this session's allowlist row
  // (action 'revoke-session'). Best-effort and fail-open: if the
  // revoke call fails (dead session, offline), sign-out still
  // proceeds — GoTrue kills the session regardless, and the nightly
  // prune cleans the row. Note api() redirects to the sign-in page on
  // a 401 before throwing; for a sign-out call that end state is
  // correct anyway (a 401 means the session is already dead), and the
  // catch below only swallows the thrown error.
  async function signOut() {
    try {
      await api('/functions/v1/login', {
        method: 'POST',
        body: { action: 'revoke-session' }
      });
    } catch (e) {
      // Ignore: sign-out proceeds regardless (see above).
    }
    var client = requireClient();
    var res = await client.auth.signOut();
    if (res.error) throw new Error(res.error.message || 'Sign out failed.');
  }

  // Translate the old query params to the RPC argument names the shared
  // contract defines (p_days, p_limit, p_status, p_year_month, p_branch_id).
  // Only those five are sent: PostgREST rejects unknown RPC arguments.
  function toRpcParams(params) {
    params = params || {};
    var out = {};
    if (params.p_days !== undefined) out.p_days = params.p_days;
    else if (params.days !== undefined) out.p_days = params.days;
    if (params.p_limit !== undefined) out.p_limit = params.p_limit;
    else if (params.limit !== undefined) out.p_limit = params.limit;
    if (params.p_status !== undefined) out.p_status = params.p_status;
    else if (params.status !== undefined) out.p_status = params.status;
    if (params.p_year_month !== undefined) out.p_year_month = params.p_year_month;
    else if (params.year_month !== undefined) out.p_year_month = params.year_month;
    if (params.p_branch_id !== undefined) out.p_branch_id = params.p_branch_id;
    else if (params.branch_id !== undefined) out.p_branch_id = params.branch_id;
    return out;
  }

  // Replaces POST /api/query {code, params}. Returns the RPC result
  // directly (PostgREST does not wrap it in {success, data}).
  // H6: a failed call is reported to the audit-log function (best
  // effort, never blocking) before the error is re-thrown.
  async function query(code, params) {
    var fn = QUERY_RPC_MAP[code];
    if (!fn) throw new Error('Unknown query code: ' + code);
    try {
      return await api('/rest/v1/rpc/' + fn, { method: 'POST', body: toRpcParams(params) });
    } catch (err) {
      if (err && typeof err.status === 'number' && err.status >= 400) {
        reportRpcFailure(code, err.status);
      }
      throw err;
    }
  }

  // Unwrap a command-function result into the payload the old gateway
  // returned as `data`: {success, data} -> data; {error} -> throw;
  // anything else -> returned as-is.
  function unwrapCommandResult(res, code) {
    if (res && res.success === false) {
      throw new Error(res.error || 'Command ' + code + ' failed');
    }
    if (res && Object.prototype.hasOwnProperty.call(res, 'data')) return res.data;
    if (res && res.error) {
      throw new Error(typeof res.error === 'string' ? res.error : 'Command ' + code + ' failed');
    }
    return res;
  }

  // Replaces POST /api/command {code, params}. opts: {anon}.
  // H6: a failed call is reported to the audit-log function (best
  // effort, never blocking) before the error is re-thrown.
  async function command(code, params, opts) {
    opts = opts || {};
    var fn = COMMAND_FN_MAP[code] || 'command';
    try {
      var res = await api('/functions/v1/' + fn, {
        method: 'POST',
        body: { code: code, params: params || {} },
        anon: !!opts.anon
      });
      return unwrapCommandResult(res, code);
    } catch (err) {
      if (err && typeof err.status === 'number' && err.status >= 400) {
        reportRpcFailure(code, err.status);
      }
      throw err;
    }
  }

  // N1: re-issue a member's registration (login) OTP. Owner-only
  // (permission can_manage_billing, same as Add Member — enforced
  // server-side by the command function). Goes through the generic
  // `command` Edge Function as CMD_REISSUE_MEMBER_OTP; there is no
  // dedicated function for it. Returns {ok: true, otp,
  // otp_expires_at} — the fresh OTP is valid for 7 days by default
  // (otp_expires_at is the source of truth; the UI shows that date).
  // The previous OTP stops working as soon as this one is issued.
  // The OTP itself is shown to the owner, who shares it with the
  // member on WhatsApp (see owner_dashboard.js); it is never logged.
  async function reissueMemberOtp(memberId) {
    return command('CMD_REISSUE_MEMBER_OTP', { member_id: memberId });
  }

  // --- Kiosk (anonymous: apikey only, NO Authorization header) ---

  // Replaces GET /api/kiosk/live.
  async function kioskLive() {
    return api('/rest/v1/rpc/q_kiosk_live', { method: 'POST', body: {}, anon: true });
  }

  // Replaces POST /api/kiosk/checkin (kiosk page: {auth:false}) and
  // POST /api/attendance/member-checkin (member QR scan: default, authed —
  // the function takes the member from the JWT; pass {qr_token}).
  // opts: {auth} — pass {auth:false} only from the unauthenticated kiosk.
  async function qrCheckin(payload, opts) {
    opts = opts || {};
    return api('/functions/v1/qr-checkin', {
      method: 'POST',
      body: payload || {},
      anon: opts.auth === false
    });
  }

  // Replaces POST /api/kiosk/guest-checkin {pass_code}. No dedicated Edge
  // Function exists for this in the shared contract, so it goes through
  // the generic `command` function as CMD_GUEST_CHECKIN (anonymous).
  async function guestCheckin(passCode) {
    return command('CMD_GUEST_CHECKIN', { pass_code: passCode }, { anon: true });
  }

  // Replaces GET /api/branches/:branchId/qr-payload (anonymous).
  async function qrPayload(branchId) {
    return api('/functions/v1/qr-payload?branch_id=' + encodeURIComponent(branchId), {
      method: 'GET',
      anon: true
    });
  }

  // --- WhatsApp messages (owner dashboard, authenticated) ---

  // Replaces GET /api/messages/recent?limit=N. Returns an array.
  async function recentMessages(limit) {
    var res = await api('/functions/v1/messages?limit=' + encodeURIComponent(limit || 20), {
      method: 'GET'
    });
    if (Array.isArray(res)) return res;
    if (res && Array.isArray(res.messages)) return res.messages;
    return [];
  }

  // Replaces POST /api/messages/:id/resend. Returns the resend payload
  // (with .url — the prefilled WhatsApp chat link).
  async function resendMessage(messageId) {
    var res = await api('/functions/v1/messages', {
      method: 'POST',
      body: { action: 'resend', id: messageId }
    });
    return unwrapCommandResult(res, 'RESEND_MESSAGE');
  }

  // --- Member profile photos (migration 009) ---
  // Photos live in the private `member-photos` Storage bucket; the
  // database stores only the ENCRYPTED object path (members.photo_path).
  // The browser NEVER sees a path or a URL: a photo is fetched as raw
  // image bytes from the profile-photo Edge Function (GET
  // /functions/v1/profile-photo?member_id=...) and displayed from an
  // in-memory blob URL. A member with no photo gets a client-generated
  // initials avatar (defaultProfileIcon()) — an SVG data URI, no
  // storage needed. Uploads also never touch Storage directly: the
  // resized photo goes to the server as base64 JPEG inside the
  // register-member / CMD_UPDATE_MEMBER_PHOTO call.

  var MEMBER_PHOTO_SIZE = 200;
  var MEMBER_PHOTO_QUALITY = 0.8;
  var _photoBlobCache = {};

  // Initials for the fallback avatar: first letters of the first two
  // words ("Maya Thompson" -> "MT"); one word -> its first two letters.
  function memberInitials(fullName) {
    var parts = String(fullName || '').trim().split(/\s+/).filter(Boolean);
    if (parts.length === 0) return '?';
    if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
    return (parts[0].charAt(0) + parts[1].charAt(0)).toUpperCase();
  }

  // Deterministic background colour for a name: a small string hash
  // mapped to a hue, so the same member always gets the same colour.
  function _nameHue(fullName) {
    var hash = 0;
    var name = String(fullName || '');
    for (var i = 0; i < name.length; i++) {
      hash = (hash * 31 + name.charCodeAt(i)) >>> 0;
    }
    return hash % 360;
  }

  // Default profile icon: an SVG data-URI initials avatar (200x200).
  // No storage, no fetch — shown whenever a member has no photo (or
  // the photo fails to load).
  function defaultProfileIcon(fullName) {
    var initials = memberInitials(fullName);
    var hue = _nameHue(fullName);
    var svg =
      "<svg xmlns='http://www.w3.org/2000/svg' width='200' height='200'>" +
      "<rect width='200' height='200' fill='hsl(" + hue + ", 55%, 45%)'/>" +
      "<text x='50%' y='50%' font-family='Arial, sans-serif' font-size='80' font-weight='bold' fill='#ffffff' text-anchor='middle' dominant-baseline='middle'>" +
      initials +
      "</text></svg>";
    return 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svg);
  }

  // Resize an image File to a 200x200 JPEG Blob (centre square crop, so
  // the photo fills the round avatar). Rejects when the file is not a
  // readable image. The original file never leaves the browser.
  function resizeMemberPhoto(file) {
    return new Promise(function (resolve, reject) {
      if (!file || file.type.indexOf('image/') !== 0) {
        reject(new Error('Please choose an image file.'));
        return;
      }
      var url = URL.createObjectURL(file);
      var img = new Image();
      img.onload = function () {
        URL.revokeObjectURL(url);
        try {
          var side = Math.min(img.width, img.height);
          var sx = (img.width - side) / 2;
          var sy = (img.height - side) / 2;
          var canvas = document.createElement('canvas');
          canvas.width = MEMBER_PHOTO_SIZE;
          canvas.height = MEMBER_PHOTO_SIZE;
          var ctx = canvas.getContext('2d');
          ctx.drawImage(img, sx, sy, side, side, 0, 0, MEMBER_PHOTO_SIZE, MEMBER_PHOTO_SIZE);
          canvas.toBlob(
            function (blob) {
              if (blob) resolve(blob);
              else reject(new Error('Could not resize the photo. Try another image.'));
            },
            'image/jpeg',
            MEMBER_PHOTO_QUALITY
          );
        } catch (e) {
          reject(new Error('Could not resize the photo. Try another image.'));
        }
      };
      img.onerror = function () {
        URL.revokeObjectURL(url);
        reject(new Error('That file could not be read as an image.'));
      };
      img.src = url;
    });
  }

  // Blob -> base64 (no data-URI prefix), for sending a resized photo to
  // the server inside a command (register-member / CMD_UPDATE_MEMBER_PHOTO).
  function blobToBase64(blob) {
    return new Promise(function (resolve, reject) {
      var reader = new FileReader();
      reader.onload = function () {
        var result = String(reader.result || '');
        var comma = result.indexOf(',');
        resolve(comma >= 0 ? result.slice(comma + 1) : result);
      };
      reader.onerror = function () {
        reject(new Error('Could not read the photo.'));
      };
      reader.readAsDataURL(blob);
    });
  }

  // Fetch a member's photo bytes from the profile-photo Edge Function
  // and return an in-memory blob URL (cached per member for the page
  // session). Returns null when there is no photo (404) or the fetch
  // fails — callers fall back to defaultProfileIcon(). Never throws:
  // photos are decorative.
  async function memberPhotoBlob(memberId) {
    try {
      if (!memberId) return null;
      var cached = _photoBlobCache[memberId];
      if (cached) return cached;
      var blob = await api('/functions/v1/profile-photo?member_id=' + encodeURIComponent(memberId), {
        method: 'GET',
        expect: 'blob'
      });
      if (!blob) return null;
      var url = URL.createObjectURL(blob);
      _photoBlobCache[memberId] = url;
      return url;
    } catch (e) {
      return null;
    }
  }

  // Load a member's photo into an <img> (blob URL when the member has
  // a photo, the default initials icon otherwise). Never throws.
  async function loadMemberPhoto(imgEl, memberId, fullName) {
    if (!imgEl) return;
    var fallback = defaultProfileIcon(fullName);
    if (!memberId) {
      imgEl.src = fallback;
      return;
    }
    var url = await memberPhotoBlob(memberId);
    if (!url) {
      imgEl.src = fallback;
      return;
    }
    imgEl.onerror = function () {
      imgEl.onerror = null;
      imgEl.src = fallback;
    };
    imgEl.src = url;
  }

  // Upload a new photo for a member and record it (CMD_UPDATE_MEMBER_PHOTO).
  // Resizes on this device, sends base64 to the server (which writes
  // `<member_id>.jpg` and stores the encrypted path), and drops the
  // cached blob URL so the next load fetches the new photo. Returns the
  // updated member row.
  async function updateMemberPhoto(memberId, file) {
    var blob = await resizeMemberPhoto(file);
    var photoData = await blobToBase64(blob);
    var result = await command('CMD_UPDATE_MEMBER_PHOTO', { member_id: memberId, photo_data: photoData });
    var oldUrl = _photoBlobCache[memberId];
    if (oldUrl) {
      try { URL.revokeObjectURL(oldUrl); } catch (e) {}
      delete _photoBlobCache[memberId];
    }
    return result;
  }

  // Create a membership plan (CMD_CREATE_PLAN). No local work - the
  // server validates the name, duration, price and features.
  async function createPlan(params) {
    return await command('CMD_CREATE_PLAN', params || {});
  }

  window.PulseFit = {
    isConfigured: isConfigured,
    sb: sb,
    setRememberMe: setRememberMe,
    getSession: getSession,
    authHeaders: authHeaders,
    api: api,
    currentUser: currentUser,
    signIn: signIn,
    changePassword: changePassword,
    forgotPassword: forgotPassword,
    resetPassword: resetPassword,
    fetchProfile: fetchProfile,
    mustChangePassword: mustChangePassword,
    isPasswordChangeRequired: isPasswordChangeRequired,
    reissueMemberOtp: reissueMemberOtp,
    memberInitials: memberInitials,
    defaultProfileIcon: defaultProfileIcon,
    resizeMemberPhoto: resizeMemberPhoto,
    blobToBase64: blobToBase64,
    memberPhotoBlob: memberPhotoBlob,
    loadMemberPhoto: loadMemberPhoto,
    updateMemberPhoto: updateMemberPhoto,
    createPlan: createPlan,
    signOut: signOut,
    query: query,
    command: command,
    kioskLive: kioskLive,
    qrCheckin: qrCheckin,
    guestCheckin: guestCheckin,
    qrPayload: qrPayload,
    recentMessages: recentMessages,
    resendMessage: resendMessage,
    QUERY_RPC_MAP: QUERY_RPC_MAP,
    normalizeUser: normalizeUser
  };
})();
