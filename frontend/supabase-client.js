/**
 * ============================================================================
 * PulseFit — Supabase client + API helper (shared by all frontend pages)
 * ============================================================================
 * Plain classic script (no modules, no bundler). Depends only on:
 *   - window.PULSEFIT_SUPABASE_URL / window.PULSEFIT_SUPABASE_ANON_KEY
 *     (set by supabase-config.js — see supabase-config.example.js), and
 *   - window.supabase from the supabase-js UMD build
 *     (https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2/dist/umd/supabase.min.js)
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
 *   GET  /api/invoices/:id/view -> invoiceViewUrl(id) — open in a new tab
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

  // The lazily-created supabase-js client (null when not configured).
  function sb() {
    if (_client) return _client;
    if (!isConfigured()) return null;
    if (!window.supabase || typeof window.supabase.createClient !== 'function') {
      throw new Error('Supabase JS library failed to load from the CDN. Check your connection and reload the page.');
    }
    _client = window.supabase.createClient(SUPABASE_URL, SUPABASE_ANON_KEY);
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
        window.location.replace('/index.html');
      }
      throw new Error('Your session has expired. Please sign in again.');
    }

    if (opts.expect === 'text') {
      if (!res.ok) throw new Error('Request failed (' + res.status + ')');
      return res.text();
    }
    if (opts.expect === 'none') {
      if (!res.ok) throw new Error('Request failed (' + res.status + ')');
      return null;
    }

    var data = await res.json().catch(function () {
      return {};
    });
    if (!res.ok) {
      throw new Error((data && (data.message || data.error)) || 'Request failed (' + res.status + ')');
    }
    return data;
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
      branch_id: md.branch_id || null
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
  // (The old login accepted an optional userType; it was always null from
  // the login page, and the role now comes from user metadata instead.)
  async function signIn(email, password) {
    var client = requireClient();
    var res = await client.auth.signInWithPassword({ email: email, password: password });
    if (res.error) throw new Error(res.error.message || 'Authentication failed.');
    var user = normalizeUser(res.data.user);
    if (!user) throw new Error('Authentication failed.');
    return user;
  }

  // Replaces POST /api/auth/logout.
  async function signOut() {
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
  async function query(code, params) {
    var fn = QUERY_RPC_MAP[code];
    if (!fn) throw new Error('Unknown query code: ' + code);
    return api('/rest/v1/rpc/' + fn, { method: 'POST', body: toRpcParams(params) });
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
  async function command(code, params, opts) {
    opts = opts || {};
    var fn = COMMAND_FN_MAP[code] || 'command';
    var res = await api('/functions/v1/' + fn, {
      method: 'POST',
      body: { code: code, params: params || {} },
      anon: !!opts.anon
    });
    return unwrapCommandResult(res, code);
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

  // Replaces GET /api/invoices/:invoiceId/view (returns HTML). No page
  // calls it directly today — the WhatsApp messages carry the link — but
  // open the returned URL in a new tab exactly as before.
  function invoiceViewUrl(invoiceId) {
    if (!isConfigured()) return '';
    return SUPABASE_URL + '/functions/v1/invoice-view?invoice_id=' + encodeURIComponent(invoiceId);
  }

  window.PulseFit = {
    isConfigured: isConfigured,
    sb: sb,
    getSession: getSession,
    authHeaders: authHeaders,
    api: api,
    currentUser: currentUser,
    signIn: signIn,
    signOut: signOut,
    query: query,
    command: command,
    kioskLive: kioskLive,
    qrCheckin: qrCheckin,
    guestCheckin: guestCheckin,
    qrPayload: qrPayload,
    recentMessages: recentMessages,
    resendMessage: resendMessage,
    invoiceViewUrl: invoiceViewUrl,
    QUERY_RPC_MAP: QUERY_RPC_MAP,
    normalizeUser: normalizeUser
  };
})();
