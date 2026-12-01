// PulseFit — login Edge Function (C1 fix).
//
// POST /functions/v1/login  { email, password }
//   * This is the ONLY sign-in path. The frontend used to call
//     client.auth.signInWithPassword() directly, which bypassed the
//     rate limiting + account lockout helpers entirely (they were dead
//     code — nothing ever called them). Every sign-in now goes through
//     here, in this order:
//       1. per-IP rate limit (login_attempts, purpose 'login'):
//          5 failed attempts / 15 min / IP -> 429 with
//          { retry_after_ms } (time until the oldest attempt ages out).
//       2. identity lookup by email hash (members, then
//          service_providers) and lockout check -> 403 with
//          { locked_until } while the account is locked (5 failed
//          attempts -> locked 15 min).
//       3. anon-client signInWithPassword. On failure the failure is
//          recorded (rate-limit row + failed_attempts/lockout counters)
//          and a GENERIC 401 "Invalid email or password." is returned —
//          unknown email and wrong password are indistinguishable.
//       4. on success the lockout counters reset, this identity's
//          (ip, email) rate-limit rows clear, and the session is
//          returned: 200 { access_token, refresh_token, user, profile }
//          (profile is the profiles row, including must_change_password;
//          the frontend hands the tokens to client.auth.setSession()).
//          N1: EXCEPT when the sign-in used an expired registration
//          OTP — must_change_password set and profiles.otp_expires_at
//          in the past -> 403 "Your login OTP has expired. Ask the
//          front desk for a new one." ({ code: "otp_expired" }) and
//          the tokens from that sign-in are dropped, never returned.
//          Owner-supplied passwords (otp_expires_at NULL) are
//          unaffected. A fresh OTP is re-issued by staff
//          (CMD_REISSUE_MEMBER_OTP); the nightly job also randomises
//          the Auth password of expired OTPs within 24h.
//   * Every attempt is audit-logged (type 'auth', code 'login').
//
// POST /functions/v1/login  { action: 'change-password', new_password }
//   * Requires a session (Authorization: Bearer <user JWT>). Verifies the
//     JWT, updates the password via the admin client, and clears
//     profiles.must_change_password AND profiles.otp_expires_at for that
//     user. 200 { ok: true }. New passwords must be at least 8 characters.
//     N1: this is one of only TWO getCallerProfile exemptions from the
//     forced-password-change 403 (the other is audit-log) — the caller
//     MUST be able to reach this action while the flag is still set,
//     or they could never clear it.
//
// POST /functions/v1/login  { action: 'forgot-password', phone, date_of_birth }
//   * Anonymous. Finds the member by phone hash, compares the supplied
//     DOB against members.fitness_profile.date_of_birth (strict
//     YYYY-MM-DD string compare), and on a match returns a stateless
//     HMAC reset token: 200 { reset_token, expires_in_seconds: 900 }
//     (15 min; see _shared/login_flow.ts for the token format and the
//     signing key). On ANY mismatch — unknown phone, wrong DOB, or
//     malformed DOB — ONE generic 400 "No member matches that phone
//     number and date of birth." that never says which field was wrong.
//     Rate-limited per IP under purpose 'forgot-password' (5 failed
//     attempts / 15 min -> 429); only mismatches are recorded.
//
// POST /functions/v1/login  { action: 'reset-password', token, new_password }
//   * Anonymous. Verifies the HMAC token + expiry + CURRENT credential
//     anchor (N2: single-use — a second use, or any use after the
//     password changed by any path, fails with the same generic 400),
//     updates the Auth password via the admin client, rotates the legacy
//     bcrypt hash, and clears profiles.must_change_password AND
//     profiles.otp_expires_at. 200 { ok: true }. New passwords must be at
//     least 8 characters. Rate-limited per IP under purpose
//     'reset-password' (5 failed token verifications / 15 min -> 429
//     with { retry_after_ms }); only failed verifications consume budget.
//
// POST /functions/v1/login  { action: 'revoke-session' }
//   * Requires a session (Authorization: Bearer <user JWT>). Deletes the
//     caller's allowlist row from app_sessions (C1 phase 1 — the
//     frontend calls this from signOut() before client.auth.signOut()).
//     200 { ok: true }. Exempt from the forced-password-change 403 (a
//     must-change user must always be able to sign out); a direct-grant
//     session 401s here, which the frontend ignores (sign-out proceeds).
//
// The flow itself lives in _shared/login_flow.ts (unit-testable without
// importing this handler module). No request bodies, phones, passwords,
// tokens, or keys are ever logged.

import type { SupabaseClient } from "@supabase/supabase-js";
import { ApiError, errorResponse, handleOptions, ok, parseJsonBody } from "../_shared/http.ts";
import { getCallerProfile, getClientIp, revokeAppSessions } from "../_shared/auth.ts";
import { processChangePassword, processForgotPassword, processLogin, processResetPassword } from "../_shared/login_flow.ts";
import { recordAudit } from "../_shared/audit.ts";
import { getAnonClient, getServiceClient } from "../_shared/supabase.ts";

Deno.serve(async (req: Request) => {
  const options = handleOptions(req);
  if (options) return options;
  let service: SupabaseClient | null = null;
  let userId: string | null = null;
  let code = "login";
  let statusCode = 200;
  try {
    if (req.method !== "POST") {
      throw new ApiError("Method not allowed.", 405);
    }
    service = getServiceClient();
    const body = await parseJsonBody<Record<string, unknown>>(req);

    if (body.action === "change-password") {
      code = "change-password";
      // N1 exemption: the caller must reach this action while
      // must_change_password is still set, or the flag could never
      // be cleared. (The other exemption is audit-log.)
      const profile = await getCallerProfile(req, { allowMustChangePassword: true });
      userId = profile.id;
      const result = await processChangePassword(service, profile.id, body.new_password);
      await recordAudit(service, { type: "auth", code, statusCode: 200, userId });
      return ok(req, result, 200);
    }

    if (body.action === "forgot-password") {
      code = "forgot-password";
      const result = await processForgotPassword(
        service,
        body.phone,
        body.date_of_birth,
        getClientIp(req),
      );
      await recordAudit(service, { type: "auth", code, statusCode: 200, userId });
      return ok(req, result, 200);
    }

    if (body.action === "reset-password") {
      code = "reset-password";
      const result = await processResetPassword(service, body.token, body.new_password, getClientIp(req));
      await recordAudit(service, { type: "auth", code, statusCode: 200, userId });
      return ok(req, result, 200);
    }

    if (body.action === "revoke-session") {
      code = "revoke-session";
      // C1 phase 1: the frontend calls this from signOut() BEFORE
      // client.auth.signOut(), so the allowlist row for this session
      // dies with the session (GoTrue kills the session server-side
      // regardless — this is defence-in-depth for the allowlist).
      // allowMustChangePassword: a must-change user must always be
      // able to sign out, and revocation is safe to allow. If the
      // caller holds a direct-grant session, getCallerProfile 401s
      // (allowlist) — the frontend ignores that and signs out anyway.
      const profile = await getCallerProfile(req, { allowMustChangePassword: true });
      userId = profile.id;
      await revokeAppSessions(service, profile.id);
      await recordAudit(service, { type: "auth", code, statusCode: 200, userId });
      return ok(req, { ok: true }, 200);
    }

    const anon = getAnonClient(req);
    const result = await processLogin(
      service,
      anon,
      body.email,
      body.password,
      getClientIp(req),
    );
    const profile = result.profile as { id?: string } | undefined;
    userId = profile?.id ?? null;
    await recordAudit(service, { type: "auth", code, statusCode: 200, userId });
    return ok(req, result, 200);
  } catch (err) {
    statusCode = err instanceof ApiError ? err.statusCode : 400;
    if (service) {
      await recordAudit(service, { type: "auth", code, statusCode, userId });
    }
    return errorResponse(req, err);
  }
});
