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
//   * Every attempt is audit-logged (type 'auth', code 'login').
//
// POST /functions/v1/login  { action: 'change-password', new_password }
//   * Requires a session (Authorization: Bearer <user JWT>). Verifies the
//     JWT, updates the password via the admin client, and clears
//     profiles.must_change_password for that user. 200 { ok: true }.
//     New passwords must be at least 8 characters.
//
// The flow itself lives in _shared/login_flow.ts (unit-testable without
// importing this handler module). No request bodies, phones, passwords,
// tokens, or keys are ever logged.

import type { SupabaseClient } from "@supabase/supabase-js";
import { ApiError, errorResponse, handleOptions, ok, parseJsonBody } from "../_shared/http.ts";
import { getCallerProfile, getClientIp } from "../_shared/auth.ts";
import { processChangePassword, processLogin } from "../_shared/login_flow.ts";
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
      const profile = await getCallerProfile(req);
      userId = profile.id;
      const result = await processChangePassword(service, profile.id, body.new_password);
      await recordAudit(service, { type: "auth", code, statusCode: 200, userId });
      return ok(req, result, 200);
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
