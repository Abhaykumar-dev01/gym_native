// PulseFit — QR check-in Edge Function.
//
// POST /functions/v1/qr-checkin  { qr_token, member_id?, member_code?, phone?, activity_type? }
// UNAUTHENTICATED — the QR token IS the credential, exactly as the Express
// /api/kiosk/checkin route was unauthenticated. (The member-scoped Express
// route /api/attendance/member-checkin required a member JWT; the JWT path
// is supported here too — see below.)
//
// H10 — abuse hardening:
//   * The QR token is verified FIRST, before any member resolution.
//   * ONE generic error, "Check-in failed." (400), covers token failure,
//     member-not-found, and missing identifier — the endpoint never
//     distinguishes them, so it cannot be used as a member-enumeration
//     oracle for member codes / phones.
//   * Per-IP rate limiting (login_attempts, purpose 'qr-checkin'):
//     5 failed attempts / 15 min / IP -> 429. Only failures are recorded,
//     so a busy kiosk's successful check-ins are never throttled.
//   * Every attempt (success and failure) is audit-logged (M3).
//   * The QR token is STATIC (owner decision 2026-12-01): it never
//     expires and there is no no-exp rejection (see _shared/crypto.ts
//     verifyQrPayload). A photographed/shared QR can check in from
//     outside the gym; the remaining guards are the duplicate guard
//     and the rate limit below.
//
// H12 — member resolution, in order:
//   * member_id (UUID) -> member_code (MEM-...) -> phone digits
//     (phone_hash lookup, active members only, mirroring kioskFastCheckIn).
//     A non-UUID member_id is tried as a member_code (the old kiosk
//     payload sent member_id: "MEM-100001").
//   * If NO identifier is supplied but an Authorization header is present,
//     the member is resolved from the JWT via getCallerProfile ->
//     profiles.member_id (the member-scan path: { qr_token } + session).
//   * If neither an identifier nor a JWT is present -> 400 "Check-in failed."
// Frontend contract: kiosk sends { qr_token, member_code }, staff sends
// { qr_token, member_code } or { qr_token, phone }, member sends
// { qr_token } + session. Accepts the { code, params } command envelope too.
//
// Same-day duplicate guard: 200 { already_checked_in: true, member_name,
// member_code, checkin_at }. Fresh check-in: 201 { message: 'Attendance
// marked', checkin_at, dateKey, membership_id }.
//
// The flow itself lives in _shared/qr_checkin_flow.ts (unit-testable
// without importing this handler module).

import type { SupabaseClient } from "@supabase/supabase-js";
import {
  ApiError,
  errorResponse,
  handleOptions,
  ok,
  parseJsonBody,
  unwrapParams,
} from "../_shared/http.ts";
import { getServiceClient } from "../_shared/supabase.ts";
import { processQrCheckin } from "../_shared/qr_checkin_flow.ts";
import { recordAudit } from "../_shared/audit.ts";

Deno.serve(async (req: Request) => {
  const options = handleOptions(req);
  if (options) return options;
  let service: SupabaseClient | null = null;
  let memberId: string | null = null;
  let statusCode = 201;
  try {
    if (req.method !== "POST") {
      throw new ApiError("Method not allowed.", 405);
    }
    service = getServiceClient();
    const body = unwrapParams(await parseJsonBody<Record<string, unknown>>(req));
    const result = await processQrCheckin(req, body, { service });
    memberId = result.memberId;
    statusCode = result.status;
    await recordAudit(service, {
      type: "edge_function",
      code: "qr-checkin",
      statusCode,
      userId: memberId,
    });
    return ok(req, result.data, result.status);
  } catch (err) {
    statusCode = err instanceof ApiError ? err.statusCode : 400;
    if (service) {
      await recordAudit(service, {
        type: "edge_function",
        code: "qr-checkin",
        statusCode,
        userId: memberId,
      });
    }
    return errorResponse(req, err);
  }
});
