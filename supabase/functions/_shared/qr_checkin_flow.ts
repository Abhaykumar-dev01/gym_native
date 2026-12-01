// PulseFit — QR check-in flow (shared by the qr-checkin Edge Function
// and its tests).
//
// Split out of functions/qr-checkin/index.ts so the flow is unit-testable
// WITHOUT importing the handler module (whose top-level Deno.serve()
// would try to bind a port under `deno test`). The handler itself is a
// thin wrapper in qr-checkin/index.ts. See that file for the full
// contract (H10/H12).

import type { SupabaseClient } from "@supabase/supabase-js";
import { ApiError, isValidUuid } from "./http.ts";
import { sha256Hex, verifyQrPayload } from "./crypto.ts";
import { verifyQrAndCheckIn } from "./service.ts";
import {
  checkRateLimit,
  getCallerProfile,
  getClientIp,
  recordRateLimitAttempt,
} from "./auth.ts";

/** The single generic check-in error (H10 — no oracle). */
export const CHECKIN_FAILED = "Check-in failed.";

export interface QrCheckinDeps {
  service: SupabaseClient;
  /** Injectable for tests (defaults to the real verifyQrAndCheckIn). */
  verify?: typeof verifyQrAndCheckIn;
  /** Injectable for tests (defaults to the real JWT resolution). */
  resolveJwtMemberId?: (req: Request) => Promise<string | null>;
}

/** Resolve the member from the JWT (member-scan path). Null when no/invalid JWT. */
export async function resolveJwtMemberId(req: Request): Promise<string | null> {
  try {
    const profile = await getCallerProfile(req);
    return profile.member_id;
  } catch (e) {
    // N1: a member who must still change their password is told so
    // (403 password_change_required), NOT folded into the generic
    // check-in failure — they need the password-change screen, not a
    // retry, and the member-scan path is meant to 403 for them.
    if (
      e instanceof ApiError && e.statusCode === 403 &&
      (e.details as Record<string, unknown> | undefined)?.code === "password_change_required"
    ) {
      throw e;
    }
    return null;
  }
}

/**
 * Full check-in flow (exported for tests — pass real or mocked clients).
 * Returns { status, data, memberId } on success; throws ApiError otherwise.
 * Any failure after the rate-limit check records one failed attempt
 * (purpose 'qr-checkin') for the IP.
 */
export async function processQrCheckin(
  req: Request,
  body: Record<string, unknown>,
  deps: QrCheckinDeps,
): Promise<{ status: number; data: Record<string, unknown>; memberId: string }> {
  const { service } = deps;
  const verify = deps.verify ?? verifyQrAndCheckIn;
  const resolveJwt = deps.resolveJwtMemberId ?? resolveJwtMemberId;
  const ip = getClientIp(req);

  // Rate limit first (failures only are ever recorded).
  const rate = await checkRateLimit(service, ip, "qr-checkin");
  if (!rate.allowed) {
    throw new ApiError("Too many check-in attempts. Please try again in 15 minutes.", 429, {
      retry_after_ms: rate.retryAfterMs,
    });
  }

  const fail = async (err: unknown): Promise<never> => {
    try {
      await recordRateLimitAttempt(service, ip, "qr-checkin");
    } catch (_e) {
      // Never let the rate-limit bookkeeping mask the real error.
    }
    if (err instanceof ApiError) throw err;
    throw err instanceof Error ? err : new ApiError(CHECKIN_FAILED, 400);
  };

  try {
    const qrToken = body.qr_token;
    if (!qrToken || typeof qrToken !== "string") {
      throw new ApiError(CHECKIN_FAILED, 400);
    }

    // H10: verify the QR token FIRST, before any member resolution.
    // Any verification failure maps to the single generic error.
    try {
      await verifyQrPayload(qrToken);
    } catch (_e) {
      throw new ApiError(CHECKIN_FAILED, 400);
    }

    // H12: resolve the member — identifier first, JWT only when no
    // identifier was supplied at all. (Locals, not body.* property
    // reads, so TypeScript's narrowing stays sound across the chain.)
    const memberIdInput = body.member_id;
    const memberCodeInput = body.member_code;
    const phoneInput = body.phone;
    let memberId: string | null = null;
    const hasIdentifier = Boolean(memberIdInput || memberCodeInput || phoneInput);
    const lookupByCode = async (rawCode: string): Promise<string | null> => {
      const code = rawCode.trim().toUpperCase();
      const candidates = code.startsWith("MEM-") ? [code] : [code, "MEM-" + code];
      const { data, error } = await service
        .from("members")
        .select("_id")
        .eq("status", "active")
        .in("member_code", candidates)
        .limit(1)
        .maybeSingle();
      if (error) throw new ApiError(error.message, 500);
      return data ? String(data._id) : null;
    };
    if (typeof memberIdInput === "string" && isValidUuid(memberIdInput)) {
      memberId = memberIdInput;
    } else if (typeof memberCodeInput === "string" && memberCodeInput.trim()) {
      memberId = await lookupByCode(memberCodeInput);
    } else if (typeof memberIdInput === "string" && memberIdInput.trim()) {
      // Old kiosk payloads sent member_id: "MEM-100001" — try it as a code.
      memberId = await lookupByCode(memberIdInput);
    } else if (typeof phoneInput === "string") {
      const digitsOnly = phoneInput.replace(/\D/g, "");
      if (digitsOnly.length >= 10) {
        const { data, error } = await service
          .from("members")
          .select("_id")
          .eq("status", "active")
          .eq("phone_hash", await sha256Hex(digitsOnly))
          .limit(1)
          .maybeSingle();
        if (error) throw new ApiError(error.message, 500);
        if (data) memberId = String(data._id);
      }
    }
    if (!memberId && !hasIdentifier) {
      memberId = await resolveJwt(req);
    }
    // H10: member-not-found and token failure share one generic error.
    if (!memberId) throw new ApiError(CHECKIN_FAILED, 400);

    let result: Record<string, unknown>;
    try {
      result = (await verify(service, {
        memberId,
        qr_token: qrToken,
        activity_type: typeof body.activity_type === "string" ? body.activity_type : undefined,
      })) as Record<string, unknown>;
    } catch (_e) {
      throw new ApiError(CHECKIN_FAILED, 400);
    }
    if (result.already_checked_in) {
      return { status: 200, data: result, memberId };
    }
    return { status: 201, data: { message: "Attendance marked", ...result }, memberId };
  } catch (err) {
    // 429s are never recorded (the IP is already over the limit); every
    // other failure counts once toward the limit — EXCEPT the N1
    // password-change 403, which is not a failed check-in guess and
    // must reach the member unchanged.
    if (err instanceof ApiError && err.statusCode === 429) throw err;
    if (
      err instanceof ApiError && err.statusCode === 403 &&
      (err.details as Record<string, unknown> | undefined)?.code === "password_change_required"
    ) {
      throw err;
    }
    await fail(err);
    // Unreachable (fail always throws) — keeps the type checker happy.
    throw err instanceof Error ? err : new ApiError(CHECKIN_FAILED, 400);
  }
}
