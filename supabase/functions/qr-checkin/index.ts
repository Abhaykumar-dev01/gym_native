// PulseFit — QR check-in Edge Function.
//
// POST /functions/v1/qr-checkin  { qr_token, member_id?, member_code?, phone?, activity_type? }
// UNAUTHENTICATED — the QR token IS the credential, exactly as the Express
// /api/kiosk/checkin route was unauthenticated. (The member-scoped Express
// route /api/attendance/member-checkin required a member JWT; this function
// serves the kiosk flow, so the member is identified from the body.)
//
// Member resolution, in order: member_id (UUID) -> member_code (MEM-...)
// -> phone digits (phone_hash lookup, active members only, mirroring
// kioskFastCheckIn). At least one identifier is required:
//   * 400 'member_id, member_code or phone is required.' when none is given.
//   * 400 'Member not found.' / 'Member ID or phone number not found.' as in Express.
// QR failures use the exact Express messages (see _shared/crypto.ts):
// missing token, 'QR verification failed: Invalid cryptic key.',
// 'QR signature mismatch: Unauthorized club QR.',
// 'QR code expired. Please scan the current code at the entrance.'
// (tokens WITHOUT exp are rejected as expired).
//
// Same-day duplicate guard: 200 { already_checked_in: true, member_name,
// member_code, checkin_at }. Fresh check-in: 201 { message: 'Attendance
// marked', checkin_at, dateKey, membership_id } (recordAttendance's 4
// writes: usage log, activity log, members.last_checkin_at, attendance
// calendar upsert).

import { ApiError, errorResponse, handleOptions, isValidUuid, ok, parseJsonBody } from "../_shared/http.ts";
import { sha256Hex } from "../_shared/crypto.ts";
import { getServiceClient } from "../_shared/supabase.ts";
import { verifyQrAndCheckIn } from "../_shared/service.ts";

Deno.serve(async (req: Request) => {
  const options = handleOptions(req);
  if (options) return options;
  try {
    if (req.method !== "POST") {
      return errorResponse(req, new ApiError("Method not allowed.", 405));
    }
    const body = await parseJsonBody<Record<string, unknown>>(req);
    const qrToken = body.qr_token;
    if (!qrToken || typeof qrToken !== "string") {
      throw new ApiError("Invalid or missing QR security token.", 400);
    }

    const service = getServiceClient();

    // Resolve the member (kiosk flow: the member is not authenticated).
    let memberId: string | null = null;
    if (body.member_id && isValidUuid(body.member_id)) {
      memberId = String(body.member_id);
    } else if (body.member_code && typeof body.member_code === "string") {
      const code = body.member_code.trim().toUpperCase();
      const candidates = code.startsWith("MEM-") ? [code] : [code, "MEM-" + code];
      const { data, error } = await service
        .from("members")
        .select("_id")
        .eq("status", "active")
        .in("member_code", candidates)
        .limit(1)
        .maybeSingle();
      if (error) throw new ApiError(error.message, 500);
      if (data) memberId = String(data._id);
    } else if (body.phone && typeof body.phone === "string") {
      const digitsOnly = body.phone.replace(/\D/g, "");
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
    if (!memberId) {
      const gaveIdentifier = Boolean(body.member_id || body.member_code || body.phone);
      throw new ApiError(
        gaveIdentifier
          ? "Member ID or phone number not found."
          : "member_id, member_code or phone is required.",
        400,
      );
    }

    const result = await verifyQrAndCheckIn(service, {
      memberId,
      qr_token: qrToken,
      activity_type: typeof body.activity_type === "string" ? body.activity_type : undefined,
    });
    if ((result as Record<string, unknown>).already_checked_in) {
      return ok(req, result, 200);
    }
    return ok(req, { message: "Attendance marked", ...result }, 201);
  } catch (err) {
    return errorResponse(req, err);
  }
});
