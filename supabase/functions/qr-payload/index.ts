// PulseFit — branch QR payload Edge Function.
//
// GET /functions/v1/qr-payload?branch_id=<uuid>
// Auth required: staff roles only (owner / staff / kiosk). The Express route
// /api/branches/:branchId/qr-payload required any authenticated user; here
// the task narrows it to staff/kiosk (the kiosk display is the consumer).
//   * 400 'Invalid branchId' when branch_id is missing or not a UUID.
//   * 200 { qr_json: '{"qr_token": "<iv_hex:cipher_hex>"}' } — the same
//     JSON string Express generateBranchQrPayload returned. Tokens expire
//     after QR_TOKEN_TTL_SECONDS (default 600 s); the kiosk display
//     re-fetches a fresh token every few minutes.

import { ApiError, errorResponse, handleOptions, isValidUuid, ok } from "../_shared/http.ts";
import { getCallerProfile, requireStaff } from "../_shared/auth.ts";
import { generateBranchQrPayload } from "../_shared/service.ts";

Deno.serve(async (req: Request) => {
  const options = handleOptions(req);
  if (options) return options;
  try {
    if (req.method !== "GET") {
      return errorResponse(req, new ApiError("Method not allowed.", 405));
    }
    const profile = await getCallerProfile(req);
    requireStaff(profile);
    const branchId = new URL(req.url).searchParams.get("branch_id") ?? "";
    if (!isValidUuid(branchId)) {
      throw new ApiError("Invalid branchId", 400);
    }
    const payload = await generateBranchQrPayload(branchId, "qr_checkin");
    return ok(req, { qr_json: payload });
  } catch (err) {
    return errorResponse(req, err);
  }
});
