// PulseFit — branch QR payload Edge Function.
//
// GET /functions/v1/qr-payload?branch_id=<uuid>
// ANONYMOUS (H11 — decided): the kiosk display calls this with no
// Authorization header, and the 10-minute signed QR token IS the
// credential. No staff check is performed here; the token itself is
// AES-encrypted with ENCRYPTION_KEY and expires after
// QR_TOKEN_TTL_SECONDS (default 600 s), so only the server can mint a
// token the check-in endpoint will accept.
//   * 400 'Invalid branchId' when branch_id is missing or not a UUID.
//   * 200 { qr_json: '{"qr_token": "<iv_hex:cipher_hex>"}' } — the same
//     JSON string Express generateBranchQrPayload returned. The kiosk
//     display re-fetches a fresh token every few minutes.
// Every call is audit-logged (M3).

import type { SupabaseClient } from "@supabase/supabase-js";
import { ApiError, errorResponse, handleOptions, isValidUuid, ok } from "../_shared/http.ts";
import { generateBranchQrPayload } from "../_shared/service.ts";
import { recordAudit } from "../_shared/audit.ts";
import { getServiceClient } from "../_shared/supabase.ts";

Deno.serve(async (req: Request) => {
  const options = handleOptions(req);
  if (options) return options;
  let service: SupabaseClient | null = null;
  let statusCode = 200;
  try {
    if (req.method !== "GET") {
      throw new ApiError("Method not allowed.", 405);
    }
    const branchId = new URL(req.url).searchParams.get("branch_id") ?? "";
    if (!isValidUuid(branchId)) {
      throw new ApiError("Invalid branchId", 400);
    }
    service = getServiceClient();
    const payload = await generateBranchQrPayload(branchId, "qr_checkin");
    await recordAudit(service, { type: "edge_function", code: "qr-payload", statusCode: 200, userId: null });
    return ok(req, { qr_json: payload });
  } catch (err) {
    statusCode = err instanceof ApiError ? err.statusCode : 400;
    if (service) {
      await recordAudit(service, { type: "edge_function", code: "qr-payload", statusCode, userId: null });
    }
    return errorResponse(req, err);
  }
});
