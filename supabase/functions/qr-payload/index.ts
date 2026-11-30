// PulseFit — branch QR payload Edge Function.
//
// GET /functions/v1/qr-payload?branch_id=<uuid>
// ANONYMOUS (H11 — decided): the kiosk display calls this with no
// Authorization header, and the STATIC signed QR token IS the
// credential. No staff check is performed here; the token is
// AES-encrypted with ENCRYPTION_KEY and carries the branch signature
// `sig` = hash(`PULSEFIT_QR:${branchId}`), so only the server can mint
// a token the check-in endpoint will accept.
//
// STATIC QR (owner decision 2026-12-01): the payload is deterministic
// per branch — the same token on every call, no `iat`, no `exp`, no
// rotation. The kiosk fetches it once on load and the same QR can be
// printed and stuck on the wall. Trade-off (recorded in AUDIT.md §12):
// a photographed/shared QR can check in from outside the gym; the
// remaining guards are the one-check-in-per-member-per-day duplicate
// guard and the check-in rate limit.
//   * 400 'Invalid branchId' when branch_id is missing or not a UUID.
//   * 200 { qr_json: '{"qr_token": "<iv_hex:cipher_hex>"}' } — the same
//     JSON string Express generateBranchQrPayload returned.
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
