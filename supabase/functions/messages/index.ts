// PulseFit — WhatsApp messages Edge Function (two routes in one function).
//
// GET  /functions/v1/messages?limit=&type=&member_id=
//      Auth: staff with can_view_demographics (Express GET /api/messages/recent).
//      limit clamped 1..50 (default 20); type filters only 'registration' /
//      'renewal' (other values ignored, as in Express); member_id filters
//      when a valid UUID. Returns the recent-message array (same shape as
//      Express getRecentWhatsappMessages). H7: only the STORED (redacted)
//      message is ever returned — never a password (pre-fix rows are
//      re-redacted at read time; see _shared/service.ts).
//
// POST /functions/v1/messages/:id/resend  (or POST { action: 'resend', id })
//      Auth: staff with can_manage_billing (Express POST /api/messages/:id/resend).
//      M4: resend is scoped to the caller's branch_ids (owner bypasses).
//      Rebuilds the wa.me URL from the member's CURRENT phone (decrypt
//      phone_encrypted; no plaintext fallback — an undecryptable phone
//      fails cleanly), increments resent_count, sets last_resent_at.
//      Returns ONLY { ok: true, url } — never the message text (H7).
//      404 'Message not found.' for a bad/unknown id (also used when the
//      message is outside the caller's branches, so no oracle leaks
//      which messages exist); 400 'No phone number available for
//      this member.' when no phone exists at all. Status stays 'generated'
//      (delivery can never be confirmed).
// Every call is audit-logged (M3).

import type { SupabaseClient } from "@supabase/supabase-js";
import {
  ApiError,
  errorResponse,
  handleOptions,
  ok,
  parseJsonBody,
} from "../_shared/http.ts";
import { getCallerProfile, requirePermission } from "../_shared/auth.ts";
import { recordAudit } from "../_shared/audit.ts";
import { getServiceClient } from "../_shared/supabase.ts";
import { getRecentWhatsappMessages, resendWhatsappMessage } from "../_shared/service.ts";

Deno.serve(async (req: Request) => {
  const options = handleOptions(req);
  if (options) return options;
  let service: SupabaseClient | null = null;
  let userId: string | null = null;
  let code = "messages";
  let statusCode = 200;
  try {
    const url = new URL(req.url);
    // Path after /functions/v1/messages, e.g. "/<id>/resend" or "".
    const suffix = url.pathname.replace(/^\/functions\/v1\/messages\/?/, "");
    const segments = suffix.split("/").filter(Boolean);
    service = getServiceClient();

    if (req.method === "GET" && segments.length === 0) {
      code = "messages-recent";
      const profile = await getCallerProfile(req);
      requirePermission(profile, "can_view_demographics");
      userId = profile.id;
      const limit = Math.min(
        Math.max(parseInt(url.searchParams.get("limit") || "20", 10) || 20, 1),
        50,
      );
      const records = await getRecentWhatsappMessages(service, {
        limit,
        type: url.searchParams.get("type"),
        member_id: url.searchParams.get("member_id"),
      });
      await recordAudit(service, { type: "edge_function", code, statusCode: 200, userId });
      return ok(req, records);
    }

    // Resend: either the REST shape POST /<id>/resend, or the body shape
    // POST { action: 'resend', id } the frontend's resendMessage uses.
    let resendId: string | null = null;
    if (req.method === "POST" && segments.length === 2 && segments[1] === "resend") {
      resendId = segments[0];
    } else if (req.method === "POST" && segments.length === 0) {
      const body = await parseJsonBody<Record<string, unknown>>(req);
      if (body.action === "resend" && typeof body.id === "string") resendId = body.id;
    }
    if (resendId !== null) {
      code = "messages-resend";
      const profile = await getCallerProfile(req);
      requirePermission(profile, "can_manage_billing");
      userId = profile.id;
      const result = await resendWhatsappMessage(service, resendId, profile);
      await recordAudit(service, { type: "edge_function", code, statusCode: 200, userId });
      return ok(req, result);
    }

    return errorResponse(req, new ApiError("Not found.", 404));
  } catch (err) {
    statusCode = err instanceof ApiError ? err.statusCode : 400;
    if (service) {
      await recordAudit(service, { type: "edge_function", code, statusCode, userId });
    }
    return errorResponse(req, err);
  }
});
