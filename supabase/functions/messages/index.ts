// PulseFit — WhatsApp messages Edge Function (two routes in one function).
//
// GET  /functions/v1/messages?limit=&type=&member_id=
//      Auth: staff with can_view_demographics (Express GET /api/messages/recent).
//      limit clamped 1..50 (default 20); type filters only 'registration' /
//      'renewal' (other values ignored, as in Express); member_id filters
//      when a valid UUID. Returns the recent-message array (same shape as
//      Express getRecentWhatsappMessages).
//
// POST /functions/v1/messages/:id/resend
//      Auth: staff with can_manage_billing (Express POST /api/messages/:id/resend).
//      Rebuilds the wa.me URL from the member's CURRENT phone (decrypt
//      phone_encrypted, fall back to the digits stored with the message),
//      increments resent_count, sets last_resent_at. 404 'Message not
//      found.' for a bad/unknown id; 400 'No phone number available for
//      this member.' when no phone exists at all. Status stays 'generated'
//      (delivery can never be confirmed).

import { ApiError, errorResponse, handleOptions, ok } from "../_shared/http.ts";
import { getCallerProfile, requirePermission } from "../_shared/auth.ts";
import { getServiceClient } from "../_shared/supabase.ts";
import { getRecentWhatsappMessages, resendWhatsappMessage } from "../_shared/service.ts";

Deno.serve(async (req: Request) => {
  const options = handleOptions(req);
  if (options) return options;
  try {
    const url = new URL(req.url);
    // Path after /functions/v1/messages, e.g. "/<id>/resend" or "".
    const suffix = url.pathname.replace(/^\/functions\/v1\/messages\/?/, "");
    const segments = suffix.split("/").filter(Boolean);

    if (req.method === "GET" && segments.length === 0) {
      const profile = await getCallerProfile(req);
      requirePermission(profile, "can_view_demographics");
      const limit = Math.min(
        Math.max(parseInt(url.searchParams.get("limit") || "20", 10) || 20, 1),
        50,
      );
      const service = getServiceClient();
      const records = await getRecentWhatsappMessages(service, {
        limit,
        type: url.searchParams.get("type"),
        member_id: url.searchParams.get("member_id"),
      });
      return ok(req, records);
    }

    if (req.method === "POST" && segments.length === 2 && segments[1] === "resend") {
      const profile = await getCallerProfile(req);
      requirePermission(profile, "can_manage_billing");
      const service = getServiceClient();
      const result = await resendWhatsappMessage(service, segments[0]);
      return ok(req, result);
    }

    return errorResponse(req, new ApiError("Not found.", 404));
  } catch (err) {
    return errorResponse(req, err);
  }
});
