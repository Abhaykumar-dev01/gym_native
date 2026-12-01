// PulseFit — renew member Edge Function.
//
// POST /functions/v1/renew-member  { member_id, plan_id, home_branch_id?, payment_mode?, auto_renew? }
// Auth: staff with can_manage_billing (same as CMD_RENEW_MEMBERSHIP).
// Validation (CMD_RENEW_MEMBERSHIP):
//   * 400 'Valid member_id and plan_id are required.'
//   * 400 'Member not found.' / 'Membership plan not found.' /
//     'Valid home_branch_id is required.'
// renewMemberSubscription logic: stacks onto the current expiry when
// renewing early, otherwise starts today; closes the previous membership
// ('renewed'); new membership + invoice (same 18% GST math); member status
// back to 'active'. WhatsApp renewal confirmation WITHOUT credentials,
// invoice link included; logged to whatsapp_messages type 'renewal'.
//   * 200 { member_id, membership_id, new_expiry_date, invoice_id,
//     invoice_number, whatsapp: { url, message } | null }
//     (whatsapp is null when the stored phone cannot be decrypted.)
// Every call is audit-logged (M3). Accepts both the flat body and the
// frontend command envelope { code, params } (the frontend routes
// CMD_RENEW_MEMBERSHIP here).

import type { SupabaseClient } from "@supabase/supabase-js";
import {
  ApiError,
  errorResponse,
  handleOptions,
  isValidUuid,
  ok,
  parseJsonBody,
  unwrapParams,
} from "../_shared/http.ts";
import { callerEntityId, getCallerProfile, requirePermission } from "../_shared/auth.ts";
import { recordAudit } from "../_shared/audit.ts";
import { getServiceClient } from "../_shared/supabase.ts";
import { renewMemberSubscription } from "../_shared/service.ts";

Deno.serve(async (req: Request) => {
  const options = handleOptions(req);
  if (options) return options;
  let service: SupabaseClient | null = null;
  let userId: string | null = null;
  let statusCode = 200;
  try {
    if (req.method !== "POST") {
      throw new ApiError("Method not allowed.", 405);
    }
    const profile = await getCallerProfile(req);
    requirePermission(profile, "can_manage_billing");
    userId = profile.id;
    service = getServiceClient();
    const params = unwrapParams(await parseJsonBody<Record<string, unknown>>(req));

    if (!isValidUuid(params.member_id) || !isValidUuid(params.plan_id)) {
      throw new ApiError("Valid member_id and plan_id are required.", 400);
    }
    const result = await renewMemberSubscription(service, {
      member_id: String(params.member_id),
      plan_id: String(params.plan_id),
      home_branch_id: typeof params.home_branch_id === "string" ? params.home_branch_id : null,
      payment_mode: String(params.payment_mode || "UPI"),
      auto_renew: params.auto_renew !== undefined ? Boolean(params.auto_renew) : true,
      created_by: callerEntityId(profile),
    });
    await recordAudit(service, {
      type: "edge_function",
      code: "renew-member",
      statusCode: 200,
      userId,
    });
    return ok(req, result, 200);
  } catch (err) {
    statusCode = err instanceof ApiError ? err.statusCode : 400;
    if (service) {
      await recordAudit(service, {
        type: "edge_function",
        code: "renew-member",
        statusCode,
        userId,
      });
    }
    return errorResponse(req, err);
  }
});
