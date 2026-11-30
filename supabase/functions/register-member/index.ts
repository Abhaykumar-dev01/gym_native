// PulseFit — register member Edge Function.
//
// POST /functions/v1/register-member
// Auth: staff with can_manage_billing (same as Express POST /api/members
// and CMD_ADD_MEMBER). Validation is exactly CMD_ADD_MEMBER's:
//   * 400 'Full name, email, valid phone number, and password are required.'
//     (phone = digits only, length >= 4)
//   * 400 'Valid plan_id and home_branch_id are required.'
//   * 409 'A member with this email or phone number already exists.'
//   * 400 'Membership plan not found.' / 'Home branch not found.'
// Creates member + membership + invoice (same invoice-number scheme
// 'INV-' + Date.now() and same 18% GST math), builds the WhatsApp wa.me
// prefilled message (credentials + invoice link), logs it to
// whatsapp_messages (type 'registration', status 'generated').
//   * 201 { message: 'Member registered successfully', member_id,
//     membership_id, invoice_id, invoice_number, total_amount,
//     member_code, plan_name, branch_name, start_date, expiry_date,
//     whatsapp: { url, message } }
// The invoice link is PUBLIC_URL + /api/invoices/:id/view when PUBLIC_URL
// is set, otherwise the invoice-view Edge Function URL (see
// _shared/service.ts invoiceViewUrl). A Supabase Auth user + profiles row
// (role 'member') are also created so the member can sign in.

import { ApiError, errorResponse, handleOptions, isValidUuid, ok, parseJsonBody } from "../_shared/http.ts";
import { callerEntityId, getCallerProfile, requirePermission } from "../_shared/auth.ts";
import { getServiceClient } from "../_shared/supabase.ts";
import { createMemberWithMembership } from "../_shared/service.ts";

Deno.serve(async (req: Request) => {
  const options = handleOptions(req);
  if (options) return options;
  try {
    if (req.method !== "POST") {
      return errorResponse(req, new ApiError("Method not allowed.", 405));
    }
    const profile = await getCallerProfile(req);
    requirePermission(profile, "can_manage_billing");
    const params = await parseJsonBody<Record<string, unknown>>(req);

    // CMD_ADD_MEMBER cleaning + validation, verbatim.
    const cleanData = {
      full_name: String(params.full_name || "").trim(),
      email: String(params.email || "").trim().toLowerCase(),
      phone: String(params.phone || "").replace(/\D/g, ""),
      password: String(params.password || ""),
      plan_id: String(params.plan_id || ""),
      home_branch_id: String(params.home_branch_id || ""),
      payment_mode: String(params.payment_mode || "UPI"),
      fitness_profile: {
        goal: params.goal ? String(params.goal).trim() : "General Fitness",
      },
      created_by: callerEntityId(profile),
    };
    if (!cleanData.full_name || !cleanData.email || cleanData.phone.length < 4 || !cleanData.password) {
      throw new ApiError("Full name, email, valid phone number, and password are required.", 400);
    }
    if (!isValidUuid(cleanData.plan_id) || !isValidUuid(cleanData.home_branch_id)) {
      throw new ApiError("Valid plan_id and home_branch_id are required.", 400);
    }

    const service = getServiceClient();
    const result = await createMemberWithMembership(service, cleanData);
    return ok(req, { message: "Member registered successfully", ...result }, 201);
  } catch (err) {
    return errorResponse(req, err);
  }
});
