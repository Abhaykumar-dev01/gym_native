// PulseFit — register member Edge Function.
//
// POST /functions/v1/register-member
// Auth: staff with can_manage_billing (same as Express POST /api/members
// and CMD_ADD_MEMBER). Validation is exactly CMD_ADD_MEMBER's, except
// the password is OPTIONAL here (H2):
//   * 400 'Full name, email, and valid phone number are required.'
//     (phone = digits only, length >= 4)
//   * 400 'Valid plan_id and home_branch_id are required.'
//   * 409 'A member with this email or phone number already exists.'
//   * 400 'Membership plan not found.' / 'Home branch not found.'
//   * When no password is supplied, the service generates a 6-digit
//     registration OTP server-side (H2); when one IS supplied it is
//     used. The OTP / password goes into the transient WhatsApp message
//     only — the stored message is redacted (H7) — and the new profile
//     gets must_change_password=true.
//   * date_of_birth (optional, YYYY-MM-DD) is stored in
//     fitness_profile and is the member's forgot-password recovery
//     credential; an invalid value fails registration (400).
//   * photo_data (optional, migration 009): the resized photo as
//     base64 JPEG. createMemberWithMembership decodes + validates it,
//     writes `<member_id>.jpg` to the private bucket, and stores the
//     encrypted path; the response carries photo_error when that
//     fails — the registration itself still succeeds (201) and the
//     photo can be attached again from the member row.
// Creates member + membership + invoice (same invoice-number scheme
// 'INV-' + Date.now() and same 18% GST math), builds the WhatsApp wa.me
// prefilled message (credentials + invoice link), logs the REDACTED
// message to whatsapp_messages (type 'registration', status 'generated').
//   * 201 { message: 'Member registered successfully', member_id,
//     membership_id, invoice_id, invoice_number, total_amount,
//     member_code, plan_name, branch_name, start_date, expiry_date,
//     whatsapp: { url, message } }
// The invoice link is a signed, 7-day link to the invoice-view Edge
// Function (see _shared/service.ts invoiceViewUrl). A Supabase Auth user
// + profiles row (role 'member') are also created so the member can
// sign in. Every call is audit-logged (M3).
// Accepts both the flat body and the frontend command envelope
// { code, params } (the frontend routes CMD_ADD_MEMBER here).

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
import { createMemberWithMembership } from "../_shared/service.ts";

Deno.serve(async (req: Request) => {
  const options = handleOptions(req);
  if (options) return options;
  let service: SupabaseClient | null = null;
  let userId: string | null = null;
  let statusCode = 201;
  try {
    if (req.method !== "POST") {
      throw new ApiError("Method not allowed.", 405);
    }
    const profile = await getCallerProfile(req);
    requirePermission(profile, "can_manage_billing");
    userId = profile.id;
    service = getServiceClient();
    const body = await parseJsonBody<Record<string, unknown>>(req);
    const params = unwrapParams(body);

    // CMD_ADD_MEMBER cleaning + validation, verbatim — except the
    // password, which is optional here (H2: a 6-digit OTP is generated
    // server-side when none is supplied).
    const fitnessProfile: Record<string, unknown> = {
      goal: params.goal ? String(params.goal).trim() : "General Fitness",
    };
    if (params.date_of_birth !== undefined && params.date_of_birth !== null &&
      String(params.date_of_birth).trim() !== "") {
      fitnessProfile.date_of_birth = String(params.date_of_birth).trim();
    }
    const cleanData = {
      full_name: String(params.full_name || "").trim(),
      email: String(params.email || "").trim().toLowerCase(),
      phone: String(params.phone || "").replace(/\D/g, ""),
      password: String(params.password || ""),
      photo_data: typeof params.photo_data === "string" ? params.photo_data : "",
      plan_id: String(params.plan_id || ""),
      home_branch_id: String(params.home_branch_id || ""),
      payment_mode: String(params.payment_mode || "UPI"),
      fitness_profile: fitnessProfile,
      created_by: callerEntityId(profile),
    };
    if (!cleanData.full_name || !cleanData.email || cleanData.phone.length < 4) {
      throw new ApiError("Full name, email, and valid phone number are required.", 400);
    }
    if (!isValidUuid(cleanData.plan_id) || !isValidUuid(cleanData.home_branch_id)) {
      throw new ApiError("Valid plan_id and home_branch_id are required.", 400);
    }

    const result = await createMemberWithMembership(service, cleanData);
    await recordAudit(service, {
      type: "edge_function",
      code: "register-member",
      statusCode: 201,
      userId,
    });
    return ok(req, { message: "Member registered successfully", ...result }, 201);
  } catch (err) {
    statusCode = err instanceof ApiError ? err.statusCode : 400;
    if (service) {
      await recordAudit(service, {
        type: "edge_function",
        code: "register-member",
        statusCode,
        userId,
      });
    }
    return errorResponse(req, err);
  }
});
