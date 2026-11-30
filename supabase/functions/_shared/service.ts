// PulseFit — shared business logic for Edge Functions.
//
// Port of the GymOperationsService methods the Edge Functions need
// (backend/server.js, pg draft). Only the methods used by these functions
// are ported; the read-only analytics queries live in the SQL RPCs built by
// another agent (q_owner_dashboard, q_member_portal, ...).
//
// Preserved deliberately (AUDIT.md §6): NO transactions were added —
// multi-write flows (registration, renewal, attendance) are separate
// statements exactly as in Express, so a failure midway still leaves
// partial writes. The same-day duplicate guard and the event-capacity
// check are still read-then-write (the race exists in the original too).
//
// Differences vs Express (documented, all else identical):
//   * PostgREST cannot express `jsonb_set` upserts, `SET col = col + 1`,
//     or `NOT (_id = ANY($1::uuid[]))` in one statement, so those become
//     read-then-write in JS with the same resulting values.
//   * Money arrives from PostgREST as JSON numbers (numeric(19,4)); the
//     parseFloat(x.toString()) guards from Express are kept where they were.
//   * createMemberWithMembership ALSO creates the Supabase Auth user +
//     public.profiles row (role 'member'), because members sign in with
//     Supabase Auth in this rewrite. The members.auth bcrypt hash is still
//     stored exactly as Express stored it. If Auth creation fails the
//     registration still succeeds (console warning) — the member row,
//     membership and invoice are already written, as in Express.
//   * Dates cross the wire as ISO strings (PostgREST returns timestamptz
//     as ISO strings; Express returned Date objects that JSON serialized
//     to the same strings).

import bcrypt from "bcryptjs";
import type { SupabaseClient } from "@supabase/supabase-js";
import { ApiError, isValidUuid } from "./http.ts";
import { decryptText, encryptText, sha256Hex, signQrPayload, verifyQrPayload } from "./crypto.ts";
import { getServiceClient, requireEnv } from "./supabase.ts";

type Db = SupabaseClient;

const nowIso = (): string => new Date().toISOString();

export function toUuid(value: unknown): string {
  if (!isValidUuid(value)) throw new Error("Invalid id format.");
  return value as string;
}

/** '91' prefix for 10-digit Indian numbers (same rule everywhere in Express). */
export function waDigits(phoneDigits: string): string {
  const digits = String(phoneDigits || "").replace(/\D/g, "");
  return digits.length === 10 ? "91" + digits : digits;
}

/**
 * Public invoice-view link. PUBLIC_URL keeps the exact Express link shape
 * (`<PUBLIC_URL>/api/invoices/:id/view`); without it the link points at the
 * invoice-view Edge Function
 * (`<SUPABASE_URL>/functions/v1/invoice-view?invoice_id=:id`).
 */
export function invoiceViewUrl(invoiceId: string): string {
  const publicBase = (Deno.env.get("PUBLIC_URL") || "").replace(/\/$/, "");
  if (publicBase) return `${publicBase}/api/invoices/${invoiceId}/view`;
  return `${requireEnv("SUPABASE_URL")}/functions/v1/invoice-view?invoice_id=${invoiceId}`;
}

const fmtDate = (d: Date | string): string =>
  new Date(d).toLocaleDateString("en-IN", { day: "numeric", month: "short", year: "numeric" });

async function rowOrNull(db: Db, table: string, id: string) {
  const { data, error } = await db.from(table).select("*").eq("_id", id).maybeSingle();
  if (error) throw new ApiError(error.message, 500);
  return data;
}

// ---------------------------------------------------------------------------
// WhatsApp message log
// ---------------------------------------------------------------------------

export interface WhatsappLogInput {
  member_id?: string | null;
  member_code?: string;
  member_name?: string;
  phone_digits?: string;
  type: string;
  message?: string;
  whatsapp_url?: string;
  invoice_id?: string | null;
  invoice_number?: string;
  created_by?: string | null;
}

/** Insert into whatsapp_messages. Status is always 'generated' (delivery can never be confirmed). */
export async function logWhatsappMessage(db: Db, input: WhatsappLogInput): Promise<string> {
  const { data, error } = await db
    .from("whatsapp_messages")
    .insert({
      member_id: input.member_id && isValidUuid(input.member_id) ? input.member_id : null,
      member_code: input.member_code || "",
      member_name: input.member_name || "",
      phone_digits: input.phone_digits || "",
      type: input.type,
      message: input.message ?? "",
      whatsapp_url: input.whatsapp_url || "",
      invoice_id: input.invoice_id && isValidUuid(input.invoice_id) ? input.invoice_id : null,
      invoice_number: input.invoice_number || "",
      status: "generated",
      created_at: nowIso(),
      created_by: input.created_by && isValidUuid(input.created_by) ? input.created_by : null,
      resent_count: 0,
      last_resent_at: null,
    })
    .select("_id")
    .single();
  if (error) throw new ApiError(error.message, 500);
  return data._id as string;
}

export async function getRecentWhatsappMessages(
  db: Db,
  { limit = 20, type = null, member_id = null }: { limit?: number; type?: string | null; member_id?: string | null },
) {
  let q = db.from("whatsapp_messages").select("*").order("created_at", { ascending: false }).limit(limit);
  if (type === "registration" || type === "renewal") q = q.eq("type", type);
  if (member_id && isValidUuid(member_id)) q = q.eq("member_id", member_id);
  const { data, error } = await q;
  if (error) throw new ApiError(error.message, 500);
  return (data ?? []).map((r: Record<string, unknown>) => ({
    id: String(r._id),
    member_id: r.member_id ? String(r.member_id) : null,
    member_code: (r.member_code as string) || "",
    member_name: (r.member_name as string) || "",
    type: r.type,
    message: (r.message as string) || "",
    whatsapp_url: (r.whatsapp_url as string) || "",
    invoice_id: r.invoice_id ? String(r.invoice_id) : null,
    invoice_number: (r.invoice_number as string) || "",
    status: (r.status as string) || "generated",
    created_at: r.created_at,
    resent_count: (r.resent_count as number) || 0,
    last_resent_at: r.last_resent_at || null,
  }));
}

export async function resendWhatsappMessage(db: Db, messageIdStr: string) {
  if (!isValidUuid(messageIdStr)) {
    throw new ApiError("Message not found.", 404);
  }
  const record = await rowOrNull(db, "whatsapp_messages", messageIdStr);
  if (!record) throw new ApiError("Message not found.", 404);

  // Rebuild the wa.me link from the stored text and the member's CURRENT
  // phone. Fall back to the digits stored with the message if the member
  // is gone or the stored phone cannot be decrypted.
  let phoneDigits = (record.phone_digits as string) || "";
  if (record.member_id) {
    const member = await rowOrNull(db, "members", String(record.member_id));
    if (member && member.phone_encrypted) {
      try {
        const currentPhone = String(await decryptText(String(member.phone_encrypted)) || "").replace(/\D/g, "");
        if (currentPhone) phoneDigits = currentPhone;
      } catch (_e) { /* keep the stored digits */ }
    }
  }
  if (!phoneDigits) throw new Error("No phone number available for this member.");
  const digits = waDigits(phoneDigits);
  const url = "https://wa.me/" + digits + "?text=" + encodeURIComponent((record.message as string) || "");
  const now = nowIso();
  const { error } = await db
    .from("whatsapp_messages")
    .update({ resent_count: ((record.resent_count as number) || 0) + 1, last_resent_at: now, whatsapp_url: url })
    .eq("_id", record._id);
  if (error) throw new ApiError(error.message, 500);
  return {
    id: String(record._id),
    url,
    message: (record.message as string) || "",
    invoice_number: (record.invoice_number as string) || "",
    member_name: (record.member_name as string) || "",
    member_code: (record.member_code as string) || "",
    type: record.type,
    resent_count: ((record.resent_count as number) || 0) + 1,
  };
}

// ---------------------------------------------------------------------------
// Registration + renewal (with WhatsApp confirmations)
// ---------------------------------------------------------------------------

export interface CreateMemberInput {
  full_name: string;
  email: string;
  phone: string;
  password: string;
  plan_id: string;
  home_branch_id: string;
  payment_mode?: string;
  fitness_profile?: Record<string, unknown>;
  created_by?: string | null;
}

export async function createMemberWithMembership(db: Db, data: CreateMemberInput) {
  const now = new Date();
  const nowStr = now.toISOString();

  const emailHash = await sha256Hex(data.email);
  const phoneHash = await sha256Hex(data.phone);

  const { data: existingMember, error: existingErr } = await db
    .from("members")
    .select("_id")
    .or(`email_hash.eq.${emailHash},phone_hash.eq.${phoneHash}`)
    .maybeSingle();
  if (existingErr) throw new ApiError(existingErr.message, 500);
  if (existingMember) {
    throw new ApiError("A member with this email or phone number already exists.", 409);
  }

  const plan = await rowOrNull(db, "membership_plans", toUuid(data.plan_id));
  if (!plan) throw new Error("Membership plan not found.");
  const branch = await rowOrNull(db, "gym_branches", toUuid(data.home_branch_id));
  if (!branch) throw new Error("Home branch not found.");

  const password_hash = await bcrypt.hash(data.password, 10);
  const profile = data.fitness_profile || {};

  const memberCode = "MEM-" + Date.now().toString().slice(-6);
  const { data: member, error: memberErr } = await db
    .from("members")
    .insert({
      member_code: memberCode,
      full_name: data.full_name,
      email_encrypted: await encryptText(data.email),
      email_hash: emailHash,
      phone_encrypted: await encryptText(data.phone),
      phone_hash: phoneHash,
      phone_last4: data.phone.slice(-4),
      status: "active",
      joined_at: nowStr,
      last_checkin_at: nowStr,
      auth: { failed_attempts: 0, password_hash },
      fitness_profile: {
        goal: (profile.goal as string) || "General Fitness",
        height_cm: parseInt(String(profile.height_cm || 170), 10),
        weight_kg: parseFloat(String(profile.weight_kg || 70)),
      },
    })
    .select("_id")
    .single();
  if (memberErr) throw new ApiError(memberErr.message, 500);

  // Supabase Auth user + profile, so the member can sign in with the
  // password staff just set (see the header note for the failure policy).
  await createMemberAuthUser(db, member._id as string, data, String(branch._id));

  const expiryDate = new Date(now);
  expiryDate.setMonth(expiryDate.getMonth() + (plan.duration_type === "annual" ? 12 : 1));

  const features = (plan.features ?? {}) as Record<string, unknown>;
  const { data: membership, error: membershipErr } = await db
    .from("memberships")
    .insert({
      member_id: member._id,
      plan_id: plan._id,
      home_branch_id: branch._id,
      start_date: nowStr,
      expiry_date: expiryDate.toISOString(),
      status: "active",
      auto_renew: true,
      remaining_pt_sessions: features.pt_sessions_included ?? 0,
    })
    .select("_id")
    .single();
  if (membershipErr) throw new ApiError(membershipErr.message, 500);

  const subtotal = parseFloat(String(plan.price));
  const tax = +(subtotal * 0.18).toFixed(2);
  const total = +(subtotal + tax).toFixed(2);

  const invoiceNumber = "INV-" + Date.now();
  const { data: invoice, error: invoiceErr } = await db
    .from("invoices")
    .insert({
      invoice_number: invoiceNumber,
      member_id: member._id,
      membership_id: membership._id,
      issued_at: nowStr,
      paid_at: nowStr,
      payment_mode: data.payment_mode || "UPI",
      status: "paid",
      subtotal,
      tax_amount: tax,
      total_amount: total,
      line_items: [
        {
          item_type: "membership",
          description: plan.name,
          quantity: 1,
          unit_price: plan.price,
          amount: plan.price,
        },
      ],
    })
    .select("_id")
    .single();
  if (invoiceErr) throw new ApiError(invoiceErr.message, 500);

  // Registration confirmation on WhatsApp. A wa.me link can only prefill
  // text, never attach a file, so the invoice is delivered as a link.
  // The password below is the one staff just set: a temporary password
  // the member should change on first login.
  const phoneDigits = String(data.phone || "").replace(/\D/g, "");
  const digits = waDigits(phoneDigits);
  const invoiceUrl = invoiceViewUrl(String(invoice._id));
  const whatsappMessage = [
    `Welcome to PulseFit, ${data.full_name}! Your membership is active.`,
    "",
    `Member code: ${memberCode}`,
    `Plan: ${plan.name} (${fmtDate(now)} to ${fmtDate(expiryDate)})`,
    `Fee paid: \u20B9${total.toFixed(2)} (${data.payment_mode || "UPI"}) - Invoice ${invoiceNumber}`,
    `Branch: ${branch.name}`,
    "",
    "Your login:",
    `Email: ${data.email}`,
    `Password: ${data.password}`,
    "Please change this temporary password after your first login.",
    "",
    `Your invoice: ${invoiceUrl}`,
  ].join("\n");
  const whatsappUrl = "https://wa.me/" + digits + "?text=" + encodeURIComponent(whatsappMessage);

  await logWhatsappMessage(db, {
    member_id: String(member._id),
    member_code: memberCode,
    member_name: data.full_name,
    phone_digits: digits,
    type: "registration",
    message: whatsappMessage,
    whatsapp_url: whatsappUrl,
    invoice_id: String(invoice._id),
    invoice_number: invoiceNumber,
    created_by: data.created_by || null,
  });

  return {
    member_id: member._id,
    membership_id: membership._id,
    invoice_id: invoice._id,
    invoice_number: invoiceNumber,
    total_amount: total,
    member_code: memberCode,
    plan_name: plan.name,
    branch_name: branch.name,
    start_date: nowStr,
    expiry_date: expiryDate.toISOString(),
    whatsapp: { url: whatsappUrl, message: whatsappMessage },
  };
}

/**
 * Create the Supabase Auth user + public.profiles row for a new member.
 * Failure is logged, not thrown: the gym records already exist (see header).
 */
export async function createMemberAuthUser(
  _db: Db,
  memberId: string,
  data: { email: string; password: string; full_name: string },
  branchId: string,
): Promise<void> {
  try {
    const admin = getServiceClient();
    // app_metadata is what the FRONTEND routes on (normalizeUser reads
    // role/userType/permissions from app_metadata). The profiles row below
    // stays the backend source of truth; this is only a routing cache.
    const memberMeta = { role: "member", userType: "member", permissions: {} };
    const { data: created, error } = await admin.auth.admin.createUser({
      email: data.email,
      password: data.password,
      email_confirm: true,
      user_metadata: { full_name: data.full_name },
      app_metadata: memberMeta,
    });
    let authUserId: string | undefined = created?.user?.id;
    if (error) {
      if (/already registered|already exists/i.test(error.message)) {
        const { data: listed } = await admin.auth.admin.listUsers({ page: 1, perPage: 1000 });
        authUserId = listed?.users?.find(
          (u) => (u.email ?? "").toLowerCase() === data.email.toLowerCase(),
        )?.id;
        if (authUserId) {
          await admin.auth.admin.updateUserById(authUserId, { app_metadata: memberMeta });
        }
      }
      if (!authUserId) throw error;
    }
    if (!authUserId) throw new Error("Auth user id missing after createUser.");
    const { error: profileErr } = await admin.from("profiles").upsert(
      {
        id: authUserId,
        role: "member",
        permissions: {},
        member_id: memberId,
        provider_id: null,
        branch_ids: [branchId],
        updated_at: new Date().toISOString(),
      },
      { onConflict: "id" },
    );
    if (profileErr) throw profileErr;
  } catch (e) {
    console.error(
      "[AUTH] Could not create Supabase Auth user/profile for member",
      memberId,
      e instanceof Error ? e.message : e,
    );
  }
}

export async function getInvoiceForView(db: Db, invoiceIdStr: string) {
  if (!isValidUuid(invoiceIdStr)) throw new Error("Invalid invoice id.");
  const invoice = await rowOrNull(db, "invoices", invoiceIdStr);
  if (!invoice) throw new Error("Invoice not found.");

  const [member, membership] = await Promise.all([
    rowOrNull(db, "members", String(invoice.member_id)),
    rowOrNull(db, "memberships", String(invoice.membership_id)),
  ]);
  const plan = membership ? await rowOrNull(db, "membership_plans", String(membership.plan_id)) : null;
  const branch = membership ? await rowOrNull(db, "gym_branches", String(membership.home_branch_id)) : null;

  return {
    invoice_number: invoice.invoice_number,
    issued_at: invoice.issued_at,
    paid_at: invoice.paid_at,
    payment_mode: invoice.payment_mode,
    status: invoice.status,
    subtotal: invoice.subtotal ? parseFloat(String(invoice.subtotal)) : 0,
    tax_amount: invoice.tax_amount ? parseFloat(String(invoice.tax_amount)) : 0,
    total_amount: invoice.total_amount ? parseFloat(String(invoice.total_amount)) : 0,
    line_items: ((invoice.line_items as Array<Record<string, unknown>>) || []).map((item) => ({
      description: item.description,
      quantity: item.quantity,
      unit_price: item.unit_price ? parseFloat(String(item.unit_price)) : 0,
      amount: item.amount ? parseFloat(String(item.amount)) : 0,
    })),
    member_name: member ? member.full_name : "Member",
    member_code: member ? member.member_code : "",
    plan_name: plan ? plan.name : "",
    branch_name: branch ? branch.name : "",
  };
}

export interface RenewInput {
  member_id: string;
  plan_id: string;
  home_branch_id?: string | null;
  payment_mode?: string;
  auto_renew?: boolean;
  created_by?: string | null;
}

export async function renewMemberSubscription(db: Db, data: RenewInput) {
  const now = new Date();
  const nowStr = now.toISOString();
  const memberId = toUuid(data.member_id);
  const planId = toUuid(data.plan_id);

  const [member, plan, currentSub] = await Promise.all([
    rowOrNull(db, "members", memberId),
    rowOrNull(db, "membership_plans", planId),
    db
      .from("memberships")
      .select("*")
      .eq("member_id", memberId)
      .order("expiry_date", { ascending: false, nullsFirst: false })
      .limit(1)
      .maybeSingle()
      .then((r) => {
        if (r.error) throw new ApiError(r.error.message, 500);
        return r.data;
      }),
  ]);

  if (!member) throw new Error("Member not found.");
  if (!plan) throw new Error("Membership plan not found.");

  const branchId = data.home_branch_id && isValidUuid(data.home_branch_id)
    ? data.home_branch_id
    : currentSub
    ? String(currentSub.home_branch_id)
    : null;
  if (!branchId) throw new Error("Valid home_branch_id is required.");

  // If renewing early before expiry, stack onto existing expiry_date; otherwise start today.
  const baseStartDate = currentSub && currentSub.status === "active" && new Date(String(currentSub.expiry_date)) > now
    ? new Date(String(currentSub.expiry_date))
    : now;

  const durationMonths = plan.duration_type === "annual" ? 12
    : plan.duration_type === "half_yearly" ? 6
    : plan.duration_type === "quarterly" ? 3
    : 1;

  const newExpiryDate = new Date(baseStartDate);
  newExpiryDate.setMonth(newExpiryDate.getMonth() + durationMonths);

  // Close previous active/expired membership so only one active subscription exists.
  if (currentSub) {
    const { error } = await db
      .from("memberships")
      .update({ status: "renewed" })
      .eq("member_id", memberId)
      .in("status", ["active", "expired"]);
    if (error) throw new ApiError(error.message, 500);
  }

  const features = (plan.features ?? {}) as Record<string, unknown>;
  const { data: membership, error: membershipErr } = await db
    .from("memberships")
    .insert({
      member_id: memberId,
      plan_id: plan._id,
      home_branch_id: branchId,
      start_date: baseStartDate.toISOString(),
      expiry_date: newExpiryDate.toISOString(),
      status: "active",
      auto_renew: Boolean(data.auto_renew),
      remaining_pt_sessions: features.pt_sessions_included ?? 0,
    })
    .select("_id")
    .single();
  if (membershipErr) throw new ApiError(membershipErr.message, 500);

  const { error: memberErr } = await db.from("members").update({ status: "active" }).eq("_id", memberId);
  if (memberErr) throw new ApiError(memberErr.message, 500);

  const subtotal = parseFloat(String(plan.price));
  const tax = +(subtotal * 0.18).toFixed(2);
  const total = +(subtotal + tax).toFixed(2);

  const renewalInvoiceNumber = "INV-" + Date.now();
  const { data: renewalInvoice, error: invoiceErr } = await db
    .from("invoices")
    .insert({
      invoice_number: renewalInvoiceNumber,
      member_id: memberId,
      membership_id: membership._id,
      issued_at: nowStr,
      paid_at: nowStr,
      payment_mode: data.payment_mode || "UPI",
      status: "paid",
      subtotal,
      tax_amount: tax,
      total_amount: total,
      line_items: [
        {
          item_type: "renewal",
          description: plan.name + " (Renewal)",
          quantity: 1,
          unit_price: plan.price,
          amount: plan.price,
        },
      ],
    })
    .select("_id")
    .single();
  if (invoiceErr) throw new ApiError(invoiceErr.message, 500);

  // Renewal confirmation on WhatsApp. Same pattern as registration, but no
  // login credentials: the member already has them. The phone is stored
  // encrypted, so decrypt it here; the plaintext phone is never stored or
  // logged, only used to build the wa.me link for this message.
  const branch = await rowOrNull(db, "gym_branches", branchId);
  let renewalWhatsapp: { url: string; message: string } | null = null;
  try {
    const phoneDigits = String(await decryptText(String(member.phone_encrypted)) || "").replace(/\D/g, "");
    if (phoneDigits) {
      const digits = waDigits(phoneDigits);
      const invoiceUrl = invoiceViewUrl(String(renewalInvoice._id));
      const renewalMessage = [
        `Your PulseFit membership has been renewed, ${member.full_name}!`,
        "",
        `Member code: ${member.member_code}`,
        `Plan: ${plan.name} (${fmtDate(baseStartDate)} to ${fmtDate(newExpiryDate)})`,
        `Fee paid: \u20B9${total.toFixed(2)} (${data.payment_mode || "UPI"}) - Invoice ${renewalInvoiceNumber}`,
        `Branch: ${branch ? branch.name : ""}`,
        "",
        `Your invoice: ${invoiceUrl}`,
      ].join("\n");
      const renewalUrl = "https://wa.me/" + digits + "?text=" + encodeURIComponent(renewalMessage);
      renewalWhatsapp = { url: renewalUrl, message: renewalMessage };
      await logWhatsappMessage(db, {
        member_id: memberId,
        member_code: member.member_code,
        member_name: member.full_name,
        phone_digits: digits,
        type: "renewal",
        message: renewalMessage,
        whatsapp_url: renewalUrl,
        invoice_id: String(renewalInvoice._id),
        invoice_number: renewalInvoiceNumber,
        created_by: data.created_by || null,
      });
    }
  } catch (_e) {
    // If the stored phone cannot be decrypted, the renewal still stands;
    // there is simply no WhatsApp confirmation to send.
    renewalWhatsapp = null;
  }

  return {
    member_id: memberId,
    membership_id: membership._id,
    new_expiry_date: newExpiryDate.toISOString(),
    invoice_id: renewalInvoice._id,
    invoice_number: renewalInvoiceNumber,
    whatsapp: renewalWhatsapp,
  };
}

// ---------------------------------------------------------------------------
// QR payload + check-in + attendance
// ---------------------------------------------------------------------------

/** Same JSON string Express generateBranchQrPayload returned: {"qr_token": "..."}. */
export async function generateBranchQrPayload(branchIdStr: string, activityType = "qr_checkin"): Promise<string> {
  return await signQrPayload(branchIdStr, activityType);
}

export async function verifyQrAndCheckIn(
  db: Db,
  { memberId, qr_token, activity_type }: { memberId: string; qr_token: string; activity_type?: string },
) {
  const mId = toUuid(memberId);
  // Decrypt + signature + expiry (same messages/order as Express).
  const decrypted = await verifyQrPayload(qr_token);

  const branch = await rowOrNull(db, "gym_branches", String(decrypted.branch_id));
  if (!branch) throw new Error("Club branch not found.");

  const member = await rowOrNull(db, "members", mId);
  if (!member) throw new Error("Member not found.");

  const now = new Date();
  const startOfToday = new Date(now.getFullYear(), now.getMonth(), now.getDate());
  const { data: existingToday, error: dupErr } = await db
    .from("gym_usage_logs")
    .select("*")
    .eq("member_id", mId)
    .gte("checkin_at", startOfToday.toISOString())
    .limit(1)
    .maybeSingle();
  if (dupErr) throw new ApiError(dupErr.message, 500);
  if (existingToday) {
    return {
      already_checked_in: true,
      member_name: member.full_name,
      member_code: member.member_code,
      checkin_at: existingToday.checkin_at,
    };
  }

  return await recordAttendance(db, {
    memberId: mId,
    branchId: String(branch._id),
    activityType: decrypted.activity_type || activity_type || "qr_checkin",
    durationMins: 60,
    providerId: null,
    source: "qr_scanner",
  });
}

export interface RecordAttendanceInput {
  memberId: string;
  branchId: string;
  activityType?: string;
  durationMins?: number;
  providerId?: string | null;
  source?: string;
}

/**
 * The 4 writes of Express recordAttendance, run in parallel (no
 * transaction, exactly as the original): usage log, activity log,
 * members.last_checkin_at, attendance-calendar upsert (jsonb_set in
 * Express; read-then-write here — same resulting values).
 */
export async function recordAttendance(db: Db, input: RecordAttendanceInput) {
  const now = new Date();
  const nowStr = now.toISOString();
  const dateKey = nowStr.slice(0, 10);
  const yearMonth = nowStr.slice(0, 7);

  const { data: membership, error: membershipErr } = await db
    .from("memberships")
    .select("*")
    .eq("member_id", input.memberId)
    .eq("status", "active")
    .gt("expiry_date", nowStr)
    .limit(1)
    .maybeSingle();
  if (membershipErr) throw new ApiError(membershipErr.message, 500);
  if (!membership) throw new Error("No active, non-expired membership found.");

  const expiresAt = new Date(now.getFullYear(), now.getMonth() + 13, 1);

  const calendarUpsert = (async () => {
    const { data: existing, error } = await db
      .from("member_attendance_calendars")
      .select("*")
      .eq("member_id", input.memberId)
      .eq("membership_id", String(membership._id))
      .eq("year_month", yearMonth)
      .maybeSingle();
    if (error) throw new ApiError(error.message, 500);
    if (existing) {
      const dict = { ...((existing.attendance_dict ?? {}) as Record<string, boolean>), [dateKey]: true };
      const { error: updErr } = await db
        .from("member_attendance_calendars")
        .update({
          attendance_dict: dict,
          total_present_days: ((existing.total_present_days as number) || 0) + 1,
          updated_at: nowStr,
          expires_at: expiresAt.toISOString(),
        })
        .eq("_id", String(existing._id));
      if (updErr) throw new ApiError(updErr.message, 500);
    } else {
      const { error: insErr } = await db.from("member_attendance_calendars").insert({
        member_id: input.memberId,
        membership_id: membership._id,
        year_month: yearMonth,
        attendance_dict: { [dateKey]: true },
        total_present_days: 1,
        updated_at: nowStr,
        expires_at: expiresAt.toISOString(),
      });
      if (insErr) throw new ApiError(insErr.message, 500);
    }
  })();

  const results = await Promise.allSettled([
    db.from("gym_usage_logs").insert({
      member_id: input.memberId,
      membership_id: membership._id,
      branch_id: input.branchId,
      activity_type: input.activityType || "General Workout",
      checkin_at: nowStr,
      duration_mins: parseInt(String(input.durationMins || 60), 10),
      logged_by_provider_id: input.providerId ?? null,
    }),
    db.from("member_activity_logs").insert({
      member_id: input.memberId,
      activity_date: nowStr,
      source: input.source ?? null,
    }),
    db.from("members").update({ last_checkin_at: nowStr }).eq("_id", input.memberId),
    calendarUpsert,
  ]);
  for (const r of results) {
    if (r.status === "rejected") throw r.reason;
    const v = r.value as { error?: { message: string } | null };
    if (v && v.error) throw new ApiError(v.error.message, 500);
  }

  return { checkin_at: nowStr, dateKey, membership_id: membership._id };
}

export async function logMemberSelfAttendance(
  db: Db,
  { memberId, branch_id, activity_type }: { memberId: string; branch_id: string; activity_type?: string },
) {
  return await recordAttendance(db, {
    memberId: toUuid(memberId),
    branchId: toUuid(branch_id),
    activityType: activity_type || "Self Check-In",
    durationMins: 60,
    providerId: null,
    source: "mobile_app",
  });
}

// ---------------------------------------------------------------------------
// Plans
// ---------------------------------------------------------------------------

export async function createMembershipPlan(db: Db, data: Record<string, unknown>) {
  const allowedDurations = ["monthly", "quarterly", "half_yearly", "annual"];
  if (!data.name || typeof data.name !== "string") {
    throw new Error("Plan name is required.");
  }
  if (!allowedDurations.includes(String(data.duration_type))) {
    throw new Error("Invalid duration_type. Allowed: " + allowedDurations.join(", "));
  }
  const priceNum = parseFloat(String(data.price));
  if (isNaN(priceNum) || priceNum < 0) {
    throw new Error("Valid non-negative price is required.");
  }
  const features = (data.features ?? {}) as Record<string, unknown>;
  const { data: res, error } = await db
    .from("membership_plans")
    .insert({
      name: String(data.name).trim(),
      duration_type: data.duration_type,
      price: priceNum,
      is_active: data.is_active !== undefined ? Boolean(data.is_active) : true,
      features: {
        freeze_days_allowed: parseInt(String(features.freeze_days_allowed || 0), 10),
        multi_branch_access: Boolean(features.multi_branch_access),
        pt_sessions_included: parseInt(String(features.pt_sessions_included || 0), 10),
      },
    })
    .select("_id")
    .single();
  if (error) throw new ApiError(error.message, 500);
  return { plan_id: res._id };
}

export async function updateMembershipPlan(db: Db, planIdStr: string, data: Record<string, unknown>) {
  const patch: Record<string, unknown> = {};
  if (data.name !== undefined) patch.name = data.name;
  if (data.duration_type !== undefined) patch.duration_type = data.duration_type;
  if (data.price !== undefined) patch.price = parseFloat(String(data.price));
  if (data.is_active !== undefined) patch.is_active = Boolean(data.is_active);
  if (data.features !== undefined) {
    const f = data.features as Record<string, unknown>;
    patch.features = {
      freeze_days_allowed: parseInt(String(f.freeze_days_allowed), 10),
      multi_branch_access: Boolean(f.multi_branch_access),
      pt_sessions_included: parseInt(String(f.pt_sessions_included), 10),
    };
  }
  if (Object.keys(patch).length === 0) {
    // The old $set: {} is a no-op that still returns the document.
    const unchanged = await rowOrNull(db, "membership_plans", toUuid(planIdStr));
    if (!unchanged) throw new Error("Membership plan not found.");
    return unchanged;
  }
  const { data: updated, error } = await db
    .from("membership_plans")
    .update(patch)
    .eq("_id", toUuid(planIdStr))
    .select("*")
    .maybeSingle();
  if (error) throw new ApiError(error.message, 500);
  if (!updated) throw new Error("Membership plan not found.");
  return updated;
}

// ---------------------------------------------------------------------------
// Guest passes, diet charts, events / offers / notices, reminders
// ---------------------------------------------------------------------------

/**
 * Redeem a guest pass at the kiosk (old POST /api/kiosk/guest-checkin).
 * The pass code IS the credential: this is called anonymously via the
 * command function as CMD_GUEST_CHECKIN. Returns the same shape as the
 * old route: { pass_code, guest_name, checked_in_at }.
 */
export async function redeemGuestPass(db: Db, passCodeInput: unknown) {
  const code = String(passCodeInput || "").trim().toUpperCase();
  if (!code) throw new Error("Please enter a guest pass code.");

  const { data: pass, error } = await db
    .from("guest_visits")
    .select("*")
    .eq("pass_code", code)
    .maybeSingle();
  if (error) throw new ApiError(error.message, 500);
  if (!pass) throw new Error("Guest pass code not found.");
  if (pass.status === "redeemed") throw new Error("This guest pass has already been redeemed.");
  if (pass.status !== "issued") throw new Error(`Guest pass is ${pass.status}.`);

  const now = nowIso();
  const { error: updErr } = await db
    .from("guest_visits")
    .update({ status: "redeemed", checked_in_at: now })
    .eq("_id", String(pass._id));
  if (updErr) throw new ApiError(updErr.message, 500);

  return {
    pass_code: pass.pass_code,
    guest_name: pass.guest_name,
    checked_in_at: now,
  };
}

export async function claimMemberGuestPass(
  db: Db,
  memberIdStr: string,
  { offer_id, guest_name, guest_phone, visit_date }: {
    offer_id?: string | null;
    guest_name: string;
    guest_phone: string;
    visit_date?: string;
  },
) {
  const memberId = toUuid(memberIdStr);
  const now = new Date();
  const [member, sub] = await Promise.all([
    db.from("members").select("*").eq("_id", memberId).eq("status", "active").maybeSingle().then((r) => {
      if (r.error) throw new ApiError(r.error.message, 500);
      return r.data;
    }),
    db.from("memberships").select("*").eq("member_id", memberId).eq("status", "active").maybeSingle().then((r) => {
      if (r.error) throw new ApiError(r.error.message, 500);
      return r.data;
    }),
  ]);
  if (!member) throw new Error("Active member account required.");

  const branch = sub
    ? { _id: sub.home_branch_id }
    : await db.from("gym_branches").select("*").limit(1).maybeSingle().then((r) => {
      if (r.error) throw new ApiError(r.error.message, 500);
      return r.data;
    });
  if (!branch) throw new Error("No gym branch configured.");

  const cleanPhone = String(guest_phone || "").replace(/\D/g, "");
  if (cleanPhone.length < 4) throw new Error("Valid guest phone number is required.");

  const dateStamp = String(visit_date || now.toISOString().slice(0, 10)).replace(/-/g, "");
  const sig = (await sha256Hex(`${member.member_code}:${dateStamp}:${cleanPhone}`)).slice(0, 4).toUpperCase();
  const passCode = `GP-${String(member.member_code).replace("MEM-", "")}-${sig}`;

  const { error } = await db.from("guest_visits").insert({
    pass_code: passCode,
    host_member_id: memberId,
    branch_id: branch._id,
    offer_id: offer_id && isValidUuid(offer_id) ? offer_id : null,
    guest_name: String(guest_name).trim(),
    guest_phone_encrypted: await encryptText(cleanPhone),
    guest_phone_hash: await sha256Hex(cleanPhone),
    guest_phone_last4: cleanPhone.slice(-4),
    scheduled_date: new Date(visit_date ?? now.toISOString().slice(0, 10)).toISOString(),
    checked_in_at: null,
    status: "issued",
    created_at: now.toISOString(),
  });
  if (error) throw new ApiError(error.message, 500);

  if (offer_id && isValidUuid(offer_id)) {
    const offer = await rowOrNull(db, "offers_promotions", offer_id);
    if (offer) {
      const { error: updErr } = await db
        .from("offers_promotions")
        .update({ claims_count: ((offer.claims_count as number) || 0) + 1 })
        .eq("_id", offer_id);
      if (updErr) throw new ApiError(updErr.message, 500);
    }
  }

  return {
    pass_code: passCode,
    guest_name: String(guest_name).trim(),
    visit_date,
    issued_by: member.full_name,
  };
}

export async function deleteMemberDietChart(db: Db, dietChartIdStr: string) {
  const { count, error } = await db
    .from("diet_charts")
    .delete({ count: "exact" })
    .eq("_id", toUuid(dietChartIdStr));
  if (error) throw new ApiError(error.message, 500);
  if ((count ?? 0) === 0) {
    throw new Error("Diet chart not found or already deleted.");
  }
  return { deleted: true, diet_chart_id: dietChartIdStr };
}

export async function logExpiryReminder(db: Db, staffId: string, data: Record<string, unknown>) {
  const { data: res, error } = await db
    .from("expiry_reminder_logs")
    .insert({
      member_id: toUuid(data.member_id),
      membership_id: toUuid(data.membership_id),
      handled_by_staff_id: toUuid(staffId),
      channel: data.channel,
      delivery_status: data.delivery_status,
      follow_up_outcome: data.follow_up_outcome,
      notes: (data.notes as string) || "",
      trigger_window: (data.trigger_window as string) || "7_days",
      sent_at: nowIso(),
    })
    .select("_id")
    .single();
  if (error) throw new ApiError(error.message, 500);
  return { log_id: res._id };
}

// NOTE: memberId is intentionally unused — Express registerMemberForEvent
// only incremented registered_count and never recorded who registered.
export async function registerMemberForEvent(db: Db, _memberIdStr: string, eventIdStr: string) {
  const event = await rowOrNull(db, "events", toUuid(eventIdStr));
  if (!event) throw new Error("Event not found.");
  if (((event.registered_count as number) || 0) >= ((event.capacity as number) || 0)) {
    throw new Error("This event is already at full capacity.");
  }
  // Read-then-write, exactly as the original (the race is preserved, AUDIT.md §6).
  const { error } = await db
    .from("events")
    .update({ registered_count: ((event.registered_count as number) || 0) + 1 })
    .eq("_id", String(event._id));
  if (error) throw new ApiError(error.message, 500);
  return { event_id: event._id, title: event.title, registered: true };
}

export async function createClubEvent(db: Db, data: Record<string, unknown>) {
  const { data: res, error } = await db
    .from("events")
    .insert({
      branch_id: toUuid(data.branch_id),
      title: String(data.title).trim(),
      // Preserved Express quirk: String(undefined).trim() === 'undefined'
      // when schedule_text is omitted.
      schedule_text: String(data.schedule_text).trim(),
      event_date: new Date(String(data.event_date)).toISOString(),
      zone: String(data.zone || "Main Studio").trim(),
      capacity: parseInt(String(data.capacity || 20), 10),
      registered_count: 0,
      status: "upcoming",
      created_at: nowIso(),
    })
    .select("_id")
    .single();
  if (error) throw new ApiError(error.message, 500);
  return { event_id: res._id };
}

export async function createClubOffer(db: Db, data: Record<string, unknown>) {
  const { data: res, error } = await db
    .from("offers_promotions")
    .insert({
      branch_id: toUuid(data.branch_id),
      title: String(data.title).trim(),
      description: String(data.description).trim(),
      eligible_plan_name: String(data.eligible_plan_name || "All Plans").trim(),
      valid_until: new Date(String(data.valid_until)).toISOString(),
      claims_count: 0,
      is_active: true,
      created_at: nowIso(),
    })
    .select("_id")
    .single();
  if (error) throw new ApiError(error.message, 500);
  return { offer_id: res._id };
}

export async function createMaintenanceNotice(db: Db, data: Record<string, unknown>) {
  const { data: res, error } = await db
    .from("maintenance_notices")
    .insert({
      branch_id: toUuid(data.branch_id),
      title: String(data.title).trim(),
      schedule_window: String(data.schedule_window).trim(),
      affected_zone: String(data.affected_zone || "General Floor").trim(),
      status: "live",
      published_at: nowIso(),
    })
    .select("_id")
    .single();
  if (error) throw new ApiError(error.message, 500);
  return { notice_id: res._id };
}

export async function assignMemberDietChart(db: Db, staffId: string, data: Record<string, unknown>) {
  const meals = Array.isArray(data.meals) && (data.meals as unknown[]).length > 0
    ? (data.meals as Array<Record<string, unknown>>).map((m) => ({
      meal_time: String(m.meal_time || "Meal").trim(),
      items: String(m.items || "").trim(),
      protein_g: parseInt(String(m.protein_g || 0), 10),
    }))
    : [
      {
        meal_time: "Daily Guidance",
        items: String(data.notes || "Balanced high-protein diet"),
        protein_g: parseInt(String(data.protein_g || 120), 10),
      },
    ];

  const { data: res, error } = await db
    .from("diet_charts")
    .insert({
      member_id: toUuid(data.member_id),
      assigned_by_staff_id: toUuid(staffId),
      title: String(data.title).trim(),
      goal: String(data.goal || "General Fitness").trim(),
      daily_calories: parseInt(String(data.daily_calories || 2000), 10),
      meals,
      status: "active",
      assigned_at: nowIso(),
    })
    .select("_id")
    .single();
  if (error) throw new ApiError(error.message, 500);
  return { diet_chart_id: res._id };
}

// ---------------------------------------------------------------------------
// Member self-service
// ---------------------------------------------------------------------------

export async function updateMemberSubscription(db: Db, memberIdStr: string, autoRenew: boolean) {
  // findOneAndUpdate updates a single document; the single-row select keeps
  // the UPDATE to one row even if two active memberships ever exist.
  const { data: target, error: selErr } = await db
    .from("memberships")
    .select("_id")
    .eq("member_id", toUuid(memberIdStr))
    .eq("status", "active")
    .limit(1)
    .maybeSingle();
  if (selErr) throw new ApiError(selErr.message, 500);
  if (!target) throw new Error("Active membership not found.");
  const { data: updated, error } = await db
    .from("memberships")
    .update({ auto_renew: Boolean(autoRenew) })
    .eq("_id", String(target._id))
    .select("*")
    .single();
  if (error) throw new ApiError(error.message, 500);
  return updated;
}

export async function updateMemberProfile(
  db: Db,
  memberIdStr: string,
  { full_name, email, phone, goal, height_cm, weight_kg }: Record<string, unknown>,
) {
  const memberId = toUuid(memberIdStr);
  const current = await db
    .from("members")
    .select("fitness_profile")
    .eq("_id", memberId)
    .maybeSingle();
  if (current.error) throw new ApiError(current.error.message, 500);
  if (!current.data) throw new Error("Member not found.");

  const patch: Record<string, unknown> = {};
  if (full_name && typeof full_name === "string" && full_name.trim()) {
    patch.full_name = full_name.trim();
  }
  if (email && typeof email === "string" && email.trim()) {
    patch.email_encrypted = await encryptText(email.trim());
    patch.email_hash = await sha256Hex(email.trim());
  }
  if (phone && typeof phone === "string" && phone.trim()) {
    const cleanPhone = phone.replace(/\s+/g, "").trim();
    patch.phone_encrypted = await encryptText(cleanPhone);
    patch.phone_hash = await sha256Hex(cleanPhone);
    patch.phone_last4 = cleanPhone.slice(-4);
  }
  // fitness_profile is a jsonb sub-document: merge the new fields into the
  // stored object (the old version $set dotted fitness_profile.*).
  if (
    (goal && typeof goal === "string" && goal.trim()) ||
    (height_cm !== undefined && !isNaN(parseInt(String(height_cm), 10))) ||
    (weight_kg !== undefined && !isNaN(parseFloat(String(weight_kg))))
  ) {
    const profile = { ...((current.data.fitness_profile ?? {}) as Record<string, unknown>) };
    if (goal && typeof goal === "string" && goal.trim()) profile.goal = goal.trim();
    if (height_cm !== undefined && !isNaN(parseInt(String(height_cm), 10))) {
      profile.height_cm = parseInt(String(height_cm), 10);
    }
    if (weight_kg !== undefined && !isNaN(parseFloat(String(weight_kg)))) {
      profile.weight_kg = parseFloat(String(weight_kg));
    }
    patch.fitness_profile = profile;
  }

  const returningCols =
    "_id, member_code, full_name, email_hash, phone_hash, phone_last4, status, joined_at, last_checkin_at, fitness_profile";
  if (Object.keys(patch).length === 0) {
    // The old $set: {} is a no-op that still returns the document.
    const { data: unchanged, error } = await db
      .from("members")
      .select(returningCols)
      .eq("_id", memberId)
      .maybeSingle();
    if (error) throw new ApiError(error.message, 500);
    if (!unchanged) throw new Error("Member not found.");
    return unchanged;
  }
  const { data: updated, error } = await db
    .from("members")
    .update(patch)
    .eq("_id", memberId)
    .select(returningCols)
    .single();
  if (error) throw new ApiError(error.message, 500);
  if (!updated) throw new Error("Member not found.");
  return updated;
}

// ---------------------------------------------------------------------------
// Expiry sync (note the <= quirk: the nightly job uses strict <)
// ---------------------------------------------------------------------------

/** Distinct member_ids holding at least one valid active membership. */
async function activeMemberIds(db: Db, nowStr: string): Promise<string[]> {
  const { data, error } = await db
    .from("memberships")
    .select("member_id")
    .eq("status", "active")
    .gt("expiry_date", nowStr);
  if (error) throw new ApiError(error.message, 500);
  return [...new Set((data ?? []).map((r) => String(r.member_id)))];
}

export async function syncExpiredMemberStatuses(db: Db) {
  const nowStr = nowIso();
  // 1. Mark all past-due active memberships as 'expired'
  // (kept as <=, exactly as this method had it — the nightly job uses <).
  const { count: expiredSubs, error: e1 } = await db
    .from("memberships")
    .update({ status: "expired" }, { count: "exact" })
    .eq("status", "active")
    .lte("expiry_date", nowStr);
  if (e1) throw new ApiError(e1.message, 500);

  // 2-3. Mark any 'active' member with zero valid memberships as 'expired'.
  const ids = await activeMemberIds(db, nowStr);
  let memberQuery = db
    .from("members")
    .update({ status: "expired" }, { count: "exact" })
    .eq("status", "active");
  if (ids.length > 0) {
    memberQuery = memberQuery.not("_id", "in", `(${ids.join(",")})`);
  }
  const { count: expiredMembers, error: e2 } = await memberQuery;
  if (e2) throw new ApiError(e2.message, 500);

  return {
    expired_memberships_count: expiredSubs ?? 0,
    expired_members_count: expiredMembers ?? 0,
  };
}

// ---------------------------------------------------------------------------
// Nightly job
// ---------------------------------------------------------------------------

export function getISOWeekNumber(date: Date): number {
  const temp = new Date(Date.UTC(date.getFullYear(), date.getMonth(), date.getDate()));
  const dayNum = temp.getUTCDay() || 7;
  temp.setUTCDate(temp.getUTCDate() + 4 - dayNum);
  const yearStart = new Date(Date.UTC(temp.getUTCFullYear(), 0, 1));
  return Math.ceil(((temp.getTime() - yearStart.getTime()) / 86400000 + 1) / 7);
}

/**
 * Nightly job (was AnalyticsCronService.executeNightlyJob, cron 00:05
 * Asia/Kolkata). Steps, in order: expire past-due memberships (strict <
 * on expiry_date — the sync method above uses <=; both kept exactly),
 * sync member statuses, upsert the daily platform_analytics snapshot,
 * prune api_audit_logs older than 24h.
 *
 * Timezone note: the Express server computed "yesterday" in its local
 * timezone (Asia/Kolkata via the cron). Edge Functions run in UTC, so the
 * day boundaries are computed explicitly in Asia/Kolkata here
 * (IST = UTC+5:30) — the snapshot still covers "yesterday, Kolkata time".
 */
export async function executeNightlyJob(db: Db, targetDate: Date = new Date()) {
  const now = new Date();
  const nowStr = now.toISOString();

  // Yesterday in Asia/Kolkata, 00:00:00.000 -> 23:59:59.999 IST.
  const istParts = new Intl.DateTimeFormat("en-CA", {
    timeZone: "Asia/Kolkata",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  }).formatToParts(targetDate);
  const getPart = (type: string) =>
    Number(istParts.find((p) => p.type === type)?.value ?? 0);
  const istYesterday = new Date(
    Date.UTC(getPart("year"), getPart("month") - 1, getPart("day") - 1, 0, 0, 0, 0) -
      (5 * 60 + 30) * 60 * 1000,
  );
  const periodStart = istYesterday;
  const periodEnd = new Date(periodStart.getTime() + 24 * 60 * 60 * 1000 - 1);

  // 1. Mark past-due active memberships as 'expired' (strict <, as written).
  const { count: expiredSubs, error: e1 } = await db
    .from("memberships")
    .update({ status: "expired" }, { count: "exact" })
    .eq("status", "active")
    .lt("expiry_date", nowStr);
  if (e1) throw new ApiError(e1.message, 500);

  // 2. Sync members.status to 'expired' if they hold no valid active membership.
  const ids = await activeMemberIds(db, nowStr);
  let memberQuery = db
    .from("members")
    .update({ status: "expired" }, { count: "exact" })
    .eq("status", "active");
  if (ids.length > 0) {
    memberQuery = memberQuery.not("_id", "in", `(${ids.join(",")})`);
  }
  const { count: expiredMembers, error: e2 } = await memberQuery;
  if (e2) throw new ApiError(e2.message, 500);

  // 3. Aggregate daily activity, membership, and revenue metrics.
  const countWhere = async (
    table: string,
    // The select() builder type varies by overload; any keeps this helper
    // compiling without pinning postgrest-js internals.
    // deno-lint-ignore no-explicit-any
    build: (q: any) => any,
  ): Promise<number> => {
    const { count, error } = await build(
      db.from(table).select("*", { count: "exact", head: true }),
    );
    if (error) throw new ApiError(error.message, 500);
    return count ?? 0;
  };
  const [totalCheckins, activeUsers, newJoiners, membershipsStarted] = await Promise.all([
    countWhere("gym_usage_logs", (q) =>
      q.gte("checkin_at", periodStart.toISOString()).lte("checkin_at", periodEnd.toISOString())),
    countWhere("members", (q) => q.eq("status", "active")),
    countWhere("members", (q) =>
      q.gte("joined_at", periodStart.toISOString()).lte("joined_at", periodEnd.toISOString())),
    countWhere("memberships", (q) =>
      q.gte("start_date", periodStart.toISOString()).lte("start_date", periodEnd.toISOString())),
  ]);
  const { data: revenueRows, error: revErr } = await db
    .from("invoices")
    .select("total_amount")
    .eq("status", "paid")
    .gte("paid_at", periodStart.toISOString())
    .lte("paid_at", periodEnd.toISOString());
  if (revErr) throw new ApiError(revErr.message, 500);
  const rawRevenue = (revenueRows ?? []).reduce(
    (sum: number, r) => sum + parseFloat(String(r.total_amount ?? 0)),
    0,
  );

  const actualRenewals = Math.max(0, membershipsStarted - newJoiners);
  const retentionBase = activeUsers + (expiredMembers ?? 0);
  const retentionRate = retentionBase > 0
    ? Number(((activeUsers / retentionBase) * 100).toFixed(2))
    : 100.0;

  const snapshotDoc = {
    granularity: "daily",
    year: periodStart.getFullYear(),
    period_number: getISOWeekNumber(periodStart),
    period_start: periodStart.toISOString(),
    period_end: periodEnd.toISOString(),
    snapshot_at: nowStr,
    gym_usage: { total_gym_checkins: totalCheckins },
    member_metrics: {
      active_users: activeUsers,
      new_joiners: newJoiners,
      renewals: actualRenewals,
      retention_rate: retentionRate,
    },
    revenue_metrics: { membership_revenue: Number(rawRevenue.toFixed(2)) },
  };

  const { error: snapErr } = await db.from("platform_analytics").upsert(snapshotDoc, {
    onConflict: "granularity,period_start",
  });
  if (snapErr) throw new ApiError(snapErr.message, 500);

  // 4. Prune audit logs older than 24 hours (keep only the last day).
  const auditCutoff = new Date(now.getTime() - 24 * 60 * 60 * 1000).toISOString();
  const { count: pruned, error: pruneErr } = await db
    .from("api_audit_logs")
    .delete({ count: "exact" })
    .lt("timestamp", auditCutoff);
  if (pruneErr) throw new ApiError(pruneErr.message, 500);

  console.log(
    `[CRON] Nightly analytics updated. Expired memberships: ${expiredSubs ?? 0}, audit logs pruned: ${pruned ?? 0}`,
  );

  return {
    expired_memberships_updated: expiredSubs ?? 0,
    expired_members_updated: expiredMembers ?? 0,
    audit_logs_pruned: pruned ?? 0,
    snapshot: snapshotDoc,
  };
}
