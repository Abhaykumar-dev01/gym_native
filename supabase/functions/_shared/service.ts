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
import {
  decryptText,
  encryptText,
  generateGuestPassCode,
  generateRegistrationOtp,
  generateUnusablePassword,
  hashGuestPassCode,
  sha256Hex,
  signInvoiceLink,
  signQrPayload,
  verifyQrPayload,
} from "./crypto.ts";
import {
  checkRateLimit,
  recordRateLimitAttempt,
  setMustChangePassword,
  setOtpExpiry,
} from "./auth.ts";

type Db = SupabaseClient;

const nowIso = (): string => new Date().toISOString();

/** True when a PostgREST error is a unique-violation (code 23505). */
export function isUniqueViolation(error: unknown): boolean {
  if (!error || typeof error !== "object") return false;
  const e = error as { code?: unknown; message?: unknown };
  if (e.code === "23505") return true;
  return typeof e.message === "string" && /duplicate key|unique constraint/i.test(e.message);
}

export function toUuid(value: unknown): string {
  if (!isValidUuid(value)) throw new Error("Invalid id format.");
  return value as string;
}

/** '91' prefix for 10-digit Indian numbers (same rule everywhere in Express). */
export function waDigits(phoneDigits: string): string {
  const digits = String(phoneDigits || "").replace(/\D/g, "");
  return digits.length === 10 ? "91" + digits : digits;
}

// ---------------------------------------------------------------------------
// Member profile photos (migration 009)
// ---------------------------------------------------------------------------

/** Supabase Storage bucket for member profile photos. */
export const MEMBER_PHOTO_BUCKET = "member-photos";

/** `<member_id>.jpg` — the only path ever stored (encrypted) in members.photo_path. */
export function finalPhotoPath(memberId: string): string {
  return `${memberId}.jpg`;
}

/** Max photo size after base64 decode: 1 MB (the bucket cap; the client resizes to ~100 KB first). */
export const MEMBER_PHOTO_MAX_BYTES = 1048576;

/**
 * Decode + validate a client-supplied base64 JPEG (migration 009).
 * The frontend resizes to 200x200 JPEG (quality 0.8) on canvas and
 * sends the bytes as base64 — the photo never travels as a path or a
 * URL, and the server derives the storage path from the member id.
 * Rejects non-JPEG bytes (magic FF D8 FF) and anything over 1 MB.
 * Pure function.
 */
export function decodePhotoData(photoData: unknown): Uint8Array {
  if (typeof photoData !== "string" || !photoData.trim()) {
    throw new ApiError("Photo data is required.", 400);
  }
  let bytes: Uint8Array;
  try {
    const binary = atob(photoData.trim());
    bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  } catch (_e) {
    throw new ApiError("Photo data is not valid base64.", 400);
  }
  if (bytes.length > MEMBER_PHOTO_MAX_BYTES) {
    throw new ApiError("Photo is too large (max 1 MB).", 400);
  }
  if (bytes.length < 3 || bytes[0] !== 0xff || bytes[1] !== 0xd8 || bytes[2] !== 0xff) {
    throw new ApiError("Photo must be a JPEG image.", 400);
  }
  return bytes;
}

/**
 * Write a member's photo bytes to the private bucket (service-role
 * client, upsert) and store the ENCRYPTED path in members.photo_path.
 * The path is derived from the member id — the caller never supplies
 * one. Returns the encrypted path. Throws on a Storage or DB error;
 * callers that must not fail the outer flow (registration) catch it
 * and report photo_error instead.
 */
async function storeMemberPhoto(db: Db, memberId: string, bytes: Uint8Array): Promise<string> {
  const finalPath = finalPhotoPath(memberId);
  const { error: upErr } = await db.storage
    .from(MEMBER_PHOTO_BUCKET)
    .upload(finalPath, bytes, { contentType: "image/jpeg", upsert: true });
  if (upErr) throw new Error(upErr.message);
  const encryptedPath = await encryptText(finalPath);
  const { error: photoErr } = await db
    .from("members")
    .update({ photo_path: encryptedPath })
    .eq("_id", memberId);
  if (photoErr) throw new Error(photoErr.message);
  return encryptedPath;
}

/**
 * Signed, expiring invoice-view link (M6). The raw invoice UUID is never
 * exposed as a bearer link any more: the URL carries `exp` (now + 7 days,
 * unix seconds) and `sig` = HMAC-SHA-256(key, invoice_id + '.' + exp),
 * where key = INVOICE_LINK_SECRET when set, else ENCRYPTION_KEY (see
 * crypto.ts getInvoiceSigningKey — the fallback exists so deployments
 * without the new variable keep working). invoice-view verifies the
 * signature with a constant-time compare and the expiry before rendering.
 */
export async function invoiceViewUrl(invoiceId: string): Promise<string> {
  const publicBase = (Deno.env.get("PUBLIC_URL") || Deno.env.get("SUPABASE_URL") || "").replace(/\/$/, "");
  if (!publicBase) throw new Error("PUBLIC_URL or SUPABASE_URL must be set to build an invoice link.");
  const exp = Math.floor(Date.now() / 1000) + 7 * 24 * 60 * 60;
  const sig = await signInvoiceLink(invoiceId, exp);
  return `${publicBase}/functions/v1/invoice-view?invoice_id=${encodeURIComponent(invoiceId)}&exp=${exp}&sig=${sig}`;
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
  type: string;
  message?: string;
  whatsapp_url?: string;
  invoice_id?: string | null;
  invoice_number?: string;
  created_by?: string | null;
}

/**
 * Redact a credential line from a WhatsApp message at READ time (H7
 * defence-in-depth). New rows are already stored redacted (see the
 * registration section), but rows written before the fix still contain
 * `Password: <secret>`; those must never be returned. Any line starting
 * with `Password:` — or with `Your login OTP:` (the registration OTP
 * that replaced the temporary password) — is replaced with the same
 * notice the stored redacted message carries. Pure function —
 * unit-tested.
 */
export function redactWhatsappPassword(message: string): string {
  return message
    .split("\n")
    .map((line) => {
      if (/^Password:\s*\S/.test(line)) {
        return "Password: (sent in WhatsApp — change it on first login)";
      }
      if (/^Your login OTP:\s*\S/.test(line)) {
        return "Your login OTP: (sent in WhatsApp — set a new password after your first login)";
      }
      return line;
    })
    .join("\n");
}

/**
 * Strict date-of-birth validator. Accepts ONLY a "YYYY-MM-DD" string
 * that is a real calendar date (2026-02-30 fails the round-trip check)
 * and lies strictly in the past. Returns the trimmed string unchanged.
 * Throws ApiError 400 otherwise. Used by createMemberWithMembership
 * and updateMemberProfile, and by the forgot-password flow's DOB
 * comparison (via the same normalisation — see login_flow.ts).
 * Pure function — unit-tested.
 */
export function validateDateOfBirth(value: unknown): string {
  const dob = typeof value === "string" ? value.trim() : "";
  if (!/^\d{4}-\d{2}-\d{2}$/.test(dob)) {
    throw new ApiError("Date of birth must be a valid date in YYYY-MM-DD format.", 400);
  }
  const [y, m, d] = dob.split("-").map(Number);
  const asDate = new Date(Date.UTC(y, m - 1, d));
  if (
    asDate.getUTCFullYear() !== y || asDate.getUTCMonth() !== m - 1 || asDate.getUTCDate() !== d
  ) {
    throw new ApiError("Date of birth must be a valid date in YYYY-MM-DD format.", 400);
  }
  // Lexicographic compare works for YYYY-MM-DD; today itself is not
  // "past". "Today" is Asia/Kolkata (the gym's timezone — the nightly
  // job computes its day boundaries the same way); using UTC here would
  // wrongly reject a yesterday-IST birthdate in the early-morning IST hours.
  const todayIst = new Intl.DateTimeFormat("en-CA", {
    timeZone: "Asia/Kolkata",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  }).format(new Date());
  if (dob >= todayIst) {
    throw new ApiError("Date of birth must be in the past.", 400);
  }
  return dob;
}

/** Insert into whatsapp_messages. Status is always 'generated' (delivery can never be confirmed). */
export async function logWhatsappMessage(db: Db, input: WhatsappLogInput): Promise<string> {
  const { data, error } = await db
    .from("whatsapp_messages")
    .insert({
      member_id: input.member_id && isValidUuid(input.member_id) ? input.member_id : null,
      member_code: input.member_code || "",
      member_name: input.member_name || "",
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
  return (data ?? []).map((r: Record<string, unknown>) => {
    // H7: only the STORED (redacted) message is ever returned, and any
    // pre-fix row is redacted again here. A stored wa.me URL embeds the
    // same text, so when redaction changed the message the stored URL is
    // dropped too — it would leak the password URL-encoded.
    const storedMessage = (r.message as string) || "";
    const message = redactWhatsappPassword(storedMessage);
    const urlWasTainted = message !== storedMessage;
    return {
      id: String(r._id),
      member_id: r.member_id ? String(r.member_id) : null,
      member_code: (r.member_code as string) || "",
      member_name: (r.member_name as string) || "",
      type: r.type,
      message,
      whatsapp_url: urlWasTainted ? "" : ((r.whatsapp_url as string) || ""),
      invoice_id: r.invoice_id ? String(r.invoice_id) : null,
      invoice_number: (r.invoice_number as string) || "",
      status: (r.status as string) || "generated",
      created_at: r.created_at,
      resent_count: (r.resent_count as number) || 0,
      last_resent_at: r.last_resent_at || null,
    };
  });
}

/**
 * Rebuild the wa.me link for a stored message and bump its resend counters.
 * M4: the caller must be branch-scoped — a non-owner caller may only
 * resend messages for members holding a membership at one of the caller's
 * branch_ids (owners bypass). H8: the phone is decrypted from
 * members.phone_encrypted; there is no stored-plaintext fallback any
 * more, and an undecryptable phone fails cleanly. Returns ONLY
 * { ok: true, url } — never the message text (H7: the stored text is
 * redacted, and the transient full text must never come back here).
 */
export async function resendWhatsappMessage(
  db: Db,
  messageIdStr: string,
  caller?: { role: string; branch_ids: string[] } | null,
) {
  if (!isValidUuid(messageIdStr)) {
    throw new ApiError("Message not found.", 404);
  }
  const record = await rowOrNull(db, "whatsapp_messages", messageIdStr);
  if (!record) throw new ApiError("Message not found.", 404);

  // M4 branch scoping (owner bypasses; everyone else must share a branch
  // with the message's member via that member's memberships).
  if (caller && caller.role !== "owner") {
    const memberId = record.member_id ? String(record.member_id) : null;
    if (!memberId) throw new ApiError("Message not found.", 404);
    const { data: memberships, error: memErr } = await db
      .from("memberships")
      .select("home_branch_id")
      .eq("member_id", memberId);
    if (memErr) throw new ApiError(memErr.message, 500);
    const inScope = (memberships ?? []).some((m: Record<string, unknown>) =>
      caller.branch_ids.includes(String(m.home_branch_id))
    );
    if (!inScope) throw new ApiError("Message not found.", 404);
  }

  // Rebuild the wa.me link from the member's CURRENT phone, decrypted
  // from members.phone_encrypted. No plaintext fallback: if the member
  // is gone or the stored phone cannot be decrypted, fail cleanly.
  let phoneDigits = "";
  if (record.member_id) {
    const member = await rowOrNull(db, "members", String(record.member_id));
    if (member && member.phone_encrypted) {
      try {
        phoneDigits = String(await decryptText(String(member.phone_encrypted)) || "").replace(/\D/g, "");
      } catch (_e) {
        phoneDigits = "";
      }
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
  return { ok: true, url };
}

// ---------------------------------------------------------------------------
// Registration + renewal (with WhatsApp confirmations)
//
// H7 — password handling (audit fix). The member's password is NEVER
// persisted in whatsapp_messages and NEVER returned by the messages API:
//   * Registration builds TWO messages from the same body. The FULL
//     message (with the login OTP, or with a staff-supplied password)
//     is transient: it is used only for the wa.me prefill URL and
//     returned once in the API response.
//   * The REDACTED message replaces the credential line with
//     "Password: (sent in WhatsApp — change it on first login)" or
//     "Your login OTP: (sent in WhatsApp — set a new password after
//     your first login)" and is what logWhatsappMessage stores —
//     together with a wa.me URL built from the REDACTED text, so no
//     stored field embeds the credential (a wa.me URL is just the
//     message text, URL-encoded).
//   * The member's profile gets must_change_password=true (cleared by the
//     login function when they change it), so the temporary credential
//     cannot live on indefinitely.
//   * Renewal messages contain no password at all (verified — see below).
//   * As defence-in-depth, getRecentWhatsappMessages re-redacts any
//     pre-fix stored row at read time (see redactWhatsappPassword).
// H2 — when the caller supplies no password, a 6-digit registration OTP
// is generated server-side here (crypto.getRandomValues, 100000–999999;
// see generateRegistrationOtp). The OTP IS the temporary Auth password
// (bcrypt hash + Auth user, exactly as the old random temporary password
// was). N1: the OTP EXPIRES — profiles.otp_expires_at is set to now +
// REGISTRATION_OTP_TTL_SECONDS (default 7 days; see
// getRegistrationOtpTtlSeconds). After expiry the login flow rejects
// sign-in with it (403 "Your login OTP has expired…"), Edge Functions
// refuse the session until the password is changed, and the nightly job
// randomises the Auth password so the OTP is dead even via a direct
// grant. Staff re-issue a fresh OTP with reissueMemberOtp (command
// CMD_REISSUE_MEMBER_OTP). A password supplied explicitly by staff is
// used as-is instead, gets NO expiry (otp_expires_at NULL), and the
// WhatsApp message then carries a `Password:` line (redacted at rest
// as today).
// DOB — members.fitness_profile.date_of_birth ("YYYY-MM-DD", validated
// by validateDateOfBirth) is the recovery credential for the
// forgot-password flow (see login_flow.ts). No migration: jsonb.
// H8 — no plaintext phone is stored with the message any more: the
// phone_digits column is gone from the insert (and from the schema).
// ---------------------------------------------------------------------------

export interface CreateMemberInput {
  full_name: string;
  email: string;
  phone: string;
  /** Optional: when omitted a 6-digit registration OTP is generated server-side (H2). */
  password?: string;
  /**
   * Optional: the resized photo as base64 JPEG (migration 009).
   * createMemberWithMembership decodes + validates it, writes
   * `<member_id>.jpg` to the private bucket, and stores the
   * encrypted path; a failure never fails the registration — it
   * is reported as photo_error in the response instead.
   */
  photo_data?: string;
  plan_id: string;
  home_branch_id: string;
  payment_mode?: string;
  fitness_profile?: Record<string, unknown>;
  created_by?: string | null;
}

/**
 * Registration-OTP lifetime (N1). Default 604800 s = 7 days; override
 * with env REGISTRATION_OTP_TTL_SECONDS. A missing, unparsable, or
 * non-positive value falls back to the default (never 0 — a 0 TTL
 * would expire every OTP instantly).
 */
export const REGISTRATION_OTP_TTL_SECONDS_DEFAULT = 604800;

export function getRegistrationOtpTtlSeconds(): number {
  const raw = Deno.env.get("REGISTRATION_OTP_TTL_SECONDS");
  const parsed = raw !== undefined ? parseInt(raw, 10) : NaN;
  if (!Number.isFinite(parsed) || parsed <= 0) return REGISTRATION_OTP_TTL_SECONDS_DEFAULT;
  return parsed;
}

/** ISO timestamp `ttl` seconds from `now` — the registration-OTP expiry. */
export function computeRegistrationOtpExpiresAt(now: Date = new Date()): string {
  return new Date(now.getTime() + getRegistrationOtpTtlSeconds() * 1000).toISOString();
}

export async function createMemberWithMembership(db: Db, data: CreateMemberInput) {
  const now = new Date();
  const nowStr = now.toISOString();

  // H2: no password supplied (the frontend no longer prefills one) ->
  // generate a 6-digit registration OTP server-side. The OTP IS the
  // temporary Auth password (bcrypt hash, Auth user, transient WhatsApp
  // message only). N1: it expires at now + REGISTRATION_OTP_TTL_SECONDS
  // (default 7 days) — profiles.otp_expires_at is set in
  // createMemberAuthUser below. A supplied password is used as-is
  // instead and gets NO expiry (otp_expires_at NULL).
  const suppliedPassword = data.password && data.password.trim() ? data.password : null;
  const registrationOtp = suppliedPassword ? null : generateRegistrationOtp();
  const tempPassword = suppliedPassword ?? registrationOtp!;
  const otpExpiresAt = registrationOtp ? computeRegistrationOtpExpiresAt(now) : null;

  // DOB lives in fitness_profile.date_of_birth ("YYYY-MM-DD"); it is the
  // forgot-password recovery credential, so an invalid value fails the
  // registration rather than being stored silently wrong.
  const profile = data.fitness_profile || {};
  const dateOfBirth = profile.date_of_birth !== undefined && profile.date_of_birth !== null &&
      String(profile.date_of_birth).trim() !== ""
    ? validateDateOfBirth(profile.date_of_birth)
    : null;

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

  const password_hash = await bcrypt.hash(tempPassword, 10);

  const memberCode = "MEM-" + Date.now().toString().slice(-6);
  const fitnessProfile: Record<string, unknown> = {
    goal: (profile.goal as string) || "General Fitness",
    height_cm: parseInt(String(profile.height_cm || 170), 10),
    weight_kg: parseFloat(String(profile.weight_kg || 70)),
  };
  if (dateOfBirth) fitnessProfile.date_of_birth = dateOfBirth;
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
      fitness_profile: fitnessProfile,
    })
    .select("_id")
    .single();
  if (memberErr) throw new ApiError(memberErr.message, 500);

  // Member photo (migration 009): the frontend sends the resized
  // photo as base64 JPEG (photo_data) — the member does not exist yet
  // at upload time, so the photo can only be stored after the insert.
  // The server decodes + validates it, writes `<member_id>.jpg` to
  // the private bucket, and stores the ENCRYPTED path. A failure here
  // never fails the registration — the member, membership and invoice
  // already exist; the caller reports photo_error and the owner can
  // attach the photo again from the member row.
  let photoError: string | null = null;
  if (data.photo_data) {
    try {
      await storeMemberPhoto(db, String(member._id), decodePhotoData(data.photo_data));
    } catch (e) {
      photoError = e instanceof Error ? e.message : "Photo upload failed.";
    }
  }

  // Supabase Auth user + profile, so the member can sign in with the
  // temporary password (see the header note for the failure policy).
  // The OTP expiry (or NULL for a supplied password) is persisted on
  // the profiles row by createMemberAuthUser.
  await createMemberAuthUser(db, member._id as string, { ...data, password: tempPassword }, String(branch._id), otpExpiresAt);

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
  // H7: TWO messages are built. `whatsappMessage` (WITH the login OTP,
  // or with a staff-supplied password) is transient — it feeds the wa.me
  // URL returned in the API response and is never stored.
  // `redactedMessage` replaces the credential line and is what gets
  // stored (with a wa.me URL built from the redacted text, so the stored
  // URL cannot leak the credential either).
  const phoneDigits = String(data.phone || "").replace(/\D/g, "");
  const digits = waDigits(phoneDigits);
  const invoiceUrl = await invoiceViewUrl(String(invoice._id));
  const credentialLine = registrationOtp
    ? `Your login OTP: ${registrationOtp}`
    : `Password: ${tempPassword}`;
  const credentialHint = registrationOtp
    ? "Use this OTP to sign in, then set your own password."
    : "Please change this temporary password after your first login.";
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
    credentialLine,
    credentialHint,
    "",
    `Your invoice: ${invoiceUrl}`,
  ].join("\n");
  const redactedMessage = redactWhatsappPassword(whatsappMessage);
  const whatsappUrl = "https://wa.me/" + digits + "?text=" + encodeURIComponent(whatsappMessage);
  const redactedUrl = "https://wa.me/" + digits + "?text=" + encodeURIComponent(redactedMessage);

  await logWhatsappMessage(db, {
    member_id: String(member._id),
    member_code: memberCode,
    member_name: data.full_name,
    type: "registration",
    message: redactedMessage,
    whatsapp_url: redactedUrl,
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
    ...(photoError ? { photo_error: photoError } : {}),
    whatsapp: { url: whatsappUrl, message: whatsappMessage },
  };
}

/**
 * Create the Supabase Auth user + public.profiles row for a new member.
 * Failure is logged, not thrown: the gym records already exist (see header).
 *
 * `db` is the service-role client the caller already holds (all
 * production callers pass getServiceClient()); it is used directly for
 * the admin API + the profiles upsert, so the function is unit-testable
 * against the in-memory fake client. `otpExpiresAt` is the registration
 * OTP expiry (now + REGISTRATION_OTP_TTL_SECONDS) when the member was
 * registered without a supplied password, else NULL (no expiry) — it is
 * persisted on the profiles row in the same upsert, so the value cannot
 * be lost between the Auth-user create and a later write.
 */
export async function createMemberAuthUser(
  db: Db,
  memberId: string,
  data: { email: string; password: string; full_name: string },
  branchId: string,
  otpExpiresAt: string | null = null,
): Promise<void> {
  try {
    const admin = db;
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
      // Supabase's real message is "already been registered" (with "been"),
      // so the pattern must allow it — "already registered" alone never matches.
      if (/already (been )?registered|already exists/i.test(error.message)) {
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
        // N1: the registration-OTP expiry (NULL for a supplied password).
        otp_expires_at: otpExpiresAt,
        updated_at: new Date().toISOString(),
      },
      { onConflict: "id" },
    );
    if (profileErr) throw profileErr;
    // H7: a new member always starts on a temporary password (generated
    // server-side or supplied once by staff) — force a change on first
    // login. Best-effort (never throws): see setMustChangePassword.
    await setMustChangePassword(admin, authUserId, true);
  } catch (e) {
    console.error(
      "[AUTH] Could not create Supabase Auth user/profile for member",
      memberId,
      e instanceof Error ? e.message : e,
    );
  }
}

// ---------------------------------------------------------------------------
// Registration-OTP re-issue (N1)
// ---------------------------------------------------------------------------

/**
 * Re-issue a fresh registration OTP for an existing member (staff
 * action — command CMD_REISSUE_MEMBER_OTP, permission
 * can_manage_billing). Used when the member's OTP expired before
 * first login, or was lost. Generates a FRESH OTP, sets it as the
 * Auth password via the admin API (which kills the old OTP), sets
 * profiles.otp_expires_at to now + the same TTL as registration,
 * keeps must_change_password = true, resets the member's lockout
 * counters (a staff-initiated fresh credential), and updates the
 * legacy bcrypt hash in members.auth exactly as registration does.
 * Returns { ok: true, otp, otp_expires_at } so the owner can send the
 * new OTP on WhatsApp. The OTP itself is returned ONCE here — callers
 * must treat it like the transient registration message (never store
 * it; the whatsapp_messages log stores only the redacted text).
 *
 * Rate-limited per IP under purpose 'reissue-otp' (5 failed attempts
 * / 15 min / IP, same bucket shape as login): ONLY failures consume
 * the budget — a successful re-issue is never throttled, and a 429
 * itself is never recorded.
 *
 * A member with no Auth user / no profiles row is a 404
 * ("Member has no login account."), not a 500 — the member row exists
 * but there is no credential to re-issue.
 */
export async function reissueMemberOtp(
  db: Db,
  memberIdInput: unknown,
  ip: string,
): Promise<{ ok: boolean; otp: string; otp_expires_at: string }> {
  const rate = await checkRateLimit(db, ip, "reissue-otp");
  if (!rate.allowed) {
    throw new ApiError(
      "Too many OTP re-issue attempts. Please try again in 15 minutes.",
      429,
      { retry_after_ms: rate.retryAfterMs },
    );
  }
  try {
    if (!isValidUuid(memberIdInput)) throw new ApiError("Member not found.", 404);
    const memberId = String(memberIdInput);
    const { data: member, error: memberErr } = await db
      .from("members")
      .select("_id, auth")
      .eq("_id", memberId)
      .maybeSingle();
    if (memberErr) throw new ApiError(memberErr.message, 500);
    if (!member) throw new ApiError("Member not found.", 404);
    const { data: profile, error: profileErr } = await db
      .from("profiles")
      .select("id")
      .eq("member_id", memberId)
      .maybeSingle();
    if (profileErr) throw new ApiError(profileErr.message, 500);
    if (!profile) throw new ApiError("Member has no login account.", 404);
    const authUserId = String(profile.id);

    const otp = generateRegistrationOtp();
    const otpExpiresAt = computeRegistrationOtpExpiresAt();
    const { error: updErr } = await db.auth.admin.updateUserById(authUserId, {
      password: otp,
    });
    if (updErr) throw new ApiError(updErr.message, 500);
    // Legacy bcrypt hash + lockout reset, exactly as registration
    // stores it (members.auth is the old Express shape; Auth is the
    // source of truth for sign-in).
    const auth = {
      ...((member.auth ?? {}) as Record<string, unknown>),
      password_hash: await bcrypt.hash(otp, 10),
      failed_attempts: 0,
      locked_until: null,
    };
    const { error: memErr } = await db
      .from("members")
      .update({ auth })
      .eq("_id", memberId);
    if (memErr) throw new ApiError(memErr.message, 500);
    // Fresh expiry + keep the forced-change flag on (best-effort, never throws).
    await setOtpExpiry(db, authUserId, otpExpiresAt);
    await setMustChangePassword(db, authUserId, true);
    return { ok: true, otp, otp_expires_at: otpExpiresAt };
  } catch (e) {
    // Only failures consume the reissue-otp budget; a 429 is never recorded.
    if (!(e instanceof ApiError && e.statusCode === 429)) {
      try {
        await recordRateLimitAttempt(db, ip, "reissue-otp");
      } catch (_recordErr) {
        // Never let the rate-limit bookkeeping mask the real error.
      }
    }
    throw e;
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
      // L13: parse quantity like unit_price/amount (a string quantity must
      // never reach the invoice page unparsed/unescaped).
      quantity: item.quantity !== undefined && item.quantity !== null
        ? parseInt(String(item.quantity), 10)
        : 0,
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
      const invoiceUrl = await invoiceViewUrl(String(renewalInvoice._id));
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
  // Decrypt + signature (static QR — no expiry; same messages/order as Express for the two remaining failures).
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

  const attendance = await recordAttendance(db, {
    memberId: mId,
    branchId: String(branch._id),
    activityType: decrypted.activity_type || activity_type || "qr_checkin",
    durationMins: 60,
    providerId: null,
    source: "qr_scanner",
  });
  // M5: a concurrent double-submit can pass the fast-path guard above
  // and hit the unique (member_id, day) index instead — recordAttendance
  // reports that as already_checked_in; enrich it with the member details
  // so the response shape matches the fast path exactly.
  if ((attendance as Record<string, unknown>).already_checked_in) {
    return {
      already_checked_in: true,
      member_name: member.full_name,
      member_code: member.member_code,
      checkin_at: (attendance as Record<string, unknown>).checkin_at,
    };
  }
  return attendance;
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
 * The 4 writes of Express recordAttendance: usage log, activity log,
 * members.last_checkin_at, attendance-calendar upsert (jsonb_set in
 * Express; read-then-write here — same resulting values). No transaction,
 * exactly as the original — EXCEPT the usage-log insert (M5): it runs
 * first, and a unique-violation (PostgREST code 23505) on the
 * (member_id, day) index is caught and reported as already_checked_in
 * instead of erroring, so concurrent double-submits cannot create a
 * duplicate check-in. Returns { already_checked_in: true, checkin_at,
 * membership_id } in that case.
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

  // M5: usage-log insert first — the atomic duplicate guard. A 23505
  // means another request already checked this member in today.
  const usageInsert = await db.from("gym_usage_logs").insert({
    member_id: input.memberId,
    membership_id: membership._id,
    branch_id: input.branchId,
    activity_type: input.activityType || "General Workout",
    checkin_at: nowStr,
    duration_mins: parseInt(String(input.durationMins || 60), 10),
    logged_by_provider_id: input.providerId ?? null,
  });
  if (usageInsert.error) {
    if (isUniqueViolation(usageInsert.error)) {
      const startOfToday = new Date(now.getFullYear(), now.getMonth(), now.getDate());
      const { data: existing } = await db
        .from("gym_usage_logs")
        .select("checkin_at")
        .eq("member_id", input.memberId)
        .gte("checkin_at", startOfToday.toISOString())
        .limit(1)
        .maybeSingle();
      return {
        already_checked_in: true,
        checkin_at: (existing as { checkin_at?: string } | null)?.checkin_at ?? nowStr,
        membership_id: membership._id,
      };
    }
    throw new ApiError(usageInsert.error.message, 500);
  }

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
 *
 * H9: the stored pass_code is ONLY the SHA-256 hash of the plaintext code
 * (see claimMemberGuestPass), so the presented code is hashed first and
 * looked up by hash. The redeem is ATOMIC: the UPDATE is conditional on
 * status='issued' AND the scheduled_date being today — it affects 0 rows
 * when the pass was already redeemed (or is for another day), and that
 * fails the redeem, so two concurrent redeems cannot both succeed.
 * A pass is redeemable only on its scheduled date (scheduled_date is
 * stored as the visit date at 00:00 UTC; "today" is the UTC calendar day).
 */
export async function redeemGuestPass(db: Db, passCodeInput: unknown) {
  const code = String(passCodeInput || "").trim().toUpperCase();
  if (!code) throw new Error("Please enter a guest pass code.");
  const codeHash = await hashGuestPassCode(code);

  const { data: pass, error } = await db
    .from("guest_visits")
    .select("*")
    .eq("pass_code", codeHash)
    .maybeSingle();
  if (error) throw new ApiError(error.message, 500);
  if (!pass) throw new Error("Guest pass code not found.");
  if (pass.status === "redeemed") throw new Error("This guest pass has already been redeemed.");
  if (pass.status !== "issued") throw new Error(`Guest pass is ${pass.status}.`);

  // Scheduled-date window: redeemable only on the pass's scheduled day.
  const scheduled = pass.scheduled_date ? new Date(String(pass.scheduled_date)) : null;
  const now = new Date();
  const todayStart = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
  const tomorrowStart = new Date(todayStart.getTime() + 24 * 60 * 60 * 1000);
  if (!scheduled || scheduled < todayStart || scheduled >= tomorrowStart) {
    throw new Error("This guest pass is not valid today.");
  }

  // Atomic redeem: conditional update; 0 rows affected means a concurrent
  // redeem already took it (or the window closed between read and write).
  const nowIsoStr = nowIso();
  const { count, error: updErr } = await db
    .from("guest_visits")
    .update({ status: "redeemed", checked_in_at: nowIsoStr }, { count: "exact" })
    .eq("pass_code", codeHash)
    .eq("status", "issued")
    .gte("scheduled_date", todayStart.toISOString())
    .lt("scheduled_date", tomorrowStart.toISOString());
  if (updErr) throw new ApiError(updErr.message, 500);
  if ((count ?? 0) === 0) {
    throw new Error("This guest pass has already been redeemed.");
  }

  return {
    pass_code: code,
    guest_name: pass.guest_name,
    checked_in_at: nowIsoStr,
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

  // H9: the code is 16 random bytes (>= 128-bit entropy) — no longer
  // derived from member code / date / phone (the old 4-hex-char suffix
  // had 65,536 possibilities and was brute-forceable). Only the SHA-256
  // hash is stored; the plaintext code is returned to the caller ONCE.
  const passCode = generateGuestPassCode();
  const passCodeHash = await hashGuestPassCode(passCode);
  const visitDateStr = String(visit_date || now.toISOString().slice(0, 10));

  const { error } = await db.from("guest_visits").insert({
    pass_code: passCodeHash,
    host_member_id: memberId,
    branch_id: branch._id,
    offer_id: offer_id && isValidUuid(offer_id) ? offer_id : null,
    guest_name: String(guest_name).trim(),
    guest_phone_encrypted: await encryptText(cleanPhone),
    guest_phone_hash: await sha256Hex(cleanPhone),
    guest_phone_last4: cleanPhone.slice(-4),
    scheduled_date: new Date(visitDateStr).toISOString(),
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
    visit_date: visitDateStr,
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
  { full_name, email, phone, goal, height_cm, weight_kg, date_of_birth }: Record<string, unknown>,
) {
  const memberId = toUuid(memberIdStr);
  const current = await db
    .from("members")
    .select("fitness_profile")
    .eq("_id", memberId)
    .maybeSingle();
  if (current.error) throw new ApiError(current.error.message, 500);
  if (!current.data) throw new Error("Member not found.");

  // Validate the DOB up front (when supplied): an invalid value fails
  // the update rather than being merged silently wrong.
  const newDob = date_of_birth !== undefined && date_of_birth !== null &&
      String(date_of_birth).trim() !== ""
    ? validateDateOfBirth(date_of_birth)
    : null;

  const patch: Record<string, unknown> = {};
  if (full_name && typeof full_name === "string" && full_name.trim()) {
    patch.full_name = full_name.trim();
  }
  if (email && typeof email === "string" && email.trim()) {
    patch.email_encrypted = await encryptText(email.trim());
    patch.email_hash = await sha256Hex(email.trim());
  }
  if (phone && typeof phone === "string" && phone.trim()) {
    // L14: strip ALL non-digits, exactly as registration does — stripping
    // only whitespace produced a different phone_hash for the same number.
    const cleanPhone = phone.replace(/\D/g, "").trim();
    patch.phone_encrypted = await encryptText(cleanPhone);
    patch.phone_hash = await sha256Hex(cleanPhone);
    patch.phone_last4 = cleanPhone.slice(-4);
  }
  // fitness_profile is a jsonb sub-document: merge the new fields into the
  // stored object (the old version $set dotted fitness_profile.*).
  if (
    (goal && typeof goal === "string" && goal.trim()) ||
    (height_cm !== undefined && !isNaN(parseInt(String(height_cm), 10))) ||
    (weight_kg !== undefined && !isNaN(parseFloat(String(weight_kg)))) ||
    newDob
  ) {
    const profile = { ...((current.data.fitness_profile ?? {}) as Record<string, unknown>) };
    if (goal && typeof goal === "string" && goal.trim()) profile.goal = goal.trim();
    if (height_cm !== undefined && !isNaN(parseInt(String(height_cm), 10))) {
      profile.height_cm = parseInt(String(height_cm), 10);
    }
    if (weight_kg !== undefined && !isNaN(parseFloat(String(weight_kg)))) {
      profile.weight_kg = parseFloat(String(weight_kg));
    }
    if (newDob) profile.date_of_birth = newDob;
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

/**
 * Set a member's profile photo (migration 009, CMD_UPDATE_MEMBER_PHOTO).
 * The frontend sends the resized photo as base64 JPEG (photo_data);
 * this function decodes + validates it, writes `<member_id>.jpg` to
 * the private bucket (service-role client), and stores the ENCRYPTED
 * path. The server derives the path from the member id — the client
 * never supplies a path, so a caller can never point a member at a
 * photo that is not theirs. Branch scoping follows
 * resendWhatsappMessage (M4): owners bypass, other staff must share
 * a branch with the member via a membership. Returns the updated
 * member row (same columns as updateMemberProfile, plus photo_path,
 * which is ciphertext — the frontend treats non-null as "has photo"
 * and never decodes it).
 */
export async function updateMemberPhoto(
  db: Db,
  memberIdStr: string,
  photoData: unknown,
  caller?: { role: string; branch_ids: string[] } | null,
) {
  if (!isValidUuid(memberIdStr)) throw new ApiError("Member not found.", 404);
  const memberId = String(memberIdStr);
  const bytes = decodePhotoData(photoData);
  const { data: member, error: memberErr } = await db
    .from("members")
    .select("_id")
    .eq("_id", memberId)
    .maybeSingle();
  if (memberErr) throw new ApiError(memberErr.message, 500);
  if (!member) throw new ApiError("Member not found.", 404);

  // M4 branch scoping (owner bypasses; everyone else must share a branch
  // with the member via that member's memberships).
  if (caller && caller.role !== "owner") {
    const { data: memberships, error: memErr } = await db
      .from("memberships")
      .select("home_branch_id")
      .eq("member_id", memberId);
    if (memErr) throw new ApiError(memErr.message, 500);
    const inScope = (memberships ?? []).some((m: Record<string, unknown>) =>
      caller.branch_ids.includes(String(m.home_branch_id))
    );
    if (!inScope) throw new ApiError("Member not found.", 404);
  }

  await storeMemberPhoto(db, memberId, bytes);

  const returningCols =
    "_id, member_code, full_name, email_hash, phone_hash, phone_last4, status, joined_at, last_checkin_at, fitness_profile, photo_path";
  const { data: updated, error } = await db
    .from("members")
    .select(returningCols)
    .eq("_id", memberId)
    .single();
  if (error) throw new ApiError(error.message, 500);
  if (!updated) throw new ApiError("Member not found.", 404);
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
 * prune api_audit_logs older than 24h, neutralise expired registration
 * OTPs (N1 — profiles with must_change_password set whose
 * otp_expires_at has passed get an unusable random Auth password;
 * count reported as expired_otps_neutralised).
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

  // 5. Neutralise expired registration OTPs (N1). Profiles still flagged
  // must_change_password whose otp_expires_at has passed get an unusable
  // random Auth password (generateUnusablePassword — 32 random bytes,
  // never stored anywhere), so the expired OTP stops working even via
  // a direct grant to Supabase Auth, which bypasses the login flow's
  // 403. The member is NOT unlocked by this: must_change_password
  // stays true and staff must re-issue a fresh OTP (reissueMemberOtp).
  // Best-effort per row AND for the step as a whole — a bad row (or a
  // database where migration 006 has not run yet) must never abort
  // the nightly job; failures are only logged and the count stays 0.
  let expiredOtpsNeutralised = 0;
  try {
    const { data: expiredProfiles, error: expErr } = await db
      .from("profiles")
      .select("id")
      .eq("must_change_password", true)
      .lt("otp_expires_at", nowStr);
    if (expErr) throw new ApiError(expErr.message, 500);
    for (const row of (expiredProfiles ?? []) as Array<Record<string, unknown>>) {
      try {
        const { error: pwErr } = await db.auth.admin.updateUserById(
          String(row.id),
          { password: generateUnusablePassword() },
        );
        if (pwErr) throw new Error(pwErr.message);
        expiredOtpsNeutralised++;
      } catch (e) {
        console.error(
          "[CRON] Could not neutralise expired OTP for profile",
          String(row.id),
          e instanceof Error ? e.message : e,
        );
      }
    }
  } catch (e) {
    console.error(
      "[CRON] Expired-OTP neutralisation step failed:",
      e instanceof Error ? e.message : e,
    );
  }

  // 6. Prune the C1 session allowlist (migration 007). Rows whose
  // session GoTrue no longer has (signed out / password changed /
  // expired) plus rows older than 30 days are dropped by
  // prune_app_sessions() (SECURITY DEFINER, service role only) and
  // the count is reported as app_sessions_pruned. Best-effort for the
  // step as a whole — a database where migration 007 has not run yet
  // must never abort the nightly job; failures are only logged and
  // the count stays 0.
  let appSessionsPruned = 0;
  try {
    const { data: prunedSessions, error: sessErr } = await db.rpc("prune_app_sessions");
    if (sessErr) throw new ApiError(sessErr.message, 500);
    appSessionsPruned = typeof prunedSessions === "number" ? prunedSessions : 0;
  } catch (e) {
    console.error(
      "[CRON] app_sessions prune step failed:",
      e instanceof Error ? e.message : e,
    );
  }

  console.log(
    `[CRON] Nightly analytics updated. Expired memberships: ${expiredSubs ?? 0}, audit logs pruned: ${
      pruned ?? 0
    }, expired OTPs neutralised: ${expiredOtpsNeutralised}, app sessions pruned: ${appSessionsPruned}`,
  );

  return {
    expired_memberships_updated: expiredSubs ?? 0,
    expired_members_updated: expiredMembers ?? 0,
    audit_logs_pruned: pruned ?? 0,
    expired_otps_neutralised: expiredOtpsNeutralised,
    app_sessions_pruned: appSessionsPruned,
    snapshot: snapshotDoc,
  };
}
