// PulseFit — generic command dispatcher Edge Function.
//
// POST /functions/v1/command  { code, params }
// (also accepts { commandCode, params } — the Express gateway's field name.)
//
// Authenticated, except CMD_GUEST_CHECKIN (see below). Response envelope is
// the Express /api/command shape:
//   * 200 { success: true, commandCode, timestamp, data }
//   * err { success: false, error } with the handler's status code.
// Every execution is audit-logged (type 'command', fire-and-forget).
//
// COMMAND_REGISTRY whitelist — validation and permission checks copied
// from server.js lines 136-395. Unknown codes -> 400
// 'Invalid or unregistered commandCode: "<code>"'.
//
// CMD_ADD_MEMBER and CMD_RENEW_MEMBERSHIP: handled HERE, inline, through
// the same shared service functions as the dedicated register-member /
// renew-member functions (no cross-function HTTP call). This is the
// documented choice: one code path, same validation, same response data.
//
// CMD_REISSUE_MEMBER_OTP: staff with can_manage_billing re-issues a fresh
// registration OTP for a member whose OTP expired (or was lost) before
// first login. N1: service.reissueMemberOtp mints a new 6-digit OTP, sets
// it as the Auth password (killing the old one), refreshes
// profiles.otp_expires_at to now + REGISTRATION_OTP_TTL_SECONDS (7 days
// by default), keeps must_change_password = true, and resets the lockout
// counters. Returns { ok, otp, otp_expires_at } so the owner can send it
// on WhatsApp. Rate-limited per IP under purpose 'reissue-otp' (5 failed
// attempts / 15 min / IP; only failures consume budget).
//
// N1 — forced password change is now enforced server-side in
// getCallerProfile: any authenticated caller whose profile still has
// must_change_password set gets 403 { code: "password_change_required" }
// from every command EXCEPT login change-password and audit-log (which
// are exempt by design — see those functions). That includes staff
// running commands here: change the password first.
//
// CMD_UPDATE_MEMBER_PHOTO: staff with can_manage_billing records a
// member's new profile photo (migration 009). The frontend sends the
// resized photo as base64 JPEG (photo_data); the server validates it
// (JPEG magic bytes, <= 1 MB), writes `<member_id>.jpg` to the
// private bucket, and stores the encrypted path. The server derives
// the path from the member id — the client never supplies a path —
// and non-owners are branch-scoped (M4 pattern). Returns the updated
// member row.
//
// CMD_GUEST_CHECKIN: ANONYMOUS — the frontend calls it with no
// Authorization header because the guest pass code IS the credential
// (old POST /api/kiosk/guest-checkin -> redeemGuestPass). Auth is skipped
// for this code only; every other code requires a caller profile.
// Returns { message: 'Guest pass redeemed', pass_code, guest_name,
// checked_in_at } inside `data`; errors are 400, as the old route did.
// This is separate from CMD_CLAIM_GUEST_PASS (a signed-in member claiming
// a pass for a guest).

import { ApiError, errorResponse, handleOptions, isValidUuid, jsonResponse, parseJsonBody } from "../_shared/http.ts";
import {
  callerEntityId,
  checkRateLimit,
  getCallerProfile,
  getClientIp,
  recordRateLimitAttempt,
  requirePermission,
  type CallerProfile,
} from "../_shared/auth.ts";
import { recordAudit } from "../_shared/audit.ts";
import { getServiceClient } from "../_shared/supabase.ts";
import {
  assignMemberDietChart,
  claimMemberGuestPass,
  createClubEvent,
  createClubOffer,
  createMaintenanceNotice,
  createMemberWithMembership,
  createMembershipPlan,
  deleteMemberDietChart,
  logExpiryReminder,
  logMemberSelfAttendance,
  redeemGuestPass,
  registerMemberForEvent,
  reissueMemberOtp,
  renewMemberSubscription,
  syncExpiredMemberStatuses,
  updateMemberPhoto,
  updateMemberProfile,
  updateMemberSubscription,
  updateMembershipPlan,
} from "../_shared/service.ts";
import type { SupabaseClient } from "@supabase/supabase-js";

type Db = SupabaseClient;
type Params = Record<string, unknown>;

/** Recursively convert Dates to ISO strings (Express QueryService.normalize). */
function normalize(value: unknown): unknown {
  if (value === null || value === undefined) return value;
  if (value instanceof Date) return value.toISOString();
  if (Array.isArray(value)) return value.map((item) => normalize(item));
  if (typeof value === "object") {
    const cleaned: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      cleaned[k] = normalize(v);
    }
    return cleaned;
  }
  return value;
}

interface RegistryEntry {
  userType: "staff" | "member" | null;
  permission: string | null;
  /** null userType + null permission + anonymous=true skips auth entirely. */
  anonymous?: boolean;
  /**
   * `ip` is the caller's client IP (4th arg, dispatcher-supplied) —
   * only handlers that rate-limit themselves (CMD_REISSUE_MEMBER_OTP)
   * use it; the rest ignore it.
   */
  handler: (db: Db, params: Params, profile: CallerProfile | null, ip?: string) => Promise<unknown>;
}

const err400 = (message: string) => new ApiError(message, 400);

const COMMAND_REGISTRY: Record<string, RegistryEntry> = {
  CMD_ADD_MEMBER: {
    userType: "staff",
    permission: "can_manage_billing",
    handler: async (db, params, profile) => {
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
        created_by: profile ? callerEntityId(profile) : null,
      };
      // OTP: no password supplied (the owner form leaves it blank and the
      // frontend deletes the blank field) -> createMemberWithMembership
      // generates a 6-digit OTP server-side and uses it as the temporary
      // Auth password. A supplied password is used as before.
      if (!cleanData.full_name || !cleanData.email || cleanData.phone.length < 4) {
        throw err400("Full name, email, and valid phone number are required.");
      }
      if (!isValidUuid(cleanData.plan_id) || !isValidUuid(cleanData.home_branch_id)) {
        throw err400("Valid plan_id and home_branch_id are required.");
      }
      return await createMemberWithMembership(db, cleanData);
    },
  },

  CMD_RENEW_MEMBERSHIP: {
    userType: "staff",
    permission: "can_manage_billing",
    handler: async (db, params, profile) => {
      if (!isValidUuid(params.member_id) || !isValidUuid(params.plan_id)) {
        throw err400("Valid member_id and plan_id are required.");
      }
      return await renewMemberSubscription(db, {
        member_id: String(params.member_id),
        plan_id: String(params.plan_id),
        home_branch_id: typeof params.home_branch_id === "string" ? params.home_branch_id : null,
        payment_mode: String(params.payment_mode || "UPI"),
        auto_renew: params.auto_renew !== undefined ? Boolean(params.auto_renew) : true,
        created_by: profile ? callerEntityId(profile) : null,
      });
    },
  },

  CMD_REISSUE_MEMBER_OTP: {
    userType: "staff",
    permission: "can_manage_billing",
    handler: async (db, params, _profile, ip) => {
      if (!params.member_id || !isValidUuid(params.member_id)) {
        throw err400("Valid member_id is required.");
      }
      // N1: rate-limited per IP inside reissueMemberOtp (purpose
      // 'reissue-otp', 5 failed / 15 min; only failures consume budget).
      return await reissueMemberOtp(db, String(params.member_id), ip ?? "unknown");
    },
  },

  CMD_UPDATE_MEMBER_PHOTO: {
    userType: "staff",
    permission: "can_manage_billing",
    handler: async (db, params, profile) => {
      if (!params.member_id || !isValidUuid(params.member_id)) {
        throw err400("Valid member_id is required.");
      }
      // The frontend sends the resized photo as base64 JPEG
      // (photo_data); updateMemberPhoto validates it, writes
      // `<member_id>.jpg`, and records the encrypted path. The path
      // is derived server-side from the member id — never accepted
      // from the client — and non-owners are branch-scoped (M4).
      return await updateMemberPhoto(db, String(params.member_id), params.photo_data, {
        role: (profile as CallerProfile).role,
        branch_ids: (profile as CallerProfile).branch_ids,
      });
    },
  },

  CMD_CREATE_PLAN: {
    userType: "staff",
    permission: "can_manage_billing",
    handler: async (db, params) =>
      await createMembershipPlan(db, {
        name: params.name,
        duration_type: params.duration_type,
        price: params.price,
        is_active: params.is_active,
        features: {
          freeze_days_allowed: params.freeze_days_allowed,
          multi_branch_access: params.multi_branch_access,
          pt_sessions_included: params.pt_sessions_included,
        },
      }),
  },

  CMD_UPDATE_PLAN: {
    userType: "staff",
    permission: "can_manage_billing",
    handler: async (db, params) => {
      if (!params.plan_id || !isValidUuid(params.plan_id)) {
        throw err400("Valid plan_id is required.");
      }
      const updatePatch: Record<string, unknown> = {};
      if (params.name !== undefined) updatePatch.name = String(params.name).trim();
      if (params.duration_type !== undefined) updatePatch.duration_type = String(params.duration_type);
      if (params.price !== undefined) updatePatch.price = params.price;
      if (params.is_active !== undefined) updatePatch.is_active = Boolean(params.is_active);
      if (
        params.freeze_days_allowed !== undefined ||
        params.multi_branch_access !== undefined ||
        params.pt_sessions_included !== undefined
      ) {
        updatePatch.features = {
          freeze_days_allowed: parseInt(String(params.freeze_days_allowed || 0), 10),
          multi_branch_access: Boolean(params.multi_branch_access),
          pt_sessions_included: parseInt(String(params.pt_sessions_included || 0), 10),
        };
      }
      return await updateMembershipPlan(db, String(params.plan_id), updatePatch);
    },
  },

  CMD_CLAIM_GUEST_PASS: {
    userType: "member",
    permission: null,
    handler: async (db, params, profile) => {
      const guestName = String(params.guest_name || "").trim();
      const guestPhone = String(params.guest_phone || "").trim();
      if (!guestName || !guestPhone) {
        throw err400("Guest name and phone number are required.");
      }
      return await claimMemberGuestPass(db, callerEntityId(profile as CallerProfile), {
        offer_id: params.offer_id && isValidUuid(params.offer_id) ? String(params.offer_id) : null,
        guest_name: guestName,
        guest_phone: guestPhone,
        visit_date: typeof params.visit_date === "string"
          ? params.visit_date
          : new Date().toISOString().slice(0, 10),
      });
    },
  },

  CMD_GUEST_CHECKIN: {
    userType: null,
    permission: null,
    anonymous: true,
    handler: async (db, params) => {
      const result = await redeemGuestPass(db, params.pass_code);
      return { message: "Guest pass redeemed", ...result };
    },
  },

  CMD_DELETE_DIET_CHART: {
    userType: "staff",
    permission: "can_view_analytics",
    handler: async (db, params) => {
      if (!params.diet_chart_id || !isValidUuid(params.diet_chart_id)) {
        throw err400("Valid diet_chart_id is required.");
      }
      return await deleteMemberDietChart(db, String(params.diet_chart_id));
    },
  },

  CMD_LOG_EXPIRY_REMINDER: {
    userType: "staff",
    permission: "can_view_analytics",
    handler: async (db, params, profile) => {
      if (!isValidUuid(params.member_id) || !isValidUuid(params.membership_id)) {
        throw err400("Valid member_id and membership_id are required.");
      }
      return await logExpiryReminder(db, callerEntityId(profile as CallerProfile), {
        member_id: params.member_id,
        membership_id: params.membership_id,
        channel: String(params.channel || "whatsapp"),
        delivery_status: String(params.delivery_status || "sent"),
        follow_up_outcome: String(params.follow_up_outcome || "contacted"),
        notes: String(params.notes || ""),
        trigger_window: String(params.trigger_window || "14_days"),
      });
    },
  },

  CMD_MEMBER_CHECKIN: {
    userType: "member",
    permission: null,
    handler: async (db, params, profile) => {
      if (!params.branch_id || !isValidUuid(params.branch_id)) {
        throw err400("Valid branch_id is required.");
      }
      return await logMemberSelfAttendance(db, {
        memberId: callerEntityId(profile as CallerProfile),
        branch_id: String(params.branch_id),
        activity_type: String(params.activity_type || "qr_checkin"),
      });
    },
  },

  CMD_REGISTER_EVENT: {
    userType: "member",
    permission: null,
    handler: async (db, params, profile) => {
      if (!params.event_id || !isValidUuid(params.event_id)) {
        throw err400("Valid event_id is required.");
      }
      return await registerMemberForEvent(db, callerEntityId(profile as CallerProfile), String(params.event_id));
    },
  },

  CMD_UPDATE_MY_PROFILE: {
    userType: "member",
    permission: null,
    handler: async (db, params, profile) =>
      await updateMemberProfile(db, callerEntityId(profile as CallerProfile), {
        full_name: params.full_name,
        email: params.email,
        phone: params.phone,
        goal: params.goal,
        height_cm: params.height_cm,
        weight_kg: params.weight_kg,
        date_of_birth: params.date_of_birth,
      }),
  },

  CMD_CREATE_EVENT: {
    userType: "staff",
    permission: "can_view_analytics",
    handler: async (db, params) => {
      if (!isValidUuid(params.branch_id) || !params.title || !params.event_date) {
        throw err400("Valid branch_id, title, and event_date are required.");
      }
      return await createClubEvent(db, params);
    },
  },

  CMD_CREATE_OFFER: {
    userType: "staff",
    permission: "can_view_analytics",
    handler: async (db, params) => {
      if (!isValidUuid(params.branch_id) || !params.title || !params.valid_until) {
        throw err400("Valid branch_id, title, and valid_until are required.");
      }
      return await createClubOffer(db, params);
    },
  },

  CMD_CREATE_NOTICE: {
    userType: "staff",
    permission: "can_view_analytics",
    handler: async (db, params) => {
      if (!isValidUuid(params.branch_id) || !params.title || !params.schedule_window) {
        throw err400("Valid branch_id, title, and schedule_window are required.");
      }
      return await createMaintenanceNotice(db, params);
    },
  },

  CMD_ASSIGN_DIET_CHART: {
    userType: "staff",
    permission: "can_view_analytics",
    handler: async (db, params, profile) => {
      if (!isValidUuid(params.member_id) || !params.title) {
        throw err400("Valid member_id and title are required.");
      }
      return await assignMemberDietChart(db, callerEntityId(profile as CallerProfile), params);
    },
  },

  CMD_TOGGLE_AUTO_RENEW: {
    userType: "member",
    permission: null,
    handler: async (db, params, profile) =>
      await updateMemberSubscription(db, callerEntityId(profile as CallerProfile), Boolean(params.auto_renew)),
  },

  CMD_SYNC_EXPIRED_MEMBERS: {
    userType: "staff",
    permission: "can_view_analytics",
    handler: async (db) => await syncExpiredMemberStatuses(db),
  },
};

Deno.serve(async (req: Request) => {
  const options = handleOptions(req);
  if (options) return options;
  let service: SupabaseClient | null = null;
  let commandCode = "UNKNOWN";
  let userId: string | null = null;
  const ip = getClientIp(req);
  try {
    if (req.method !== "POST") {
      throw new ApiError("Method not allowed.", 405);
    }
    service = getServiceClient();
    const body = await parseJsonBody<Record<string, unknown>>(req);
    commandCode = String(body.code ?? body.commandCode ?? "UNKNOWN");
    const params = (body.params ?? {}) as Params;
    if (params === null || typeof params !== "object" || Array.isArray(params)) {
      throw err400('Field "params" must be a JSON object.');
    }
    const entry = COMMAND_REGISTRY[commandCode];
    if (!entry) {
      throw err400(`Invalid or unregistered commandCode: "${commandCode || "missing"}"`);
    }

    // CMD_GUEST_CHECKIN is anonymous (the pass code is the credential).
    // Every other code requires an authenticated caller profile.
    let profile: CallerProfile | null = null;
    if (!entry.anonymous) {
      profile = await getCallerProfile(req);
      userId = profile.id;
      if (entry.userType && profile.userType !== entry.userType) {
        throw new ApiError(
          `Access denied. Command ${commandCode} requires userType: ${entry.userType}`,
          403,
        );
      }
      if (entry.permission) {
        requirePermission(profile, entry.permission);
      }
    } else if (commandCode === "CMD_GUEST_CHECKIN") {
      // H9: the anonymous guest-checkin path is rate-limited per IP
      // (login_attempts, purpose 'guest-checkin'): 5 failed attempts /
      // 15 min / IP -> 429. Only failures are recorded (see the catch
      // below), so a busy kiosk redeeming real passes is never throttled.
      const rate = await checkRateLimit(service, ip, "guest-checkin");
      if (!rate.allowed) {
        throw new ApiError("Too many guest check-in attempts. Please try again in 15 minutes.", 429, {
          retry_after_ms: rate.retryAfterMs,
        });
      }
    }

    const rawResult = await entry.handler(service, params, profile, ip);
    const data = normalize(rawResult);
    await recordAudit(service, { type: "command", code: commandCode, statusCode: 200, userId });
    return jsonResponse(req, {
      success: true,
      commandCode,
      timestamp: new Date().toISOString(),
      data,
    }, 200);
  } catch (err) {
    const statusCode = err instanceof ApiError ? err.statusCode : 400;
    if (service) {
      // H9: a failed anonymous guest check-in counts once toward the
      // per-IP limit (429s themselves are never recorded).
      if (commandCode === "CMD_GUEST_CHECKIN" && statusCode !== 429) {
        try {
          await recordRateLimitAttempt(service, ip, "guest-checkin");
        } catch (_e) {
          // Never let the rate-limit bookkeeping mask the real error.
        }
      }
      await recordAudit(service, { type: "command", code: commandCode, statusCode, userId });
    }
    if (err instanceof ApiError) {
      return jsonResponse(req, { success: false, error: err.message, ...(err.details ?? {}) }, err.statusCode);
    }
    return errorResponse(req, err);
  }
});
