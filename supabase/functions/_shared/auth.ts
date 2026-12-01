// PulseFit — caller auth + rate limiting + account lockout (Edge Functions).
//
// Auth model (shared contract):
//   * Supabase Auth is the identity store. public.profiles maps an Auth user
//     to a gym role: 'owner' | 'staff' | 'member' | 'kiosk', plus
//     permissions (jsonb), member_id and provider_id.
//   * Express userType was 'staff' (owner / staff / kiosk providers) or
//     'member'. That mapping is preserved here as profile.userType so every
//     registry permission check reads exactly as it did in Express.
//   * Roles / permissions are NEVER read from the request body — only from
//     the verified JWT (auth.getUser) + the profiles row.
//
// Rate limiting (replaces express-rate-limit, which was in-memory per
// process and therefore lost on every restart / across Edge Function
// instances):
//   * DB-backed: one row per FAILED attempt in `login_attempts`
//     (see supabase/migrations/005_login_attempts.sql — columns ip,
//     email, purpose, attempted_at; RLS enabled with no policies, so
//     only the service_role Edge Functions can read/write it).
//     Rows carry a `purpose` ('login' | 'qr-checkin' | 'guest-checkin' |
//     'forgot-password' | 'reissue-otp'), so each anonymous flow has its own
//     5/15-min/IP bucket.
//   * 5 failed attempts / 15 minutes / IP; the 6th attempt is rejected
//     with 429 and 'Too many login attempts. Please try again in 15 minutes.'
//     (same message as the Express limiter). retryAfterMs is the time
//     until the OLDEST attempt in the window ages out, not a full 15 min.
//   * A successful login clears ONLY that identity's (ip, email) rows —
//     never the whole IP's history.
//   * The helpers are wired up by the login Edge Function (C1 fix); the
//     anonymous qr-checkin and guest-checkin paths reuse them with their
//     own purpose. Only failures are recorded, so legitimate bursts of
//     successful check-ins from one IP are never throttled.
//
// Account lockout (same semantics as Express AuthService.login):
//   * 5 failed attempts -> locked 15 minutes. The lockout write is
//     UNCONDITIONAL (AUDIT.md §4.5): locked_until is always written
//     (a timestamp when locking, NULL otherwise), so a stale past
//     locked_until can never block a login.
//   * Members: counters live in members.auth jsonb
//     ({failed_attempts, locked_until, ...}); providers: columns
//     failed_attempts / locked_until on service_providers.

import bcrypt from "bcryptjs";
import type { SupabaseClient } from "@supabase/supabase-js";
import { ApiError } from "./http.ts";
import { getAnonClient, getServiceClient } from "./supabase.ts";

export type GymRole = "owner" | "staff" | "member" | "kiosk";
export type UserType = "staff" | "member";

export interface CallerProfile {
  /** Auth user id (profiles.id). */
  id: string;
  role: GymRole;
  /** 'staff' for owner/staff/kiosk, 'member' for members (Express userType). */
  userType: UserType;
  permissions: Record<string, boolean>;
  /** members._id when role is 'member', else null. */
  member_id: string | null;
  /** service_providers._id when role is owner/staff/kiosk, else null. */
  provider_id: string | null;
  branch_ids: string[];
  /** True when the user must change their (temporary) password on next login (H7). */
  must_change_password?: boolean;
  /**
   * ISO expiry of the registration OTP (N1). Set only for members
   * registered without a supplied password; NULL/undefined = no OTP
   * expiry (owner-supplied password, or a pre-N1 row).
   */
  otp_expires_at?: string | null;
}

/**
 * Options for getCallerProfile. `allowMustChangePassword` exempts the
 * caller from the forced-password-change enforcement — ONLY for flows
 * that exist to clear the flag (login change-password) or for
 * write-only telemetry whose failures are already swallowed
 * (audit-log); see the call sites.
 */
export interface GetCallerProfileOptions {
  allowMustChangePassword?: boolean;
}

/**
 * N1 server-side enforcement of the forced password change. A caller
 * whose profile still has must_change_password set may do NOTHING
 * except change their password (or write an audit row): every
 * authenticated Edge Function resolves its caller through
 * getCallerProfile, which calls this, so the flag cannot be bypassed
 * by calling an API directly with a still-valid session. Throws
 * ApiError 403 with code "password_change_required".
 */
export function enforceNoPendingPasswordChange(
  profile: CallerProfile,
  allowMustChangePassword = false,
): void {
  if (!allowMustChangePassword && profile.must_change_password) {
    throw new ApiError("Password change required.", 403, {
      code: "password_change_required",
    });
  }
}

// ---------------------------------------------------------------------------
// Session allowlist (C1 phase 1 — see supabase/migrations/007_app_sessions.sql).
//
// A direct POST /auth/v1/token?grant_type=password with the public anon
// key returns a valid GoTrue JWT, bypassing the login function entirely.
// The app therefore records every session IT issues (login function
// only) in public.app_sessions, and getCallerProfile rejects any JWT
// whose session_id is not in that table. GoTrue's session_id claim is
// stable across refresh-token grants (verified from the GoTrue source),
// so refreshed app tokens keep working; GoTrue itself deletes the
// session row on sign-out / password change, so a stale allowlist row
// can never resurrect a dead session.
//
// Phase 1 covers Edge Functions (here) and RPCs (_rpc_profile in
// 003_rpc.sql). PostgREST direct reads are NOT gated yet (phase 2:
// add app_session_allowed() to the 62 RLS policies) — a direct-grant
// session can still read its own branch-scoped rows via PostgREST.
// ---------------------------------------------------------------------------

/**
 * Extract the `session_id` claim from a JWT access token (base64url
 * payload decode, NO signature check — callers only ever decode tokens
 * GoTrue minted in this same request, or tokens getUser() already
 * verified). Returns null for a non-JWT string or a token without the
 * claim. Pure — unit-tested directly.
 */
export function decodeJwtSessionId(token: unknown): string | null {
  if (typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    const b64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
    const payload = JSON.parse(atob(padded)) as Record<string, unknown>;
    const sid = payload.session_id;
    return typeof sid === "string" && sid.length > 0 ? sid : null;
  } catch {
    return null;
  }
}

/**
 * Record a session the login function just issued. Upsert on
 * session_id, so a retry re-recording the same session is a no-op.
 * Throws ApiError 500 on a DB error (fail loud: a session that is not
 * recorded is useless — every Edge/RPC call would 401 it — so a
 * missing app_sessions table must surface at login, not silently).
 * The IP is stored only when it parses as an IP (inet column rejects
 * the "unknown" fallback from getClientIp).
 */
export async function recordAppSession(
  service: SupabaseClient,
  userId: string,
  sessionId: string,
  ip: string | null,
): Promise<void> {
  const ipValue = ip && /^[0-9a-fA-F:.]+$/.test(ip) ? ip : null;
  const { error } = await service.from("app_sessions").upsert(
    { session_id: sessionId, user_id: userId, issued_ip: ipValue },
    { onConflict: "session_id" },
  );
  if (error) throw new ApiError(error.message, 500);
}

/**
 * Reject any JWT whose session was not issued by the login function.
 * Throws ApiError 401 "Access denied. Session not issued by the app."
 * when the token carries no session_id, or no app_sessions row exists
 * for (session_id, user_id). A DB error is a 500 (fail loud, never
 * fail open: a broken allowlist lookup must not admit anyone).
 */
export async function assertAppSession(
  service: SupabaseClient,
  userId: string,
  sessionId: string | null,
): Promise<void> {
  if (!sessionId) {
    throw new ApiError("Access denied. Session not issued by the app.", 401);
  }
  const { data, error } = await service
    .from("app_sessions")
    .select("session_id")
    .eq("session_id", sessionId)
    .eq("user_id", userId)
    .maybeSingle();
  if (error) throw new ApiError(error.message, 500);
  if (!data) {
    throw new ApiError("Access denied. Session not issued by the app.", 401);
  }
}

/**
 * Delete all allowlist rows for a user (password change / sign-out).
 * Best-effort, NEVER throws: GoTrue already kills the sessions
 * server-side on both paths, so this is defence-in-depth only (and a
 * stale row is cleaned by the nightly prune); a DB error here must
 * never turn a successful password change into a 500.
 */
export async function revokeAppSessions(
  service: SupabaseClient,
  userId: string,
): Promise<void> {
  try {
    const { error } = await service.from("app_sessions").delete().eq("user_id", userId);
    if (error) {
      console.error("[AUTH] app_sessions revoke failed:", error.message);
    }
  } catch (e) {
    console.error(
      "[AUTH] app_sessions revoke failed:",
      e instanceof Error ? e.message : e,
    );
  }
}

/** Resolve the caller from the Authorization header. 401 when missing/invalid. */
export async function getCallerProfile(
  req: Request,
  options: GetCallerProfileOptions = {},
): Promise<CallerProfile> {
  const anon = getAnonClient(req);
  const { data, error } = await anon.auth.getUser();
  if (error || !data.user) {
    throw new ApiError("Access denied. Missing or invalid token.", 401);
  }
  // C1 phase 1 (session allowlist): the JWT is cryptographically
  // valid, but it must also be one the app issued. A direct-grant
  // session (POST /auth/v1/token with the public anon key) was never
  // recorded in app_sessions, so it 401s here even though getUser()
  // succeeded. The login function's own sign-in action never calls
  // this, so issuing is unaffected; anonymous paths never call it
  // either. A direct-grant holder who tries change-password is
  // rejected and must sign in through the app first — intended.
  const service = getServiceClient();
  const authHeader = req.headers.get("Authorization") ?? "";
  const sessionId = decodeJwtSessionId(authHeader.replace(/^Bearer\s+/i, ""));
  await assertAppSession(service, data.user.id, sessionId);
  const profile = await getProfileByAuthUserId(service, data.user.id);
  // N1: enforced by default; only the exempt call sites pass
  // allowMustChangePassword (see GetCallerProfileOptions).
  enforceNoPendingPasswordChange(profile, options.allowMustChangePassword ?? false);
  return profile;
}

/** Resolve a profiles row by Auth user id. 403 when no gym profile exists. */
export async function getProfileByAuthUserId(
  service: SupabaseClient,
  authUserId: string,
): Promise<CallerProfile> {
  const { data: profile, error: profileError } = await service
    .from("profiles")
    .select("id, role, permissions, member_id, provider_id, branch_ids, must_change_password, otp_expires_at")
    .eq("id", authUserId)
    .maybeSingle();
  if (profileError) throw new ApiError(profileError.message, 500);
  if (!profile) {
    throw new ApiError("Access denied. No gym profile for this user.", 403);
  }
  const role = profile.role as GymRole;
  return {
    id: profile.id as string,
    role,
    userType: role === "member" ? "member" : "staff",
    permissions: (profile.permissions ?? {}) as Record<string, boolean>,
    member_id: (profile.member_id as string | null) ?? null,
    provider_id: (profile.provider_id as string | null) ?? null,
    branch_ids: (profile.branch_ids ?? []) as string[],
    must_change_password: (profile.must_change_password as boolean | undefined) ?? false,
    otp_expires_at: (profile.otp_expires_at as string | null | undefined) ?? null,
  };
}

/** Require one of the given roles (403 otherwise, Express-style message). */
export function requireRole(profile: CallerProfile, roles: GymRole[]): void {
  if (!roles.includes(profile.role)) {
    throw new ApiError(`Access denied. Requires role: ${roles.join(" or ")}.`, 403);
  }
}

/** Require the caller to be staff (owner/staff/kiosk) — Express requireStaffPermission. */
export function requireStaff(profile: CallerProfile): void {
  if (profile.userType !== "staff") {
    throw new ApiError("Staff access required.", 403);
  }
}

/**
 * Require a staff permission flag — mirrors Express
 * requireStaffPermission(permissionKey): 403 'Staff access required.' when
 * not staff, 403 'Missing permission: <key>' when the flag is not true.
 */
export function requirePermission(profile: CallerProfile, permissionKey: string): void {
  requireStaff(profile);
  if (!profile.permissions || profile.permissions[permissionKey] !== true) {
    throw new ApiError("Missing permission: " + permissionKey, 403);
  }
}

/** Require the caller to be a member (Express 'Members only.' / 'Member access only.'). */
export function requireMember(profile: CallerProfile): void {
  if (profile.userType !== "member") {
    throw new ApiError("Members only.", 403);
  }
}

/** The id the Express JWT carried: the member _id for members, the provider _id for staff. */
export function callerEntityId(profile: CallerProfile): string {
  return profile.userType === "member" ? (profile.member_id as string) : (profile.provider_id as string);
}

// ---------------------------------------------------------------------------
// Rate limiting (DB-backed, 5 attempts / 15 min / IP)
// ---------------------------------------------------------------------------

export const LOGIN_RATE_LIMIT_MAX = 5;
export const LOGIN_RATE_LIMIT_WINDOW_MS = 15 * 60 * 1000;

/** Rate-limit purposes stored in login_attempts.purpose (one bucket per flow). */
export type RateLimitPurpose = "login" | "qr-checkin" | "guest-checkin" | "forgot-password" | "reissue-otp" | "reset-password";

/**
 * Client IP, least-spoofable first: cf-connecting-ip / x-real-ip are set
 * by the edge proxy, so they win when present. x-forwarded-for is only
 * trusted for its LAST hop (added by the closest proxy); the first hop is
 * client-controlled and must never be used.
 */
export function getClientIp(req: Request): string {
  const cf = req.headers.get("cf-connecting-ip");
  if (cf && cf.trim()) return cf.trim();
  const real = req.headers.get("x-real-ip");
  if (real && real.trim()) return real.trim();
  const forwarded = req.headers.get("x-forwarded-for");
  if (forwarded) {
    const hops = forwarded.split(",").map((h) => h.trim()).filter(Boolean);
    if (hops.length > 0) return hops[hops.length - 1];
  }
  return "unknown";
}

/**
 * Pure helper: milliseconds until the OLDEST attempt still inside the
 * window ages out (window start + 15 min − now). A caller who just hit
 * the limit waits only for that oldest row to expire, not a full 15 min.
 */
export function computeRetryAfterMs(
  oldestAttemptAt: string | null | undefined,
  nowMs: number = Date.now(),
): number {
  if (!oldestAttemptAt) return 0;
  const remaining = new Date(oldestAttemptAt).getTime() + LOGIN_RATE_LIMIT_WINDOW_MS - nowMs;
  return remaining > 0 ? remaining : 0;
}

/**
 * Returns { allowed: true } or { allowed: false, retryAfterMs }.
 * Old rows are pruned opportunistically (fire-and-forget). Only FAILED
 * attempts are ever recorded (callers record on failure only), so a
 * legitimate burst of successful check-ins from one IP is never throttled.
 */
export async function checkRateLimit(
  service: SupabaseClient,
  ip: string,
  purpose: RateLimitPurpose = "login",
): Promise<{ allowed: boolean; retryAfterMs: number }> {
  const windowStart = new Date(Date.now() - LOGIN_RATE_LIMIT_WINDOW_MS).toISOString();
  // Best-effort prune of rows outside the window.
  service.from("login_attempts").delete().lt("attempted_at", windowStart).then(
    () => {},
    () => {},
  );
  const { data, error } = await service
    .from("login_attempts")
    .select("attempted_at")
    .eq("ip", ip)
    .eq("purpose", purpose)
    .gte("attempted_at", windowStart)
    .order("attempted_at", { ascending: true });
  if (error) throw new ApiError(error.message, 500);
  const rows = data ?? [];
  if (rows.length >= LOGIN_RATE_LIMIT_MAX) {
    const oldest = (rows[0] as { attempted_at?: string } | null)?.attempted_at ?? null;
    return { allowed: false, retryAfterMs: computeRetryAfterMs(oldest) };
  }
  return { allowed: true, retryAfterMs: 0 };
}

/** Record one FAILED attempt for (ip, purpose). Never throws for a missing table row. */
export async function recordRateLimitAttempt(
  service: SupabaseClient,
  ip: string,
  purpose: RateLimitPurpose,
  email?: string | null,
): Promise<void> {
  const { error } = await service.from("login_attempts").insert({
    ip,
    email: email ?? null,
    purpose,
    attempted_at: new Date().toISOString(),
  });
  if (error) throw new ApiError(error.message, 500);
}

/**
 * Clear the rate-limit rows for ONE identity only: the (ip, email,
 * purpose) rows. A successful login must never wipe the whole IP's
 * history (other users behind the same NAT keep their own counters).
 */
export async function clearRateLimitAttempts(
  service: SupabaseClient,
  ip: string,
  purpose: RateLimitPurpose,
  email: string,
): Promise<void> {
  await service
    .from("login_attempts")
    .delete()
    .eq("ip", ip)
    .eq("purpose", purpose)
    .eq("email", email)
    .then(
      () => {},
      () => {},
    );
}

/** Login-purpose wrapper for checkRateLimit. */
export async function checkLoginRateLimit(
  service: SupabaseClient,
  ip: string,
): Promise<{ allowed: boolean; retryAfterMs: number }> {
  return await checkRateLimit(service, ip, "login");
}

/**
 * Login-purpose attempt recorder (kept for callers written against the
 * old helper). A success clears ONLY this identity's rows (see
 * clearRateLimitAttempts); a failure inserts one row for (ip, email).
 */
export async function recordLoginAttempt(
  service: SupabaseClient,
  ip: string,
  success: boolean,
  email?: string | null,
): Promise<void> {
  if (success) {
    if (email) await clearRateLimitAttempts(service, ip, "login", email);
    return;
  }
  await recordRateLimitAttempt(service, ip, "login", email);
}

/** Throw the Express 429 message when the IP is over the limit. */
export function assertLoginRateLimit(result: { allowed: boolean; retryAfterMs?: number }): void {
  if (!result.allowed) {
    throw new ApiError(
      "Too many login attempts. Please try again in 15 minutes.",
      429,
      { retry_after_ms: result.retryAfterMs ?? LOGIN_RATE_LIMIT_WINDOW_MS },
    );
  }
}

// ---------------------------------------------------------------------------
// Account lockout (5 failed attempts -> locked 15 min)
// ---------------------------------------------------------------------------

export const MAX_LOGIN_ATTEMPTS = 5;
export const LOCKOUT_MS = 15 * 60 * 1000;

function lockoutRemaining(lockedUntil: string | Date | null | undefined): number {
  if (!lockedUntil) return 0;
  const remaining = new Date(lockedUntil).getTime() - Date.now();
  return remaining > 0 ? remaining : 0;
}

export function lockoutMessage(lockedUntil: string | Date | null | undefined): string {
  const minsLeft = Math.ceil(lockoutRemaining(lockedUntil) / 60000);
  return `Account temporarily locked. Try again in ${minsLeft} minute(s).`;
}

export function isLocked(lockedUntil: string | Date | null | undefined): boolean {
  return lockoutRemaining(lockedUntil) > 0;
}

// --- Members (counters in members.auth jsonb) ---

export interface MemberAuthRow {
  _id: string;
  auth: Record<string, unknown>;
}

/** Increment the member's failed_attempts; lock 15 min at 5. Unconditional write. */
export async function recordMemberFailedLogin(
  service: SupabaseClient,
  member: MemberAuthRow,
): Promise<number> {
  const auth = { ...(member.auth ?? {}) };
  const nextAttempts = ((auth.failed_attempts as number | undefined) ?? 0) + 1;
  auth.failed_attempts = nextAttempts;
  auth.locked_until = nextAttempts >= MAX_LOGIN_ATTEMPTS
    ? new Date(Date.now() + LOCKOUT_MS).toISOString()
    : null;
  const { error } = await service.from("members").update({ auth }).eq("_id", member._id);
  if (error) throw new ApiError(error.message, 500);
  return nextAttempts;
}

/** Reset the member's lockout counters after a successful login. */
export async function resetMemberLockout(
  service: SupabaseClient,
  member: MemberAuthRow,
): Promise<void> {
  const auth = { ...(member.auth ?? {}), failed_attempts: 0, locked_until: null };
  const { error } = await service.from("members").update({ auth }).eq("_id", member._id);
  if (error) throw new ApiError(error.message, 500);
}

// --- Providers (failed_attempts / locked_until columns) ---

export interface ProviderAuthRow {
  _id: string;
  failed_attempts?: number | null;
  locked_until?: string | null;
}

/** Increment the provider's failed_attempts; lock 15 min at 5. Unconditional write. */
export async function recordProviderFailedLogin(
  service: SupabaseClient,
  provider: ProviderAuthRow,
): Promise<number> {
  const nextAttempts = (provider.failed_attempts ?? 0) + 1;
  const lockedUntil = nextAttempts >= MAX_LOGIN_ATTEMPTS
    ? new Date(Date.now() + LOCKOUT_MS).toISOString()
    : null;
  const { error } = await service
    .from("service_providers")
    .update({ failed_attempts: nextAttempts, locked_until: lockedUntil })
    .eq("_id", provider._id);
  if (error) throw new ApiError(error.message, 500);
  return nextAttempts;
}

/** Reset the provider's lockout counters after a successful login. */
export async function resetProviderLockout(
  service: SupabaseClient,
  provider: ProviderAuthRow,
): Promise<void> {
  const { error } = await service
    .from("service_providers")
    .update({ failed_attempts: 0, locked_until: null, last_login_at: new Date().toISOString() })
    .eq("_id", provider._id);
  if (error) throw new ApiError(error.message, 500);
}

/** bcrypt compare (timing-safe dummy compare kept for unknown emails is the caller's job). */
export async function verifyPassword(plain: string, hash: string): Promise<boolean> {
  return await bcrypt.compare(plain, hash);
}

// ---------------------------------------------------------------------------
// Forced password change (H7) + registration-OTP expiry (N1)
// ---------------------------------------------------------------------------

/**
 * Best-effort set/clear of profiles.otp_expires_at (N1). NEVER throws:
 * the column is added by migration 006; on a database where it has not
 * been applied yet the update fails and is only logged, so registration
 * / re-issue keep working. Mirrors setMustChangePassword. Callers must
 * not depend on the return value.
 */
export async function setOtpExpiry(
  service: SupabaseClient,
  authUserId: string,
  expiresAt: string | null,
): Promise<void> {
  try {
    const { error } = await service
      .from("profiles")
      .update({ otp_expires_at: expiresAt })
      .eq("id", authUserId);
    if (error) {
      console.error(
        "[AUTH] otp_expires_at update failed (column may not exist yet):",
        error.message,
      );
    }
  } catch (e) {
    console.error(
      "[AUTH] otp_expires_at update failed (column may not exist yet):",
      e instanceof Error ? e.message : e,
    );
  }
}

/**
 * Best-effort clear of BOTH forced-password-change markers (N1):
 * profiles.must_change_password = false AND otp_expires_at = NULL.
 * Used on every successful password change (change-password and
 * reset-password flows). NEVER throws. Tries the combined update
 * first; if that fails (e.g. otp_expires_at does not exist yet on a
 * pre-migration-006 database) it falls back to clearing
 * must_change_password alone, so the flag can never be left set by a
 * missing column.
 */
export async function clearForcedPasswordChange(
  service: SupabaseClient,
  authUserId: string,
): Promise<void> {
  try {
    const { error } = await service
      .from("profiles")
      .update({ must_change_password: false, otp_expires_at: null })
      .eq("id", authUserId);
    if (error) {
      console.error(
        "[AUTH] forced-password-change clear failed, falling back to the flag alone:",
        error.message,
      );
      await setMustChangePassword(service, authUserId, false);
    }
  } catch (e) {
    console.error(
      "[AUTH] forced-password-change clear failed, falling back to the flag alone:",
      e instanceof Error ? e.message : e,
    );
    await setMustChangePassword(service, authUserId, false);
  }
}

/**
 * Best-effort set/clear of profiles.must_change_password. NEVER throws:
 * the column is added by migration 002 (H7 fix); on a database where it
 * has not been applied yet the update fails and is only logged, so seed /
 * registration keep working. Callers must not depend on the return value.
 */
export async function setMustChangePassword(
  service: SupabaseClient,
  authUserId: string,
  value: boolean,
): Promise<void> {
  try {
    const { error } = await service
      .from("profiles")
      .update({ must_change_password: value })
      .eq("id", authUserId);
    if (error) {
      console.error(
        "[AUTH] must_change_password update failed (column may not exist yet):",
        error.message,
      );
    }
  } catch (e) {
    console.error(
      "[AUTH] must_change_password update failed (column may not exist yet):",
      e instanceof Error ? e.message : e,
    );
  }
}
