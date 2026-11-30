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
//   * DB-backed: one row per login attempt in `login_attempts`
//     (see _shared/rate_limit_table.sql — apply it as a migration).
//   * 5 attempts / 15 minutes / IP; the 6th attempt is rejected with 429
//     and 'Too many login attempts. Please try again in 15 minutes.'
//     (same message as the Express limiter).
//   * A successful login clears the IP's rows.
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
}

/** Resolve the caller from the Authorization header. 401 when missing/invalid. */
export async function getCallerProfile(req: Request): Promise<CallerProfile> {
  const anon = getAnonClient(req);
  const { data, error } = await anon.auth.getUser();
  if (error || !data.user) {
    throw new ApiError("Access denied. Missing or invalid token.", 401);
  }
  const service = getServiceClient();
  const { data: profile, error: profileError } = await service
    .from("profiles")
    .select("id, role, permissions, member_id, provider_id, branch_ids")
    .eq("id", data.user.id)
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
// Login rate limiting (DB-backed, 5 attempts / 15 min / IP)
// ---------------------------------------------------------------------------

export const LOGIN_RATE_LIMIT_MAX = 5;
export const LOGIN_RATE_LIMIT_WINDOW_MS = 15 * 60 * 1000;

export function getClientIp(req: Request): string {
  const forwarded = req.headers.get("x-forwarded-for");
  if (forwarded) return forwarded.split(",")[0].trim();
  return (
    req.headers.get("cf-connecting-ip") ??
    req.headers.get("x-real-ip") ??
    "unknown"
  );
}

/**
 * Returns { allowed: true } or { allowed: false, retryAfterMs }.
 * Old rows are pruned opportunistically (fire-and-forget).
 */
export async function checkLoginRateLimit(
  service: SupabaseClient,
  ip: string,
): Promise<{ allowed: boolean; retryAfterMs: number }> {
  const windowStart = new Date(Date.now() - LOGIN_RATE_LIMIT_WINDOW_MS).toISOString();
  // Best-effort prune of rows outside the window.
  service.from("login_attempts").delete().lt("attempted_at", windowStart).then(
    () => {},
    () => {},
  );
  const { count, error } = await service
    .from("login_attempts")
    .select("*", { count: "exact", head: true })
    .eq("ip", ip)
    .gte("attempted_at", windowStart);
  if (error) throw new ApiError(error.message, 500);
  if ((count ?? 0) >= LOGIN_RATE_LIMIT_MAX) {
    return { allowed: false, retryAfterMs: LOGIN_RATE_LIMIT_WINDOW_MS };
  }
  return { allowed: true, retryAfterMs: 0 };
}

/** Record one login attempt for the IP. A success clears the IP's history. */
export async function recordLoginAttempt(
  service: SupabaseClient,
  ip: string,
  success: boolean,
): Promise<void> {
  if (success) {
    await service.from("login_attempts").delete().eq("ip", ip).then(
      () => {},
      () => {},
    );
    return;
  }
  const { error } = await service.from("login_attempts").insert({
    ip,
    attempted_at: new Date().toISOString(),
    success: false,
  });
  if (error) throw new ApiError(error.message, 500);
}

/** Throw the Express 429 message when the IP is over the limit. */
export function assertLoginRateLimit(result: { allowed: boolean }): void {
  if (!result.allowed) {
    throw new ApiError("Too many login attempts. Please try again in 15 minutes.", 429);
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
