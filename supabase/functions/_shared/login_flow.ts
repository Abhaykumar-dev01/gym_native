// PulseFit — login flow (shared by the login Edge Function and its tests).
//
// Split out of functions/login/index.ts so the flow is unit-testable
// WITHOUT importing the handler module (whose top-level Deno.serve()
// would try to bind a port under `deno test`). The handler itself is a
// thin wrapper in login/index.ts.
//
// Flow (C1): per-IP rate limit -> identity lookup + lockout check ->
// anon-client signInWithPassword -> lockout reset + session return.
// See login/index.ts for the full contract.

import type { SupabaseClient } from "@supabase/supabase-js";
import { ApiError } from "./http.ts";
import {
  assertLoginRateLimit,
  checkLoginRateLimit,
  getProfileByAuthUserId,
  isLocked,
  lockoutMessage,
  recordLoginAttempt,
  recordMemberFailedLogin,
  recordProviderFailedLogin,
  resetMemberLockout,
  resetProviderLockout,
  setMustChangePassword,
  type MemberAuthRow,
  type ProviderAuthRow,
} from "./auth.ts";
import { sha256Hex } from "./crypto.ts";

export const GENERIC_LOGIN_ERROR = "Invalid email or password.";

type Identity =
  | { kind: "member"; row: MemberAuthRow }
  | { kind: "provider"; row: ProviderAuthRow }
  | null;

/** Look the email up in members first, then service_providers (by email hash). */
async function resolveLoginIdentity(
  service: SupabaseClient,
  email: string,
): Promise<Identity> {
  const emailHash = await sha256Hex(email);
  const { data: member, error: memberErr } = await service
    .from("members")
    .select("_id, auth")
    .eq("email_hash", emailHash)
    .maybeSingle();
  if (memberErr) throw new ApiError(memberErr.message, 500);
  if (member) {
    return {
      kind: "member",
      row: { _id: String(member._id), auth: (member.auth ?? {}) as Record<string, unknown> },
    };
  }
  const { data: provider, error: providerErr } = await service
    .from("service_providers")
    .select("_id, failed_attempts, locked_until")
    .eq("email_hash", emailHash)
    .maybeSingle();
  if (providerErr) throw new ApiError(providerErr.message, 500);
  if (provider) {
    return {
      kind: "provider",
      row: {
        _id: String(provider._id),
        failed_attempts: (provider.failed_attempts as number | null) ?? 0,
        locked_until: (provider.locked_until as string | null) ?? null,
      },
    };
  }
  return null;
}

/**
 * Full login flow (exported for tests — pass real or mocked clients).
 * Returns the session payload on success; throws ApiError otherwise.
 */
export async function processLogin(
  service: SupabaseClient,
  anon: SupabaseClient,
  emailInput: unknown,
  passwordInput: unknown,
  ip: string,
): Promise<Record<string, unknown>> {
  const email = String(emailInput ?? "").trim().toLowerCase();
  const password = String(passwordInput ?? "");
  if (!email || !password) {
    throw new ApiError("Email and password are required.", 400);
  }

  // 1. Per-IP rate limit (failures only are ever recorded).
  const rate = await checkLoginRateLimit(service, ip);
  assertLoginRateLimit(rate);

  // 2. Identity + lockout. A locked account is rejected BEFORE any
  // password is tried, and the rejection records no rate-limit row
  // (no password guess happened).
  const identity = await resolveLoginIdentity(service, email);
  if (identity?.kind === "member") {
    const lockedUntil = (identity.row.auth.locked_until as string | undefined) ?? null;
    if (isLocked(lockedUntil)) {
      throw new ApiError(lockoutMessage(lockedUntil), 403, { locked_until: lockedUntil });
    }
  }
  if (identity?.kind === "provider") {
    const lockedUntil = identity.row.locked_until ?? null;
    if (isLocked(lockedUntil)) {
      throw new ApiError(lockoutMessage(lockedUntil), 403, { locked_until: lockedUntil });
    }
  }

  // 3. Supabase Auth sign-in. Unknown emails take the same path (the
  // call fails there too), so no oracle distinguishes them.
  const { data, error } = await anon.auth.signInWithPassword({ email, password });
  if (error || !data.session || !data.user) {
    await recordLoginAttempt(service, ip, false, email);
    if (identity?.kind === "member") await recordMemberFailedLogin(service, identity.row);
    if (identity?.kind === "provider") await recordProviderFailedLogin(service, identity.row);
    throw new ApiError(GENERIC_LOGIN_ERROR, 401);
  }

  // 4. Success: reset the lockout, clear this identity's rate-limit rows,
  // and return the session + profile for client.auth.setSession().
  if (identity?.kind === "member") await resetMemberLockout(service, identity.row);
  if (identity?.kind === "provider") await resetProviderLockout(service, identity.row);
  await recordLoginAttempt(service, ip, true, email);
  const profile = await getProfileByAuthUserId(service, data.user.id);
  return {
    access_token: data.session.access_token,
    refresh_token: data.session.refresh_token,
    user: data.user,
    profile,
  };
}

/** Change-password flow (exported for tests). Returns { ok: true }. */
export async function processChangePassword(
  service: SupabaseClient,
  authUserId: string,
  newPasswordInput: unknown,
): Promise<{ ok: boolean }> {
  const newPassword = String(newPasswordInput ?? "");
  if (newPassword.length < 8) {
    throw new ApiError("New password must be at least 8 characters.", 400);
  }
  const { error } = await service.auth.admin.updateUserById(authUserId, {
    password: newPassword,
  });
  if (error) throw new ApiError(error.message, 500);
  // H7: the forced change is done — clear the flag (best-effort, never throws).
  await setMustChangePassword(service, authUserId, false);
  return { ok: true };
}
