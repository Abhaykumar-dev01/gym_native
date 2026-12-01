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
//
// N1 — registration-OTP expiry: a member registered without a supplied
// password carries profiles.otp_expires_at = registration + 7 days
// (REGISTRATION_OTP_TTL_SECONDS, default 604800; see service.ts). The
// OTP is NOT valid forever any more: after a successful sign-in,
// processLogin rejects with 403 "Your login OTP has expired…" when
// must_change_password is set and the expiry has passed, and the
// session tokens from that sign-in are dropped, never returned.
// Owner-supplied passwords have otp_expires_at NULL and are unaffected.
// Every successful password change (change-password AND reset-password)
// clears BOTH must_change_password and otp_expires_at, via
// clearForcedPasswordChange in auth.ts. N2: the same change also
// rotates the legacy bcrypt hash in members.auth (and
// service_providers.password_or_pin_hash for providers) — see
// rotateLegacyPasswordHash below. The legacy hash is the anchor that
// makes a reset token single-use: a token is bound to the credential
// in force when it was issued, so it dies the moment the password
// changes by any path (reset, change-password, or staff re-issue).

import bcrypt from "bcryptjs";
import type { SupabaseClient } from "@supabase/supabase-js";
import { ApiError } from "./http.ts";
import {
  assertLoginRateLimit,
  checkLoginRateLimit,
  checkRateLimit,
  clearForcedPasswordChange,
  decodeJwtSessionId,
  getProfileByAuthUserId,
  isLocked,
  lockoutMessage,
  recordAppSession,
  recordLoginAttempt,
  recordMemberFailedLogin,
  recordProviderFailedLogin,
  recordRateLimitAttempt,
  resetMemberLockout,
  resetProviderLockout,
  revokeAppSessions,
  type MemberAuthRow,
  type ProviderAuthRow,
} from "./auth.ts";
import { getInvoiceSigningKey, hmacSha256Hex, sha256Hex, timingSafeEqual } from "./crypto.ts";

export const GENERIC_LOGIN_ERROR = "Invalid email or password.";

/** N1: a registration OTP past its profiles.otp_expires_at. 403, no session. */
export const EXPIRED_OTP_ERROR = "Your login OTP has expired. Ask the front desk for a new one.";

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
  // N1: an expired registration OTP must not yield a session. The
  // password was correct (sign-in succeeded), so no failure is recorded
  // — but the tokens from that sign-in are dropped here, never returned.
  // Only members still flagged must_change_password WITH a set expiry
  // are rejected: owner-supplied passwords have otp_expires_at NULL
  // and sign in fine, as do members who already changed their password
  // (flag false).
  if (profile.must_change_password && profile.otp_expires_at) {
    const expiresAtMs = new Date(profile.otp_expires_at).getTime();
    if (Number.isFinite(expiresAtMs) && expiresAtMs <= Date.now()) {
      throw new ApiError(EXPIRED_OTP_ERROR, 403, { code: "otp_expired" });
    }
  }
  // C1 phase 1 (session allowlist): record the session this login
  // just issued, so getCallerProfile / _rpc_profile() accept it. The
  // session_id claim is decoded from the minted access token (no
  // signature check — GoTrue minted it in this same call). A token
  // without the claim is never recorded (defensive only — GoTrue
  // always issues session_id; the session would 401 on every
  // Edge/RPC call, so a warning is logged for the function logs).
  // This runs AFTER the OTP check above, so an expired OTP's tokens
  // are dropped before any session is recorded.
  const sessionId = decodeJwtSessionId(data.session.access_token);
  if (sessionId) {
    await recordAppSession(service, data.user.id, sessionId, ip);
  } else {
    console.error("[LOGIN] issued access token carries no session_id; session not recorded");
  }
  return {
    access_token: data.session.access_token,
    refresh_token: data.session.refresh_token,
    user: data.user,
    profile,
  };
}

/**
 * Rotate the LEGACY bcrypt hash after a password change (N2 anchor).
 * The Auth password was already updated via the admin API; this keeps
 * the legacy hash in step so it never goes stale AND so outstanding
 * reset tokens die (they are bound to the hash in force at issue time
 * — see issuePasswordResetToken). Members: merge the new hash into
 * members.auth (preserving failed_attempts/locked_until, then reset
 * them exactly as staff re-issue does — a fresh credential clears a
 * lockout). Providers: same for service_providers.password_or_pin_hash
 * (a real column, not jsonb). Either id may be null (a member has no
 * provider row and vice versa); a missing row is skipped silently —
 * the anchor simply has nothing to bind to for that account. Throws
 * ApiError 500 on a DB error (fail loud: a silently stale anchor
 * would leave tokens valid).
 */
async function rotateLegacyPasswordHash(
  service: SupabaseClient,
  memberId: string | null,
  providerId: string | null,
  newPassword: string,
): Promise<void> {
  const password_hash = await bcrypt.hash(newPassword, 10);
  if (memberId) {
    const { data: member, error } = await service
      .from("members")
      .select("_id, auth")
      .eq("_id", memberId)
      .maybeSingle();
    if (error) throw new ApiError(error.message, 500);
    if (member) {
      const auth = {
        ...((member.auth ?? {}) as Record<string, unknown>),
        password_hash,
        failed_attempts: 0,
        locked_until: null,
      };
      const { error: updErr } = await service
        .from("members")
        .update({ auth })
        .eq("_id", memberId);
      if (updErr) throw new ApiError(updErr.message, 500);
    }
  }
  if (providerId) {
    const { error: updErr } = await service
      .from("service_providers")
      .update({ password_or_pin_hash: password_hash, failed_attempts: 0, locked_until: null })
      .eq("_id", providerId);
    if (updErr) throw new ApiError(updErr.message, 500);
  }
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
  // N2: rotate the legacy hash FIRST (so outstanding reset tokens die),
  // then clear the forced-change markers. The caller is exempt from
  // enforcement, so a failure here is retryable, not a lockout.
  const profile = await getProfileByAuthUserId(service, authUserId);
  await rotateLegacyPasswordHash(service, profile.member_id, profile.provider_id, newPassword);
  // C1 phase 1: the old sessions die with the password — drop their
  // allowlist rows too (best-effort; GoTrue already killed the
  // sessions server-side, so a failure here is only logged).
  await revokeAppSessions(service, authUserId);
  // H7/N1: the forced change is done — clear BOTH the flag and the OTP
  // expiry (best-effort, never throws; see clearForcedPasswordChange).
  await clearForcedPasswordChange(service, authUserId);
  return { ok: true };
}

// ---------------------------------------------------------------------------
// Forgot-password + reset-password (member self-service recovery).
//
// The recovery credential is the member's date of birth, stored in
// members.fitness_profile.date_of_birth ("YYYY-MM-DD", validated by
// validateDateOfBirth at registration / profile update). No email is
// involved — members are reached on WhatsApp, not email — and no new
// table or migration is needed: the reset token is STATELESS, an HMAC
// over the member id + expiry, exactly like the invoice-view link
// (same signing key: INVOICE_LINK_SECRET when set, else ENCRYPTION_KEY
// — see getInvoiceSigningKey in crypto.ts; no dedicated RESET_TOKEN_SECRET
// was introduced, so there is no new secret to provision, and rotating
// the invoice key also rotates reset tokens).
//
// Token format: `<member_uuid>.<exp_unix>.<hmac_hex>` where
//   hmac = HMAC-SHA-256(key, "pwd-reset:<member_uuid>.<exp_unix>.<credential_anchor>").
// The "pwd-reset:" domain prefix keeps a reset token from ever verifying
// as an invoice link (or vice versa) even though they share a key.
// TTL is 15 minutes (900 s). N2 — SINGLE-USE via credential binding:
// the anchor is the member's current bcrypt hash
// (members.auth.password_hash, maintained on every password change —
// registration, re-issue, change-password, reset-password). A token is
// bound to the credential in force when it was issued, so it dies the
// moment the password changes by ANY path: a second use after a
// successful reset fails, a token outstanding when the member changes
// their password fails, and a staff re-issue kills outstanding tokens
// too. No token table, no new migration, no new secret: the anchor is
// read from the member row at issue and at verify time. A member with
// no stored hash anchors on "" (consistent at both ends; the first
// password change that writes a hash invalidates such tokens, which
// is the safe direction).
//
// Reset-password is rate-limited per IP under purpose 'reset-password'
// (5 failed attempts / 15 min, same bucket shape as forgot-password):
// only failed TOKEN verifications are recorded, so a legitimate member
// who mistypes their new password is never throttled. After the
// limit, 429 with { retry_after_ms }, like the other actions.
// ---------------------------------------------------------------------------

/** Reset-token lifetime in seconds (15 minutes). */
export const RESET_TOKEN_TTL_SECONDS = 900;

/** The single generic error for every forgot-password mismatch (no oracle). */
export const GENERIC_FORGOT_PASSWORD_ERROR =
  "No member matches that phone number and date of birth.";

/** Issue a stateless password-reset token for a member id.
 * N2: the token is bound to `credentialAnchor` — the member's current
 * bcrypt hash (members.auth.password_hash, "" when none is stored).
 * The anchor is NOT inside the token; it is mixed into the HMAC, so
 * the token format is unchanged and the token dies when the credential
 * changes. `ttlSeconds` is second so existing callers that pass a TTL
 * keep working. */
export async function issuePasswordResetToken(
  memberId: string,
  ttlSeconds: number = RESET_TOKEN_TTL_SECONDS,
  credentialAnchor: string = "",
): Promise<string> {
  const key = getInvoiceSigningKey();
  if (!key) {
    throw new Error("No reset-token signing key configured (INVOICE_LINK_SECRET or ENCRYPTION_KEY).");
  }
  const exp = Math.floor(Date.now() / 1000) + ttlSeconds;
  const sig = await hmacSha256Hex(key, `pwd-reset:${memberId}.${exp}.${credentialAnchor}`);
  return `${memberId}.${exp}.${sig}`;
}

/**
 * Verify a reset token. Returns the member id, or throws a generic
 * ApiError 400 for a malformed, expired, or tampered token (the
 * signature is compared with timingSafeEqual, never `===`). N2: the
 * member row is re-read and the HMAC recomputed against the CURRENT
 * credential anchor, so a token issued before a password change no
 * longer verifies — a second use, or any use after the password
 * changed by any path, fails with the same generic error as an
 * expired/tampered token (the caller never learns why).
 */
export async function verifyPasswordResetToken(
  service: SupabaseClient,
  tokenInput: unknown,
): Promise<string> {
  const token = String(tokenInput ?? "").trim();
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new ApiError("Invalid or expired reset token.", 400);
  }
  const [memberId, expStr, sig] = parts;
  const exp = Number(expStr);
  if (!memberId || !Number.isInteger(exp) || !/^[0-9a-f]{64}$/.test(sig)) {
    throw new ApiError("Invalid or expired reset token.", 400);
  }
  if (Math.floor(Date.now() / 1000) > exp) {
    throw new ApiError("Invalid or expired reset token.", 400);
  }
  const key = getInvoiceSigningKey();
  if (!key) {
    throw new ApiError("Invalid or expired reset token.", 400);
  }
  // N2 anchor: the member's current bcrypt hash. A missing member row
  // (or a member with no stored hash) anchors on "" — consistent with
  // issue time, and a later password change writes a hash, which kills
  // such tokens. A missing row is itself a generic rejection.
  const { data: member, error } = await service
    .from("members")
    .select("_id, auth")
    .eq("_id", memberId)
    .maybeSingle();
  if (error) throw new ApiError(error.message, 500);
  if (!member) {
    throw new ApiError("Invalid or expired reset token.", 400);
  }
  const anchor = String(
    ((member.auth ?? {}) as Record<string, unknown>).password_hash ?? "",
  );
  const expected = await hmacSha256Hex(key, `pwd-reset:${memberId}.${exp}.${anchor}`);
  if (!(await timingSafeEqual(sig, expected))) {
    throw new ApiError("Invalid or expired reset token.", 400);
  }
  return memberId;
}

/**
 * Forgot-password flow (exported for tests). POST { phone, date_of_birth }
 * -> 200 { reset_token, expires_in_seconds: 900 } on a phone+DOB match,
 * else ONE generic 400 that never says which field was wrong. Only
 * mismatches consume the per-IP rate-limit budget.
 */
export async function processForgotPassword(
  service: SupabaseClient,
  phoneInput: unknown,
  dateOfBirthInput: unknown,
  ip: string,
): Promise<{ reset_token: string; expires_in_seconds: number }> {
  // Per-IP rate limit, own 'forgot-password' bucket (5 / 15 min).
  const rate = await checkRateLimit(service, ip, "forgot-password");
  if (!rate.allowed) {
    throw new ApiError(
      "Too many password-reset attempts. Please try again in 15 minutes.",
      429,
      { retry_after_ms: rate.retryAfterMs },
    );
  }

  // Record one failed forgot-password attempt for this IP, then throw
  // the single generic error. Only failures are recorded (a correct
  // request is never throttled). No email is stored with the row — the
  // phone is not an identity here.
  const fail = async (): Promise<never> => {
    await recordRateLimitAttempt(service, ip, "forgot-password");
    throw new ApiError(GENERIC_FORGOT_PASSWORD_ERROR, 400);
  };

  // Phone: strip non-digits first, exactly as registration does, then
  // look the member up by phone hash.
  const phoneDigits = String(phoneInput ?? "").replace(/\D/g, "");
  if (phoneDigits.length < 4) await fail();
  const phoneHash = await sha256Hex(phoneDigits);
  const { data: memberRow, error } = await service
    .from("members")
    .select("_id, fitness_profile, auth")
    .eq("phone_hash", phoneHash)
    .maybeSingle();
  if (error) throw new ApiError(error.message, 500);
  if (!memberRow) await fail();
  // (fail() always throws, so memberRow is non-null from here on.)
  const member = memberRow as {
    _id: unknown;
    fitness_profile?: Record<string, unknown> | null;
    auth?: Record<string, unknown> | null;
  };

  // DOB: strict string compare on normalized YYYY-MM-DD against the
  // stored fitness_profile.date_of_birth. A malformed supplied DOB is
  // a mismatch, not a validation error — the caller gets the generic
  // message either way, so no oracle distinguishes the cases.
  const suppliedDob = String(dateOfBirthInput ?? "").trim();
  const storedDob = ((member.fitness_profile ?? {}) as Record<string, unknown>).date_of_birth;
  if (typeof storedDob !== "string" || suppliedDob !== storedDob) await fail();

  // N2: bind the token to the member's CURRENT credential anchor so it
  // dies when the password changes.
  const anchor = String((member.auth ?? {}).password_hash ?? "");
  const resetToken = await issuePasswordResetToken(
    String(member._id),
    RESET_TOKEN_TTL_SECONDS,
    anchor,
  );
  return { reset_token: resetToken, expires_in_seconds: RESET_TOKEN_TTL_SECONDS };
}

/**
 * Reset-password flow (exported for tests). POST { token, new_password }
 * -> 200 { ok: true }. N2: rate-limited per IP under purpose
 * 'reset-password' (5 failed token verifications / 15 min -> 429 with
 * { retry_after_ms }); only failed verifications are recorded, so a
 * legitimate member who mistypes their new password is never
 * throttled. Verifies the HMAC token + expiry + CURRENT credential
 * anchor (single-use: a second use, or any use after the password
 * changed, fails with the same generic 400), updates the Auth password
 * via the admin API, rotates the legacy bcrypt hash (killing the
 * token), and clears must_change_password AND otp_expires_at (same as
 * change-password). New passwords must be at least 8 chars. The Auth
 * user is found via the profiles row for the token's member id.
 */
export async function processResetPassword(
  service: SupabaseClient,
  tokenInput: unknown,
  newPasswordInput: unknown,
  ip: string,
): Promise<{ ok: boolean }> {
  // N2 rate limit: own 'reset-password' bucket, failures only.
  const rate = await checkRateLimit(service, ip, "reset-password");
  if (!rate.allowed) {
    throw new ApiError(
      "Too many password-reset attempts. Please try again in 15 minutes.",
      429,
      { retry_after_ms: rate.retryAfterMs },
    );
  }
  // Only a failed TOKEN verification consumes budget (a short new
  // password after a valid token does not).
  let memberId: string;
  try {
    memberId = await verifyPasswordResetToken(service, tokenInput);
  } catch (e) {
    await recordRateLimitAttempt(service, ip, "reset-password");
    throw e;
  }
  const newPassword = String(newPasswordInput ?? "");
  if (newPassword.length < 8) {
    throw new ApiError("New password must be at least 8 characters.", 400);
  }
  const { data: profile, error } = await service
    .from("profiles")
    .select("id")
    .eq("member_id", memberId)
    .maybeSingle();
  if (error) throw new ApiError(error.message, 500);
  if (!profile) {
    await recordRateLimitAttempt(service, ip, "reset-password");
    throw new ApiError("Invalid or expired reset token.", 400);
  }
  const authUserId = String(profile.id);
  const { error: updErr } = await service.auth.admin.updateUserById(authUserId, {
    password: newPassword,
  });
  if (updErr) throw new ApiError(updErr.message, 500);
  // N2: rotate the legacy hash FIRST (this is what kills the token),
  // then clear the forced-change markers.
  await rotateLegacyPasswordHash(service, memberId, null, newPassword);
  // C1 phase 1: the old sessions die with the password — drop their
  // allowlist rows too (best-effort; GoTrue already killed the
  // sessions server-side, so a failure here is only logged).
  await revokeAppSessions(service, authUserId);
  // The reset is the forced change — clear BOTH the flag and the OTP
  // expiry (best-effort, never throws; see clearForcedPasswordChange).
  await clearForcedPasswordChange(service, authUserId);
  return { ok: true };
}
