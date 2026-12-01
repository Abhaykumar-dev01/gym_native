// PulseFit — C1 session-allowlist tests (Deno, NO live DB).
// Run: deno test --allow-env _shared/app_sessions.test.ts
//
// Covers the phase-1 allowlist (migration 007): JWT session_id
// decoding, login recording the session, the allowlist check,
// revoke on password change / sign-out, and the nightly prune
// reporting. The SQL side (_rpc_profile's EXISTS check and
// prune_app_sessions() against auth.sessions) CANNOT be tested
// here — it needs a live project (see AUDIT.md §15).

import {
  assertEquals,
  assertRejects,
} from "@std/assert";
import bcrypt from "bcryptjs";
import type { SupabaseClient } from "@supabase/supabase-js";
import {
  assertAppSession,
  decodeJwtSessionId,
  recordAppSession,
  revokeAppSessions,
} from "./auth.ts";
import { sha256Hex } from "./crypto.ts";
import {
  issuePasswordResetToken,
  processChangePassword,
  processLogin,
  processResetPassword,
} from "./login_flow.ts";
import { executeNightlyJob } from "./service.ts";
import { ApiError } from "./http.ts";
import { FakeClient } from "./test_fake.ts";

const IP = "203.0.113.7";
// Reset-token signing reuses ENCRYPTION_KEY (same as the forgot-password
// tests in member-auth.test.ts).
Deno.env.set("ENCRYPTION_KEY", "12345678901234567890123456789012");
const MEMBER_ID = "11111111-1111-4111-8111-111111111111";
const AUTH_USER_ID = "22222222-2222-4222-8222-222222222222";
const SESSION_ID = "33333333-3333-4333-8333-333333333333";
const OTHER_SESSION_ID = "44444444-4444-4444-8444-444444444444";
const EMAIL = "member@gym.com";

// --- Fake JWT builder (unsigned; the code under test only decodes
// the payload, never verifies a signature) ---

function b64url(obj: unknown): string {
  const json = typeof obj === "string" ? obj : JSON.stringify(obj);
  return btoa(json).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fakeJwt(sessionId: string | null): string {
  const payload: Record<string, unknown> = { sub: AUTH_USER_ID, exp: 9999999999 };
  if (sessionId) payload.session_id = sessionId;
  return `${b64url({ alg: "none", typ: "JWT" })}.${b64url(payload)}.sig`;
}

function fakeAnon(accessToken: string): SupabaseClient {
  return {
    auth: {
      signInWithPassword: () =>
        Promise.resolve({
          data: {
            session: { access_token: accessToken, refresh_token: "refresh-456" },
            user: { id: AUTH_USER_ID, email: EMAIL },
          },
          error: null,
        }),
    },
  } as unknown as SupabaseClient;
}

async function loginFixture(): Promise<FakeClient> {
  const emailHash = await sha256Hex(EMAIL);
  return new FakeClient({
    members: [{ _id: MEMBER_ID, email_hash: emailHash, auth: { failed_attempts: 0, locked_until: null } }],
    service_providers: [],
    profiles: [{
      id: AUTH_USER_ID,
      role: "member",
      permissions: {},
      member_id: MEMBER_ID,
      provider_id: null,
      branch_ids: [],
      must_change_password: true,
      otp_expires_at: null,
    }],
    login_attempts: [],
    app_sessions: [],
  });
}

// --- decodeJwtSessionId ---

Deno.test("decodeJwtSessionId extracts session_id from a JWT payload", () => {
  assertEquals(decodeJwtSessionId(fakeJwt(SESSION_ID)), SESSION_ID);
});

Deno.test("decodeJwtSessionId returns null for a non-JWT token, a JWT without the claim, and non-strings", () => {
  assertEquals(decodeJwtSessionId("access-123"), null);
  assertEquals(decodeJwtSessionId(fakeJwt(null)), null);
  assertEquals(decodeJwtSessionId(""), null);
  assertEquals(decodeJwtSessionId(null), null);
  assertEquals(decodeJwtSessionId(undefined), null);
  assertEquals(decodeJwtSessionId("a.b"), null);
  assertEquals(decodeJwtSessionId("a.@@@.c"), null);
});

// --- Login records the session ---

Deno.test("login records the issued session in app_sessions (user, session, IP)", async () => {
  const db = await loginFixture();
  const result = await processLogin(
    db as unknown as SupabaseClient,
    fakeAnon(fakeJwt(SESSION_ID)),
    EMAIL,
    "correct",
    IP,
  );
  assertEquals(result.access_token, fakeJwt(SESSION_ID));
  const rows = db.table("app_sessions");
  assertEquals(rows.length, 1);
  assertEquals(rows[0].session_id, SESSION_ID);
  assertEquals(rows[0].user_id, AUTH_USER_ID);
  assertEquals(rows[0].issued_ip, IP);
});

Deno.test("login with a token that carries no session_id still succeeds and records nothing (defensive skip)", async () => {
  const db = await loginFixture();
  const result = await processLogin(
    db as unknown as SupabaseClient,
    fakeAnon("access-123"),
    EMAIL,
    "correct",
    IP,
  );
  assertEquals(result.access_token, "access-123");
  assertEquals(db.table("app_sessions").length, 0);
});

Deno.test("recordAppSession is idempotent: re-recording the same session does not duplicate the row", async () => {
  const db = new FakeClient({ app_sessions: [] });
  const service = db as unknown as SupabaseClient;
  await recordAppSession(service, AUTH_USER_ID, SESSION_ID, IP);
  await recordAppSession(service, AUTH_USER_ID, SESSION_ID, IP);
  assertEquals(db.table("app_sessions").length, 1);
});

// --- The allowlist check ---

Deno.test("assertAppSession passes for a recorded (session, user) pair", async () => {
  const db = new FakeClient({
    app_sessions: [{ session_id: SESSION_ID, user_id: AUTH_USER_ID, issued_ip: IP }],
  });
  await assertAppSession(db as unknown as SupabaseClient, AUTH_USER_ID, SESSION_ID);
});

Deno.test("assertAppSession 401s for an unrecorded session, a missing session_id, and a row owned by another user", async () => {
  const db = new FakeClient({
    app_sessions: [{ session_id: SESSION_ID, user_id: AUTH_USER_ID, issued_ip: IP }],
  });
  const service = db as unknown as SupabaseClient;
  // Unrecorded session.
  await assertRejects(
    () => assertAppSession(service, AUTH_USER_ID, OTHER_SESSION_ID),
    ApiError,
    "Session not issued by the app.",
  );
  // No session_id at all (non-JWT / missing claim).
  await assertRejects(
    () => assertAppSession(service, AUTH_USER_ID, null),
    ApiError,
    "Session not issued by the app.",
  );
  // Row exists, but for a different user.
  await assertRejects(
    () => assertAppSession(service, "99999999-9999-4999-8999-999999999999", SESSION_ID),
    ApiError,
    "Session not issued by the app.",
  );
  // The 401 carries statusCode 401 (same shape as the other access-denied errors).
  let err: unknown;
  try {
    await assertAppSession(service, AUTH_USER_ID, OTHER_SESSION_ID);
  } catch (e) {
    err = e;
  }
  assertEquals((err as ApiError).statusCode, 401);
});

// --- Revoke ---

Deno.test("revokeAppSessions deletes only the user's rows", async () => {
  const db = new FakeClient({
    app_sessions: [
      { session_id: SESSION_ID, user_id: AUTH_USER_ID, issued_ip: IP },
      { session_id: OTHER_SESSION_ID, user_id: AUTH_USER_ID, issued_ip: IP },
      { session_id: "55555555-5555-4555-8555-555555555555", user_id: "66666666-6666-4666-8666-666666666666", issued_ip: IP },
    ],
  });
  await revokeAppSessions(db as unknown as SupabaseClient, AUTH_USER_ID);
  const rows = db.table("app_sessions");
  assertEquals(rows.length, 1);
  assertEquals(rows[0].user_id, "66666666-6666-4666-8666-666666666666");
});

// --- Revoke on password change (N2 non-regression) ---

Deno.test("change-password revokes the session AND still clears the flag/expiry and rotates the hash (N2 intact)", async () => {
  const oldHash = await bcrypt.hash("OldPass123!", 10);
  const db = await loginFixture();
  db.store.members = [{
    _id: MEMBER_ID,
    email_hash: await sha256Hex(EMAIL),
    auth: { password_hash: oldHash, failed_attempts: 0, locked_until: null },
  }];
  db.store.app_sessions = [{ session_id: SESSION_ID, user_id: AUTH_USER_ID, issued_ip: IP }];
  const service = db as unknown as SupabaseClient;
  assertEquals(await processChangePassword(service, AUTH_USER_ID, "NewPass123!"), { ok: true });
  // Revoked.
  assertEquals(db.table("app_sessions").length, 0);
  // N1 markers cleared.
  assertEquals(db.table("profiles")[0].must_change_password, false);
  assertEquals(db.table("profiles")[0].otp_expires_at, null);
  // N2 hash rotated to the new password (and the old hash is gone).
  const newAuth = db.table("members")[0].auth as Record<string, unknown>;
  assertEquals(await bcrypt.compare("NewPass123!", String(newAuth.password_hash)), true);
  assertEquals(await bcrypt.compare("OldPass123!", String(newAuth.password_hash)), false);
});

Deno.test("reset-password revokes the session AND still returns ok and clears the flag", async () => {
  const oldHash = await bcrypt.hash("OldPass123!", 10);
  const phoneHash = await sha256Hex("9876543210");
  const db = new FakeClient({
    members: [{
      _id: MEMBER_ID,
      phone_hash: phoneHash,
      fitness_profile: { date_of_birth: "1998-05-14" },
      auth: { password_hash: oldHash, failed_attempts: 0, locked_until: null },
    }],
    service_providers: [],
    profiles: [{
      id: AUTH_USER_ID,
      role: "member",
      permissions: {},
      member_id: MEMBER_ID,
      provider_id: null,
      branch_ids: [],
      must_change_password: true,
      otp_expires_at: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
    }],
    login_attempts: [],
    app_sessions: [{ session_id: SESSION_ID, user_id: AUTH_USER_ID, issued_ip: IP }],
  });
  const service = db as unknown as SupabaseClient;
  const token = await issuePasswordResetToken(MEMBER_ID, 900, oldHash);
  assertEquals(await processResetPassword(service, token, "NewPass123!", IP), { ok: true });
  assertEquals(db.table("app_sessions").length, 0);
  assertEquals(db.table("profiles")[0].must_change_password, false);
  assertEquals(db.table("profiles")[0].otp_expires_at, null);
});

// --- Nightly prune reporting ---

Deno.test("nightly job reports app_sessions_pruned in its summary (0 with the fake RPC)", async () => {
  const db = new FakeClient({
    memberships: [],
    members: [],
    gym_usage_logs: [],
    invoices: [],
    platform_analytics: [],
    api_audit_logs: [],
    profiles: [],
  });
  const result = await executeNightlyJob(db as unknown as SupabaseClient);
  assertEquals(result.app_sessions_pruned, 0);
  assertEquals(result.audit_logs_pruned, 0);
  assertEquals(result.expired_otps_neutralised, 0);
});
