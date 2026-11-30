// PulseFit — login + rate-limit tests (Deno, NO live DB).
// Run: deno test --allow-env _shared/login.test.ts
// Pure helpers are tested directly; the login flow is tested through the
// exported processLogin / processChangePassword with an in-memory fake
// Supabase client (see test_fake.ts) and a stubbed anon client.

import {
  assertEquals,
  assertExists,
  assertRejects,
} from "@std/assert";
import type { SupabaseClient } from "@supabase/supabase-js";
import {
  assertLoginRateLimit,
  checkRateLimit,
  clearRateLimitAttempts,
  computeRetryAfterMs,
  getClientIp,
  recordLoginAttempt,
} from "./auth.ts";
import { sha256Hex } from "./crypto.ts";
import { processChangePassword, processLogin } from "./login_flow.ts";
import { ApiError } from "./http.ts";
import { FakeClient } from "./test_fake.ts";

const IP = "203.0.113.7";
const MEMBER_ID = "11111111-1111-4111-8111-111111111111";
const AUTH_USER_ID = "22222222-2222-4222-8222-222222222222";
const EMAIL = "member@gym.com";

function reqWith(headers: Record<string, string>): Request {
  return new Request("http://localhost/functions/v1/login", { headers });
}

function attemptRow(ip: string, email: string | null, purpose: string, ageMs: number) {
  return {
    _id: crypto.randomUUID(),
    ip,
    email,
    purpose,
    attempted_at: new Date(Date.now() - ageMs).toISOString(),
  };
}

function fakeAnon(
  signInImpl: (args: { email: string; password: string }) => Promise<unknown>,
): SupabaseClient {
  return {
    auth: {
      signInWithPassword: signInImpl,
    },
  } as unknown as SupabaseClient;
}

async function memberFixture(
  auth: Record<string, unknown> = { failed_attempts: 0, locked_until: null },
): Promise<FakeClient> {
  const emailHash = await sha256Hex(EMAIL);
  return new FakeClient({
    members: [{ _id: MEMBER_ID, email_hash: emailHash, auth }],
    service_providers: [],
    profiles: [{
      id: AUTH_USER_ID,
      role: "member",
      permissions: {},
      member_id: MEMBER_ID,
      provider_id: null,
      branch_ids: [],
      must_change_password: true,
    }],
    login_attempts: [],
  });
}

// --- getClientIp ---

Deno.test("getClientIp prefers cf-connecting-ip over everything else", () => {
  const req = reqWith({
    "cf-connecting-ip": "10.1.1.1",
    "x-real-ip": "10.2.2.2",
    "x-forwarded-for": "10.3.3.3, 10.4.4.4",
  });
  assertEquals(getClientIp(req), "10.1.1.1");
});

Deno.test("getClientIp falls back to x-real-ip, then the LAST x-forwarded-for hop", () => {
  assertEquals(getClientIp(reqWith({ "x-real-ip": "10.2.2.2" })), "10.2.2.2");
  // Multi-hop: the FIRST hop is client-controlled (spoofable); the LAST
  // hop was added by the closest proxy and is the one we trust.
  assertEquals(
    getClientIp(reqWith({ "x-forwarded-for": "1.2.3.4, 5.6.7.8, 9.9.9.9" })),
    "9.9.9.9",
  );
  assertEquals(getClientIp(reqWith({ "x-forwarded-for": "  1.2.3.4  " })), "1.2.3.4");
  assertEquals(getClientIp(reqWith({})), "unknown");
});

// --- retryAfterMs ---

Deno.test("computeRetryAfterMs is the time until the oldest attempt ages out", () => {
  const now = Date.now();
  const tenMinAgo = new Date(now - 10 * 60 * 1000).toISOString();
  const remaining = computeRetryAfterMs(tenMinAgo, now);
  // 15-min window minus 10 elapsed = ~5 min left (allow 2 s of skew).
  assertEquals(remaining > 4 * 60 * 1000 && remaining <= 5 * 60 * 1000, true);
  // An attempt older than the window contributes nothing.
  assertEquals(computeRetryAfterMs(new Date(now - 20 * 60 * 1000).toISOString(), now), 0);
  assertEquals(computeRetryAfterMs(null, now), 0);
});

Deno.test("checkRateLimit returns the remaining time, not the full 15 minutes", async () => {
  const db = new FakeClient({
    login_attempts: [1, 2, 3, 4, 5].map((_, i) =>
      attemptRow(IP, EMAIL, "login", (10 - i) * 60 * 1000)
    ),
  });
  const service = db as unknown as SupabaseClient;
  const result = await checkRateLimit(service, IP, "login");
  assertEquals(result.allowed, false);
  // Oldest attempt is 10 min old -> ~5 min remain, not 15.
  assertEquals(result.retryAfterMs > 4 * 60 * 1000 && result.retryAfterMs <= 5 * 60 * 1000, true);
});

// --- per-(ip, email) clearing ---

Deno.test("a successful login clears only that identity's rows, not the whole IP", async () => {
  const db = new FakeClient({
    login_attempts: [
      attemptRow(IP, "a@gym.com", "login", 60_000),
      attemptRow(IP, "a@gym.com", "login", 120_000),
      attemptRow(IP, "b@gym.com", "login", 60_000),
      attemptRow("198.51.100.9", "a@gym.com", "login", 60_000),
    ],
  });
  const service = db as unknown as SupabaseClient;
  await clearRateLimitAttempts(service, IP, "login", "a@gym.com");
  const left = db.table("login_attempts");
  assertEquals(left.length, 2);
  assertEquals(left.some((r) => r.email === "b@gym.com" && r.ip === IP), true);
  assertEquals(left.some((r) => r.email === "a@gym.com" && r.ip === "198.51.100.9"), true);
});

Deno.test("recordLoginAttempt(true) clears only the identity's rows", async () => {
  const db = new FakeClient({
    login_attempts: [
      attemptRow(IP, EMAIL, "login", 60_000),
      attemptRow(IP, "other@gym.com", "login", 60_000),
    ],
  });
  const service = db as unknown as SupabaseClient;
  await recordLoginAttempt(service, IP, true, EMAIL);
  assertEquals(db.table("login_attempts").length, 1);
  assertEquals(db.table("login_attempts")[0].email, "other@gym.com");
});

Deno.test("assertLoginRateLimit throws 429 carrying retry_after_ms", async () => {
  await assertRejects(
    () => Promise.resolve().then(() => assertLoginRateLimit({ allowed: false, retryAfterMs: 123456 })),
    ApiError,
    "Too many login attempts",
  );
  try {
    assertLoginRateLimit({ allowed: false, retryAfterMs: 123456 });
  } catch (e) {
    assertEquals((e as ApiError).statusCode, 429);
    assertEquals((e as ApiError).details?.retry_after_ms, 123456);
  }
});

// --- processLogin (mocked service + anon clients) ---

Deno.test("login: 5 failures in the window -> 429 and sign-in is never attempted", async () => {
  const db = await memberFixture();
  db.store.login_attempts = [1, 2, 3, 4, 5].map(() =>
    attemptRow(IP, EMAIL, "login", 60_000)
  );
  let signInCalls = 0;
  const anon = fakeAnon(() => {
    signInCalls++;
    return Promise.resolve({ data: { session: null, user: null }, error: { message: "x" } });
  });
  await assertRejects(
    () => processLogin(db as unknown as SupabaseClient, anon, EMAIL, "wrong", IP),
    ApiError,
    "Too many login attempts",
  );
  assertEquals(signInCalls, 0);
});

Deno.test("login: unknown email and wrong password both return the same generic 401", async () => {
  // Unknown email.
  const dbUnknown = new FakeClient({ members: [], service_providers: [], profiles: [], login_attempts: [] });
  const anonFail = fakeAnon(() => Promise.resolve({ data: { session: null, user: null }, error: { message: "Invalid login credentials" } }));
  let errUnknown: unknown;
  try {
    await processLogin(dbUnknown as unknown as SupabaseClient, anonFail, "nobody@gym.com", "whatever", IP);
  } catch (e) {
    errUnknown = e;
  }
  assertEquals((errUnknown as ApiError).statusCode, 401);
  assertEquals((errUnknown as ApiError).message, "Invalid email or password.");
  // One rate-limit row was recorded for the attempt.
  assertEquals(dbUnknown.table("login_attempts").length, 1);

  // Known member, wrong password — identical response, plus the member
  // lockout counter increments.
  const dbKnown = await memberFixture();
  let errKnown: unknown;
  try {
    await processLogin(dbKnown as unknown as SupabaseClient, anonFail, EMAIL, "wrong", IP);
  } catch (e) {
    errKnown = e;
  }
  assertEquals((errKnown as ApiError).statusCode, 401);
  assertEquals((errKnown as ApiError).message, "Invalid email or password.");
  assertEquals((dbKnown.table("members")[0].auth as Record<string, unknown>).failed_attempts, 1);
});

Deno.test("login: locked account -> 403 with locked_until, sign-in never attempted", async () => {
  const lockedUntil = new Date(Date.now() + 10 * 60 * 1000).toISOString();
  const db = await memberFixture({ failed_attempts: 5, locked_until: lockedUntil });
  let signInCalls = 0;
  const anon = fakeAnon(() => {
    signInCalls++;
    return Promise.resolve({ data: { session: { access_token: "t", refresh_token: "r" }, user: { id: AUTH_USER_ID } }, error: null });
  });
  let err: unknown;
  try {
    await processLogin(db as unknown as SupabaseClient, anon, EMAIL, "whatever", IP);
  } catch (e) {
    err = e;
  }
  assertEquals((err as ApiError).statusCode, 403);
  assertEquals((err as ApiError).details?.locked_until, lockedUntil);
  assertEquals(signInCalls, 0);
  // A lockout rejection records no rate-limit row (no password was tried).
  assertEquals(db.table("login_attempts").length, 0);
});

Deno.test("login: success returns tokens + profile and resets lockout / clears attempts", async () => {
  const db = await memberFixture({ failed_attempts: 3, locked_until: null });
  db.store.login_attempts = [
    attemptRow(IP, EMAIL, "login", 60_000),
    attemptRow(IP, "other@gym.com", "login", 60_000),
  ];
  const anon = fakeAnon(() => Promise.resolve({
    data: {
      session: { access_token: "access-123", refresh_token: "refresh-456" },
      user: { id: AUTH_USER_ID, email: EMAIL },
    },
    error: null,
  }));
  const result = await processLogin(db as unknown as SupabaseClient, anon, EMAIL, "correct", IP);
  assertEquals(result.access_token, "access-123");
  assertEquals(result.refresh_token, "refresh-456");
  assertExists(result.user);
  const profile = result.profile as Record<string, unknown>;
  assertEquals(profile.role, "member");
  assertEquals(profile.must_change_password, true);
  // Lockout reset + only this identity's rate-limit rows cleared.
  assertEquals((db.table("members")[0].auth as Record<string, unknown>).failed_attempts, 0);
  assertEquals(db.table("login_attempts").length, 1);
  assertEquals(db.table("login_attempts")[0].email, "other@gym.com");
});

Deno.test("change-password: updates via admin and clears must_change_password", async () => {
  const db = await memberFixture();
  const service = db as unknown as SupabaseClient;
  assertEquals(await processChangePassword(service, AUTH_USER_ID, "NewPass123!"), { ok: true });
  assertEquals(db.adminCalls.length, 1);
  assertEquals(db.adminCalls[0].id, AUTH_USER_ID);
  assertEquals(db.adminCalls[0].attrs.password, "NewPass123!");
  assertEquals(db.table("profiles")[0].must_change_password, false);
  await assertRejects(
    () => processChangePassword(service, AUTH_USER_ID, "short"),
    ApiError,
    "at least 8 characters",
  );
});
