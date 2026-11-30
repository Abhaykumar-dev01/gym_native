// PulseFit — member-auth tests (Deno, NO live DB).
// Run: deno test --allow-env _shared/member-auth.test.ts
// Covers the member-auth change set: registration OTP generation,
// WhatsApp OTP redaction (stored + read path), DOB validation +
// storage (registration + profile update), and the forgot-password /
// reset-password flows in _shared/login_flow.ts. All DB access goes
// through the in-memory fake Supabase client (see test_fake.ts).
// N1 coverage: registration-OTP expiry (TTL + persisted value),
// login rejection of an expired OTP, nightly neutralisation,
// staff re-issue, and server-side forced-password-change enforcement.

import {
  assert,
  assertEquals,
  assertMatch,
  assertRejects,
} from "@std/assert";
import bcrypt from "bcryptjs";
import type { SupabaseClient } from "@supabase/supabase-js";
import { generateRegistrationOtp, sha256Hex } from "./crypto.ts";
import {
  createMemberWithMembership,
  executeNightlyJob,
  getRecentWhatsappMessages,
  getRegistrationOtpTtlSeconds,
  redactWhatsappPassword,
  reissueMemberOtp,
  updateMemberProfile,
  validateDateOfBirth,
  REGISTRATION_OTP_TTL_SECONDS_DEFAULT,
} from "./service.ts";
import {
  enforceNoPendingPasswordChange,
  getProfileByAuthUserId,
  verifyPassword,
} from "./auth.ts";
import {
  EXPIRED_OTP_ERROR,
  GENERIC_FORGOT_PASSWORD_ERROR,
  RESET_TOKEN_TTL_SECONDS,
  issuePasswordResetToken,
  processChangePassword,
  processForgotPassword,
  processLogin,
  processResetPassword,
  verifyPasswordResetToken,
} from "./login_flow.ts";
import { ApiError } from "./http.ts";
import { FakeClient } from "./test_fake.ts";

Deno.env.set("ENCRYPTION_KEY", "12345678901234567890123456789012");
Deno.env.set("PUBLIC_URL", "https://example.supabase.co");

const IP = "203.0.113.7";
const MEMBER_ID = "11111111-1111-4111-8111-111111111111";
const AUTH_USER_ID = "22222222-2222-4222-8222-222222222222";
const PLAN_ID = "33333333-3333-4333-8333-333333333333";
const BRANCH_ID = "44444444-4444-4444-8444-444444444444";
const PHONE = "9876543210";
const DOB = "1998-05-14";

async function forgotFixture(): Promise<FakeClient> {
  const phoneHash = await sha256Hex(PHONE);
  // N2: the fixture member carries a real bcrypt hash (plaintext
  // "OldPass123!") — the reset-token anchor. Tokens are bound to it.
  const memberPasswordHash = await bcrypt.hash("OldPass123!", 10);
  return new FakeClient({
    members: [{
      _id: MEMBER_ID,
      phone_hash: phoneHash,
      auth: { password_hash: memberPasswordHash, failed_attempts: 0, locked_until: null },
      fitness_profile: { goal: "Strength & Conditioning", height_cm: 168, weight_kg: 62, date_of_birth: DOB },
    }],
    profiles: [{
      id: AUTH_USER_ID,
      member_id: MEMBER_ID,
      // N1: the fixture member is still on their (already expired)
      // registration OTP — the reset/change tests prove both markers
      // are cleared by a successful password change.
      must_change_password: true,
      otp_expires_at: new Date(Date.now() - 60_000).toISOString(),
    }],
    login_attempts: [],
  });
}

function attemptRow(ip: string, purpose: string, ageMs: number) {
  return {
    _id: crypto.randomUUID(),
    ip,
    email: null,
    purpose,
    attempted_at: new Date(Date.now() - ageMs).toISOString(),
  };
}

// --- Registration OTP ---

Deno.test("registration OTP: 6 digits, in range 100000-999999, differs across calls", () => {
  const otps = Array.from({ length: 50 }, () => generateRegistrationOtp());
  for (const otp of otps) {
    assertMatch(otp, /^\d{6}$/);
    const n = Number(otp);
    assert(n >= 100000 && n <= 999999);
  }
  // 50 draws from 900,000 values are unique in practice (collision odds ~1 in 700).
  assertEquals(new Set(otps).size, 50);
});

// --- Redaction (H7) ---

Deno.test("redactWhatsappPassword replaces the OTP line and the Password line, nothing else", () => {
  const full = [
    "Welcome to PulseFit, Maya! Your membership is active.",
    "Email: member@gym.com",
    "Your login OTP: 123456",
    "Use this OTP to sign in, then set your own password.",
  ].join("\n");
  const redacted = redactWhatsappPassword(full);
  assert(!redacted.includes("123456"));
  assert(redacted.includes("Your login OTP: (sent in WhatsApp — set a new password after your first login)"));
  assert(redacted.includes("Email: member@gym.com"));
  // The old Password line still redacts exactly as before.
  const withPassword = redactWhatsappPassword("Email: a@b.c\nPassword: S3cret!Pass\nDone.");
  assert(!withPassword.includes("S3cret!Pass"));
  assert(withPassword.includes("Password: (sent in WhatsApp — change it on first login)"));
  // A message without a credential line is unchanged.
  assertEquals(redactWhatsappPassword("Hello\nNo secrets here."), "Hello\nNo secrets here.");
});

Deno.test("getRecentWhatsappMessages re-redacts a stored OTP line at read time and drops its URL", async () => {
  const db = new FakeClient({
    whatsapp_messages: [{
      _id: crypto.randomUUID(),
      member_id: MEMBER_ID,
      member_code: "MEM-100001",
      member_name: "Maya Thompson",
      type: "registration",
      // A pre-fix row that still carries the OTP in plain text.
      message: "Welcome!\nYour login OTP: 123456\nUse this OTP to sign in.",
      whatsapp_url: "https://wa.me/919876543210?text=Your%20login%20OTP%3A%20123456",
      invoice_id: null,
      invoice_number: "INV-1",
      status: "generated",
      created_at: new Date().toISOString(),
      resent_count: 0,
      last_resent_at: null,
    }],
  });
  const records = await getRecentWhatsappMessages(db as unknown as SupabaseClient, {});
  assertEquals(records.length, 1);
  assert(!records[0].message.includes("123456"));
  assert(records[0].message.includes("Your login OTP: (sent in WhatsApp"));
  // The stored wa.me URL embeds the same text, so it must be dropped too.
  assertEquals(records[0].whatsapp_url, "");
});

// --- DOB validation ---

Deno.test("validateDateOfBirth accepts a valid past date, rejects bad / impossible / future dates", () => {
  assertEquals(validateDateOfBirth("1998-05-14"), "1998-05-14");
  assertEquals(validateDateOfBirth("2024-02-29"), "2024-02-29"); // leap day
  assertEquals(validateDateOfBirth(" 2001-09-02 "), "2001-09-02"); // trims
  for (const bad of ["14-05-1998", "1998/05/14", "1998-5-14", "1998-05", "", "not-a-date"]) {
    assertRejects(() => Promise.resolve().then(() => validateDateOfBirth(bad)), ApiError, "YYYY-MM-DD");
  }
  // Impossible calendar dates fail the round-trip check.
  for (const bad of ["2023-02-29", "1998-02-30", "1998-13-01", "1998-00-10", "1998-01-32"]) {
    assertRejects(() => Promise.resolve().then(() => validateDateOfBirth(bad)), ApiError, "YYYY-MM-DD");
  }
  // Future dates and today are not "in the past".
  assertRejects(() => Promise.resolve().then(() => validateDateOfBirth("2999-01-01")), ApiError, "in the past");
  const todayIst = new Intl.DateTimeFormat("en-CA", {
    timeZone: "Asia/Kolkata",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  }).format(new Date());
  assertRejects(() => Promise.resolve().then(() => validateDateOfBirth(todayIst)), ApiError, "in the past");
});

// --- Registration stores the DOB and redacts the OTP at rest ---

Deno.test("registration without a password: OTP in the transient message, DOB stored, stored message redacted", async () => {
  const db = new FakeClient({
    members: [],
    membership_plans: [{ _id: PLAN_ID, name: "Annual Pro", price: 15000, duration_type: "annual", features: {} }],
    gym_branches: [{ _id: BRANCH_ID, name: "Gomti Nagar Flagship" }],
    memberships: [],
    invoices: [],
    whatsapp_messages: [],
  });
  const result = await createMemberWithMembership(db as unknown as SupabaseClient, {
    full_name: "Test Member",
    email: "test@gym.com",
    phone: PHONE,
    plan_id: PLAN_ID,
    home_branch_id: BRANCH_ID,
    fitness_profile: { goal: "Weight Loss", date_of_birth: DOB },
  });
  // Transient message carries the OTP (6 digits) for the wa.me prefill.
  const otpMatch = result.whatsapp.message.match(/^Your login OTP: (\d{6})$/m);
  assert(otpMatch !== null, "transient message must carry a 6-digit OTP line");
  const otp = otpMatch[1];
  assert(!result.whatsapp.message.includes("Password:"));
  // The member row stores the DOB in fitness_profile.
  const stored = db.table("members")[0];
  assertEquals((stored.fitness_profile as Record<string, unknown>).date_of_birth, DOB);
  // The STORED whatsapp_messages row must not contain the OTP anywhere.
  const logged = db.table("whatsapp_messages")[0];
  assert(!String(logged.message).includes(otp));
  assert(!String(logged.whatsapp_url).includes(otp));
  assert(String(logged.message).includes("Your login OTP: (sent in WhatsApp"));
  assertEquals(result.member_code, stored.member_code);
});

Deno.test("registration with a supplied password still uses the Password line (redacted at rest)", async () => {
  const db = new FakeClient({
    members: [],
    membership_plans: [{ _id: PLAN_ID, name: "Annual Pro", price: 15000, duration_type: "annual", features: {} }],
    gym_branches: [{ _id: BRANCH_ID, name: "Gomti Nagar Flagship" }],
    memberships: [],
    invoices: [],
    whatsapp_messages: [],
  });
  const result = await createMemberWithMembership(db as unknown as SupabaseClient, {
    full_name: "Test Member",
    email: "test2@gym.com",
    phone: "9123456789",
    password: "SuppliedPass1!",
    plan_id: PLAN_ID,
    home_branch_id: BRANCH_ID,
    fitness_profile: { goal: "General Fitness" },
  });
  assert(result.whatsapp.message.includes("Password: SuppliedPass1!"));
  assert(!result.whatsapp.message.includes("Your login OTP:"));
  const logged = db.table("whatsapp_messages")[0];
  assert(!String(logged.message).includes("SuppliedPass1!"));
  assert(String(logged.message).includes("Password: (sent in WhatsApp"));
});

Deno.test("registration rejects an invalid date_of_birth", async () => {
  const db = new FakeClient({
    members: [],
    membership_plans: [{ _id: PLAN_ID, name: "Annual Pro", price: 15000, duration_type: "annual", features: {} }],
    gym_branches: [{ _id: BRANCH_ID, name: "Gomti Nagar Flagship" }],
    memberships: [],
    invoices: [],
    whatsapp_messages: [],
  });
  await assertRejects(
    () => createMemberWithMembership(db as unknown as SupabaseClient, {
      full_name: "Test Member",
      email: "test3@gym.com",
      phone: "9000000000",
      plan_id: PLAN_ID,
      home_branch_id: BRANCH_ID,
      fitness_profile: { date_of_birth: "2023-02-29" },
    }),
    ApiError,
    "YYYY-MM-DD",
  );
  assertEquals(db.table("members").length, 0);
});

// --- updateMemberProfile merges DOB ---

Deno.test("updateMemberProfile merges date_of_birth into fitness_profile and rejects a bad one", async () => {
  const db = new FakeClient({
    members: [{
      _id: MEMBER_ID,
      fitness_profile: { goal: "General Fitness", height_cm: 170, weight_kg: 70 },
    }],
  });
  const service = db as unknown as SupabaseClient;
  const updated = await updateMemberProfile(service, MEMBER_ID, { date_of_birth: DOB }) as Record<string, unknown>;
  assertEquals((updated.fitness_profile as Record<string, unknown>).date_of_birth, DOB);
  assertEquals((updated.fitness_profile as Record<string, unknown>).goal, "General Fitness");
  await assertRejects(
    () => updateMemberProfile(service, MEMBER_ID, { date_of_birth: "31-12-1990" }),
    ApiError,
    "YYYY-MM-DD",
  );
});

// --- Forgot-password ---

Deno.test("forgot-password: correct phone + DOB issues a token that verifies", async () => {
  const db = await forgotFixture();
  const service = db as unknown as SupabaseClient;
  // Phone with spaces/dashes is stripped to digits first, like registration.
  const result = await processForgotPassword(service, "98765 43210", DOB, IP);
  assertEquals(result.expires_in_seconds, RESET_TOKEN_TTL_SECONDS);
  assertEquals(result.expires_in_seconds, 900);
  assertEquals(await verifyPasswordResetToken(service, result.reset_token), MEMBER_ID);
  // A correct request records NO rate-limit row.
  assertEquals(db.table("login_attempts").length, 0);
});

Deno.test("forgot-password: wrong DOB, unknown phone, and malformed DOB all return the SAME generic error", async () => {
  const db = await forgotFixture();
  const service = db as unknown as SupabaseClient;
  for (const [phone, dob] of [
    [PHONE, "1998-05-15"], // wrong DOB
    ["9000000000", DOB], // unknown phone
    [PHONE, "not-a-date"], // malformed DOB
    ["", DOB], // missing phone
  ] as Array<[string, string]>) {
    let err: unknown;
    try {
      await processForgotPassword(service, phone, dob, IP);
    } catch (e) {
      err = e;
    }
    assertEquals((err as ApiError).statusCode, 400);
    assertEquals((err as ApiError).message, GENERIC_FORGOT_PASSWORD_ERROR);
  }
  // Each mismatch recorded one failure row under purpose 'forgot-password'.
  const rows = db.table("login_attempts");
  assertEquals(rows.length, 4);
  assert(rows.every((r) => r.purpose === "forgot-password" && r.ip === IP));
});

Deno.test("forgot-password: 5 failures in the window -> 429, no token issued", async () => {
  const db = await forgotFixture();
  db.store.login_attempts = [1, 2, 3, 4, 5].map(() => attemptRow(IP, "forgot-password", 60_000));
  const service = db as unknown as SupabaseClient;
  let err: unknown;
  try {
    await processForgotPassword(service, PHONE, DOB, IP);
  } catch (e) {
    err = e;
  }
  assertEquals((err as ApiError).statusCode, 429);
  assertMatch((err as ApiError).message, /Too many password-reset attempts/);
});

// --- Reset-password ---

Deno.test("reset-password: valid token updates the password and clears must_change_password", async () => {
  const db = await forgotFixture();
  const service = db as unknown as SupabaseClient;
  const { reset_token } = await processForgotPassword(service, PHONE, DOB, IP);
  assertEquals(await processResetPassword(service, reset_token, "NewPass123!", IP), { ok: true });
  assertEquals(db.adminCalls.length, 1);
  assertEquals(db.adminCalls[0].id, AUTH_USER_ID);
  assertEquals(db.adminCalls[0].attrs.password, "NewPass123!");
  assertEquals(db.table("profiles")[0].must_change_password, false);
  // N1: the reset also clears the OTP expiry (both markers, not just the flag).
  assertEquals(db.table("profiles")[0].otp_expires_at, null);
  // N2: the reset also rotates the legacy bcrypt hash (the anchor) —
  // the new password verifies, the old one does not.
  const memberAuth = db.table("members")[0].auth as Record<string, unknown>;
  assertEquals(await verifyPassword("NewPass123!", memberAuth.password_hash as string), true);
  assertEquals(await verifyPassword("OldPass123!", memberAuth.password_hash as string), false);
  // A short new password is rejected — with a FRESH token, since the
  // first reset already consumed (killed) the token above.
  const { reset_token: fresh } = await processForgotPassword(service, PHONE, DOB, IP);
  await assertRejects(
    () => processResetPassword(service, fresh, "short", IP),
    ApiError,
    "at least 8 characters",
  );
});

Deno.test("reset-password: expired, tampered, and malformed tokens are rejected", async () => {
  const db = await forgotFixture();
  const service = db as unknown as SupabaseClient;
  // Expired: issued with a negative TTL (expiry fires before the anchor
  // is even read, so the anchor is irrelevant here).
  const expired = await issuePasswordResetToken(MEMBER_ID, -60);
  await assertRejects(
    () => processResetPassword(service, expired, "NewPass123!", IP),
    ApiError,
    "Invalid or expired reset token.",
  );
  // Tampered: a real token from the forgot flow (correct anchor), then
  // flip one hex char of its signature.
  const { reset_token: valid } = await processForgotPassword(service, PHONE, DOB, IP);
  const parts = valid.split(".");
  const tamperedSig = (parts[2][0] === "a" ? "b" : "a") + parts[2].slice(1);
  await assertRejects(
    () => processResetPassword(service, `${parts[0]}.${parts[1]}.${tamperedSig}`, "NewPass123!", IP),
    ApiError,
    "Invalid or expired reset token.",
  );
  // Tampered member id inside the token also breaks the signature.
  await assertRejects(
    () => processResetPassword(service, `00000000-0000-4000-8000-000000000000.${parts[1]}.${parts[2]}`, "NewPass123!", IP),
    ApiError,
    "Invalid or expired reset token.",
  );
  // Malformed tokens. Each uses its own IP: failed verifications
  // consume the reset-password budget (5 / 15 min), so reusing one IP
  // for all four would trip the limiter instead of the token check
  // (that behaviour has its own test below).
  const malformed = ["garbage", "", "a.b", `${MEMBER_ID}.not-a-number.${"0".repeat(64)}`];
  for (let i = 0; i < malformed.length; i++) {
    await assertRejects(
      () => processResetPassword(service, malformed[i], "NewPass123!", `203.0.113.${100 + i}`),
      ApiError,
      "Invalid or expired reset token.",
    );
  }
  assertEquals(db.adminCalls.length, 0);
});

Deno.test("reset-password: token for a member with no profiles row is rejected generically", async () => {
  const db = new FakeClient({ members: [], profiles: [], login_attempts: [] });
  const service = db as unknown as SupabaseClient;
  const token = await issuePasswordResetToken(MEMBER_ID);
  await assertRejects(
    () => processResetPassword(service, token, "NewPass123!", IP),
    ApiError,
    "Invalid or expired reset token.",
  );
  assertEquals(db.adminCalls.length, 0);
});

// --- N2: single-use reset tokens (credential-bound) ---

Deno.test("reset-password (N2): token works once, second use fails with the generic error", async () => {
  const db = await forgotFixture();
  const service = db as unknown as SupabaseClient;
  const { reset_token } = await processForgotPassword(service, PHONE, DOB, IP);
  assertEquals(await processResetPassword(service, reset_token, "NewPass123!", IP), { ok: true });
  // Second use of the SAME token: the reset rotated the bcrypt anchor,
  // so the token no longer verifies — same generic error as expiry.
  await assertRejects(
    () => processResetPassword(service, reset_token, "AnotherPass1!", IP),
    ApiError,
    "Invalid or expired reset token.",
  );
  // No second admin password update happened.
  assertEquals(db.adminCalls.length, 1);
});

Deno.test("reset-password (N2): token dies when the password changes via change-password", async () => {
  const db = await forgotFixture();
  const service = db as unknown as SupabaseClient;
  const { reset_token } = await processForgotPassword(service, PHONE, DOB, IP);
  assertEquals(await processChangePassword(service, AUTH_USER_ID, "ChangedPass1!"), { ok: true });
  await assertRejects(
    () => processResetPassword(service, reset_token, "NewPass123!", IP),
    ApiError,
    "Invalid or expired reset token.",
  );
  // Only the change-password admin call happened.
  assertEquals(db.adminCalls.length, 1);
});

Deno.test("reset-password (N2): token dies after a staff re-issue", async () => {
  const db = await forgotFixture();
  const service = db as unknown as SupabaseClient;
  const { reset_token } = await processForgotPassword(service, PHONE, DOB, IP);
  const reissued = await reissueMemberOtp(service, MEMBER_ID, IP);
  assertEquals(reissued.ok, true);
  // Re-issue rotated the anchor, so the outstanding token is dead.
  await assertRejects(
    () => processResetPassword(service, reset_token, "NewPass123!", IP),
    ApiError,
    "Invalid or expired reset token.",
  );
  // Only the re-issue admin call happened.
  assertEquals(db.adminCalls.length, 1);
});

Deno.test("change-password (N2): rotates members.auth.password_hash", async () => {
  const db = await forgotFixture();
  const service = db as unknown as SupabaseClient;
  assertEquals(await processChangePassword(service, AUTH_USER_ID, "ChangedPass1!"), { ok: true });
  const memberAuth = db.table("members")[0].auth as Record<string, unknown>;
  assertEquals(await verifyPassword("ChangedPass1!", memberAuth.password_hash as string), true);
  assertEquals(await verifyPassword("OldPass123!", memberAuth.password_hash as string), false);
});

Deno.test("change-password (N2): provider rotates service_providers.password_or_pin_hash", async () => {
  const PROVIDER_ID = "55555555-5555-4555-8555-555555555555";
  const oldHash = await bcrypt.hash("StaffOld1!", 10);
  const db = new FakeClient({
    service_providers: [{
      _id: PROVIDER_ID,
      password_or_pin_hash: oldHash,
      failed_attempts: 2,
      locked_until: null,
    }],
    profiles: [{
      id: AUTH_USER_ID,
      role: "staff",
      permissions: {},
      member_id: null,
      provider_id: PROVIDER_ID,
      branch_ids: [],
      must_change_password: false,
      otp_expires_at: null,
    }],
  });
  const service = db as unknown as SupabaseClient;
  assertEquals(await processChangePassword(service, AUTH_USER_ID, "StaffNew1!"), { ok: true });
  const row = db.table("service_providers")[0];
  assertEquals(await verifyPassword("StaffNew1!", row.password_or_pin_hash as string), true);
  assertEquals(await verifyPassword("StaffOld1!", row.password_or_pin_hash as string), false);
  assertEquals(row.failed_attempts, 0);
});

Deno.test("reset-password (N2): 5 failed verifications -> 429; success consumes no budget", async () => {
  const db = await forgotFixture();
  db.store.login_attempts = [1, 2, 3, 4, 5].map(() => attemptRow(IP, "reset-password", 60_000));
  const service = db as unknown as SupabaseClient;
  let err: unknown;
  try {
    await processResetPassword(service, "garbage", "NewPass123!", IP);
  } catch (e) {
    err = e;
  }
  assertEquals((err as ApiError).statusCode, 429);
  assertMatch((err as ApiError).message, /Too many password-reset attempts/);
  // A 429 itself is never recorded.
  assertEquals(db.table("login_attempts").length, 5);

  // Fresh fixture: one failed verification records exactly one row;
  // a successful reset records none.
  const db2 = await forgotFixture();
  const service2 = db2 as unknown as SupabaseClient;
  await assertRejects(
    () => processResetPassword(service2, "garbage", "NewPass123!", IP),
    ApiError,
    "Invalid or expired reset token.",
  );
  assertEquals(db2.table("login_attempts").length, 1);
  assertEquals(db2.table("login_attempts")[0].purpose, "reset-password");
  const { reset_token } = await processForgotPassword(service2, PHONE, DOB, IP);
  assertEquals(await processResetPassword(service2, reset_token, "NewPass123!", IP), { ok: true });
  assertEquals(db2.table("login_attempts").length, 1);
});

// --- N1: registration-OTP expiry (TTL + persistence) ---

Deno.test("OTP TTL: default 604800s (7 days), env REGISTRATION_OTP_TTL_SECONDS overrides, bad values fall back", () => {
  assertEquals(REGISTRATION_OTP_TTL_SECONDS_DEFAULT, 604800);
  assertEquals(getRegistrationOtpTtlSeconds(), 604800);
  Deno.env.set("REGISTRATION_OTP_TTL_SECONDS", "3600");
  try {
    assertEquals(getRegistrationOtpTtlSeconds(), 3600);
  } finally {
    Deno.env.delete("REGISTRATION_OTP_TTL_SECONDS");
  }
  for (const bad of ["not-a-number", "0", "-5", ""]) {
    Deno.env.set("REGISTRATION_OTP_TTL_SECONDS", bad);
    try {
      assertEquals(getRegistrationOtpTtlSeconds(), 604800);
    } finally {
      Deno.env.delete("REGISTRATION_OTP_TTL_SECONDS");
    }
  }
});

Deno.test("registration OTP expiry: persisted on the profile (~7 days); supplied password leaves it NULL", async () => {
  const planBranch = {
    membership_plans: [{ _id: PLAN_ID, name: "Annual Pro", price: 15000, duration_type: "annual", features: {} }],
    gym_branches: [{ _id: BRANCH_ID, name: "Gomti Nagar Flagship" }],
  };
  // No password supplied -> OTP, expiry persisted on the profiles row.
  const db = new FakeClient({ ...planBranch, members: [], memberships: [], invoices: [], whatsapp_messages: [] });
  const result = await createMemberWithMembership(db as unknown as SupabaseClient, {
    full_name: "Test Member",
    email: "otp-expiry@gym.com",
    phone: PHONE,
    plan_id: PLAN_ID,
    home_branch_id: BRANCH_ID,
    fitness_profile: { goal: "General Fitness" },
  });
  assertEquals(db.table("profiles").length, 1);
  const profile = db.table("profiles")[0];
  assertEquals(profile.member_id, result.member_id);
  assertEquals(profile.must_change_password, true);
  const ttlMs = new Date(profile.otp_expires_at as string).getTime() - Date.now();
  assert(ttlMs > 604800000 - 60_000 && ttlMs <= 604800000, `expiry should be ~7 days out, got ${ttlMs}ms`);
  // Supplied password -> no OTP, no expiry.
  const db2 = new FakeClient({ ...planBranch, members: [], memberships: [], invoices: [], whatsapp_messages: [] });
  await createMemberWithMembership(db2 as unknown as SupabaseClient, {
    full_name: "Test Member 2",
    email: "supplied@gym.com",
    phone: "9123456789",
    password: "SuppliedPass1!",
    plan_id: PLAN_ID,
    home_branch_id: BRANCH_ID,
    fitness_profile: { goal: "General Fitness" },
  });
  assertEquals(db2.table("profiles").length, 1);
  assertEquals(db2.table("profiles")[0].otp_expires_at, null);
});

// --- N1: login rejection of an expired OTP ---

function fakeAnon(
  signInImpl: (args: { email: string; password: string }) => Promise<unknown>,
): SupabaseClient {
  return { auth: { signInWithPassword: signInImpl } } as unknown as SupabaseClient;
}

function anonSuccess(): SupabaseClient {
  return fakeAnon(() => Promise.resolve({
    data: {
      session: { access_token: "access-123", refresh_token: "refresh-456" },
      user: { id: AUTH_USER_ID, email: "member@gym.com" },
    },
    error: null,
  }));
}

async function loginFixture(otpExpiresAt: string | null): Promise<FakeClient> {
  const emailHash = await sha256Hex("member@gym.com");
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
      otp_expires_at: otpExpiresAt,
    }],
    login_attempts: [],
  });
}

Deno.test("login: expired registration OTP -> 403, no session is returned", async () => {
  const db = await loginFixture(new Date(Date.now() - 60_000).toISOString());
  let err: unknown;
  try {
    await processLogin(db as unknown as SupabaseClient, anonSuccess(), "member@gym.com", "123456", IP);
  } catch (e) {
    err = e;
  }
  assertEquals((err as ApiError).statusCode, 403);
  assertEquals((err as ApiError).message, EXPIRED_OTP_ERROR);
  assertEquals((err as ApiError).details?.code, "otp_expired");
});

Deno.test("login: unexpired OTP signs in fine", async () => {
  const db = await loginFixture(new Date(Date.now() + 60 * 60 * 1000).toISOString());
  const result = await processLogin(db as unknown as SupabaseClient, anonSuccess(), "member@gym.com", "123456", IP);
  assertEquals(result.access_token, "access-123");
  assertEquals(result.refresh_token, "refresh-456");
});

Deno.test("login: must-change flag with NULL OTP expiry (owner-supplied password) signs in fine", async () => {
  const db = await loginFixture(null);
  const result = await processLogin(db as unknown as SupabaseClient, anonSuccess(), "member@gym.com", "SuppliedPass1!", IP);
  assertEquals(result.access_token, "access-123");
});

// --- N1: clearing on password change ---

Deno.test("change-password: clears BOTH must_change_password and otp_expires_at", async () => {
  const db = await forgotFixture();
  const service = db as unknown as SupabaseClient;
  assertEquals(await processChangePassword(service, AUTH_USER_ID, "NewPass123!"), { ok: true });
  assertEquals(db.table("profiles")[0].must_change_password, false);
  assertEquals(db.table("profiles")[0].otp_expires_at, null);
});

// --- N1: nightly neutralisation ---

Deno.test("nightly: expired OTP accounts get an unusable Auth password; unexpired / no-expiry untouched; count recorded", async () => {
  const EXPIRED_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
  const VALID_ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
  const NOEXPIRY_ID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
  const CHANGED_ID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
  const db = new FakeClient({
    memberships: [],
    members: [],
    gym_usage_logs: [],
    invoices: [],
    platform_analytics: [],
    api_audit_logs: [],
    profiles: [
      { id: EXPIRED_ID, must_change_password: true, otp_expires_at: new Date(Date.now() - 60_000).toISOString() },
      { id: VALID_ID, must_change_password: true, otp_expires_at: new Date(Date.now() + 60_000).toISOString() },
      { id: NOEXPIRY_ID, must_change_password: true, otp_expires_at: null },
      // Flag already cleared (password changed): expired timestamp is stale, not an OTP.
      { id: CHANGED_ID, must_change_password: false, otp_expires_at: new Date(Date.now() - 60_000).toISOString() },
    ],
  });
  const result = await executeNightlyJob(db as unknown as SupabaseClient);
  assertEquals(result.expired_otps_neutralised, 1);
  assertEquals(db.adminCalls.length, 1);
  assertEquals(db.adminCalls[0].id, EXPIRED_ID);
  // Unusable password: 32 random bytes as 64 hex chars, never the OTP.
  assertMatch(db.adminCalls[0].attrs.password as string, /^[0-9a-f]{64}$/);
});

// --- N1: staff re-issue ---

async function reissueFixture(): Promise<{ db: FakeClient; oldOtp: string }> {
  const oldOtp = "111111";
  const oldHash = await bcrypt.hash(oldOtp, 10);
  const db = new FakeClient({
    members: [{
      _id: MEMBER_ID,
      auth: {
        password_hash: oldHash,
        failed_attempts: 4,
        locked_until: new Date(Date.now() - 60_000).toISOString(),
      },
    }],
    profiles: [{
      id: AUTH_USER_ID,
      member_id: MEMBER_ID,
      must_change_password: true,
      otp_expires_at: new Date(Date.now() - 60_000).toISOString(),
    }],
    login_attempts: [],
  });
  return { db, oldOtp };
}

Deno.test("reissue: fresh OTP, new expiry, old OTP dead, lockout reset, no rate-limit row on success", async () => {
  const { db, oldOtp } = await reissueFixture();
  const service = db as unknown as SupabaseClient;
  const result = await reissueMemberOtp(service, MEMBER_ID, IP);
  assertEquals(result.ok, true);
  assertMatch(result.otp, /^\d{6}$/);
  assert(result.otp !== oldOtp);
  const ttlMs = new Date(result.otp_expires_at).getTime() - Date.now();
  assert(ttlMs > 604800000 - 60_000 && ttlMs <= 604800000, `re-issued expiry should be ~7 days out, got ${ttlMs}ms`);
  // Auth password changed to the NEW otp (old OTP dead), exactly once.
  assertEquals(db.adminCalls.length, 1);
  assertEquals(db.adminCalls[0].id, AUTH_USER_ID);
  assertEquals(db.adminCalls[0].attrs.password, result.otp);
  // Legacy bcrypt hash now verifies the new OTP, not the old one.
  const memberAuth = db.table("members")[0].auth as Record<string, unknown>;
  assertEquals(await verifyPassword(result.otp, memberAuth.password_hash as string), true);
  assertEquals(await verifyPassword(oldOtp, memberAuth.password_hash as string), false);
  // Lockout counters reset (staff-initiated fresh credential).
  assertEquals(memberAuth.failed_attempts, 0);
  assertEquals(memberAuth.locked_until, null);
  // Profile: fresh expiry persisted, forced-change flag kept on.
  assertEquals(db.table("profiles")[0].otp_expires_at, result.otp_expires_at);
  assertEquals(db.table("profiles")[0].must_change_password, true);
  // Success consumes no rate-limit budget.
  assertEquals(db.table("login_attempts").length, 0);
});

Deno.test("reissue: unknown member and member with no login account are 404, not 500", async () => {
  const { db } = await reissueFixture();
  const service = db as unknown as SupabaseClient;
  await assertRejects(
    () => reissueMemberOtp(service, "99999999-9999-4999-8999-999999999999", IP),
    ApiError,
    "Member not found.",
  );
  const noProfile = new FakeClient({
    members: [{ _id: MEMBER_ID, auth: { password_hash: "x", failed_attempts: 0, locked_until: null } }],
    profiles: [],
    login_attempts: [],
  });
  await assertRejects(
    () => reissueMemberOtp(noProfile as unknown as SupabaseClient, MEMBER_ID, IP),
    ApiError,
    "Member has no login account.",
  );
  // Both failures consumed one reissue-otp budget row each.
  assertEquals(db.table("login_attempts").length, 1);
  assertEquals(db.table("login_attempts")[0].purpose, "reissue-otp");
  assertEquals(noProfile.table("login_attempts").length, 1);
});

Deno.test("reissue: 5 failures in the window -> 429", async () => {
  const { db } = await reissueFixture();
  db.store.login_attempts = [1, 2, 3, 4, 5].map(() => attemptRow(IP, "reissue-otp", 60_000));
  let err: unknown;
  try {
    await reissueMemberOtp(db as unknown as SupabaseClient, MEMBER_ID, IP);
  } catch (e) {
    err = e;
  }
  assertEquals((err as ApiError).statusCode, 429);
  assertMatch((err as ApiError).message, /Too many OTP re-issue attempts/);
  // A 429 itself is never recorded.
  assertEquals(db.table("login_attempts").length, 5);
});

// --- N1: server-side enforcement ---

Deno.test("enforcement: must-change caller 403s with password_change_required; exempt + cleared pass", async () => {
  const db = await forgotFixture();
  const service = db as unknown as SupabaseClient;
  const profile = await getProfileByAuthUserId(service, AUTH_USER_ID);
  // getProfileByAuthUserId carries the OTP expiry onto the profile.
  assert(profile.otp_expires_at !== null && profile.otp_expires_at !== undefined);
  assertEquals(profile.must_change_password, true);
  let err: unknown;
  try {
    enforceNoPendingPasswordChange(profile);
  } catch (e) {
    err = e;
  }
  assertEquals((err as ApiError).statusCode, 403);
  assertEquals((err as ApiError).message, "Password change required.");
  assertEquals((err as ApiError).details?.code, "password_change_required");
  // The change-password exemption passes the same profile through.
  enforceNoPendingPasswordChange(profile, true);
  // After a successful password change the flag + expiry are cleared,
  // so enforcement passes again with no exemption.
  await processChangePassword(service, AUTH_USER_ID, "NewPass123!");
  const cleared = await getProfileByAuthUserId(service, AUTH_USER_ID);
  assertEquals(cleared.must_change_password, false);
  assertEquals(cleared.otp_expires_at, null);
  enforceNoPendingPasswordChange(cleared);
});
