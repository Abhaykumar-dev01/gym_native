// PulseFit — member-auth tests (Deno, NO live DB).
// Run: deno test --allow-env _shared/member-auth.test.ts
// Covers the member-auth change set: registration OTP generation,
// WhatsApp OTP redaction (stored + read path), DOB validation +
// storage (registration + profile update), and the forgot-password /
// reset-password flows in _shared/login_flow.ts. All DB access goes
// through the in-memory fake Supabase client (see test_fake.ts).

import {
  assert,
  assertEquals,
  assertMatch,
  assertRejects,
} from "@std/assert";
import type { SupabaseClient } from "@supabase/supabase-js";
import { generateRegistrationOtp, sha256Hex } from "./crypto.ts";
import {
  createMemberWithMembership,
  getRecentWhatsappMessages,
  redactWhatsappPassword,
  updateMemberProfile,
  validateDateOfBirth,
} from "./service.ts";
import {
  GENERIC_FORGOT_PASSWORD_ERROR,
  RESET_TOKEN_TTL_SECONDS,
  issuePasswordResetToken,
  processForgotPassword,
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
  return new FakeClient({
    members: [{
      _id: MEMBER_ID,
      phone_hash: phoneHash,
      fitness_profile: { goal: "Strength & Conditioning", height_cm: 168, weight_kg: 62, date_of_birth: DOB },
    }],
    profiles: [{
      id: AUTH_USER_ID,
      member_id: MEMBER_ID,
      must_change_password: true,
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
  assertEquals(await verifyPasswordResetToken(result.reset_token), MEMBER_ID);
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
  assertEquals(await processResetPassword(service, reset_token, "NewPass123!"), { ok: true });
  assertEquals(db.adminCalls.length, 1);
  assertEquals(db.adminCalls[0].id, AUTH_USER_ID);
  assertEquals(db.adminCalls[0].attrs.password, "NewPass123!");
  assertEquals(db.table("profiles")[0].must_change_password, false);
  await assertRejects(
    () => processResetPassword(service, reset_token, "short"),
    ApiError,
    "at least 8 characters",
  );
});

Deno.test("reset-password: expired, tampered, and malformed tokens are rejected", async () => {
  const db = await forgotFixture();
  const service = db as unknown as SupabaseClient;
  // Expired: issued with a negative TTL.
  const expired = await issuePasswordResetToken(MEMBER_ID, -60);
  await assertRejects(
    () => processResetPassword(service, expired, "NewPass123!"),
    ApiError,
    "Invalid or expired reset token.",
  );
  // Tampered: flip one hex char of a valid token's signature.
  const valid = await issuePasswordResetToken(MEMBER_ID);
  const parts = valid.split(".");
  const tamperedSig = (parts[2][0] === "a" ? "b" : "a") + parts[2].slice(1);
  await assertRejects(
    () => processResetPassword(service, `${parts[0]}.${parts[1]}.${tamperedSig}`, "NewPass123!"),
    ApiError,
    "Invalid or expired reset token.",
  );
  // Tampered member id inside the token also breaks the signature.
  await assertRejects(
    () => processResetPassword(service, `00000000-0000-4000-8000-000000000000.${parts[1]}.${parts[2]}`, "NewPass123!"),
    ApiError,
    "Invalid or expired reset token.",
  );
  // Malformed tokens.
  for (const bad of ["garbage", "", "a.b", `${MEMBER_ID}.not-a-number.${"0".repeat(64)}`]) {
    await assertRejects(
      () => processResetPassword(service, bad, "NewPass123!"),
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
    () => processResetPassword(service, token, "NewPass123!"),
    ApiError,
    "Invalid or expired reset token.",
  );
  assertEquals(db.adminCalls.length, 0);
});
