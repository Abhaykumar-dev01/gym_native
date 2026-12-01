// PulseFit — guest-pass tests (Deno, NO live DB).
// Run: deno test --allow-env _shared/guest-pass.test.ts
// Generation is pure (crypto.getRandomValues); redeem/claim run against
// the in-memory fake Supabase client (see test_fake.ts). True concurrent
// double-redeem cannot be observed against the fake — the atomic
// conditional UPDATE (status='issued' + scheduled-date window, fail on
// 0 rows) is verified by reading, and the sequential double-redeem
// below proves the second redeem fails.

import {
  assert,
  assertEquals,
  assertMatch,
  assertNotEquals,
  assertRejects,
} from "@std/assert";
import type { SupabaseClient } from "@supabase/supabase-js";
import {
  generateGuestPassCode,
  hashGuestPassCode,
} from "./crypto.ts";
import {
  claimMemberGuestPass,
  redeemGuestPass,
} from "./service.ts";
import { FakeClient } from "./test_fake.ts";

Deno.env.set("ENCRYPTION_KEY", "12345678901234567890123456789012");

const MEMBER_ID = "11111111-1111-4111-8111-111111111111";
const BRANCH_ID = "33333333-3333-4333-8333-333333333333";
const SUB_ID = "44444444-4444-4444-8444-444444444444";

const todayStr = new Date().toISOString().slice(0, 10);
const yesterdayStr = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString().slice(0, 10);
const tomorrowStr = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString().slice(0, 10);

function memberFixture(): FakeClient {
  return new FakeClient({
    members: [{
      _id: MEMBER_ID,
      member_code: "MEM-100001",
      full_name: "Maya Thompson",
      status: "active",
    }],
    memberships: [{
      _id: SUB_ID,
      member_id: MEMBER_ID,
      home_branch_id: BRANCH_ID,
      status: "active",
    }],
    guest_visits: [],
  });
}

async function seedPass(
  db: FakeClient,
  code: string,
  scheduledDateStr: string,
  status = "issued",
): Promise<void> {
  db.table("guest_visits").push({
    _id: crypto.randomUUID(),
    pass_code: await hashGuestPassCode(code),
    host_member_id: MEMBER_ID,
    branch_id: BRANCH_ID,
    guest_name: "Guest One",
    guest_phone_encrypted: "x",
    guest_phone_hash: "y",
    guest_phone_last4: "3210",
    scheduled_date: new Date(scheduledDateStr).toISOString(),
    checked_in_at: null,
    status,
    created_at: new Date().toISOString(),
  });
}

// --- Generation ---

Deno.test("guest pass code is 128-bit random: GP- + 32 uppercase hex chars", () => {
  const a = generateGuestPassCode();
  const b = generateGuestPassCode();
  assertMatch(a, /^GP-[0-9A-F]{32}$/);
  assertMatch(b, /^GP-[0-9A-F]{32}$/);
  assertNotEquals(a, b);
});

Deno.test("guest pass hash verifies: same code hashes equal, wrong code differs", async () => {
  const code = generateGuestPassCode();
  const hash = await hashGuestPassCode(code);
  assertMatch(hash, /^[0-9a-f]{64}$/);
  assertEquals(await hashGuestPassCode(code), hash);
  assertEquals(await hashGuestPassCode(code.toLowerCase()), hash);
  assertNotEquals(await hashGuestPassCode(generateGuestPassCode()), hash);
});

// --- Claim ---

Deno.test("claim stores ONLY the hash and returns the plaintext code once", async () => {
  const db = memberFixture();
  const service = db as unknown as SupabaseClient;
  const result = await claimMemberGuestPass(service, MEMBER_ID, {
    offer_id: null,
    guest_name: "Guest One",
    guest_phone: "9876543210",
    visit_date: todayStr,
  });
  assertMatch(result.pass_code, /^GP-[0-9A-F]{32}$/);
  assertEquals(result.guest_name, "Guest One");
  assertEquals(result.visit_date, todayStr);
  const stored = db.table("guest_visits");
  assertEquals(stored.length, 1);
  // The stored value is the hash of the returned code — never the code.
  assertEquals(stored[0].pass_code, await hashGuestPassCode(result.pass_code));
  assertNotEquals(stored[0].pass_code, result.pass_code);
  assertEquals(stored[0].status, "issued");
  assertEquals(stored[0].guest_phone_last4, "3210");
});

// --- Redeem ---

Deno.test("redeem succeeds on the scheduled date and returns the plaintext code", async () => {
  const db = memberFixture();
  const code = generateGuestPassCode();
  await seedPass(db, code, todayStr);
  const service = db as unknown as SupabaseClient;
  const result = await redeemGuestPass(service, code);
  assertEquals(result.pass_code, code);
  assertEquals(result.guest_name, "Guest One");
  assert(result.checked_in_at);
  assertEquals(db.table("guest_visits")[0].status, "redeemed");
});

Deno.test("redeem: second redeem of the same pass fails", async () => {
  const db = memberFixture();
  const code = generateGuestPassCode();
  await seedPass(db, code, todayStr);
  const service = db as unknown as SupabaseClient;
  await redeemGuestPass(service, code);
  await assertRejects(() => redeemGuestPass(service, code), Error, "already been redeemed");
});

Deno.test("redeem: unknown code fails, and a pre-redeemed pass fails", async () => {
  const db = memberFixture();
  const code = generateGuestPassCode();
  await seedPass(db, code, todayStr, "redeemed");
  const service = db as unknown as SupabaseClient;
  await assertRejects(() => redeemGuestPass(service, "GP-00000000000000000000000000000000"), Error, "not found");
  await assertRejects(() => redeemGuestPass(service, code), Error, "already been redeemed");
  await assertRejects(() => redeemGuestPass(service, ""), Error, "enter a guest pass code");
});

Deno.test("redeem: passes scheduled for another day fail", async () => {
  const db = memberFixture();
  const codeYesterday = generateGuestPassCode();
  const codeTomorrow = generateGuestPassCode();
  await seedPass(db, codeYesterday, yesterdayStr);
  await seedPass(db, codeTomorrow, tomorrowStr);
  const service = db as unknown as SupabaseClient;
  await assertRejects(() => redeemGuestPass(service, codeYesterday), Error, "not valid today");
  await assertRejects(() => redeemGuestPass(service, codeTomorrow), Error, "not valid today");
  // Neither failed redeem changed the rows.
  assertEquals(db.table("guest_visits").every((r) => r.status === "issued"), true);
});
