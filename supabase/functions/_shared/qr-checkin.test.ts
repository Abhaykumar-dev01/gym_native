// PulseFit — QR check-in contract tests (Deno, NO live DB).
// Run: deno test --allow-env _shared/qr-checkin.test.ts
// The token itself is real (signed with the test ENCRYPTION_KEY); the DB
// is the in-memory fake (see test_fake.ts) and verifyQrAndCheckIn is
// stubbed, so these tests prove the CONTRACT — token verified before
// member resolution, one generic error for both failure kinds, JWT
// member resolution, per-IP rate limiting — not the full attendance
// write path (that needs a live DB; the write path is covered by
// reading + the crypto QR tests).

import {
  assertEquals,
  assertRejects,
} from "@std/assert";
import type { SupabaseClient } from "@supabase/supabase-js";
import { signQrPayload } from "./crypto.ts";
import { ApiError } from "./http.ts";
import {
  CHECKIN_FAILED,
  processQrCheckin,
} from "./qr_checkin_flow.ts";
import { FakeClient } from "./test_fake.ts";

Deno.env.set("ENCRYPTION_KEY", "12345678901234567890123456789012");

const BRANCH_ID = "11111111-1111-4111-8111-111111111111";
const MEMBER_ID = "55555555-5555-4555-8555-555555555555";

function req(): Request {
  return new Request("http://localhost/functions/v1/qr-checkin", {
    method: "POST",
    headers: { "x-real-ip": "203.0.113.7" },
  });
}

function memberFixture(): FakeClient {
  return new FakeClient({
    members: [{ _id: MEMBER_ID, member_code: "MEM-100001", status: "active" }],
    login_attempts: [],
  });
}

async function validToken(): Promise<string> {
  const { qr_token } = JSON.parse(await signQrPayload(BRANCH_ID, "qr_checkin")) as { qr_token: string };
  return qr_token;
}

async function expiredToken(): Promise<string> {
  const { qr_token } = JSON.parse(await signQrPayload(BRANCH_ID, "qr_checkin", -10)) as { qr_token: string };
  return qr_token;
}

function verifyStub(calls: Array<Record<string, unknown>>) {
  return (
    _db: SupabaseClient,
    args: { memberId: string; qr_token: string; activity_type?: string },
  ) => {
    calls.push({ ...args });
    return Promise.resolve({ checkin_at: new Date().toISOString(), dateKey: "2026-12-01", membership_id: "m1" });
  };
}

Deno.test("qr-checkin: missing qr_token -> 400 generic, no member lookup", async () => {
  const db = memberFixture();
  await assertRejects(
    () => processQrCheckin(req(), {}, { service: db as unknown as SupabaseClient }),
    ApiError,
    CHECKIN_FAILED,
  );
  assertEquals(db.tablesTouched("members"), 0);
});

Deno.test("qr-checkin: token is verified BEFORE member resolution", async () => {
  const db = memberFixture();
  const calls: Array<Record<string, unknown>> = [];
  // A corrupted token + a member_code that WOULD resolve: if resolution
  // ran first, the members table would be touched. It must not be.
  let err: unknown;
  try {
    await processQrCheckin(req(), { qr_token: "deadbeef:deadbeef", member_code: "MEM-100001" }, {
      service: db as unknown as SupabaseClient,
      verify: verifyStub(calls),
    });
  } catch (e) {
    err = e;
  }
  assertEquals((err as ApiError).statusCode, 400);
  assertEquals((err as ApiError).message, CHECKIN_FAILED);
  assertEquals(db.tablesTouched("members"), 0);
  assertEquals(calls.length, 0);
  // One failed attempt was recorded for the IP.
  assertEquals(db.table("login_attempts").length, 1);
  assertEquals(db.table("login_attempts")[0].purpose, "qr-checkin");
});

Deno.test("qr-checkin: expired token and unknown member give the SAME generic error", async () => {
  const db = memberFixture();
  const calls: Array<Record<string, unknown>> = [];
  const expired = await expiredToken();
  const valid = await validToken();

  let errExpired: unknown;
  try {
    await processQrCheckin(req(), { qr_token: expired, member_code: "MEM-100001" }, {
      service: db as unknown as SupabaseClient,
      verify: verifyStub(calls),
    });
  } catch (e) {
    errExpired = e;
  }
  let errUnknown: unknown;
  try {
    await processQrCheckin(req(), { qr_token: valid, member_code: "MEM-999999" }, {
      service: db as unknown as SupabaseClient,
      verify: verifyStub(calls),
    });
  } catch (e) {
    errUnknown = e;
  }
  // No oracle: identical status and message for both failure kinds.
  assertEquals((errExpired as ApiError).statusCode, (errUnknown as ApiError).statusCode);
  assertEquals((errExpired as ApiError).message, (errUnknown as ApiError).message);
  assertEquals((errExpired as ApiError).message, CHECKIN_FAILED);
  assertEquals(calls.length, 0);
});

Deno.test("qr-checkin: member_code resolves and verify runs (201)", async () => {
  const db = memberFixture();
  const calls: Array<Record<string, unknown>> = [];
  const result = await processQrCheckin(req(), { qr_token: await validToken(), member_code: "MEM-100001" }, {
    service: db as unknown as SupabaseClient,
    verify: verifyStub(calls),
  });
  assertEquals(result.status, 201);
  assertEquals(result.memberId, MEMBER_ID);
  assertEquals(calls.length, 1);
  assertEquals(calls[0].memberId, MEMBER_ID);
  assertEquals((result.data as Record<string, unknown>).message, "Attendance marked");
});

Deno.test("qr-checkin: no identifier and no JWT -> 400 generic; JWT resolves the member", async () => {
  const db = memberFixture();
  const calls: Array<Record<string, unknown>> = [];
  // No identifier, no Authorization: 400.
  const token = await validToken();
  await assertRejects(
    () =>
      processQrCheckin(req(), { qr_token: token }, {
        service: db as unknown as SupabaseClient,
        verify: verifyStub(calls),
        resolveJwtMemberId: () => Promise.resolve(null),
      }),
    ApiError,
    CHECKIN_FAILED,
  );
  // No identifier, JWT resolves the member (member-scan path).
  const result = await processQrCheckin(req(), { qr_token: await validToken() }, {
    service: db as unknown as SupabaseClient,
    verify: verifyStub(calls),
    resolveJwtMemberId: () => Promise.resolve(MEMBER_ID),
  });
  assertEquals(result.status, 201);
  assertEquals(result.memberId, MEMBER_ID);
  assertEquals(calls.length, 1);
});

Deno.test("qr-checkin: identifier lookup failure does NOT fall back to the JWT", async () => {
  const db = memberFixture();
  let jwtCalls = 0;
  const token = await validToken();
  await assertRejects(
    () =>
      processQrCheckin(req(), { qr_token: token, member_code: "MEM-999999" }, {
        service: db as unknown as SupabaseClient,
        verify: verifyStub([]),
        resolveJwtMemberId: () => {
          jwtCalls++;
          return Promise.resolve(MEMBER_ID);
        },
      }),
    ApiError,
    CHECKIN_FAILED,
  );
  assertEquals(jwtCalls, 0);
});

Deno.test("qr-checkin: 5 failures in the window -> 429", async () => {
  const db = memberFixture();
  const ip = "203.0.113.7";
  db.store.login_attempts = [1, 2, 3, 4, 5].map(() => ({
    _id: crypto.randomUUID(),
    ip,
    email: null,
    purpose: "qr-checkin",
    attempted_at: new Date(Date.now() - 60_000).toISOString(),
  }));
  let err: unknown;
  try {
    await processQrCheckin(req(), { qr_token: await validToken(), member_code: "MEM-100001" }, {
      service: db as unknown as SupabaseClient,
      verify: verifyStub([]),
    });
  } catch (e) {
    err = e;
  }
  assertEquals((err as ApiError).statusCode, 429);
});
