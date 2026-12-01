// PulseFit — QR payload tests (Deno).
// Run: deno test --allow-env _shared/qr.test.ts
// STATIC QR (owner decision 2026-12-01): the payload is deterministic
// per branch — no `iat`, no `exp`, no expiry, no rotation. Covers
// sign -> verify, byte-identical repeat minting, tampered payload,
// corrupted token, and a legacy token that still carries `exp` (its
// expiry fields are ignored, so old printed codes keep working).

import { assertEquals, assertRejects } from "@std/assert";
import {
  decryptText,
  encryptText,
  sha256Hex,
  signQrPayload,
  verifyQrPayload,
} from "./crypto.ts";

Deno.env.set("ENCRYPTION_KEY", "12345678901234567890123456789012");

const BRANCH_ID = "11111111-1111-4111-8111-111111111111";

Deno.test("QR payload sign -> verify succeeds, no iat/exp fields", async () => {
  const qrJson = await signQrPayload(BRANCH_ID, "qr_checkin");
  const { qr_token } = JSON.parse(qrJson) as { qr_token: string };
  const payload = await verifyQrPayload(qr_token);
  assertEquals(payload.branch_id, BRANCH_ID);
  assertEquals(payload.activity_type, "qr_checkin");
  assertEquals("iat" in payload, false);
  assertEquals("exp" in payload, false);
  // Signature matches the Node construction: hash(`PULSEFIT_QR:${branchId}`)
  assertEquals(payload.sig, await sha256Hex(`PULSEFIT_QR:${BRANCH_ID}`));
  // Node-computed reference value for this exact branch id.
  assertEquals(payload.sig, "11654ae4ad36f63d49b4140bb2b88f01f16d2d275d59631e1c32a947331d35e5");
});

Deno.test("QR payload is deterministic: repeated calls are byte-identical", async () => {
  const first = await signQrPayload(BRANCH_ID, "qr_checkin");
  const second = await signQrPayload(BRANCH_ID, "qr_checkin");
  assertEquals(first, second);
  // A different branch mints a different token.
  const other = await signQrPayload("22222222-2222-4222-8222-222222222222", "qr_checkin");
  assertEquals(first === other, false);
});

Deno.test("QR payload with a tampered branch_id fails signature verification", async () => {
  const qrJson = await signQrPayload(BRANCH_ID, "qr_checkin");
  const { qr_token } = JSON.parse(qrJson) as { qr_token: string };
  const raw = JSON.parse(await decryptText(qr_token)) as Record<string, unknown>;
  raw.branch_id = "22222222-2222-4222-8222-222222222222";
  const tampered = await encryptText(JSON.stringify(raw));
  await assertRejects(
    () => verifyQrPayload(tampered),
    Error,
    "QR signature mismatch: Unauthorized club QR.",
  );
});

Deno.test("QR payload with a corrupted token fails decryption", async () => {
  const qrJson = await signQrPayload(BRANCH_ID, "qr_checkin");
  const { qr_token } = JSON.parse(qrJson) as { qr_token: string };
  const corrupted = qr_token.slice(0, -4) + "ffff";
  await assertRejects(
    () => verifyQrPayload(corrupted),
    Error,
    "QR verification failed: Invalid cryptic key.",
  );
});

Deno.test("QR payload: legacy token carrying an expired exp still verifies (exp ignored)", async () => {
  const iat = Math.floor(Date.now() / 1000) - 3600;
  const raw = JSON.stringify({
    branch_id: BRANCH_ID,
    activity_type: "qr_checkin",
    iat,
    exp: iat - 10,
    sig: await sha256Hex(`PULSEFIT_QR:${BRANCH_ID}`),
  });
  const qrToken = await encryptText(raw);
  const payload = await verifyQrPayload(qrToken);
  assertEquals(payload.branch_id, BRANCH_ID);
});

Deno.test("QR payload: garbage string is rejected", async () => {
  await assertRejects(
    () => verifyQrPayload("not-a-token"),
    Error,
    "QR verification failed: Invalid cryptic key.",
  );
});
