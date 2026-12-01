// PulseFit — security-fix helper tests (Deno, NO live DB).
// Run: deno test --allow-env _shared/security-fixes.test.ts
// Covers the small pure helpers the audit fixes added: temporary
// passwords, constant-time comparison, invoice-link signing, WhatsApp
// password redaction, and unique-violation detection.

import {
  assert,
  assertEquals,
  assertMatch,
  assertNotEquals,
} from "@std/assert";
import {
  generateTemporaryPassword,
  hmacSha256Hex,
  signInvoiceLink,
  timingSafeEqual,
} from "./crypto.ts";
import {
  invoiceViewUrl,
  isUniqueViolation,
  redactWhatsappPassword,
} from "./service.ts";

Deno.env.set("ENCRYPTION_KEY", "12345678901234567890123456789012");

Deno.test("temporary password: 12 chars, alphanumeric + symbols, unique per call", () => {
  const a = generateTemporaryPassword();
  const b = generateTemporaryPassword();
  assertEquals(a.length, 12);
  assertMatch(a, /^[A-Za-z0-9!@#$%^&*]{12}$/);
  assertNotEquals(a, b);
  assertEquals(generateTemporaryPassword(20).length, 20);
});

Deno.test("timingSafeEqual: equal strings match, any difference fails", async () => {
  assertEquals(await timingSafeEqual("secret-token", "secret-token"), true);
  assertEquals(await timingSafeEqual("secret-token", "secret-tokem"), false);
  assertEquals(await timingSafeEqual("", "x"), false);
  assertEquals(await timingSafeEqual("", ""), true);
});

Deno.test("invoice link: HMAC signs and verifies; tampering fails", async () => {
  const invoiceId = "11111111-1111-4111-8111-111111111111";
  const exp = Math.floor(Date.now() / 1000) + 7 * 24 * 60 * 60;
  const sig = await signInvoiceLink(invoiceId, exp);
  assertMatch(sig, /^[0-9a-f]{64}$/);
  assertEquals(sig, await hmacSha256Hex("12345678901234567890123456789012", `${invoiceId}.${exp}`));
  assertEquals(await timingSafeEqual(sig, await signInvoiceLink(invoiceId, exp)), true);
  assertEquals(await timingSafeEqual(sig, await signInvoiceLink(invoiceId, exp + 1)), false);
});

Deno.test("invoiceViewUrl builds a signed 7-day link", async () => {
  Deno.env.set("PUBLIC_URL", "https://example.supabase.co");
  const invoiceId = "11111111-1111-4111-8111-111111111111";
  const url = new URL(await invoiceViewUrl(invoiceId));
  assertEquals(url.origin + url.pathname, "https://example.supabase.co/functions/v1/invoice-view");
  assertEquals(url.searchParams.get("invoice_id"), invoiceId);
  const exp = Number(url.searchParams.get("exp"));
  const nowSec = Math.floor(Date.now() / 1000);
  assert(exp > nowSec + 6 * 24 * 60 * 60 && exp <= nowSec + 7 * 24 * 60 * 60 + 5);
  const sig = url.searchParams.get("sig") ?? "";
  assertEquals(await timingSafeEqual(sig, await signInvoiceLink(invoiceId, exp)), true);
});

Deno.test("redactWhatsappPassword replaces the password line and nothing else", () => {
  const full = [
    "Welcome to PulseFit, Maya! Your membership is active.",
    "Email: member@gym.com",
    "Password: S3cret!Pass",
    "Please change this temporary password after your first login.",
  ].join("\n");
  const redacted = redactWhatsappPassword(full);
  assert(!redacted.includes("S3cret!Pass"));
  assert(redacted.includes("Password: (sent in WhatsApp — change it on first login)"));
  assert(redacted.includes("Email: member@gym.com"));
  // A message without a password line is unchanged.
  assertEquals(redactWhatsappPassword("Hello\nNo secrets here."), "Hello\nNo secrets here.");
});

Deno.test("isUniqueViolation detects PostgREST 23505", () => {
  assertEquals(isUniqueViolation({ code: "23505", message: "duplicate key value" }), true);
  assertEquals(isUniqueViolation({ message: 'duplicate key value violates unique constraint "x"' }), true);
  assertEquals(isUniqueViolation({ code: "23503", message: "foreign key violation" }), false);
  assertEquals(isUniqueViolation(null), false);
  assertEquals(isUniqueViolation({}), false);
});
