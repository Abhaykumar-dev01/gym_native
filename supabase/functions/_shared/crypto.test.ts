// PulseFit — crypto tests (Deno).
// Run: deno test --allow-env _shared/crypto.test.ts
// Expected SHA-256 values were computed with Node's crypto module first
// (node -e "require('crypto').createHash('sha256')...").

import { assertEquals, assertMatch, assertNotEquals, assertRejects } from "@std/assert";
import {
  decryptText,
  encryptText,
  sha256Hex,
  sha256HexRaw,
} from "./crypto.ts";

Deno.env.set("ENCRYPTION_KEY", "12345678901234567890123456789012");

Deno.test("encrypt -> decrypt round-trip reproduces the iv_hex:cipher_hex format", async () => {
  const encrypted = await encryptText("member@gym.com");
  // 16-byte IV as 32 hex chars, colon, hex ciphertext.
  assertMatch(encrypted, /^[0-9a-f]{32}:[0-9a-f]+$/);
  assertEquals(await decryptText(encrypted), "member@gym.com");
});

Deno.test("photo path encrypt -> decrypt round-trip (migration 009)", async () => {
  // members.photo_path stores encryptText("<member_id>.jpg"); the
  // plaintext path must round-trip exactly, and the ciphertext must
  // never contain the member id itself (the frontend only ever sees
  // this ciphertext, never the path).
  const memberId = "123e4567-e89b-12d3-a456-426614174000";
  const encrypted = await encryptText(`${memberId}.jpg`);
  assertMatch(encrypted, /^[0-9a-f]{32}:[0-9a-f]+$/);
  assertEquals(encrypted.includes(memberId), false);
  assertEquals(await decryptText(encrypted), `${memberId}.jpg`);
});

Deno.test("encrypt uses a random IV (same plaintext encrypts differently)", async () => {
  const a = await encryptText("same plaintext");
  const b = await encryptText("same plaintext");
  assertNotEquals(a, b);
  assertEquals(await decryptText(a), await decryptText(b));
});

Deno.test("SHA-256 (raw) matches Node crypto for a known input", async () => {
  // echo -n hello | sha256sum
  assertEquals(
    await sha256HexRaw("hello"),
    "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
  );
});

Deno.test("hash() matches Node crypto (trim + lowercase, as Express CryptoService)", async () => {
  // Node: createHash('sha256').update('Member#456'.trim().toLowerCase()).digest('hex')
  assertEquals(
    await sha256Hex("Member#456"),
    "9e03e6c161794d20659ce70e5404d916d58f941b5190937a34dbda423f81e11b",
  );
  assertEquals(await sha256Hex("  MEMBER#456  "), await sha256Hex("member#456"));
  // Node: hash('member@gym.com')
  assertEquals(
    await sha256Hex("member@gym.com"),
    "e00de902d468daf26002b6be0eb3c721888fd5be3a93e904bff7b4a92aa8cfbb",
  );
});

Deno.test("decrypt with the wrong key fails", async () => {
  const encrypted = await encryptText("secret");
  const wrongKey = new TextEncoder().encode("abcdefghijklmnopqrstuvwxyzabcdef");
  await assertRejects(() => decryptText(encrypted, wrongKey));
});

Deno.test("decrypt rejects a malformed value", async () => {
  await assertRejects(() => decryptText("not-a-valid-value"));
  await assertRejects(() => decryptText("zz:zz"));
});
