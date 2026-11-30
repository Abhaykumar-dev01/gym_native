// PulseFit — shared crypto helpers (Supabase Edge Functions / Deno).
//
// Port of CryptoService from the pg-based Express server (backend/server.js
// lines 483-528) plus the QR signing in generateBranchQrPayload /
// generate-qr-payload.js. Behaviour is byte-identical to the Node version:
//
//   * hash(): SHA-256 hex of value.trim().toLowerCase().
//   * encrypt()/decrypt(): AES-256-CBC, random 16-byte IV, output format
//     `iv_hex:cipher_hex`, key = UTF-8 bytes of ENCRYPTION_KEY (exactly 32).
//   * QR signature: hash(`PULSEFIT_QR:${branchId}`) — the hash() lower-casing
//     applies, exactly as in Node.
//
// WebCrypto (crypto.subtle) replaces Node's `crypto` module; the wire format
// is unchanged, so tokens/values encrypted by the old server still decrypt
// here and vice versa.

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function hexEncode(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function hexDecode(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) throw new Error("Invalid hex string.");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    const byte = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(byte)) throw new Error("Invalid hex string.");
    out[i] = byte;
  }
  return out;
}

/** Raw AES-256 key bytes from ENCRYPTION_KEY. Throws unless it is exactly 32 bytes. */
export function getEncryptionKey(): Uint8Array {
  const encKey = Deno.env.get("ENCRYPTION_KEY") ?? "";
  const key = textEncoder.encode(encKey);
  if (key.length !== 32) {
    throw new Error("ENCRYPTION_KEY must be an exact 32-byte string for AES-256.");
  }
  return key;
}

async function importAesKey(keyBytes: Uint8Array): Promise<CryptoKey> {
  // WebCrypto requires a BufferSource; copy into a fresh ArrayBuffer so a
  // non-zero byteOffset can never leak in.
  const buf = keyBytes.slice().buffer as ArrayBuffer;
  return await crypto.subtle.importKey("raw", buf, { name: "AES-CBC" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

/** SHA-256 hex digest. `hashInput` mirrors Node: value.trim().toLowerCase(). */
export async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    textEncoder.encode(value.trim().toLowerCase()),
  );
  return hexEncode(new Uint8Array(digest));
}

/** SHA-256 hex digest of the raw string, with NO trim/lower-case. Used only by tests. */
export async function sha256HexRaw(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", textEncoder.encode(value));
  return hexEncode(new Uint8Array(digest));
}

/**
 * Constant-time string comparison (L12). Both inputs are SHA-256 hashed
 * first so the comparison itself always runs over fixed-length digests;
 * the digest bytes are then compared with an XOR accumulation loop (no
 * early exit), so the timing does not depend on where the inputs differ.
 * Use for secrets and HMAC signatures — never `===` on a secret.
 */
export async function timingSafeEqual(a: string, b: string): Promise<boolean> {
  const da = new Uint8Array(await crypto.subtle.digest("SHA-256", textEncoder.encode(a)));
  const db = new Uint8Array(await crypto.subtle.digest("SHA-256", textEncoder.encode(b)));
  if (da.length !== db.length) return false;
  let diff = 0;
  for (let i = 0; i < da.length; i++) diff |= da[i] ^ db[i];
  return diff === 0;
}

/** HMAC-SHA-256 hex of `message` under `key` (key = UTF-8 bytes of the string). */
export async function hmacSha256Hex(key: string, message: string): Promise<string> {
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    textEncoder.encode(key),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", cryptoKey, textEncoder.encode(message));
  return hexEncode(new Uint8Array(sig));
}

const TEMP_PASSWORD_CHARS =
  "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%^&*";
/**
 * Random temporary password (H2). `crypto.getRandomValues`, 12 chars by
 * default, alphanumeric + symbols. Ambiguous characters (I, l, O, 0, 1)
 * are left out so the password survives being read off a phone screen.
 */
export function generateTemporaryPassword(length = 12): string {
  const bytes = crypto.getRandomValues(new Uint8Array(length));
  let out = "";
  for (const b of bytes) out += TEMP_PASSWORD_CHARS[b % TEMP_PASSWORD_CHARS.length];
  return out;
}

/**
 * Registration OTP (replaces the random temporary password for members
 * registered without a supplied password). A 6-digit numeric code,
 * 100000–999999, from `crypto.getRandomValues`. The OTP IS the member's
 * temporary Supabase Auth password (bcrypt-hashed in members.auth and
 * set on the Auth user, exactly as the temporary password was). N1: it
 * EXPIRES — profiles.otp_expires_at is now + REGISTRATION_OTP_TTL_SECONDS
 * (default 7 days; see service.ts). After expiry the login flow rejects
 * sign-in with the OTP (403) and the nightly job randomises the Auth
 * password, so a fresh OTP must be re-issued by staff. It is single-use
 * in practice: once the member resets their password (forced by
 * profiles.must_change_password) the Auth password changes and the OTP
 * stops working. The OTP is sent once in the transient WhatsApp message
 * and NEVER stored (see redactWhatsappPassword in service.ts).
 */
export function generateRegistrationOtp(): string {
  const [value] = crypto.getRandomValues(new Uint32Array(1));
  return String(100000 + (value % 900000));
}

/**
 * Unusable password (N1): 32 random bytes as 64 hex chars from
 * `crypto.getRandomValues`. Used ONLY by the nightly job to neutralise
 * an expired registration OTP: it replaces the Auth password with a
 * value nobody knows and which is never stored anywhere, so the
 * expired OTP can no longer sign in — not even via a direct grant.
 * Never returned, logged, or persisted.
 */
export function generateUnusablePassword(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Guest-pass code (H9). 16 random bytes (>= 128-bit entropy) from
 * `crypto.getRandomValues`, uppercase hex, prefixed `GP-`. The plaintext
 * code is returned to the caller ONCE; only its SHA-256 hash is stored
 * (see hashGuestPassCode).
 */
export function generateGuestPassCode(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return "GP-" + hexEncode(bytes).toUpperCase();
}

/**
 * Hash a presented guest-pass code for storage/lookup. Raw SHA-256 hex
 * (no trim/lower-case normalisation beyond the caller's own
 * trim().toUpperCase() — the code alphabet is uppercase hex, so the
 * hash is stable across generation and redemption).
 */
export async function hashGuestPassCode(code: string): Promise<string> {
  return await sha256HexRaw(code.trim().toUpperCase());
}

/**
 * Signing key for invoice links (M6). INVOICE_LINK_SECRET when set, else
 * ENCRYPTION_KEY as the fallback (documented here and at the call site:
 * the invoice link is only as secret as the key that signs it, and the
 * fallback exists so existing deployments without the new variable keep
 * working; set INVOICE_LINK_SECRET to rotate the invoice key without
 * touching the encryption key).
 */
export function getInvoiceSigningKey(): string {
  return Deno.env.get("INVOICE_LINK_SECRET") || Deno.env.get("ENCRYPTION_KEY") || "";
}

/** Invoice-link signature: HMAC-SHA-256(key, invoice_id + '.' + exp). */
export async function signInvoiceLink(invoiceId: string, expUnix: number): Promise<string> {
  const key = getInvoiceSigningKey();
  if (!key) throw new Error("No invoice signing key configured (INVOICE_LINK_SECRET or ENCRYPTION_KEY).");
  return await hmacSha256Hex(key, `${invoiceId}.${expUnix}`);
}

/** AES-256-CBC encrypt. Returns `iv_hex:cipher_hex` (same format as Node).
 * The IV is random by default; pass `ivBytes` for a deterministic
 * encryption (used only by the static branch QR — see signQrPayload). */
export async function encryptText(plainText: string, keyBytes?: Uint8Array, ivBytes?: Uint8Array): Promise<string> {
  const key = await importAesKey(keyBytes ?? getEncryptionKey());
  const iv = ivBytes ?? crypto.getRandomValues(new Uint8Array(16));
  const cipher = await crypto.subtle.encrypt(
    { name: "AES-CBC", iv: iv.slice().buffer as ArrayBuffer },
    key,
    textEncoder.encode(plainText),
  );
  return `${hexEncode(iv)}:${hexEncode(new Uint8Array(cipher))}`;
}

/** AES-256-CBC decrypt of an `iv_hex:cipher_hex` value. Throws on bad input. */
export async function decryptText(encryptedText: string, keyBytes?: Uint8Array): Promise<string> {
  const parts = encryptedText.split(":");
  if (parts.length !== 2) throw new Error("Invalid encrypted value format.");
  const key = await importAesKey(keyBytes ?? getEncryptionKey());
  const iv = hexDecode(parts[0]);
  const cipher = hexDecode(parts[1]);
  const plain = await crypto.subtle.decrypt(
    { name: "AES-CBC", iv: iv.slice().buffer as ArrayBuffer },
    key,
    cipher.slice().buffer as ArrayBuffer,
  );
  return textDecoder.decode(plain);
}

/**
 * STATIC QR payload (owner decision 2026-12-01 — the check-in QR does
 * NOT expire and does NOT rotate). Shape: `{branch_id, activity_type,
 * sig}` — no `iat`, no `exp`. The signature is `sig` =
 * hash(`PULSEFIT_QR:${branchId}`), exactly as Express built it.
 * Legacy tokens minted before this change may still carry `iat`/`exp`;
 * verifyQrPayload ignores those fields, so old printed codes keep
 * working.
 */
export interface QrPayload {
  branch_id: string;
  activity_type: string;
  sig: string;
}

/**
 * Sign a branch QR payload. Returns the JSON string `{"qr_token": "<iv_hex:cipher_hex>"}`,
 * exactly as Express generateBranchQrPayload returned it.
 *
 * STATIC (2026-12-01): the payload is DETERMINISTIC per branch — the
 * same plaintext, the same IV (first 16 bytes of
 * SHA-256(`PULSEFIT_QR_IV:${branchId}`)), the same key — so repeated
 * calls return a byte-identical token. The kiosk fetches it once and the
 * same QR can be printed and stuck on the wall. The IV is not a secret
 * (it is derived from the public branch id); the minting control is the
 * AES ENCRYPTION_KEY plus the `sig` inside the payload, which only the
 * server can produce for a branch. There is NO expiry and NO
 * `QR_TOKEN_TTL_SECONDS` any more (removed with this change).
 */
export async function signQrPayload(
  branchId: string,
  activityType = "qr_checkin",
): Promise<string> {
  const ivHex = (await sha256HexRaw(`PULSEFIT_QR_IV:${branchId}`)).slice(0, 32);
  const raw = JSON.stringify({
    branch_id: String(branchId),
    activity_type: activityType,
    sig: await sha256Hex(`PULSEFIT_QR:${branchId}`),
  });
  return JSON.stringify({ qr_token: await encryptText(raw, undefined, hexDecode(ivHex)) });
}

/**
 * Decrypt + verify a QR token. Throws the SAME messages as Express
 * verifyQrAndCheckIn (server.js), in the same order:
 *   1. undecryptable / unparsable  -> 'QR verification failed: Invalid cryptic key.'
 *   2. bad/missing branch_id or signature mismatch -> 'QR signature mismatch: Unauthorized club QR.'
 *
 * STATIC QR (owner decision 2026-12-01): there is NO expiry check any
 * more — a token never expires and tokens without `exp` are accepted.
 * Legacy tokens minted before this change may carry `iat`/`exp`; those
 * fields are ignored. The remaining guards against a photographed /
 * shared QR are the one-check-in-per-member-per-day duplicate guard and
 * the check-in rate limit (see verifyQrAndCheckIn / qr_checkin_flow.ts).
 */
export async function verifyQrPayload(qrToken: string): Promise<QrPayload> {
  if (!qrToken || typeof qrToken !== "string") {
    throw new Error("Invalid or missing QR security token.");
  }
  let decrypted: QrPayload;
  try {
    decrypted = JSON.parse(await decryptText(qrToken));
  } catch (_e) {
    throw new Error("QR verification failed: Invalid cryptic key.");
  }
  const uuidRe = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  const expectedSig = await sha256Hex(`PULSEFIT_QR:${decrypted.branch_id}`);
  if (!decrypted.branch_id || !uuidRe.test(decrypted.branch_id) || decrypted.sig !== expectedSig) {
    throw new Error("QR signature mismatch: Unauthorized club QR.");
  }
  // No expiry check: static QR (see signQrPayload). Any `iat`/`exp` on
  // a legacy token is ignored.
  return decrypted;
}
