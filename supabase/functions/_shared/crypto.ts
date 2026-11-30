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

/** AES-256-CBC encrypt. Returns `iv_hex:cipher_hex` (same format as Node). */
export async function encryptText(plainText: string, keyBytes?: Uint8Array): Promise<string> {
  const key = await importAesKey(keyBytes ?? getEncryptionKey());
  const iv = crypto.getRandomValues(new Uint8Array(16));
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

/** QR payload shape (identical to the Express generateBranchQrPayload). */
export interface QrPayload {
  branch_id: string;
  activity_type: string;
  iat: number;
  exp: number;
  sig: string;
}

/** QR token TTL in seconds. Default 600 (10 minutes), override with QR_TOKEN_TTL_SECONDS. */
export function qrTokenTtlSeconds(): number {
  return parseInt(Deno.env.get("QR_TOKEN_TTL_SECONDS") || "600", 10) || 600;
}

/**
 * Sign a branch QR payload. Returns the JSON string `{"qr_token": "<iv_hex:cipher_hex>"}`,
 * exactly as Express generateBranchQrPayload returned it.
 */
export async function signQrPayload(
  branchId: string,
  activityType = "qr_checkin",
  ttlSeconds: number = qrTokenTtlSeconds(),
): Promise<string> {
  const iat = Math.floor(Date.now() / 1000);
  const raw = JSON.stringify({
    branch_id: String(branchId),
    activity_type: activityType,
    iat,
    exp: iat + ttlSeconds,
    sig: await sha256Hex(`PULSEFIT_QR:${branchId}`),
  });
  return JSON.stringify({ qr_token: await encryptText(raw) });
}

/**
 * Decrypt + verify a QR token. Throws the SAME messages as Express
 * verifyQrAndCheckIn (server.js), in the same order:
 *   1. undecryptable / unparsable  -> 'QR verification failed: Invalid cryptic key.'
 *   2. bad/missing branch_id or signature mismatch -> 'QR signature mismatch: Unauthorized club QR.'
 *   3. missing exp or expired    -> 'QR code expired. Please scan the current code at the entrance.'
 * Tokens without `exp` are rejected as expired (a QR that never expires can
 * be photographed and replayed from anywhere).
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
  const nowSeconds = Math.floor(Date.now() / 1000);
  if (typeof decrypted.exp !== "number" || nowSeconds > decrypted.exp) {
    throw new Error("QR code expired. Please scan the current code at the entrance.");
  }
  return decrypted;
}
