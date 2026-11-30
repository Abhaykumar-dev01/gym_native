require('dotenv').config();
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const QRCode = require('qrcode');
const { MongoClient, ObjectId } = require('mongodb');

async function generateAttendanceQrPng() {
  const encKey = process.env.ENCRYPTION_KEY;
  if (!encKey || Buffer.byteLength(encKey, 'utf8') !== 32) {
    throw new Error('ENCRYPTION_KEY in .env must be an exact 32-byte string for AES-256.');
  }

  let branchId = process.argv[2];
  let branchName = 'Specified Branch';

  // Fetch default branch from MongoDB if no branchId argument is provided
  if (!branchId) {
    const client = new MongoClient(process.env.MONGO_URI);
    try {
      await client.connect();
      const db = client.db(process.env.DB_NAME || 'gym_platform_db');
      const branch = await db.collection('gym_branches').findOne({});
      if (!branch) {
        throw new Error('No branch found in gym_branches. Run POST /api/seed first.');
      }
      branchId = branch._id.toString();
      branchName = `${branch.name} (${branch.branch_code})`;
    } finally {
      await client.close();
    }
  } else if (!ObjectId.isValid(branchId)) {
    throw new Error(`Invalid ObjectId passed: ${branchId}`);
  }

  // 1. Sign branch_id with SHA-256
  const sig = crypto
    .createHash('sha256')
    .update(`PULSEFIT_QR:${branchId}`)
    .digest('hex');

  // Tokens expire (default 10 minutes) so a printed QR cannot be replayed
  // forever. The kiosk display re-fetches a fresh token every few minutes.
  const qrTtlSeconds = parseInt(process.env.QR_TOKEN_TTL_SECONDS || '600', 10) || 600;
  const iat = Math.floor(Date.now() / 1000);
  const rawPayload = JSON.stringify({
    branch_id: branchId,
    activity_type: 'qr_checkin',
    iat,
    exp: iat + qrTtlSeconds,
    sig
  });

  // 2. Encrypt payload using AES-256-CBC + random 16-byte IV
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv('aes-256-cbc', Buffer.from(encKey, 'utf8'), iv);
  let encrypted = cipher.update(rawPayload, 'utf8', 'hex');
  encrypted += cipher.final('hex');

  const qrJson = JSON.stringify({
    qr_token: `${iv.toString('hex')}:${encrypted}`
  });

  // 3. Render & save scannable PNG file
  const outputPath = path.join(__dirname, 'club-qr.png');
  await QRCode.toFile(outputPath, qrJson, {
    type: 'png',
    width: 400,
    margin: 2,
    errorCorrectionLevel: 'M'
  });

  console.log('\nBranch:', branchName);
  console.log('Branch ID:', branchId);
  console.log('Saved QR PNG:', outputPath);
  console.log('Token valid until:', new Date((iat + qrTtlSeconds) * 1000).toISOString());
  console.log('WARNING: this printed QR expires in', qrTtlSeconds, 'seconds. Use the kiosk display, which rotates the code automatically.');
  console.log('Encoded JSON:', qrJson, '\n');
}

generateAttendanceQrPng().catch((err) => {
  console.error('[QR PNG ERROR]:', err.message);
  process.exit(1);
});
