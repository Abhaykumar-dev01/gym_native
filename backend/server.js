require('dotenv').config();
const crypto = require('crypto');
const express = require('express');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');
const mongoSanitize = require('express-mongo-sanitize');
const cron = require('node-cron');
const { MongoClient, ObjectId, Decimal128 } = require('mongodb');
const rateLimit = require('express-rate-limit');

// Brute-force guard for the login endpoint only (5 attempts per 15 minutes per IP).
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  // The app is not behind a trusted proxy; disable the trust-proxy validation.
  validate: { trustProxy: false },
  message: { error: 'Too many login attempts. Please try again in 15 minutes.' }
});

// QR tokens carry an expiry (Unix seconds). Default 10 minutes; override with QR_TOKEN_TTL_SECONDS.
const QR_TOKEN_TTL_SECONDS = parseInt(process.env.QR_TOKEN_TTL_SECONDS || '600', 10) || 600;

// Declarative whitelist of read-only query codes -> RBAC rules + service handlers
const QUERY_REGISTRY = {
  // --- STAFF ANALYTICS & OPERATIONS ---
  Q_OWNER_DASHBOARD: {
    userType: 'staff',
    permission: 'can_view_analytics',
    handler: (service, _params, user) => service.getOwnerDashboard(user.id)
  },
    Q_OWNER_CONSOLE_INIT: {
    userType: 'staff',
    permission: 'can_view_analytics',
    handler: (service, _params, user) => service.getOwnerConsoleBundle(user)
  },
  Q_RETENTION_ALERTS: {
    userType: 'staff',
    permission: 'can_view_analytics',
    handler: (service, params) => {
      const days = Math.min(Math.max(parseInt(params.days || 14, 10), 1), 365);
      return service.getRetentionAlerts(days);
    }
  },
  Q_EXPIRING_MEMBERSHIPS: {
    userType: 'staff',
    permission: 'can_view_analytics',
    handler: (service, params) => {
      const days = Math.min(Math.max(parseInt(params.days || 7, 10), 1), 90);
      return service.getExpiringMemberships(days);
    }
  },
  Q_RECENT_INVOICES: {
    userType: 'staff',
    permission: 'can_manage_billing',
    handler: (service, params) => {
      const limit = Math.min(Math.max(parseInt(params.limit || 20, 10), 1), 100);
      return service.getInvoicesByFilter({ limit, status: params.status });
    }
  },
  Q_ALL_PLANS: {
    userType: 'staff',
    permission: 'can_manage_billing',
    handler: (service) => service.getAllPlans()
  },
Q_ALL_MEMBERS: {
  userType: 'staff',
  permission: 'can_view_demographics',
  handler: (service, params) => {
    const limit = Math.min(Math.max(parseInt(params.limit || 50, 10), 1), 200);
    return service.getAllMembers(limit);
  }
},
Q_MEMBER_DIRECTORY: {
  userType: 'staff',
  permission: 'can_view_demographics',
  handler: (service, params) => {
    const limit = Math.min(Math.max(parseInt(params.limit || 50, 10), 1), 200);
    return service.getMemberDirectoryData(limit);
  }
},

  // --- MEMBER PORTAL (Scoped strictly to JWT user.id) ---
  Q_MEMBER_PORTAL: {
    userType: 'member',
    permission: null,
    handler: (service, _params, user) => service.getFullMemberPortalData(user.id)
  },
  Q_MEMBER_CALENDAR: {
    userType: 'member',
    permission: null,
    handler: (service, params, user) => service.getMemberCalendarByMonth(user.id, params.year_month)
  },
  Q_MEMBER_INVOICES: {
    userType: 'member',
    permission: null,
    handler: (service, _params, user) => service.getInvoicesByFilter({ memberId: user.id, limit: 20 })
  },

  // --- SHARED AUTHENTICATED LOOKUPS ---
  Q_ACTIVE_PLANS: {
    userType: null,
    permission: null,
    handler: (service) => service.getActivePlans()
  },
  Q_ALL_BRANCHES: {
    userType: null,
    permission: null,
    handler: (service) => service.getAllBranches()
  }
};

// Declarative whitelist of write commands -> RBAC rules + parameter allow-listing
const COMMAND_REGISTRY = {
  // --- STAFF BILLING & PLAN MUTATIONS ---
  CMD_ADD_MEMBER: {
    userType: 'staff',
    permission: 'can_manage_billing',
    handler: (service, params, user) => {
      const cleanData = {
        full_name: String(params.full_name || '').trim(),
        email: String(params.email || '').trim().toLowerCase(),
        phone: String(params.phone || '').replace(/\D/g, ''),
        password: String(params.password || ''),
        plan_id: String(params.plan_id || ''),
        home_branch_id: String(params.home_branch_id || ''),
        payment_mode: String(params.payment_mode || 'UPI'),
        fitness_profile: {
          goal: params.goal ? String(params.goal).trim() : 'General Fitness'
        },
        created_by: user && user.id
      };

      if (!cleanData.full_name || !cleanData.email || cleanData.phone.length < 4 || !cleanData.password) {
        const err = new Error('Full name, email, valid phone number, and password are required.');
        err.statusCode = 400;
        throw err;
      }
      if (!ObjectId.isValid(cleanData.plan_id) || !ObjectId.isValid(cleanData.home_branch_id)) {
        const err = new Error('Valid plan_id and home_branch_id are required.');
        err.statusCode = 400;
        throw err;
      }
      return service.createMemberWithMembership(cleanData);
    }
  },

  CMD_CREATE_PLAN: {
    userType: 'staff',
    permission: 'can_manage_billing',
    handler: (service, params) =>
      service.createMembershipPlan({
        name: params.name,
        duration_type: params.duration_type,
        price: params.price,
        is_active: params.is_active,
        features: {
          freeze_days_allowed: params.freeze_days_allowed,
          multi_branch_access: params.multi_branch_access,
          pt_sessions_included: params.pt_sessions_included
        }
      })
  },

  CMD_UPDATE_PLAN: {
    userType: 'staff',
    permission: 'can_manage_billing',
    handler: (service, params) => {
      if (!params.plan_id || !ObjectId.isValid(params.plan_id)) {
        const err = new Error('Valid plan_id is required.');
        err.statusCode = 400;
        throw err;
      }
      const updatePatch = {};
      if (params.name !== undefined) updatePatch.name = String(params.name).trim();
      if (params.duration_type !== undefined) updatePatch.duration_type = String(params.duration_type);
      if (params.price !== undefined) updatePatch.price = params.price;
      if (params.is_active !== undefined) updatePatch.is_active = Boolean(params.is_active);
      if (
        params.freeze_days_allowed !== undefined ||
        params.multi_branch_access !== undefined ||
        params.pt_sessions_included !== undefined
      ) {
        updatePatch.features = {
          freeze_days_allowed: parseInt(params.freeze_days_allowed || 0, 10),
          multi_branch_access: Boolean(params.multi_branch_access),
          pt_sessions_included: parseInt(params.pt_sessions_included || 0, 10)
        };
      }
      return service.updateMembershipPlan(params.plan_id, updatePatch);
    }
  },
  CMD_CLAIM_GUEST_PASS: {
    userType: 'member',
    permission: null,
    handler: (service, params, user) => {
      const guestName = String(params.guest_name || '').trim();
      const guestPhone = String(params.guest_phone || '').trim();
      if (!guestName || !guestPhone) {
        const err = new Error('Guest name and phone number are required.');
        err.statusCode = 400;
        throw err;
      }
      return service.claimMemberGuestPass(user.id, {
        offer_id: params.offer_id && ObjectId.isValid(params.offer_id) ? params.offer_id : null,
        guest_name: guestName,
        guest_phone: guestPhone,
        visit_date: params.visit_date || new Date().toISOString().slice(0, 10)
      });
    }
  },

    CMD_DELETE_DIET_CHART: {
    userType: 'staff',
    permission: 'can_view_analytics',
    handler: (service, params) => {
      if (!params.diet_chart_id || !ObjectId.isValid(params.diet_chart_id)) {
        const err = new Error('Valid diet_chart_id is required.');
        err.statusCode = 400;
        throw err;
      }
      return service.deleteMemberDietChart(params.diet_chart_id);
    }
  },

  CMD_LOG_EXPIRY_REMINDER: {
    userType: 'staff',
    permission: 'can_view_analytics',
    handler: (service, params, user) => {
      if (!ObjectId.isValid(params.member_id) || !ObjectId.isValid(params.membership_id)) {
        const err = new Error('Valid member_id and membership_id are required.');
        err.statusCode = 400;
        throw err;
      }
      return service.logExpiryReminder(user.id, {
        member_id: params.member_id,
        membership_id: params.membership_id,
        channel: String(params.channel || 'whatsapp'),
        delivery_status: String(params.delivery_status || 'sent'),
        follow_up_outcome: String(params.follow_up_outcome || 'contacted'),
        notes: String(params.notes || ''),
        trigger_window: String(params.trigger_window || '14_days')
      });
    }
  },

    CMD_MEMBER_CHECKIN: {
    userType: 'member',
    permission: null,
    handler: (service, params, user) => {
      if (!params.branch_id || !ObjectId.isValid(params.branch_id)) {
        const err = new Error('Valid branch_id is required.');
        err.statusCode = 400;
        throw err;
      }
      return service.logMemberSelfAttendance({
        memberId: user.id,
        branch_id: params.branch_id,
        activity_type: String(params.activity_type || 'qr_checkin')
      });
    }
  },

  CMD_REGISTER_EVENT: {
    userType: 'member',
    permission: null,
    handler: (service, params, user) => {
      if (!params.event_id || !ObjectId.isValid(params.event_id)) {
        const err = new Error('Valid event_id is required.');
        err.statusCode = 400;
        throw err;
      }
      return service.registerMemberForEvent(user.id, params.event_id);
    }
  },

  // --- MEMBER SELF-SERVICE MUTATIONS ---
  CMD_UPDATE_MY_PROFILE: {
    userType: 'member',
    permission: null,
    handler: (service, params, user) =>
      service.updateMemberProfile(user.id, {
        full_name: params.full_name,
        email: params.email,
        phone: params.phone,
        goal: params.goal,
        height_cm: params.height_cm,
        weight_kg: params.weight_kg
      })
  },


    CMD_CREATE_EVENT: {
    userType: 'staff',
    permission: 'can_view_analytics',
    handler: (service, params) => {
      if (!ObjectId.isValid(params.branch_id) || !params.title || !params.event_date) {
        const err = new Error('Valid branch_id, title, and event_date are required.');
        err.statusCode = 400;
        throw err;
      }
      return service.createClubEvent(params);
    }
  },

  CMD_CREATE_OFFER: {
    userType: 'staff',
    permission: 'can_view_analytics',
    handler: (service, params) => {
      if (!ObjectId.isValid(params.branch_id) || !params.title || !params.valid_until) {
        const err = new Error('Valid branch_id, title, and valid_until are required.');
        err.statusCode = 400;
        throw err;
      }
      return service.createClubOffer(params);
    }
  },

  CMD_CREATE_NOTICE: {
    userType: 'staff',
    permission: 'can_view_analytics',
    handler: (service, params) => {
      if (!ObjectId.isValid(params.branch_id) || !params.title || !params.schedule_window) {
        const err = new Error('Valid branch_id, title, and schedule_window are required.');
        err.statusCode = 400;
        throw err;
      }
      return service.createMaintenanceNotice(params);
    }
  },

  CMD_ASSIGN_DIET_CHART: {
    userType: 'staff',
    permission: 'can_view_analytics',
    handler: (service, params, user) => {
      if (!ObjectId.isValid(params.member_id) || !params.title) {
        const err = new Error('Valid member_id and title are required.');
        err.statusCode = 400;
        throw err;
      }
      return service.assignMemberDietChart(user.id, params);
    }
  },

  CMD_TOGGLE_AUTO_RENEW: {
    userType: 'member',
    permission: null,
    handler: (service, params, user) =>
      service.updateMemberSubscription(user.id, Boolean(params.auto_renew))
  },
   CMD_RENEW_MEMBERSHIP: {
    userType: 'staff',
    permission: 'can_manage_billing',
    handler: (service, params, user) => {
      if (!ObjectId.isValid(params.member_id) || !ObjectId.isValid(params.plan_id)) {
        const err = new Error('Valid member_id and plan_id are required.');
        err.statusCode = 400;
        throw err;
      }
      return service.renewMemberSubscription({
        member_id: params.member_id,
        plan_id: params.plan_id,
        home_branch_id: params.home_branch_id,
        payment_mode: String(params.payment_mode || 'UPI'),
        auto_renew: params.auto_renew !== undefined ? Boolean(params.auto_renew) : true,
        created_by: user && user.id
      });
    }
  },

  CMD_SYNC_EXPIRED_MEMBERS: {
    userType: 'staff',
    permission: 'can_view_analytics',
    handler: (service) => service.syncExpiredMemberStatuses()
  }
};
class DatabaseManager {
  constructor(uri, dbName) {
    this.client = new MongoClient(uri);
    this.dbName = dbName;
    this.db = null;
  }

  async connect() {
    if (!this.db) {
      await this.client.connect();
      this.db = this.client.db(this.dbName);
      console.log('[DB] Connected to MongoDB: ' + this.db.databaseName);
    }
    return this.db;
  }

  getDB() {
    if (!this.db) throw new Error('Database not initialized. Call connect() first.');
    return this.db;
  }

  async checkHealth() {
    const db = this.getDB();
    const ping = await db.command({ ping: 1 });
    const stats = await db.stats();
    return {
      status: ping.ok === 1 ? 'healthy' : 'unhealthy',
      database: db.databaseName,
      collections: stats.collections
    };
  }
}

class CryptoService {
  constructor(encryptionKey) {
    this.algo = 'aes-256-cbc';
    this.key = Buffer.from(encryptionKey, 'utf8');
  }

  hash(value) {
    return crypto.createHash('sha256').update(value.trim().toLowerCase()).digest('hex');
  }

  encrypt(text) {
    const iv = crypto.randomBytes(16);
    const cipher = crypto.createCipheriv(this.algo, this.key, iv);
    let encrypted = cipher.update(text, 'utf8', 'hex');
    encrypted += cipher.final('hex');
    return iv.toString('hex') + ':' + encrypted;
  }

  decrypt(encryptedText) {
    const parts = encryptedText.split(':');
    const iv = Buffer.from(parts[0], 'hex');
    const decipher = crypto.createDecipheriv(this.algo, this.key, iv);
    let decrypted = decipher.update(parts[1], 'hex', 'utf8');
    decrypted += decipher.final('utf8');
    return decrypted;
  }
}

class SecurityMiddleware {
  constructor(jwtSecret) {
    this.jwtSecret = jwtSecret;
  }

  applyGlobalProtection(app) {
    app.use(
      helmet({
        contentSecurityPolicy: {
          directives: {
            defaultSrc: ["'self'"],
            scriptSrc: ["'self'"],
            styleSrc: ["'self'", "'unsafe-inline'"],
            imgSrc: ["'self'", 'data:'],
            connectSrc: ["'self'"],
            objectSrc: ["'none'"],
            upgradeInsecureRequests: []
          }
        },
        noSniff: true,
        xssFilter: true
      })
    );

    app.use((req, res, next) => {
      if (req.body) mongoSanitize.sanitize(req.body, { replaceWith: '_' });
      if (req.params) mongoSanitize.sanitize(req.params, { replaceWith: '_' });
      if (req.query) mongoSanitize.sanitize(req.query, { replaceWith: '_' });
      next();
    });
  }

  authenticateCookie = (req, res, next) => {
    const token = req.cookies && req.cookies.auth_token;
    if (!token) {
      return res.status(401).json({ error: 'Access denied. Missing HTTPOnly cookie.' });
    }
    try {
      req.user = jwt.verify(token, this.jwtSecret, { algorithms: ['HS256'] });
      next();
    } catch (err) {
      return res.status(403).json({ error: 'Invalid or expired token.' });
    }
  };

  requireStaffPermission(permissionKey) {
    return (req, res, next) => {
      if (!req.user || req.user.userType !== 'staff') {
        return res.status(403).json({ error: 'Staff access required.' });
      }
      if (permissionKey && (!req.user.permissions || !req.user.permissions[permissionKey])) {
        return res.status(403).json({ error: 'Missing permission: ' + permissionKey });
      }
      next();
    };
  }
}

class AuthService {
  constructor(dbManager, cryptoService, jwtSecret) {
    this.dbManager = dbManager;
    this.crypto = cryptoService;
    this.jwtSecret = jwtSecret;
    this.dummyHash = '$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy';
  }

  async login(email, password, _userType = null) {
    if (typeof email !== 'string' || typeof password !== 'string') {
      throw new Error('Invalid credential format.');
    }

    const db = this.dbManager.getDB();
    const emailHash = this.crypto.hash(email);
    const now = new Date();
    const MAX_ATTEMPTS = 5;
    const COOLDOWN_MS = 15 * 60 * 1000;

    // 1. Check both collections in parallel
    const [provider, member] = await Promise.all([
      db.collection('service_providers').findOne({ email_hash: emailHash }),
      db.collection('members').findOne({ email_hash: emailHash })
    ]);

    if (!provider && !member) {
      await bcrypt.compare(password, this.dummyHash);
      throw new Error('Invalid credentials.');
    }

    // 2. Try Staff / Owner / Kiosk account first if present
    if (provider && provider.status === 'active') {
      if (provider.locked_until && new Date(provider.locked_until) > now) {
        const minsLeft = Math.ceil((new Date(provider.locked_until) - now) / 60000);
        throw new Error(`Account temporarily locked. Try again in ${minsLeft} minute(s).`);
      }

      const validStaff = await bcrypt.compare(password, provider.password_or_pin_hash);
      if (validStaff) {
        await db.collection('service_providers').updateOne(
          { _id: provider._id },
          { $set: { failed_attempts: 0, locked_until: null, last_login_at: now } }
        );

        const payload = {
          id: provider._id.toString(),
          userType: 'staff',
          role: provider.role,
          permissions: provider.permissions
        };
        const token = jwt.sign(payload, this.jwtSecret, { expiresIn: '8h' });
        return { token, user: payload };
      }

      if (!member) {
        const nextAttempts = (provider.failed_attempts || 0) + 1;
        const setFields = { failed_attempts: nextAttempts };
        if (nextAttempts >= MAX_ATTEMPTS) setFields.locked_until = new Date(now.getTime() + COOLDOWN_MS);
        await db.collection('service_providers').updateOne({ _id: provider._id }, { $set: setFields });
        throw new Error('Invalid credentials.');
      }
    }

    // 3. Try Member account
    if (member && member.status === 'active') {
      if (member.auth && member.auth.locked_until && new Date(member.auth.locked_until) > now) {
        const minsLeft = Math.ceil((new Date(member.auth.locked_until) - now) / 60000);
        throw new Error(`Account temporarily locked. Try again in ${minsLeft} minute(s).`);
      }

      const validMember = await bcrypt.compare(password, member.auth.password_hash);
      if (!validMember) {
        const nextAttempts = ((member.auth && member.auth.failed_attempts) || 0) + 1;
        const setFields = { 'auth.failed_attempts': nextAttempts };
        if (nextAttempts >= MAX_ATTEMPTS) setFields['auth.locked_until'] = new Date(now.getTime() + COOLDOWN_MS);
        await db.collection('members').updateOne({ _id: member._id }, { $set: setFields });
        throw new Error('Invalid credentials.');
      }

      await db.collection('members').updateOne(
        { _id: member._id },
        { $set: { 'auth.failed_attempts': 0, 'auth.locked_until': null } }
      );

      const payload = {
        id: member._id.toString(),
        userType: 'member',
        role: 'member'
      };
      const token = jwt.sign(payload, this.jwtSecret, { expiresIn: '8h' });
      return { token, user: payload };
    }

    throw new Error('Invalid credentials or inactive account.');
  }
}

class GymOperationsService {
  constructor(dbManager, cryptoService) {
    this.dbManager = dbManager;
    this.crypto = cryptoService;
  }

  async seedInitialData() {
    const db = this.dbManager.getDB();
    const now = new Date();

    // 1. Seed Branch
    let branch = await db.collection('gym_branches').findOne({});
    if (!branch) {
      const branchRes = await db.collection('gym_branches').insertOne({
        branch_code: 'LKO-01',
        name: 'Gomti Nagar Flagship',
        status: 'open',
        location: { address: '12 Vibhuti Khand', city: 'Lucknow', postal_code: '226010' },
        zones: ['Cardio', 'Free Weights', 'CrossFit']
      });
      branch = { _id: branchRes.insertedId };
    }

    // 2. Seed Plan
    let plan = await db.collection('membership_plans').findOne({});
    if (!plan) {
      const planRes = await db.collection('membership_plans').insertOne({
        name: 'Annual Pro',
        duration_type: 'annual',
        price: Decimal128.fromString('15000.00'),
        is_active: true,
        features: { freeze_days_allowed: 30, multi_branch_access: true, pt_sessions_included: 5 }
      });
      plan = { _id: planRes.insertedId };
    }

    // 3. Seed Owner / Staff Account (owner@gym.com; password from SEED_OWNER_PASSWORD)
    const ownerHash = this.crypto.hash('owner@gym.com');
    let staff = await db.collection('service_providers').findOne({ email_hash: ownerHash });
    if (!staff) {
      const staffHash = await bcrypt.hash(process.env.SEED_OWNER_PASSWORD, 10);
      const staffRes = await db.collection('service_providers').insertOne({
        provider_code: 'STF-1001',
        name: 'Rohan Sharma',
        role: 'service_provider',
        status: 'active',
        assigned_branch_ids: [branch._id],
        email_encrypted: this.crypto.encrypt('owner@gym.com'),
        email_hash: ownerHash,
        password_or_pin_hash: staffHash,
        failed_attempts: 0,
        last_login_at: null,
        locked_until: null,
        created_at: now,
        permissions: {
          can_log_kiosk_attendance: true,
          can_manage_billing: true,
          can_view_analytics: true,
          can_view_demographics: true
        }
      });
      staff = { _id: staffRes.insertedId };
    }

    // 4. Seed Dedicated Kiosk Account (kiosk@gym.com; password from SEED_KIOSK_PASSWORD)
    const kioskHash = this.crypto.hash('kiosk@gym.com');
    let kioskStaff = await db.collection('service_providers').findOne({ email_hash: kioskHash });
    if (!kioskStaff) {
      const kioskPassHash = await bcrypt.hash(process.env.SEED_KIOSK_PASSWORD, 10);
      const kioskRes = await db.collection('service_providers').insertOne({
        provider_code: 'STF-1002',
        name: 'Front Desk Kiosk',
        role: 'kiosk_terminal',
        status: 'active',
        assigned_branch_ids: [branch._id],
        email_encrypted: this.crypto.encrypt('kiosk@gym.com'),
        email_hash: kioskHash,
        password_or_pin_hash: kioskPassHash,
        failed_attempts: 0,
        last_login_at: null,
        locked_until: null,
        created_at: now,
        permissions: {
          can_log_kiosk_attendance: true,
          can_manage_billing: false,
          can_view_analytics: false,
          can_view_demographics: false
        }
      });
      kioskStaff = { _id: kioskRes.insertedId };
    }

        // 4b. Seed / Force-Reset Mid-Level Staff Account (staff@gym.com / Staff@123)
    const staffMidHash = this.crypto.hash('staff@gym.com');
    const midPassHash = await bcrypt.hash('Staff@123', 10);
    await db.collection('service_providers').updateOne(
      { email_hash: staffMidHash },
      {
        $set: {
          provider_code: 'STF-1003',
          name: 'Alex Morgan',
          role: 'service_provider',
          status: 'active',
          assigned_branch_ids: [branch._id],
          email_encrypted: this.crypto.encrypt('staff@gym.com'),
          email_hash: staffMidHash,
          password_or_pin_hash: midPassHash,
          failed_attempts: 0,
          last_login_at: null,
          locked_until: null,
          created_at: now,
          permissions: {
            can_log_kiosk_attendance: true,
            can_manage_billing: false,
            can_view_analytics: false,
            can_view_demographics: true
          }
        }
      },
      { upsert: true }
    );


    // 5. Seed Default Member (member@gym.com / Member@123) + Active Membership
    const memberEmailHash = this.crypto.hash('member@gym.com');
    let member = await db.collection('members').findOne({ email_hash: memberEmailHash });
    let membershipId;

    if (!member) {
      const memberPasswordHash = await bcrypt.hash('Member@123', 10);
      const joinedDate = new Date(now);
      joinedDate.setMonth(joinedDate.getMonth() - 8);

      const memberRes = await db.collection('members').insertOne({
        member_code: 'MEM-100001',
        full_name: 'Maya Thompson',
        email_encrypted: this.crypto.encrypt('member@gym.com'),
        email_hash: memberEmailHash,
        phone_encrypted: this.crypto.encrypt('9876543210'),
        phone_hash: this.crypto.hash('9876543210'),
        phone_last4: '3210',
        status: 'active',
        joined_at: joinedDate,
        last_checkin_at: now,
        auth: { failed_attempts: 0, password_hash: memberPasswordHash },
        fitness_profile: { goal: 'Strength & Conditioning', height_cm: 168, weight_kg: 62 }
      });
      member = { _id: memberRes.insertedId };

      const expiryDate = new Date(now);
      expiryDate.setMonth(expiryDate.getMonth() + 4);

      const membershipRes = await db.collection('memberships').insertOne({
        member_id: member._id,
        plan_id: plan._id,
        home_branch_id: branch._id,
        start_date: joinedDate,
        expiry_date: expiryDate,
        status: 'active',
        auto_renew: true,
        remaining_pt_sessions: 5
      });
      membershipId = membershipRes.insertedId;
    } else {
      const existingSub = await db.collection('memberships').findOne({ member_id: member._id });
      membershipId = existingSub ? existingSub._id : new ObjectId();
    }

    // 6. Seed Sample Attendance Logs
    const existingLogs = await db.collection('gym_usage_logs').countDocuments({ member_id: member._id });
    if (existingLogs === 0) {
      const activities = ['qr_checkin', 'kiosk_phone_checkin', 'pt_session', 'group_class', 'sauna'];
      const sampleLogs = [];

      for (let d = 0; d < 4; d++) {
        const dt = new Date(now);
        dt.setDate(dt.getDate() - d);
        dt.setHours(8, 30, 0, 0);
        sampleLogs.push({
          member_id: member._id,
          membership_id: membershipId,
          branch_id: branch._id,
          activity_type: activities[d % activities.length],
          checkin_at: dt,
          duration_mins: 55 + (d % 3) * 10,
          logged_by_provider_id: staff._id
        });
      }

      const monthlyVisitCounts =[14, 11, 16, 12, 9, 13];
      monthlyVisitCounts.forEach((visitCount, index) => {
        const monthsBack = index + 1;
        for (let i = 0; i < visitCount; i++) {
          const dt = new Date(now.getFullYear(), now.getMonth() - monthsBack, Math.min(28, 2 + i * 2), 18, 15);
          sampleLogs.push({
            member_id: member._id,
            membership_id: membershipId,
            branch_id: branch._id,
            activity_type: activities[i % activities.length],
            checkin_at: dt,
            duration_mins: 60,
            logged_by_provider_id: staff._id
          });
        }
      });

      await db.collection('gym_usage_logs').insertMany(sampleLogs);
    }

    // 7. Seed Sample Invoices
    const existingInvoices = await db.collection('invoices').countDocuments({});
    if (existingInvoices === 0) {
      const sampleInvoices = [];
      for (let m = 0; m < 6; m++) {
        const paidDate = new Date(now.getFullYear(), now.getMonth() - m, 5, 11, 0);
        const subtotal = 15000 + m * 2500;
        const tax = +(subtotal * 0.18).toFixed(2);
        const total = +(subtotal + tax).toFixed(2);

        sampleInvoices.push({
          invoice_number: 'INV-' + (202600 + m),
          member_id: member._id,
          membership_id: membershipId,
          issued_at: paidDate,
          paid_at: paidDate,
          payment_mode: 'UPI',
          status: 'paid',
          subtotal: Decimal128.fromString(subtotal.toFixed(2)),
          tax_amount: Decimal128.fromString(tax.toFixed(2)),
          total_amount: Decimal128.fromString(total.toFixed(2)),
          line_items: [
            {
              item_type: 'membership',
              description: 'Annual Pro Membership',
              quantity: 1,
              unit_price: Decimal128.fromString(subtotal.toFixed(2)),
              amount: Decimal128.fromString(subtotal.toFixed(2))
            }
          ]
        });
      }
      await db.collection('invoices').insertMany(sampleInvoices);
    }

    // 8. Seed Expiring & At-Risk Member (aarav@gym.com / Member@123)
    const demoAlertHash = this.crypto.hash('aarav@gym.com');
    const existingAlertMember = await db.collection('members').findOne({ email_hash: demoAlertHash });
    if (!existingAlertMember) {
      const pwHash = await bcrypt.hash('Member@123', 10);
      const lastCheckin = new Date(now);
      lastCheckin.setDate(lastCheckin.getDate() - 18);

      const alertMemberRes = await db.collection('members').insertOne({
        member_code: 'MEM-100002',
        full_name: 'Aarav Verma',
        email_encrypted: this.crypto.encrypt('aarav@gym.com'),
        email_hash: demoAlertHash,
        phone_encrypted: this.crypto.encrypt('9123456789'),
        phone_hash: this.crypto.hash('9123456789'),
        phone_last4: '6789',
        status: 'active',
        joined_at: new Date(now.getFullYear(), now.getMonth() - 11, 10),
        last_checkin_at: lastCheckin,
        auth: { failed_attempts: 0, password_hash: pwHash },
        fitness_profile: { goal: 'Weight Loss', height_cm: 175, weight_kg: 82 }
      });

      const soonExpiry = new Date(now);
      soonExpiry.setDate(soonExpiry.getDate() + 5);

      await db.collection('memberships').insertOne({
        member_id: alertMemberRes.insertedId,
        plan_id: plan._id,
        home_branch_id: branch._id,
        start_date: new Date(now.getFullYear(), now.getMonth() - 11, 10),
        expiry_date: soonExpiry,
        status: 'active',
        auto_renew: false,
        remaining_pt_sessions: 1
      });
    }

    return {
      branchId: branch._id,
      planId: plan._id,
      staffId: staff._id,
      kioskStaffId: kioskStaff._id,
      memberId: member._id
    };
  }

  async getMemberDirectoryData(limit = 50) {
    const db = this.dbManager.getDB();
    const now = new Date();

    const startOfToday = new Date(now.getFullYear(), now.getMonth(), now.getDate());
    const startOfLastSameWeekday = new Date(startOfToday);
    startOfLastSameWeekday.setDate(startOfToday.getDate() - 7);
    const endOfLastSameWeekday = new Date(startOfLastSameWeekday);
    endOfLastSameWeekday.setDate(startOfLastSameWeekday.getDate() + 1);

    const startOfMonth = new Date(now.getFullYear(), now.getMonth(), 1);
    const inactiveCutoff = new Date(now);
    inactiveCutoff.setDate(now.getDate() - 14);

    const [
      checkedInToday,
      checkedInLastWeekSameDay,
      newThisMonth,
      completedOnboarding,
      atRiskCount,
      directoryRows
    ] = await Promise.all([
      db.collection('gym_usage_logs').countDocuments({ checkin_at: { $gte: startOfToday } }),
      db.collection('gym_usage_logs').countDocuments({
        checkin_at: { $gte: startOfLastSameWeekday, $lt: endOfLastSameWeekday }
      }),
      db.collection('members').countDocuments({ joined_at: { $gte: startOfMonth } }),
      db.collection('members').countDocuments({
        joined_at: { $gte: startOfMonth },
        $expr: { $gt: ['$last_checkin_at', '$joined_at'] }
      }),
      db.collection('members').countDocuments({
        status: 'active',
        last_checkin_at: { $lt: inactiveCutoff }
      }),
      db.collection('members').aggregate([
        { $sort: { last_checkin_at: -1 } },
        { $limit: limit },
        {
          $lookup: {
            from: 'memberships',
            let: { mid: '$_id' },
            pipeline: [
              { $match: { $expr: { $eq: ['$member_id', '$$mid'] } } },
              { $sort: { expiry_date: -1 } },
              { $limit: 1 }
            ],
            as: 'membership'
          }
        },
        { $unwind: { path: '$membership', preserveNullAndEmptyArrays: true } },
        {
          $lookup: {
            from: 'membership_plans',
            localField: 'membership.plan_id',
            foreignField: '_id',
            as: 'plan'
          }
        },
        { $unwind: { path: '$plan', preserveNullAndEmptyArrays: true } },
        {
          $project: {
            full_name: 1,
            member_code: 1,
            phone_last4: 1,
            status: 1,
            last_checkin_at: 1,
            plan_name: { $ifNull: ['$plan.name', 'No Active Plan'] },
            membership_id: '$membership._id',
            membership_status: '$membership.status',
            expiry_date: '$membership.expiry_date'
          }
        }
      ]).toArray()
    ]);
        const checkinDeltaPct = checkedInLastWeekSameDay > 0
      ? Math.round(((checkedInToday - checkedInLastWeekSameDay) / checkedInLastWeekSameDay) * 100)
      : (checkedInToday > 0 ? 100 : 0);

        const lastWeekdayName = startOfLastSameWeekday.toLocaleDateString('en-US', { weekday: 'long' });

    return {
      kpis: {
        checked_in_today: checkedInToday,
        checkin_delta_pct: checkinDeltaPct,
        compared_weekday: lastWeekdayName,
        new_this_month: newThisMonth,
        completed_onboarding: completedOnboarding,
        at_risk_count: atRiskCount
      },
      members: directoryRows
    };
  }

     async getKioskLiveSummary(branchIdStr = null) {
    const db = this.dbManager.getDB();
    const now = new Date();
    const startOfToday = new Date(now.getFullYear(), now.getMonth(), now.getDate());

    const branch = branchIdStr && ObjectId.isValid(branchIdStr)
      ? await db.collection('gym_branches').findOne({ _id: new ObjectId(branchIdStr) })
      : await db.collection('gym_branches').findOne({});

    const todayLogs = await db.collection('gym_usage_logs').aggregate([
      { $match: { checkin_at: { $gte: startOfToday } } },
      { $sort: { checkin_at: -1 } },
      { $limit: 25 },
      { $lookup: { from: 'members', localField: 'member_id', foreignField: '_id', as: 'member' } },
      { $unwind: { path: '$member', preserveNullAndEmptyArrays: true } },
      {
        $project: {
          checkin_at: 1,
          activity_type: 1,
          'member.full_name': 1,
          'member.member_code': 1
        }
      }
    ]).toArray();

    return {
      branch: branch || { name: 'Gomti Nagar Flagship', branch_code: 'LKO-01' },
      today_count: todayLogs.length,
      recent_checkins: todayLogs
    };
  }

  async redeemGuestPass(passCodeInput) {
    const db = this.dbManager.getDB();
    const code = String(passCodeInput || '').trim().toUpperCase();
    if (!code) throw new Error('Please enter a guest pass code.');

    const pass = await db.collection('guest_visits').findOne({ pass_code: code });
    if (!pass) throw new Error('Guest pass code not found.');
    if (pass.status === 'redeemed') throw new Error('This guest pass has already been redeemed.');
    if (pass.status !== 'issued') throw new Error(`Guest pass is ${pass.status}.`);

    const now = new Date();
    await db.collection('guest_visits').updateOne(
      { _id: pass._id },
      { $set: { status: 'redeemed', checked_in_at: now } }
    );

    return {
      pass_code: pass.pass_code,
      guest_name: pass.guest_name,
      checked_in_at: now
    };
  }


    async claimMemberGuestPass(memberIdStr, { offer_id, guest_name, guest_phone, visit_date }) {
    const db = this.dbManager.getDB();
    const memberId = new ObjectId(memberIdStr);
    const now = new Date();

    const [member, sub] = await Promise.all([
      db.collection('members').findOne({ _id: memberId, status: 'active' }),
      db.collection('memberships').findOne({ member_id: memberId, status: 'active' })
    ]);
    if (!member) throw new Error('Active member account required.');

    const branch = sub
      ? { _id: sub.home_branch_id }
      : await db.collection('gym_branches').findOne({});
    if (!branch) throw new Error('No gym branch configured.');

    const cleanPhone = String(guest_phone || '').replace(/\D/g, '');
    if (cleanPhone.length < 4) throw new Error('Valid guest phone number is required.');

    const dateStamp = String(visit_date || now.toISOString().slice(0, 10)).replace(/-/g, '');
    const sig = this.crypto.hash(`${member.member_code}:${dateStamp}:${cleanPhone}`).slice(0, 4).toUpperCase();
    const passCode = `GP-${member.member_code.replace('MEM-', '')}-${sig}`;

    await db.collection('guest_visits').insertOne({
      pass_code: passCode,
      host_member_id: memberId,
      branch_id: branch._id,
      offer_id: offer_id && ObjectId.isValid(offer_id) ? new ObjectId(offer_id) : null,
      guest_name: String(guest_name).trim(),
      guest_phone_encrypted: this.crypto.encrypt(cleanPhone),
      guest_phone_hash: this.crypto.hash(cleanPhone),
      guest_phone_last4: cleanPhone.slice(-4),
      scheduled_date: new Date(visit_date),
      checked_in_at: null,
      status: 'issued',
      created_at: now
    });

    if (offer_id && ObjectId.isValid(offer_id)) {
      await db.collection('offers_promotions').updateOne(
        { _id: new ObjectId(offer_id) },
        { $inc: { claims_count: 1 } }
      );
    }

    return {
      pass_code: passCode,
      guest_name: String(guest_name).trim(),
      visit_date,
      issued_by: member.full_name
    };
  }

  async getOwnerConsoleBundle(user) {
    const permissions = (user && user.permissions) || {};
    const canManageBilling = Boolean(permissions.can_manage_billing);
    const canViewDemographics = Boolean(permissions.can_view_demographics);

    const [
      dashboard,
      expiryAlerts,
      retentionAlerts,
      branches,
      recentInvoices,
      plans,
      memberDirectory,
      operations
    ] = await Promise.all([
      this.getOwnerDashboard(user.id),
      this.getExpiringMemberships(14),
      this.getRetentionAlerts(14),
      this.getAllBranches(),
      canManageBilling ? this.getInvoicesByFilter({ limit: 10, status: null }) : Promise.resolve([]),
      canManageBilling ? this.getAllPlans() : this.getActivePlans(),
      canViewDemographics ? this.getMemberDirectoryData(50) : Promise.resolve({ kpis: {}, members: [] }),
      this.getClubOperationsHighlights()
    ]);

    return {
      dashboard,
      expiryAlerts,
      retentionAlerts,
      branches,
      recentInvoices,
      plans,
      memberDirectory,
      operations
    };
  }

    async deleteMemberDietChart(dietChartIdStr) {
    const db = this.dbManager.getDB();
    const res = await db.collection('diet_charts').deleteOne({
      _id: new ObjectId(dietChartIdStr)
    });
    if (res.deletedCount === 0) {
      throw new Error('Diet chart not found or already deleted.');
    }
    return { deleted: true, diet_chart_id: dietChartIdStr };
  }

  async getAllBranches() {
    const db = this.dbManager.getDB();
    return db.collection('gym_branches').find({}).toArray();
  }

  async getActivePlans() {
    const db = this.dbManager.getDB();
    return db.collection('membership_plans').find({ is_active: true }).toArray();
  }

    async syncExpiredMemberStatuses() {
    const db = this.dbManager.getDB();
    const now = new Date();

    // 1. Mark all past-due active memberships as 'expired'
    const expiredSubsRes = await db.collection('memberships').updateMany(
      { status: 'active', expiry_date: { $lte: now } },
      { $set: { status: 'expired' } }
    );

    // 2. Find member IDs that still hold at least one valid active membership
    const activeMemberIds = await db.collection('memberships').distinct('member_id', {
      status: 'active',
      expiry_date: { $gt: now }
    });

    // 3. Mark any 'active' member with zero valid memberships as 'expired'
    const expiredMembersRes = await db.collection('members').updateMany(
      {
        status: 'active',
        _id: { $nin: activeMemberIds }
      },
      { $set: { status: 'expired' } }
    );

    return {
      expired_memberships_count: expiredSubsRes.modifiedCount,
      expired_members_count: expiredMembersRes.modifiedCount
    };
  }

  async getAllPlans() {
const db = this.dbManager.getDB();
return db.collection('membership_plans').find({}).sort({ price: 1 }).toArray();
}
async getAllMembers(limit = 50) {
const db = this.dbManager.getDB();
return db.collection('members')
.find({}, { projection: { auth: 0, email_encrypted: 0, phone_encrypted: 0 } })
.sort({ joined_at: -1 })
.limit(limit)
.toArray();
}
async getInvoicesByFilter({ memberId = null, status = null, limit = 20 } = {}) {
const db = this.dbManager.getDB();
const filter = {};
if (memberId && ObjectId.isValid(memberId)) {
filter.member_id = new ObjectId(memberId);
}
if (status && typeof status === 'string') {
filter.status = status.trim().toLowerCase();
}
return db.collection('invoices')
.aggregate([
{ $match: filter },
{ $sort: { issued_at: -1 } },
{ $limit: limit },
{
$lookup: {
from: 'members',
localField: 'member_id',
foreignField: '_id',
as: 'member'
}
},
{ $unwind: { path: '$member', preserveNullAndEmptyArrays: true } },
{
$project: {
invoice_number: 1,
issued_at: 1,
paid_at: 1,
payment_mode: 1,
status: 1,
subtotal: 1,
tax_amount: 1,
total_amount: 1,
line_items: 1,
'member.full_name': 1,
'member.member_code': 1
}
}
])
.toArray();
}
async getMemberCalendarByMonth(memberIdStr, yearMonth) {
const db = this.dbManager.getDB();
const targetMonth = (typeof yearMonth === 'string' && /^\d{4}-\d{2}$/.test(yearMonth))
? yearMonth
: new Date().toISOString().slice(0, 7);
const calendar = await db.collection('member_attendance_calendars').findOne({
member_id: new ObjectId(memberIdStr),
year_month: targetMonth
});
return calendar || {
member_id: memberIdStr,
year_month: targetMonth,
total_present_days: 0,
attendance_dict: {}
};
}

  async getClubOperationsHighlights() {
    const db = this.dbManager.getDB();

    const [events, offers, notices, dietCharts] = await Promise.all([
      db.collection('events').find({}).sort({ event_date: 1 }).limit(10).toArray(),
      db.collection('offers_promotions').find({}).sort({ created_at: -1 }).limit(10).toArray(),
      db.collection('maintenance_notices').find({}).sort({ published_at: -1 }).limit(10).toArray(),
      db.collection('diet_charts').aggregate([
        { $sort: { assigned_at: -1 } },
        { $limit: 20 },
        {
          $lookup: {
            from: 'members',
            localField: 'member_id',
            foreignField: '_id',
            as: 'member'
          }
        },
        { $unwind: { path: '$member', preserveNullAndEmptyArrays: true } },
        {
          $project: {
            title: 1,
            goal: 1,
            daily_calories: 1,
            meals: 1,
            status: 1,
            assigned_at: 1,
            'member._id': 1,
            'member.full_name': 1,
            'member.member_code': 1
          }
        }
      ]).toArray()
    ]);

    return { events, offers, notices, dietCharts };
  }

  async createClubEvent(data) {
    const db = this.dbManager.getDB();
    const res = await db.collection('events').insertOne({
      branch_id: new ObjectId(data.branch_id),
      title: String(data.title).trim(),
      schedule_text: String(data.schedule_text).trim(),
      event_date: new Date(data.event_date),
      zone: String(data.zone || 'Main Studio').trim(),
      capacity: parseInt(data.capacity || 20, 10),
      registered_count: 0,
      status: 'upcoming',
      created_at: new Date()
    });
    return { event_id: res.insertedId };
  }

  async createClubOffer(data) {
    const db = this.dbManager.getDB();
    const res = await db.collection('offers_promotions').insertOne({
      branch_id: new ObjectId(data.branch_id),
      title: String(data.title).trim(),
      description: String(data.description).trim(),
      eligible_plan_name: String(data.eligible_plan_name || 'All Plans').trim(),
      valid_until: new Date(data.valid_until),
      claims_count: 0,
      is_active: true,
      created_at: new Date()
    });
    return { offer_id: res.insertedId };
  }

  async createMaintenanceNotice(data) {
    const db = this.dbManager.getDB();
    const res = await db.collection('maintenance_notices').insertOne({
      branch_id: new ObjectId(data.branch_id),
      title: String(data.title).trim(),
      schedule_window: String(data.schedule_window).trim(),
      affected_zone: String(data.affected_zone || 'General Floor').trim(),
      status: 'live',
      published_at: new Date()
    });
    return { notice_id: res.insertedId };
  }

  async assignMemberDietChart(staffId, data) {
    const db = this.dbManager.getDB();
    const meals = Array.isArray(data.meals) && data.meals.length > 0
      ? data.meals.map((m) => ({
          meal_time: String(m.meal_time || 'Meal').trim(),
          items: String(m.items || '').trim(),
          protein_g: parseInt(m.protein_g || 0, 10)
        }))
      : [
          {
            meal_time: 'Daily Guidance',
            items: String(data.notes || 'Balanced high-protein diet'),
            protein_g: parseInt(data.protein_g || 120, 10)
          }
        ];

    const res = await db.collection('diet_charts').insertOne({
      member_id: new ObjectId(data.member_id),
      assigned_by_staff_id: new ObjectId(staffId),
      title: String(data.title).trim(),
      goal: String(data.goal || 'General Fitness').trim(),
      daily_calories: parseInt(data.daily_calories || 2000, 10),
      meals,
      status: 'active',
      assigned_at: new Date()
    });
    return { diet_chart_id: res.insertedId };
  }

  async calculateQuarterlyRetention(activeMembersCount, referenceDate = new Date()) {
    const db = this.dbManager.getDB();
    const startOfQuarter = new Date(
      referenceDate.getFullYear(),
      Math.floor(referenceDate.getMonth() / 3) * 3,
      1
    );
    const startOfPrevQuarter = new Date(
      startOfQuarter.getFullYear(),
      startOfQuarter.getMonth() - 3,
      1
    );

    const [churnedThisQuarter, churnedPrevQuarter] = await Promise.all([
      db.collection('memberships').countDocuments({
        status: 'expired',
        expiry_date: { $gte: startOfQuarter, $lte: referenceDate }
      }),
      db.collection('memberships').countDocuments({
        status: 'expired',
        expiry_date: { $gte: startOfPrevQuarter, $lt: startOfQuarter }
      })
    ]);

    const thisQuarterTotal = activeMembersCount + churnedThisQuarter;
    const retentionRate = thisQuarterTotal > 0
      ? Number(((1 - churnedThisQuarter / thisQuarterTotal) * 100).toFixed(1))
      : 100.0;

    const prevQuarterTotal = activeMembersCount + churnedPrevQuarter;
    const prevRetentionRate = prevQuarterTotal > 0
      ? Number(((1 - churnedPrevQuarter / prevQuarterTotal) * 100).toFixed(1))
      : 100.0;

    return {
      retention_rate: retentionRate,
      retention_delta_pts: Number((retentionRate - prevRetentionRate).toFixed(1)),
      churned_this_quarter: churnedThisQuarter,
      churned_prev_quarter: churnedPrevQuarter
    };
  }
  // WhatsApp message log. A wa.me link only prefills WhatsApp, so delivery
  // can never be confirmed: every record stays 'generated'. The log exists
  // so a confirmation can be resent when the member says they never got it.
  async logWhatsappMessage({ member_id, member_code, member_name, phone_digits, type, message, whatsapp_url, invoice_id, invoice_number, created_by }) {
    const db = this.dbManager.getDB();
    const now = new Date();
    const res = await db.collection('whatsapp_messages').insertOne({
      member_id: member_id ? new ObjectId(member_id) : null,
      member_code: member_code || '',
      member_name: member_name || '',
      phone_digits: phone_digits || '',
      type,
      message,
      whatsapp_url: whatsapp_url || '',
      invoice_id: invoice_id ? new ObjectId(invoice_id) : null,
      invoice_number: invoice_number || '',
      status: 'generated',
      created_at: now,
      created_by: created_by ? new ObjectId(created_by) : null,
      resent_count: 0,
      last_resent_at: null
    });
    return res.insertedId;
  }

  async getRecentWhatsappMessages({ limit = 20, type = null, member_id = null }) {
    const db = this.dbManager.getDB();
    const filter = {};
    if (type === 'registration' || type === 'renewal') filter.type = type;
    if (member_id && ObjectId.isValid(member_id)) filter.member_id = new ObjectId(member_id);
    const records = await db.collection('whatsapp_messages')
      .find(filter).sort({ created_at: -1 }).limit(limit).toArray();
    return records.map((r) => ({
      id: r._id.toString(),
      member_id: r.member_id ? r.member_id.toString() : null,
      member_code: r.member_code || '',
      member_name: r.member_name || '',
      type: r.type,
      message: r.message || '',
      whatsapp_url: r.whatsapp_url || '',
      invoice_id: r.invoice_id ? r.invoice_id.toString() : null,
      invoice_number: r.invoice_number || '',
      status: r.status || 'generated',
      created_at: r.created_at,
      resent_count: r.resent_count || 0,
      last_resent_at: r.last_resent_at || null
    }));
  }

  async resendWhatsappMessage(messageIdStr) {
    const db = this.dbManager.getDB();
    if (!ObjectId.isValid(messageIdStr)) {
      const err = new Error('Message not found.');
      err.statusCode = 404;
      throw err;
    }
    const record = await db.collection('whatsapp_messages').findOne({ _id: new ObjectId(messageIdStr) });
    if (!record) {
      const err = new Error('Message not found.');
      err.statusCode = 404;
      throw err;
    }
    // Rebuild the wa.me link from the stored text and the member's CURRENT
    // phone. Fall back to the digits stored with the message if the member
    // is gone or the stored phone cannot be decrypted.
    let phoneDigits = record.phone_digits || '';
    if (record.member_id) {
      const member = await db.collection('members').findOne({ _id: record.member_id });
      if (member && member.phone_encrypted) {
        try {
          const currentPhone = String(this.crypto.decrypt(member.phone_encrypted) || '').replace(/\D/g, '');
          if (currentPhone) phoneDigits = currentPhone;
        } catch (_) { /* keep the stored digits */ }
      }
    }
    if (!phoneDigits) throw new Error('No phone number available for this member.');
    const waDigits = phoneDigits.length === 10 ? '91' + phoneDigits : phoneDigits;
    const url = 'https://wa.me/' + waDigits + '?text=' + encodeURIComponent(record.message || '');
    const now = new Date();
    await db.collection('whatsapp_messages').updateOne(
      { _id: record._id },
      { $inc: { resent_count: 1 }, $set: { last_resent_at: now, whatsapp_url: url } }
    );
    return {
      id: record._id.toString(),
      url,
      message: record.message || '',
      invoice_number: record.invoice_number || '',
      member_name: record.member_name || '',
      member_code: record.member_code || '',
      type: record.type,
      resent_count: (record.resent_count || 0) + 1
    };
  }

async createMemberWithMembership(data) {
    const db = this.dbManager.getDB();
    const now = new Date();

        const emailHash = this.crypto.hash(data.email);
    const phoneHash = this.crypto.hash(data.phone);

    const existingMember = await db.collection('members').findOne({
      $or: [{ email_hash: emailHash }, { phone_hash: phoneHash }]
    });

    if (existingMember) {
      const err = new Error('A member with this email or phone number already exists.');
      err.statusCode = 409;
      throw err;
    }

    const plan = await db.collection('membership_plans').findOne({ _id: new ObjectId(data.plan_id) });
    if (!plan) throw new Error('Membership plan not found.');

    const branch = await db.collection('gym_branches').findOne({ _id: new ObjectId(data.home_branch_id) });
    if (!branch) throw new Error('Home branch not found.');

    const password_hash = await bcrypt.hash(data.password, 10);
    const profile = data.fitness_profile || {};

    const memberCode = 'MEM-' + Date.now().toString().slice(-6);
    const memberRes = await db.collection('members').insertOne({
      member_code: memberCode,
      full_name: data.full_name,
      email_encrypted: this.crypto.encrypt(data.email),
      email_hash: this.crypto.hash(data.email),
      phone_encrypted: this.crypto.encrypt(data.phone),
      phone_hash: this.crypto.hash(data.phone),
      phone_last4: data.phone.slice(-4),
      status: 'active',
      joined_at: now,
      last_checkin_at: now,
      auth: { failed_attempts: 0, password_hash },
      fitness_profile: {
        goal: profile.goal || 'General Fitness',
        height_cm: parseInt(profile.height_cm || 170, 10),
        weight_kg: parseFloat(profile.weight_kg || 70)
      }
    });

    const expiryDate = new Date(now);
    expiryDate.setMonth(expiryDate.getMonth() + (plan.duration_type === 'annual' ? 12 : 1));

    const membershipRes = await db.collection('memberships').insertOne({
      member_id: memberRes.insertedId,
      plan_id: plan._id,
      home_branch_id: branch._id,
      start_date: now,
      expiry_date: expiryDate,
      status: 'active',
      auto_renew: true,
      remaining_pt_sessions: plan.features.pt_sessions_included
    });

    const subtotal = parseFloat(plan.price.toString());
    const tax = +(subtotal * 0.18).toFixed(2);
    const total = +(subtotal + tax).toFixed(2);

    const invoiceNumber = 'INV-' + Date.now();
    const invoiceRes = await db.collection('invoices').insertOne({
      invoice_number: invoiceNumber,
      member_id: memberRes.insertedId,
      membership_id: membershipRes.insertedId,
      issued_at: now,
      paid_at: now,
      payment_mode: data.payment_mode || 'UPI',
      status: 'paid',
      subtotal: Decimal128.fromString(subtotal.toFixed(2)),
      tax_amount: Decimal128.fromString(tax.toFixed(2)),
      total_amount: Decimal128.fromString(total.toFixed(2)),
      line_items: [
        {
          item_type: 'membership',
          description: plan.name,
          quantity: 1,
          unit_price: plan.price,
          amount: plan.price
        }
      ]
    });

    // Registration confirmation on WhatsApp. A wa.me link can only prefill
    // text, never attach a file, so the invoice is delivered as a link in the
    // message (GET /api/invoices/:invoiceId/view). The password below is the
    // one staff just set at registration: treat it as a temporary password
    // the member should change on first login.
    const fmtDate = (d) => new Date(d).toLocaleDateString('en-IN', { day: 'numeric', month: 'short', year: 'numeric' });
    const phoneDigits = String(data.phone || '').replace(/\D/g, '');
    const waDigits = phoneDigits.length === 10 ? '91' + phoneDigits : phoneDigits;
    const publicBaseUrl = (process.env.PUBLIC_URL || 'http://localhost:3000').replace(/\/$/, '');
    const invoiceUrl = publicBaseUrl + '/api/invoices/' + invoiceRes.insertedId + '/view';
    const whatsappMessage = [
      `Welcome to PulseFit, ${data.full_name}! Your membership is active.`,
      '',
      `Member code: ${memberCode}`,
      `Plan: ${plan.name} (${fmtDate(now)} to ${fmtDate(expiryDate)})`,
      `Fee paid: \u20B9${total.toFixed(2)} (${data.payment_mode || 'UPI'}) - Invoice ${invoiceNumber}`,
      `Branch: ${branch.name}`,
      '',
      'Your login:',
      `Email: ${data.email}`,
      `Password: ${data.password}`,
      'Please change this temporary password after your first login.',
      '',
      `Your invoice: ${invoiceUrl}`
    ].join('\n');

    const whatsappUrl = 'https://wa.me/' + waDigits + '?text=' + encodeURIComponent(whatsappMessage);

    // Keep a record of the confirmation text so it can be resent if the
    // member never receives it. Delivery itself cannot be confirmed.
    await this.logWhatsappMessage({
      member_id: memberRes.insertedId,
      member_code: memberCode,
      member_name: data.full_name,
      phone_digits: waDigits,
      type: 'registration',
      message: whatsappMessage,
      whatsapp_url: whatsappUrl,
      invoice_id: invoiceRes.insertedId,
      invoice_number: invoiceNumber,
      created_by: data.created_by || null
    });

    return {
      member_id: memberRes.insertedId,
      membership_id: membershipRes.insertedId,
      invoice_id: invoiceRes.insertedId,
      invoice_number: invoiceNumber,
      total_amount: total,
      member_code: memberCode,
      plan_name: plan.name,
      branch_name: branch.name,
      start_date: now,
      expiry_date: expiryDate,
      whatsapp: {
        url: whatsappUrl,
        message: whatsappMessage
      }
    };
  }

  async getInvoiceForView(invoiceIdStr) {
    const db = this.dbManager.getDB();
    if (!ObjectId.isValid(invoiceIdStr)) throw new Error('Invalid invoice id.');
    const invoice = await db.collection('invoices').findOne({ _id: new ObjectId(invoiceIdStr) });
    if (!invoice) throw new Error('Invoice not found.');

    const [member, membership] = await Promise.all([
      db.collection('members').findOne({ _id: invoice.member_id }),
      db.collection('memberships').findOne({ _id: invoice.membership_id })
    ]);
    const plan = membership
      ? await db.collection('membership_plans').findOne({ _id: membership.plan_id })
      : null;
    const branch = membership
      ? await db.collection('gym_branches').findOne({ _id: membership.home_branch_id })
      : null;

    return {
      invoice_number: invoice.invoice_number,
      issued_at: invoice.issued_at,
      paid_at: invoice.paid_at,
      payment_mode: invoice.payment_mode,
      status: invoice.status,
      subtotal: invoice.subtotal ? parseFloat(invoice.subtotal.toString()) : 0,
      tax_amount: invoice.tax_amount ? parseFloat(invoice.tax_amount.toString()) : 0,
      total_amount: invoice.total_amount ? parseFloat(invoice.total_amount.toString()) : 0,
      line_items: (invoice.line_items || []).map((item) => ({
        description: item.description,
        quantity: item.quantity,
        unit_price: item.unit_price ? parseFloat(item.unit_price.toString()) : 0,
        amount: item.amount ? parseFloat(item.amount.toString()) : 0
      })),
      member_name: member ? member.full_name : 'Member',
      member_code: member ? member.member_code : '',
      plan_name: plan ? plan.name : '',
      branch_name: branch ? branch.name : ''
    };
  }
    async renewMemberSubscription(data) {
    const db = this.dbManager.getDB();
    const now = new Date();
    const memberId = new ObjectId(data.member_id);
    const planId = new ObjectId(data.plan_id);

    const [member, plan, currentSub] = await Promise.all([
      db.collection('members').findOne({ _id: memberId }),
      db.collection('membership_plans').findOne({ _id: planId }),
      db.collection('memberships').findOne({ member_id: memberId }, { sort: { expiry_date: -1 } })
    ]);

    if (!member) throw new Error('Member not found.');
    if (!plan) throw new Error('Membership plan not found.');

    const branchId = (data.home_branch_id && ObjectId.isValid(data.home_branch_id))
      ? new ObjectId(data.home_branch_id)
      : (currentSub ? currentSub.home_branch_id : null);

    if (!branchId) throw new Error('Valid home_branch_id is required.');

    // If renewing early before expiry, stack onto existing expiry_date; otherwise start today
    const baseStartDate = (currentSub && currentSub.status === 'active' && new Date(currentSub.expiry_date) > now)
      ? new Date(currentSub.expiry_date)
      : now;

    const durationMonths =
      plan.duration_type === 'annual' ? 12 :
      plan.duration_type === 'half_yearly' ? 6 :
      plan.duration_type === 'quarterly' ? 3 : 1;

    const newExpiryDate = new Date(baseStartDate);
    newExpiryDate.setMonth(newExpiryDate.getMonth() + durationMonths);

    // Close previous active/expired membership so only one active subscription exists
    if (currentSub) {
      await db.collection('memberships').updateMany(
        { member_id: memberId, status: { $in: ['active', 'expired'] } },
        { $set: { status: 'renewed' } }
      );
    }

    const membershipRes = await db.collection('memberships').insertOne({
      member_id: memberId,
      plan_id: plan._id,
      home_branch_id: branchId,
      start_date: baseStartDate,
      expiry_date: newExpiryDate,
      status: 'active',
      auto_renew: Boolean(data.auto_renew),
      remaining_pt_sessions: plan.features.pt_sessions_included
    });

    await db.collection('members').updateOne(
      { _id: memberId },
      { $set: { status: 'active' } }
    );

    const subtotal = parseFloat(plan.price.toString());
    const tax = +(subtotal * 0.18).toFixed(2);
    const total = +(subtotal + tax).toFixed(2);

    const renewalInvoiceNumber = 'INV-' + Date.now();
    const renewalInvoiceRes = await db.collection('invoices').insertOne({
      invoice_number: renewalInvoiceNumber,
      member_id: memberId,
      membership_id: membershipRes.insertedId,
      issued_at: now,
      paid_at: now,
      payment_mode: data.payment_mode || 'UPI',
      status: 'paid',
      subtotal: Decimal128.fromString(subtotal.toFixed(2)),
      tax_amount: Decimal128.fromString(tax.toFixed(2)),
      total_amount: Decimal128.fromString(total.toFixed(2)),
      line_items: [
        {
          item_type: 'renewal',
          description: plan.name + ' (Renewal)',
          quantity: 1,
          unit_price: plan.price,
          amount: plan.price
        }
      ]
    });

    // Renewal confirmation on WhatsApp. Same pattern as registration, but no
    // login credentials: the member already has them. The phone is stored
    // encrypted, so decrypt it here; the plaintext phone is never stored or
    // logged, only used to build the wa.me link for this message.
    const branch = await db.collection('gym_branches').findOne({ _id: branchId });
    const fmtDate = (d) => new Date(d).toLocaleDateString('en-IN', { day: 'numeric', month: 'short', year: 'numeric' });
    let renewalWhatsapp = null;
    try {
      const phoneDigits = String(this.crypto.decrypt(member.phone_encrypted) || '').replace(/\D/g, '');
      if (phoneDigits) {
        const waDigits = phoneDigits.length === 10 ? '91' + phoneDigits : phoneDigits;
        const publicBaseUrl = (process.env.PUBLIC_URL || 'http://localhost:3000').replace(/\/$/, '');
        const invoiceUrl = publicBaseUrl + '/api/invoices/' + renewalInvoiceRes.insertedId + '/view';
        const renewalMessage = [
          `Your PulseFit membership has been renewed, ${member.full_name}!`,
          '',
          `Member code: ${member.member_code}`,
          `Plan: ${plan.name} (${fmtDate(baseStartDate)} to ${fmtDate(newExpiryDate)})`,
          `Fee paid: \u20B9${total.toFixed(2)} (${data.payment_mode || 'UPI'}) - Invoice ${renewalInvoiceNumber}`,
          `Branch: ${branch ? branch.name : ''}`,
          '',
          `Your invoice: ${invoiceUrl}`
        ].join('\n');
        const renewalUrl = 'https://wa.me/' + waDigits + '?text=' + encodeURIComponent(renewalMessage);
        renewalWhatsapp = { url: renewalUrl, message: renewalMessage };
        await this.logWhatsappMessage({
          member_id: memberId,
          member_code: member.member_code,
          member_name: member.full_name,
          phone_digits: waDigits,
          type: 'renewal',
          message: renewalMessage,
          whatsapp_url: renewalUrl,
          invoice_id: renewalInvoiceRes.insertedId,
          invoice_number: renewalInvoiceNumber,
          created_by: data.created_by || null
        });
      }
    } catch (_) {
      // If the stored phone cannot be decrypted, the renewal still stands;
      // there is simply no WhatsApp confirmation to send.
      renewalWhatsapp = null;
    }

    return {
      member_id: memberId,
      membership_id: membershipRes.insertedId,
      new_expiry_date: newExpiryDate,
      invoice_id: renewalInvoiceRes.insertedId,
      invoice_number: renewalInvoiceNumber,
      whatsapp: renewalWhatsapp
    };
  }
  async kioskFastCheckIn({ member_id_input, branch_id, activity_type, providerId = null }) {
    const db = this.dbManager.getDB();
    const cleaned = String(member_id_input || '').trim().toUpperCase();
    if (!cleaned) throw new Error('Please enter your member ID or phone number.');

    const digitsOnly = cleaned.replace(/\D/g, '');
    const codeCandidates = cleaned.startsWith('MEM-') ? [cleaned] : [cleaned, 'MEM-' + cleaned];

    const queryOr = [{ member_code: { $in: codeCandidates } }];
    if (digitsOnly.length >= 10) {
      queryOr.push({ phone_hash: this.crypto.hash(digitsOnly) });
    }

    const member = await db.collection('members').findOne({
      $or: queryOr,
      status: 'active'
    });

    if (!member) throw new Error('Member ID or phone number not found.');

    const now = new Date();
    const activeMembership = await db.collection('memberships').findOne({
      member_id: member._id,
      status: 'active',
      expiry_date: { $gt: now }
    });

    if (!activeMembership) throw new Error('No active membership found. Please see reception.');

    const targetBranchId = branch_id ? new ObjectId(branch_id) : activeMembership.home_branch_id;

    const startOfToday = new Date(now.getFullYear(), now.getMonth(), now.getDate());
    const existingToday = await db.collection('gym_usage_logs').findOne({
      member_id: member._id,
      checkin_at: { $gte: startOfToday }
    });

    if (existingToday) {
      return {
        already_checked_in: true,
        member_name: member.full_name,
        member_code: member.member_code,
        checkin_at: existingToday.checkin_at
      };
    }

    const log = await this.recordAttendance({
      memberId: member._id,
      branchId: targetBranchId,
      activityType: activity_type || 'Strength Floor',
      durationMins: 60,
      providerId: providerId ? new ObjectId(providerId) : null,
      source: 'kiosk'
    });

    return {
      already_checked_in: false,
      member_name: member.full_name,
      member_code: member.member_code,
      ...log
    };
  }


  generateBranchQrPayload(branchIdStr, activityType = 'qr_checkin') {
    // Tokens expire (default 10 minutes) so a photo of the club QR cannot be
    // replayed from home later. The kiosk display re-fetches a fresh token.
    const iat = Math.floor(Date.now() / 1000);
    const raw = JSON.stringify({
      branch_id: String(branchIdStr),
      activity_type: activityType,
      iat,
      exp: iat + QR_TOKEN_TTL_SECONDS,
      sig: this.crypto.hash(`PULSEFIT_QR:${branchIdStr}`)
    });
    return JSON.stringify({
      qr_token: this.crypto.encrypt(raw)
    });
  }

  async verifyQrAndCheckIn({ memberId, qr_token, activity_type }) {
    const db = this.dbManager.getDB();
    const mId = new ObjectId(memberId);

    if (!qr_token || typeof qr_token !== 'string') {
      throw new Error('Invalid or missing QR security token.');
    }

    let decrypted;
    try {
      decrypted = JSON.parse(this.crypto.decrypt(qr_token));
    } catch (_) {
      throw new Error('QR verification failed: Invalid cryptic key.');
    }

    const expectedSig = this.crypto.hash(`PULSEFIT_QR:${decrypted.branch_id}`);
    if (!decrypted.branch_id || !ObjectId.isValid(decrypted.branch_id) || decrypted.sig !== expectedSig) {
      throw new Error('QR signature mismatch: Unauthorized club QR.');
    }

    // Tokens without an expiry (e.g. old printed codes) are treated as expired:
    // a QR that never expires can be photographed and replayed from anywhere.
    const nowSeconds = Math.floor(Date.now() / 1000);
    if (typeof decrypted.exp !== 'number' || nowSeconds > decrypted.exp) {
      throw new Error('QR code expired. Please scan the current code at the entrance.');
    }

    const branch = await db.collection('gym_branches').findOne({ _id: new ObjectId(decrypted.branch_id) });
    if (!branch) throw new Error('Club branch not found.');

    // Same-day duplicate guard (mirrors kioskFastCheckIn): one QR check-in
    // per member per day, so repeated scans do not inflate attendance.
    const member = await db.collection('members').findOne({ _id: mId });
    if (!member) throw new Error('Member not found.');

    const now = new Date();
    const startOfToday = new Date(now.getFullYear(), now.getMonth(), now.getDate());
    const existingToday = await db.collection('gym_usage_logs').findOne({
      member_id: mId,
      checkin_at: { $gte: startOfToday }
    });

    if (existingToday) {
      return {
        already_checked_in: true,
        member_name: member.full_name,
        member_code: member.member_code,
        checkin_at: existingToday.checkin_at
      };
    }

    return this.recordAttendance({
      memberId: mId,
      branchId: branch._id,
      activityType: decrypted.activity_type || activity_type || 'qr_checkin',
      durationMins: 60,
      providerId: null,
      source: 'qr_scanner'
    });
  }

  async registerMemberForEvent(memberIdStr, eventIdStr) {
    const db = this.dbManager.getDB();
    const event = await db.collection('events').findOne({ _id: new ObjectId(eventIdStr) });
    if (!event) throw new Error('Event not found.');
    if (event.registered_count >= event.capacity) {
      throw new Error('This event is already at full capacity.');
    }

    await db.collection('events').updateOne(
      { _id: event._id },
      { $inc: { registered_count: 1 } }
    );
    return { event_id: event._id, title: event.title, registered: true };
  }

  async getFullMemberPortalData(memberIdStr) {
    const db = this.dbManager.getDB();
    const memberId = new ObjectId(memberIdStr);
    const now = new Date();

    const startOfMonth = new Date(now.getFullYear(), now.getMonth(), 1);
    const startOfQuarter = new Date(now.getFullYear(), Math.floor(now.getMonth() / 3) * 3, 1);
    const startOfPrevQuarter = new Date(startOfQuarter.getFullYear(), startOfQuarter.getMonth() - 3, 1);
    const months13Ago = new Date(now.getFullYear(), now.getMonth() - 13, 1);

    const [member, membership, allLogs, monthlyPulseAgg] = await Promise.all([
      db.collection('members').findOne(
        { _id: memberId },
        { projection: { auth: 0 } }
      ),
      db.collection('memberships').findOne({ member_id: memberId, status: 'active' }),
      db.collection('gym_usage_logs')
        .find({ member_id: memberId, checkin_at: { $gte: months13Ago } })
        .sort({ checkin_at: -1 })
        .toArray(),
      db.collection('gym_usage_logs').aggregate([
        { $match: { member_id: memberId, checkin_at: { $gte: months13Ago } } },
        {
          $group: {
            _id: { year: { $year: '$checkin_at' }, month: { $month: '$checkin_at' } },
            visits: { $sum: 1 }
          }
        },
        { $sort: { '_id.year': 1, '_id.month': 1 } }
      ]).toArray()
    ]);

    if (!member) throw new Error('Member not found.');

    const [plan, branch, invoices, events, offers, notices, dietCharts] = await Promise.all([
      membership ? db.collection('membership_plans').findOne({ _id: membership.plan_id }) : null,
      membership
        ? db.collection('gym_branches').findOne({ _id: membership.home_branch_id })
        : db.collection('gym_branches').findOne({}),
      db.collection('invoices').find({ member_id: memberId }).sort({ issued_at: -1 }).limit(10).toArray(),
      db.collection('events').find({ status: 'upcoming' }).sort({ event_date: 1 }).limit(5).toArray(),
      db.collection('offers_promotions').find({ is_active: true }).sort({ created_at: -1 }).limit(5).toArray(),
      db.collection('maintenance_notices').find({ status: 'live' }).sort({ published_at: -1 }).limit(5).toArray(),
      db.collection('diet_charts').find({ member_id: memberId, status: 'active' }).sort({ assigned_at: -1 }).limit(3).toArray()
    ]);

    const thisMonthVisits = allLogs.filter((l) => new Date(l.checkin_at) >= startOfMonth).length;
    const thisQuarterVisits = allLogs.filter((l) => new Date(l.checkin_at) >= startOfQuarter).length;
    const prevQuarterVisits = allLogs.filter(
      (l) => new Date(l.checkin_at) >= startOfPrevQuarter && new Date(l.checkin_at) < startOfQuarter
    ).length;

    const quarterDeltaPct = prevQuarterVisits > 0
      ? Math.round(((thisQuarterVisits - prevQuarterVisits) / prevQuarterVisits) * 100)
      : (thisQuarterVisits > 0 ? 100 : 0);

    const monthlyGoal = 15;
    const goalPacePct = Math.min(100, Math.round((thisMonthVisits / monthlyGoal) * 100));

    const uniqueDays = Array.from(
      new Set(allLogs.map((l) => new Date(l.checkin_at).toISOString().slice(0, 10)))
    ).sort();

    let bestStreak = 0;
    let runningStreak = 0;
    let prevDate = null;

    uniqueDays.forEach((dayStr) => {
      const curr = new Date(dayStr + 'T00:00:00Z');
      if (prevDate && (curr - prevDate) === 86400000) {
        runningStreak += 1;
      } else {
        runningStreak = 1;
      }
      if (runningStreak > bestStreak) bestStreak = runningStreak;
      prevDate = curr;
    });

    const todayStr = now.toISOString().slice(0, 10);
    const yesterdayStr = new Date(now.getTime() - 86400000).toISOString().slice(0, 10);
    const lastVisitDay = uniqueDays.at(-1);
    const currentStreak = (lastVisitDay === todayStr || lastVisitDay === yesterdayStr) ? runningStreak : 0;

    let phonePlain = '';
    try {
      if (member.phone_encrypted) phonePlain = this.crypto.decrypt(member.phone_encrypted);
    } catch (e) {
      phonePlain = member.phone_last4 ? `******${member.phone_last4}` : '';
    }

    let emailPlain = '';
    try {
      if (member.email_encrypted) emailPlain = this.crypto.decrypt(member.email_encrypted);
    } catch (e) {
      emailPlain = '';
    }

    return {
      member: {
        _id: member._id,
        full_name: member.full_name,
        member_code: member.member_code,
        email: emailPlain,
        phone: phonePlain,
        joined_at: member.joined_at,
        fitness_profile: member.fitness_profile
      },
      branch: branch || { name: 'Gomti Nagar Flagship' },
      subscription: membership
        ? {
            membership_id: membership._id,
            status: membership.status,
            expiry_date: membership.expiry_date,
            auto_renew: membership.auto_renew,
            remaining_pt_sessions: membership.remaining_pt_sessions,
            plan_name: plan ? plan.name : 'Standard Plan',
            plan_price: plan && plan.price ? parseFloat(plan.price.toString()) : 0,
            duration_type: plan ? plan.duration_type : 'monthly'
          }
        : null,
      kpis: {
        this_month_visits: thisMonthVisits,
        monthly_goal: monthlyGoal,
        visits_to_goal: Math.max(0, monthlyGoal - thisMonthVisits),
        this_quarter_visits: thisQuarterVisits,
        quarter_delta_pct: quarterDeltaPct,
        goal_pace_pct: goalPacePct,
        best_streak: bestStreak,
        current_streak: currentStreak
      },
      monthly_pulse: monthlyPulseAgg.map((m) => ({
        year: m._id.year,
        month: m._id.month,
        visits: m.visits
      })),
      attendance_logs: allLogs,
      invoices,
      events,
      offers,
      notices,
      diet_charts: dietCharts
    };
  }

  async updateMemberSubscription(memberIdStr, autoRenew) {
    const db = this.dbManager.getDB();
    const updated = await db.collection('memberships').findOneAndUpdate(
      { member_id: new ObjectId(memberIdStr), status: 'active' },
      { $set: { auto_renew: Boolean(autoRenew) } },
      { returnDocument: 'after' }
    );
    if (!updated) throw new Error('Active membership not found.');
    return updated;
  }

    async updateMemberProfile(memberIdStr, { full_name, email, phone, goal, height_cm, weight_kg }) {
    const db = this.dbManager.getDB();
    const updateFields = {};

    if (full_name && typeof full_name === 'string' && full_name.trim()) {
      updateFields.full_name = full_name.trim();
    }
    if (email && typeof email === 'string' && email.trim()) {
      updateFields.email_encrypted = this.crypto.encrypt(email.trim());
      updateFields.email_hash = this.crypto.hash(email.trim());
    }
    if (phone && typeof phone === 'string' && phone.trim()) {
      const cleanPhone = phone.replace(/\s+/g, '').trim();
      updateFields.phone_encrypted = this.crypto.encrypt(cleanPhone);
      updateFields.phone_hash = this.crypto.hash(cleanPhone);
      updateFields.phone_last4 = cleanPhone.slice(-4);
    }
    if (goal && typeof goal === 'string' && goal.trim()) {
      updateFields['fitness_profile.goal'] = goal.trim();
    }
    if (height_cm !== undefined && !isNaN(parseInt(height_cm, 10))) {
      updateFields['fitness_profile.height_cm'] = parseInt(height_cm, 10);
    }
    if (weight_kg !== undefined && !isNaN(parseFloat(weight_kg))) {
      updateFields['fitness_profile.weight_kg'] = parseFloat(weight_kg);
    }

    const updated = await db.collection('members').findOneAndUpdate(
      { _id: new ObjectId(memberIdStr) },
      { $set: updateFields },
      { returnDocument: 'after', projection: { auth: 0, email_encrypted: 0, phone_encrypted: 0 } }
    );
    if (!updated) throw new Error('Member not found.');
    return updated;
  }
  async getOwnerDashboard(ownerIdStr) {
    const db = this.dbManager.getDB();
    const now = new Date();

    const startOfToday = new Date(now.getFullYear(), now.getMonth(), now.getDate());
    const days7Ago = new Date(now);
    days7Ago.setDate(now.getDate() - 7);
    const months3Ago = new Date(now.getFullYear(), now.getMonth() - 3, 1);
    const months6Ago = new Date(now.getFullYear(), now.getMonth() - 6, 1);
    const months12Ago = new Date(now.getFullYear(), now.getMonth() - 11, 1);
    const months24Ago = new Date(now.getFullYear(), now.getMonth() - 23, 1)

    const startOfCurrentMonth = new Date(now.getFullYear(), now.getMonth(), 1);
    const startOfPrevMonth = new Date(now.getFullYear(), now.getMonth() - 1, 1);
    const startOfSameMonthLastYear = new Date(now.getFullYear() - 1, now.getMonth(), 1);
    const endOfSameMonthLastYear = new Date(now.getFullYear() - 1, now.getMonth() + 1, 1);

    // 1. Fetch activeMembersCount and all metrics FIRST
    const [
      owner,
      recentSnapshots,
      activeMembersCount,
      joinedThisMonth,
      joinedPrevMonth,
      branches,
      recentInvoices,
      visitsToday,
      visits7d,
      visits3m,
      visits6m,
      monthlyRevenueAgg,
      lastYearSameMonthAgg
    ] = await Promise.all([
      ownerIdStr && ObjectId.isValid(ownerIdStr)
        ? db.collection('service_providers').findOne({ _id: new ObjectId(ownerIdStr) }, { projection: { name: 1, role: 1 } })
        : null,
      db.collection('platform_analytics').find({ granularity: 'daily' }).sort({ period_start: -1 }).limit(2).toArray(),
      db.collection('members').countDocuments({ status: 'active' }),
      db.collection('members').countDocuments({ status: 'active', joined_at: { $gte: startOfCurrentMonth } }),
      db.collection('members').countDocuments({
        status: 'active',
        joined_at: { $gte: startOfPrevMonth, $lt: startOfCurrentMonth }
      }),
      db.collection('gym_branches').find({}).toArray(),
      db.collection('invoices').find({ status: 'paid' }).sort({ paid_at: -1 }).limit(5).toArray(),
      db.collection('gym_usage_logs').countDocuments({ checkin_at: { $gte: startOfToday } }),
      db.collection('gym_usage_logs').countDocuments({ checkin_at: { $gte: days7Ago } }),
      db.collection('gym_usage_logs').countDocuments({ checkin_at: { $gte: months3Ago } }),
      db.collection('gym_usage_logs').countDocuments({ checkin_at: { $gte: months6Ago } }),
      db.collection('invoices').aggregate([
        { $match: { status: 'paid', paid_at: { $gte: months12Ago } } },
        {
          $group: {
            _id: { year: { $year: '$paid_at' }, month: { $month: '$paid_at' } },
            revenue: { $sum: '$total_amount' }
          }
        },
        { $sort: { '_id.year': 1, '_id.month': 1 } }
      ]).toArray(),
      db.collection('invoices').aggregate([
        {
          $match: {
            status: 'paid',
            paid_at: { $gte: startOfSameMonthLastYear, $lt: endOfSameMonthLastYear }
          }
        },
        { $group: { _id: null, revenue: { $sum: '$total_amount' } } }
      ]).toArray()
    ]);

    // 2. Now activeMembersCount is initialized—safe to calculate quarterly retention
    const quarterlyRetention = await this.calculateQuarterlyRetention(activeMembersCount, now);

    const yoyChartSeries = monthlyRevenueAgg.map((item) => ({
      year: item._id.year,
      month: item._id.month,
      revenue: item.revenue ? parseFloat(item.revenue.toString()) : 0
    }));

    const currentMonthEntry = yoyChartSeries.find(
      (m) => m.year === startOfCurrentMonth.getFullYear() && m.month === startOfCurrentMonth.getMonth() + 1
    );
    const prevMonthEntry = yoyChartSeries.find(
      (m) => m.year === startOfPrevMonth.getFullYear() && m.month === startOfPrevMonth.getMonth() + 1
    );

    const monthlyRevenue = currentMonthEntry ? currentMonthEntry.revenue : 0;
    const prevMonthRevenue = prevMonthEntry ? prevMonthEntry.revenue : 0;
    const monthlyRevenueGrowthPct = prevMonthRevenue > 0
      ? Number((((monthlyRevenue - prevMonthRevenue) / prevMonthRevenue) * 100).toFixed(1))
      : (monthlyRevenue > 0 ? 100.0 : 0.0);

    const lastYearMonthRev =
      lastYearSameMonthAgg.at(0) && lastYearSameMonthAgg.at(0).revenue
        ? parseFloat(lastYearSameMonthAgg.at(0).revenue.toString())
        : 0;
    const yoyRevenuePct = lastYearMonthRev > 0
      ? Number((((monthlyRevenue - lastYearMonthRev) / lastYearMonthRev) * 100).toFixed(1))
      : (monthlyRevenue > 0 ? 100.0 : 0.0);

    const priorActiveBase = Math.max(1, activeMembersCount - joinedThisMonth);
    const activeMembersGrowthPct = Number((((joinedThisMonth - joinedPrevMonth) / priorActiveBase) * 100).toFixed(1));

    return {
      updated_at: now.toISOString(),
      owner: owner || { name: 'Club Owner' },
      branches,
      kpis: {
        active_members: activeMembersCount,
        active_members_growth_pct: activeMembersGrowthPct,
        monthly_revenue: monthlyRevenue,
        monthly_revenue_growth_pct: monthlyRevenueGrowthPct,
        yoy_revenue_pct: yoyRevenuePct,
        retention_rate: quarterlyRetention.retention_rate,
        retention_delta_pts: quarterlyRetention.retention_delta_pts
      },
      visits: {
        today: visitsToday,
        last_7_days: visits7d,
        last_3_months: visits3m,
        last_6_months: visits6m
      },
      yoy_chart_series: yoyChartSeries,
      recent_transactions: recentInvoices
    };
  }


async recordAttendance({ memberId, branchId, activityType, durationMins, providerId, source }) {
const db = this.dbManager.getDB();
const now = new Date();
const dateKey = now.toISOString().slice(0, 10);
const yearMonth = now.toISOString().slice(0, 7);
const membership = await db.collection('memberships').findOne({
member_id: memberId,
status: 'active',
expiry_date: { $gt: now }
});
if (!membership) throw new Error('No active, non-expired membership found.');
const calendarSet = {
updated_at: now,
expires_at: new Date(now.getFullYear(), now.getMonth() + 13, 1)
};
calendarSet['attendance_dict.' + dateKey] = true;
await Promise.all([
db.collection('gym_usage_logs').insertOne({
member_id: memberId,
membership_id: membership._id,
branch_id: branchId,
activity_type: activityType || 'General Workout',
checkin_at: now,
duration_mins: parseInt(durationMins || 60, 10),
logged_by_provider_id: providerId
}),
db.collection('member_activity_logs').insertOne({
member_id: memberId,
activity_date: now,
source
}),
db.collection('members').updateOne({ _id: memberId }, { $set: { last_checkin_at: now } }),
db.collection('member_attendance_calendars').updateOne(
{ member_id: memberId, membership_id: membership._id, year_month: yearMonth },
{ $set: calendarSet, $inc: { total_present_days: 1 } },
{ upsert: true }
)
]);
return { checkin_at: now, dateKey, membership_id: membership._id };
}
async logMemberSelfAttendance({ memberId, branch_id, activity_type }) {
return this.recordAttendance({
memberId: new ObjectId(memberId),
branchId: new ObjectId(branch_id),
activityType: activity_type || 'Self Check-In',
durationMins: 60,
providerId: null,
source: 'mobile_app'
});
}
async getRetentionAlerts(inactiveDays = 14) {
const db = this.dbManager.getDB();
const cutoff = new Date();
cutoff.setDate(cutoff.getDate() - inactiveDays);
const members = await db.collection('members').find(
{ status: 'active', last_checkin_at: { $lt: cutoff } },
{ projection: { full_name: 1, member_code: 1, phone_last4: 1, last_checkin_at: 1 } }
).toArray();
return { threshold_days: inactiveDays, count: members.length, at_risk_members: members };
}
async getExpiringMemberships(windowDays = 7) {
const db = this.dbManager.getDB();
const now = new Date();
const limit = new Date();
limit.setDate(now.getDate() + windowDays);
const expiring = await db.collection('memberships').aggregate([
{ $match: { status: 'active', expiry_date: { $gte: now, $lte: limit } } },
{ $lookup: { from: 'members', localField: 'member_id', foreignField: '_id', as: 'member' } },
{ $unwind: '$member' },
{ $lookup: { from: 'membership_plans', localField: 'plan_id', foreignField: '_id', as: 'plan' } },
{ $unwind: { path: '$plan', preserveNullAndEmptyArrays: true } },
{
$project: {
_id: 1,
expiry_date: 1,
auto_renew: 1,
plan_name: { $ifNull: ['$plan.name', 'Standard Plan'] },
'member._id': 1,
'member.full_name': 1,
'member.member_code': 1,
'member.phone_last4': 1
}
}
]).toArray();
return { window_days: windowDays, count: expiring.length, expiring_memberships: expiring };
}
async logExpiryReminder(staffId, data) {
const db = this.dbManager.getDB();
const res = await db.collection('expiry_reminder_logs').insertOne({
member_id: new ObjectId(data.member_id),
membership_id: new ObjectId(data.membership_id),
handled_by_staff_id: new ObjectId(staffId),
channel: data.channel,
delivery_status: data.delivery_status,
follow_up_outcome: data.follow_up_outcome,
notes: data.notes || '',
trigger_window: data.trigger_window || '7_days',
sent_at: new Date()
});
return { log_id: res.insertedId };
}
async createMembershipPlan(data) {
const db = this.dbManager.getDB();
const allowedDurations = ['monthly', 'quarterly', 'half_yearly', 'annual'];
if (!data.name || typeof data.name !== 'string') {
throw new Error('Plan name is required.');
}
if (!allowedDurations.includes(data.duration_type)) {
throw new Error('Invalid duration_type. Allowed: ' + allowedDurations.join(', '));
}
const priceNum = parseFloat(data.price);
if (isNaN(priceNum) || priceNum < 0) {
throw new Error('Valid non-negative price is required.');
}
const features = data.features || {};
const res = await db.collection('membership_plans').insertOne({
name: data.name.trim(),
duration_type: data.duration_type,
price: Decimal128.fromString(priceNum.toFixed(2)),
is_active: data.is_active !== undefined ? Boolean(data.is_active) : true,
features: {
freeze_days_allowed: parseInt(features.freeze_days_allowed || 0, 10),
multi_branch_access: Boolean(features.multi_branch_access),
pt_sessions_included: parseInt(features.pt_sessions_included || 0, 10)
}
});
return { plan_id: res.insertedId };
}
async updateMembershipPlan(planIdStr, data) {
const db = this.dbManager.getDB();
const updateFields = {};
if (data.name !== undefined) updateFields.name = data.name;
if (data.duration_type !== undefined) updateFields.duration_type = data.duration_type;
if (data.price !== undefined) updateFields.price = Decimal128.fromString(parseFloat(data.price).toFixed(2));
if (data.is_active !== undefined) updateFields.is_active = Boolean(data.is_active);
if (data.features !== undefined) {
updateFields.features = {
freeze_days_allowed: parseInt(data.features.freeze_days_allowed, 10),
multi_branch_access: Boolean(data.features.multi_branch_access),
pt_sessions_included: parseInt(data.features.pt_sessions_included, 10)
};
}
const updated = await db.collection('membership_plans').findOneAndUpdate(
{ _id: new ObjectId(planIdStr) },
{ $set: updateFields },
{ returnDocument: 'after' }
);
if (!updated) throw new Error('Membership plan not found.');
return updated;
}
}
class QueryService {
  constructor(gymService, registryConfig = {}) {
    this.gymService = gymService;
    this.registry = new Map(Object.entries(registryConfig));
  }

  normalize(value) {
    if (value === null || value === undefined) return value;
    if (value instanceof Decimal128 || value._bsontype === 'Decimal128') {
      return parseFloat(value.toString());
    }
    if (value instanceof ObjectId || value._bsontype === 'ObjectId') {
      return value.toString();
    }
    if (value instanceof Date) {
      return value.toISOString();
    }
    if (Array.isArray(value)) {
      return value.map((item) => this.normalize(item));
    }
    if (typeof value === 'object') {
      const cleaned = {};
      for (const [k, v] of Object.entries(value)) {
        cleaned[k] = this.normalize(v);
      }
      return cleaned;
    }
    return value;
  }

  async execute(queryCode, params = {}, user) {
    if (!queryCode || typeof queryCode !== 'string' || !this.registry.has(queryCode)) {
      const err = new Error(`Invalid or unregistered queryCode: "${queryCode || 'missing'}"`);
      err.statusCode = 400;
      throw err;
    }

    if (params !== null && (typeof params !== 'object' || Array.isArray(params))) {
      const err = new Error('Field "params" must be a JSON object.');
      err.statusCode = 400;
      throw err;
    }

    const entry = this.registry.get(queryCode);

    if (entry.userType && user.userType !== entry.userType) {
      const err = new Error(`Access denied. Query ${queryCode} requires userType: ${entry.userType}`);
      err.statusCode = 403;
      throw err;
    }

    if (entry.permission && (!user.permissions || user.permissions[entry.permission] !== true)) {
      const err = new Error(`Missing required permission: ${entry.permission}`);
      err.statusCode = 403;
      throw err;
    }

    const rawData = await entry.handler(this.gymService, params || {}, user);
    return this.normalize(rawData);
  }
}

class CommandService {
  constructor(gymService, normalizer, registryConfig = {}) {
    this.gymService = gymService;
    this.normalize = normalizer;
    this.registry = new Map(Object.entries(registryConfig));
  }

  async execute(commandCode, params = {}, user) {
    if (!commandCode || typeof commandCode !== 'string' || !this.registry.has(commandCode)) {
      const err = new Error(`Invalid or unregistered commandCode: "${commandCode || 'missing'}"`);
      err.statusCode = 400;
      throw err;
    }

    if (params !== null && (typeof params !== 'object' || Array.isArray(params))) {
      const err = new Error('Field "params" must be a JSON object.');
      err.statusCode = 400;
      throw err;
    }

    const entry = this.registry.get(commandCode);

    if (entry.userType && user.userType !== entry.userType) {
      const err = new Error(`Access denied. Command ${commandCode} requires userType: ${entry.userType}`);
      err.statusCode = 403;
      throw err;
    }

    if (entry.permission && (!user.permissions || user.permissions[entry.permission] !== true)) {
      const err = new Error(`Missing required permission: ${entry.permission}`);
      err.statusCode = 403;
      throw err;
    }

    const rawResult = await entry.handler(this.gymService, params || {}, user);
    return this.normalize(rawResult);
  }
}

class AnalyticsCronService {
  constructor(dbManager) {
    this.dbManager = dbManager;
  }

  getISOWeekNumber(date) {
    const temp = new Date(Date.UTC(date.getFullYear(), date.getMonth(), date.getDate()));
    const dayNum = temp.getUTCDay() || 7;
    temp.setUTCDate(temp.getUTCDate() + 4 - dayNum);
    const yearStart = new Date(Date.UTC(temp.getUTCFullYear(), 0, 1));
    return Math.ceil((((temp - yearStart) / 86400000) + 1) / 7);
  }

  async executeNightlyJob(targetDate = new Date()) {
    const db = this.dbManager.getDB();
    const now = new Date();

    const periodStart = new Date(targetDate);
    periodStart.setDate(periodStart.getDate() - 1);
    periodStart.setHours(0, 0, 0, 0);

    const periodEnd = new Date(periodStart);
    periodEnd.setHours(23, 59, 59, 999);

    // 1. Mark past-due active memberships as 'expired'
    const expiredSubsRes = await db.collection('memberships').updateMany(
      { status: 'active', expiry_date: { $lt: now } },
      { $set: { status: 'expired' } }
    );

    // 2. Sync members.status to 'expired' if they hold no valid active membership
    const activeMemberIds = await db.collection('memberships').distinct('member_id', {
      status: 'active',
      expiry_date: { $gte: now }
    });

    const expiredMembersRes = await db.collection('members').updateMany(
      { status: 'active', _id: { $nin: activeMemberIds } },
      { $set: { status: 'expired' } }
    );

    // 3. Aggregate daily activity, membership, and revenue metrics
    const [totalCheckins, activeUsers, newJoiners, membershipsStarted, revenueAgg] = await Promise.all([
      db.collection('gym_usage_logs').countDocuments({
        checkin_at: { $gte: periodStart, $lte: periodEnd }
      }),
      db.collection('members').countDocuments({ status: 'active' }),
      db.collection('members').countDocuments({
        joined_at: { $gte: periodStart, $lte: periodEnd }
      }),
      db.collection('memberships').countDocuments({
        start_date: { $gte: periodStart, $lte: periodEnd }
      }),
      db.collection('invoices').aggregate([
        {
          $match: {
            status: 'paid',
            paid_at: { $gte: periodStart, $lte: periodEnd }
          }
        },
        {
          $group: {
            _id: null,
            totalRevenue: { $sum: '$total_amount' }
          }
        }
      ]).toArray()
    ]);

    const actualRenewals = Math.max(0, membershipsStarted - newJoiners);
    const retentionBase = activeUsers + expiredMembersRes.modifiedCount;
    const retentionRate = retentionBase > 0
      ? Number(((activeUsers / retentionBase) * 100).toFixed(2))
      : 100.0;

    const rawRevenue = (revenueAgg[0] && revenueAgg[0].totalRevenue)
      ? parseFloat(revenueAgg[0].totalRevenue.toString())
      : 0.0;

    const snapshotDoc = {
      granularity: 'daily',
      year: parseInt(periodStart.getFullYear(), 10),
      period_number: parseInt(this.getISOWeekNumber(periodStart), 10),
      period_start: periodStart,
      period_end: periodEnd,
      snapshot_at: now,
      gym_usage: {
        total_gym_checkins: parseInt(totalCheckins, 10)
      },
      member_metrics: {
        active_users: parseInt(activeUsers, 10),
        new_joiners: parseInt(newJoiners, 10),
        renewals: parseInt(actualRenewals, 10),
        retention_rate: retentionRate
      },
      revenue_metrics: {
        membership_revenue: Decimal128.fromString(rawRevenue.toFixed(2))
      }
    };

    await db.collection('platform_analytics').updateOne(
      { granularity: 'daily', period_start: periodStart },
      { $set: snapshotDoc },
      { upsert: true }
    );

    // 4. Prune audit logs older than 24 hours (keep only the last day)
    const auditCutoff = new Date(now.getTime() - 24 * 60 * 60 * 1000);
    const prunedAuditRes = await db.collection('api_audit_logs').deleteMany({
      timestamp: { $lt: auditCutoff }
    });

    console.log(
      `[CRON] Nightly analytics updated. Expired memberships: ${expiredSubsRes.modifiedCount}, audit logs pruned: ${prunedAuditRes.deletedCount}`
    );

    return {
      expired_memberships_updated: expiredSubsRes.modifiedCount,
      expired_members_updated: expiredMembersRes.modifiedCount,
      audit_logs_pruned: prunedAuditRes.deletedCount,
      snapshot: snapshotDoc
    };
  }
  startScheduler() {
    cron.schedule(
      '5 0 * * *',
      async () => {
        try {
          await this.executeNightlyJob();
        } catch (err) {
          console.error('[CRON ERROR] Nightly job failed:', err);
        }
      },
      { scheduled: true, timezone: 'Asia/Kolkata' }
    );
    console.log('[CRON] Nightly analytics & expiry job scheduled (00:05 AM Asia/Kolkata)');
  }
}

class ExecutionLogService {
  constructor(dbManager) {
    this.dbManager = dbManager;
    this.totalCount = 0;
    this.countsByCode = new Map();
  }

  record({ type, code, statusCode, userId = null }) {
    this.totalCount += 1;
    const codeCount = (this.countsByCode.get(code) || 0) + 1;
    this.countsByCode.set(code, codeCount);

    const timestamp = new Date().toISOString();
    console.log(
      `[AUDIT #${this.totalCount}] [${timestamp}] ${type.toUpperCase()} ${code} (run #${codeCount}) -> ${statusCode}`
    );

    try {
      const db = this.dbManager.getDB();
      db.collection('api_audit_logs').insertOne({
        seq: this.totalCount,
        code_seq: codeCount,
        type,
        code,
        status_code: statusCode,
        user_id: userId,
        timestamp: new Date(timestamp)
      }).catch(() => {});
    } catch (_) {}
  }
}

class GymPlatformServer {
  constructor() {
    if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
      throw new Error('[FATAL] JWT_SECRET must be set in .env and be at least 32 characters.');
    }

    const encKey = process.env.ENCRYPTION_KEY;
    if (!encKey || Buffer.byteLength(encKey, 'utf8') !== 32) {
      throw new Error('[FATAL] ENCRYPTION_KEY must be set in .env and be an exact 32-byte string.');
    }

    const seedOwnerPassword = process.env.SEED_OWNER_PASSWORD;
    if (!seedOwnerPassword || seedOwnerPassword.length < 8) {
      throw new Error('[FATAL] SEED_OWNER_PASSWORD must be set in .env and be at least 8 characters.');
    }

    const seedKioskPassword = process.env.SEED_KIOSK_PASSWORD;
    if (!seedKioskPassword || seedKioskPassword.length < 8) {
      throw new Error('[FATAL] SEED_KIOSK_PASSWORD must be set in .env and be at least 8 characters.');
    }

    this.port = process.env.PORT || 3000;
    this.app = express();

    this.dbManager = new DatabaseManager(process.env.MONGO_URI, process.env.DB_NAME || 'gym_platform_db');
    this.cryptoService = new CryptoService(encKey);
    this.security = new SecurityMiddleware(process.env.JWT_SECRET);
    this.authService = new AuthService(this.dbManager, this.cryptoService, process.env.JWT_SECRET);
    this.gymService = new GymOperationsService(this.dbManager, this.cryptoService);
    this.queryService = new QueryService(this.gymService, QUERY_REGISTRY);
    this.commandService = new CommandService(
      this.gymService,
      (val) => this.queryService.normalize(val),
      COMMAND_REGISTRY
    );
    this.cronService = new AnalyticsCronService(this.dbManager);
    this.auditLogger = new ExecutionLogService(this.dbManager);

    this.configureMiddleware();
    this.registerRoutes();
  }

  configureMiddleware() {
    this.app.use(
      cors({
        origin: process.env.FRONTEND_URL || 'http://localhost:5173',
        credentials: true
      })
    );
    this.app.use(express.json({ limit: '10kb' }));
    this.app.use(cookieParser());
    this.security.applyGlobalProtection(this.app);
  }

  registerRoutes() {
    const auth = this.security.authenticateCookie;
    const perm = (key) => this.security.requireStaffPermission(key);

    // Health Check
    this.app.get('/api/health', async (req, res) => {
      try {
        res.json(await this.dbManager.checkHealth());
      } catch (err) {
        res.status(500).json({ status: 'unhealthy', error: err.message });
      }
    });

    // Authentication & Session Routes
    this.app.post('/api/auth/login', loginLimiter, async (req, res) => {
      try {
        const { email, password, userType } = req.body;
        const { token, user } = await this.authService.login(email, password, userType);

        res.cookie('auth_token', token, {
          httpOnly: true,
          secure: process.env.NODE_ENV === 'production',
          sameSite: 'strict',
          maxAge: 8 * 60 * 60 * 1000
        });

        res.json({ message: 'Authenticated successfully', user });
      } catch (err) {
        res.status(401).json({ error: err.message });
      }
    });

    this.app.get('/api/auth/me', (req, res) => {
      const token = req.cookies && req.cookies.auth_token;
      if (!token) {
        return res.json({ authenticated: false, user: null });
      }
      try {
        const user = jwt.verify(token, this.security.jwtSecret);
        return res.json({ authenticated: true, user });
      } catch (err) {
        return res.json({ authenticated: false, user: null });
      }
    });

        this.app.get('/api/kiosk/live', async (req, res) => {
      try {
        res.json(await this.gymService.getKioskLiveSummary(req.query.branch_id));
      } catch (err) {
        res.status(500).json({ error: err.message });
      }
    });

    this.app.post('/api/kiosk/guest-checkin', async (req, res) => {
      try {
        const result = await this.gymService.redeemGuestPass(req.body.pass_code);
        res.json({ message: 'Guest pass redeemed', ...result });
      } catch (err) {
        res.status(400).json({ error: err.message });
      }
    });

    this.app.post('/api/auth/logout', (req, res) => {
      res.clearCookie('auth_token', {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'strict'
      });
      res.json({ message: 'Logged out successfully' });
    });
    // Unified CQRS Read & Write Gateways
    this.app.post('/api/query', auth, async (req, res) => {
      const queryCode = (req.body && req.body.queryCode) || 'UNKNOWN';
      try {
        const { params } = req.body || {};
        const data = await this.queryService.execute(queryCode, params, req.user);

        this.auditLogger.record({
          type: 'query',
          code: queryCode,
          statusCode: 200,
          userId: req.user && req.user.id
        });

        return res.status(200).json({
          success: true,
          queryCode,
          timestamp: new Date().toISOString(),
          data
        });
      } catch (err) {
        const statusCode = err.statusCode || 500;
        this.auditLogger.record({
          type: 'query',
          code: queryCode,
          statusCode,
          userId: req.user && req.user.id
        });

        console.error('[QUERY ERROR] (' + queryCode + '):', err.message);
        return res.status(statusCode).json({
          success: false,
          error: err.message || 'Query execution failed.'
        });
      }
    });

    this.app.post('/api/command', auth, async (req, res) => {
      const commandCode = (req.body && req.body.commandCode) || 'UNKNOWN';
      try {
        const { params } = req.body || {};
        const data = await this.commandService.execute(commandCode, params, req.user);

        this.auditLogger.record({
          type: 'command',
          code: commandCode,
          statusCode: 200,
          userId: req.user && req.user.id
        });

        return res.status(200).json({
          success: true,
          commandCode,
          timestamp: new Date().toISOString(),
          data
        });
      } catch (err) {
        const statusCode = err.statusCode || 500;
        this.auditLogger.record({
          type: 'command',
          code: commandCode,
          statusCode,
          userId: req.user && req.user.id
        });

        console.error('[COMMAND ERROR] (' + commandCode + '):', err.message);
        return res.status(statusCode).json({
          success: false,
          error: err.message || 'Command execution failed.'
        });
      }
    });

    // Database Seed Route (gated by a shared SEED_TOKEN; never left open)
    this.app.post('/api/seed', async (req, res) => {
      const seedToken = process.env.SEED_TOKEN;
      if (!seedToken) {
        return res.status(403).json({ error: 'Seeding disabled: SEED_TOKEN is not set.' });
      }
      if (req.headers['x-seed-token'] !== seedToken) {
        return res.status(403).json({ error: 'Invalid seed token.' });
      }
      try {
        const result = await this.gymService.seedInitialData();
        res.status(201).json({ message: 'Seed verified/completed', ...result });
      } catch (err) {
        const writeErr = err.writeErrors && err.writeErrors.at(0);
        const validationDetails =
          err.errInfo ||
          (writeErr && writeErr.err && writeErr.err.errInfo) ||
          (writeErr && writeErr.err) ||
          null;

        console.error('[SEED ERROR]', JSON.stringify(validationDetails || err, null, 2));
        res.status(400).json({
          error: err.message,
          details: validationDetails
        });
      }
    });

    // Standard REST Routes (Public Kiosk, Alerts/Notifications, Native App Support)
    this.app.get('/api/branches', auth, async (req, res) => {
      try {
        res.json(await this.gymService.getAllBranches());
      } catch (err) {
        res.status(500).json({ error: err.message });
      }
    });

    this.app.get('/api/plans', auth, async (req, res) => {
      try {
        res.json(await this.gymService.getActivePlans());
      } catch (err) {
        res.status(500).json({ error: err.message });
      }
    });

    this.app.get('/api/members', auth, perm('can_view_demographics'), async (req, res) => {
      try {
        res.json(await this.gymService.getAllMembers());
      } catch (err) {
        res.status(500).json({ error: err.message });
      }
    });

    this.app.post('/api/members', auth, perm('can_manage_billing'), async (req, res) => {
      try {
        const result = await this.gymService.createMemberWithMembership({ ...req.body, created_by: req.user && req.user.id });
        res.status(201).json({ message: 'Member registered successfully', ...result });
      } catch (err) {
        res.status(400).json({ error: err.message });
      }
    });

    this.app.post('/api/kiosk/checkin', async (req, res) => {
      try {
        const result = await this.gymService.kioskFastCheckIn({
          member_id_input: req.body.member_id,
          branch_id: req.body.branch_id,
          activity_type: req.body.activity_type
        });
        res.status(200).json(result);
      } catch (err) {
        res.status(400).json({ error: err.message });
      }
    });

    this.app.get('/api/members/me/dashboard', auth, async (req, res) => {
      try {
        if (req.user.userType !== 'member') {
          return res.status(403).json({ error: 'Member access only.' });
        }
        const data = await this.gymService.getFullMemberPortalData(req.user.id);
        res.json(data);
      } catch (err) {
        res.status(404).json({ error: err.message });
      }
    });

    this.app.put('/api/members/me/subscription', auth, async (req, res) => {
      try {
        if (req.user.userType !== 'member') return res.status(403).json({ error: 'Members only.' });
        const updated = await this.gymService.updateMemberSubscription(req.user.id, req.body.auto_renew);
        res.json({ message: 'Subscription settings saved', membership: updated });
      } catch (err) {
        res.status(400).json({ error: err.message });
      }
    });

    this.app.put('/api/members/me/profile', auth, async (req, res) => {
      try {
        if (req.user.userType !== 'member') return res.status(403).json({ error: 'Members only.' });
        const updated = await this.gymService.updateMemberProfile(req.user.id, req.body);
        res.json({ message: 'Profile updated successfully', profile: updated });
      } catch (err) {
        res.status(400).json({ error: err.message });
      }
    });

    this.app.get('/api/owner/dashboard', auth, perm('can_view_analytics'), async (req, res) => {
      try {
        const dashboard = await this.gymService.getOwnerDashboard(req.user.id);
        res.json(dashboard);
      } catch (err) {
        res.status(500).json({ error: err.message });
      }
    });

    // Generates the encrypted QR JSON payload for the club entrance display/kiosk
    this.app.get('/api/branches/:branchId/qr-payload', auth, (req, res) => {
      try {
        if (!ObjectId.isValid(req.params.branchId)) {
          return res.status(400).json({ error: 'Invalid branchId' });
        }
        const payload = this.gymService.generateBranchQrPayload(req.params.branchId, 'qr_checkin');
        res.json({ qr_json: payload });
      } catch (err) {
        res.status(400).json({ error: err.message });
      }
    });

    // Public printable invoice page. Linked from the WhatsApp registration
    // message: a wa.me link cannot attach a file, so the link IS the invoice.
    // The id is an unguessable ObjectId; the page carries no credentials.
    this.app.get('/api/invoices/:invoiceId/view', async (req, res) => {
      try {
        const data = await this.gymService.getInvoiceForView(req.params.invoiceId);
        const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
        const fmtDate = (d) => (d ? new Date(d).toLocaleDateString('en-IN', { day: 'numeric', month: 'short', year: 'numeric' }) : '-');
        const rows = data.line_items
          .map((item) => `<tr><td>${esc(item.description)}</td><td>${item.quantity}</td><td>\u20B9${item.unit_price.toFixed(2)}</td><td>\u20B9${item.amount.toFixed(2)}</td></tr>`)
          .join('');
        res.type('html').send(`<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Invoice ${esc(data.invoice_number)} - PulseFit</title><style>body{font-family:system-ui,sans-serif;max-width:640px;margin:32px auto;padding:0 16px;color:#111}h1{font-size:22px}table{width:100%;border-collapse:collapse;margin:16px 0}th,td{border:1px solid #ccc;padding:8px;text-align:left}th{background:#f3f3f3}.totals{text-align:right;line-height:1.7}@media print{button{display:none}}</style></head>
<body><h1>PulseFit - Invoice ${esc(data.invoice_number)}</h1><p><strong>${esc(data.member_name)}</strong>${data.member_code ? ' (' + esc(data.member_code) + ')' : ''}<br>${esc(data.branch_name)}<br>${esc(data.plan_name)}</p><p>Issued: ${fmtDate(data.issued_at)}<br>Paid: ${fmtDate(data.paid_at)} (${esc(data.payment_mode)})<br>Status: ${esc(data.status)}</p><table><tr><th>Item</th><th>Qty</th><th>Unit price</th><th>Amount</th></tr>${rows}</table><p class="totals">Subtotal: \u20B9${data.subtotal.toFixed(2)}<br>GST (18%): \u20B9${data.tax_amount.toFixed(2)}<br><strong>Total: \u20B9${data.total_amount.toFixed(2)}</strong></p><button onclick="window.print()">Print / Save as PDF</button></body></html>`);
      } catch (err) {
        res.status(404).send('Invoice not found.');
      }
    });

    // WhatsApp message history. Records only hold texts the app generated;
    // delivery cannot be confirmed, so no record ever claims 'delivered'.
    this.app.get('/api/messages/recent', auth, perm('can_view_demographics'), async (req, res) => {
      try {
        const limit = Math.min(Math.max(parseInt(req.query.limit || 20, 10) || 20, 1), 50);
        res.json(await this.gymService.getRecentWhatsappMessages({
          limit,
          type: req.query.type,
          member_id: req.query.member_id
        }));
      } catch (err) {
        res.status(500).json({ error: err.message });
      }
    });

    this.app.post('/api/messages/:id/resend', auth, perm('can_manage_billing'), async (req, res) => {
      try {
        res.json(await this.gymService.resendWhatsappMessage(req.params.id));
      } catch (err) {
        res.status(err.statusCode || 400).json({ error: err.message });
      }
    });

    // Verifies cryptic QR JSON object and marks attendance
    this.app.post('/api/attendance/member-checkin', auth, async (req, res) => {
      try {
        if (req.user.userType !== 'member') return res.status(403).json({ error: 'Members only.' });
        const result = await this.gymService.verifyQrAndCheckIn({
          memberId: req.user.id,
          qr_token: req.body.qr_token,
          activity_type: req.body.activity_type
        });
        res.status(201).json({ message: 'Attendance marked', ...result });
      } catch (err) {
        res.status(400).json({ error: err.message });
      }
    });

    this.app.get('/api/alerts/retention', auth, perm('can_view_analytics'), async (req, res) => {
      try {
        const days = parseInt(req.query.days || 14, 10);
        res.json(await this.gymService.getRetentionAlerts(days));
      } catch (err) {
        res.status(500).json({ error: err.message });
      }
    });

    this.app.get('/api/alerts/expiry', auth, async (req, res) => {
      try {
        const days = parseInt(req.query.days || 7, 10);
        res.json(await this.gymService.getExpiringMemberships(days));
      } catch (err) {
        res.status(500).json({ error: err.message });
      }
    });

    this.app.post('/api/alerts/expiry/log', auth, async (req, res) => {
      try {
        const result = await this.gymService.logExpiryReminder(req.user.id, req.body);
        res.status(201).json({ message: 'Expiry reminder logged', ...result });
      } catch (err) {
        res.status(500).json({ error: err.message });
      }
    });

    this.app.put('/api/plans/:planId', auth, perm('can_manage_billing'), async (req, res) => {
      try {
const updatedPlan = await this.gymService.updateMembershipPlan(req.params.planId, req.body);
res.json({ message: 'Membership plan updated', plan: updatedPlan });
} catch (err) {
res.status(400).json({ error: err.message });
}
});
this.app.post('/api/admin/run-nightly-job', auth, perm('can_view_analytics'), async (req, res) => {
try {
const targetDate = (req.body && req.body.date) ? new Date(req.body.date) : new Date();
const result = await this.cronService.executeNightlyJob(targetDate);
res.json({ message: 'Nightly job executed successfully', result });
} catch (err) {
res.status(500).json({ error: err.message });
}
});
}
async start() {
try {
await this.dbManager.connect();
this.cronService.startScheduler();
this.app.listen(this.port, () => {
console.log('[SERVER] Gym Platform Monolith running on http://localhost:' + this.port);
});
} catch (err) {
console.error('[FATAL] Failed to start server:', err);
process.exit(1);
}
}
}
const server = new GymPlatformServer();
server.start();

/*
 * ============================================================================
 * ⚠️ ARCHITECTURAL CAUTION & MAINTENANCE GUARDRAILS
 * ============================================================================
 * 1. PREVENT MAINTENANCE DRIFT ("Thin Doorways, Fat Service"):
 *    - NEVER write MongoDB queries, tax math, encryption, or business rules
 *      directly inside Express routes, QUERY_REGISTRY, or COMMAND_REGISTRY.
 *    - Both CQRS (/api/query, /api/command) and REST routes MUST remain thin
 *      wrappers that delegate to GymOperationsService as the single source of truth.
 *
 * 2. SECURITY & PRIVILEGE BOUNDARY:
 *    - NEVER read user roles, userType, or permissions from req.body. Always trust
 *      only req.user decoded from the signed HTTPOnly cookie (auth_token).
 *    - Every new entry in QUERY_REGISTRY or COMMAND_REGISTRY must explicitly
 *      declare userType ('staff' | 'member' | null) and required permission flags.
 *    - Always allow-list and type-cast incoming params inside handlers; never pass
 *      raw client params straight into MongoDB $set or .find() filters.
 *
 * 3. BSON & SCHEMA STRICTNESS (gym_platform_db):
 *    - MongoDB enforces strict JSON Schema types. Always wrap currency in
 *      Decimal128, IDs in ObjectId, and counts in integers before writes.
 * ============================================================================
 */
