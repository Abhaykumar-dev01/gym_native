// PulseFit — seed Edge Function.
//
// POST /functions/v1/seed — gated by the `x-seed-token` header (compared
// in constant time, L12).
//   * 403 'Seeding disabled: SEED_TOKEN is not set.' when SEED_TOKEN is unset.
//   * 403 'Invalid seed token.' without / with a wrong token.
//   * 201 { message: 'Seed verified/completed', branchId, planId, staffId,
//     kioskStaffId, memberId, counts, auth_users_created } on success.
//   * 500 when any SEED_*_PASSWORD is missing or shorter than 8 chars
//     (fail closed — all five seed passwords come from env, H1; no
//     password is hardcoded anywhere in this file).
//
// Creates the SAME seed data as Express seedInitialData (server.js):
// branch LKO-01 Gomti Nagar Flagship, plan Annual Pro ₹15,000/yr, owner
// owner@gym.com, kiosk kiosk@gym.com, staff Alex Morgan staff@gym.com,
// members Maya Thompson MEM-100001 member@gym.com and Aarav Verma
// MEM-100002 aarav@gym.com, 6 invoices, 79 usage logs. Idempotent:
// re-running returns the same counts and NEVER resets a password or
// clears a lockout (every row is insert-if-absent; the password hash is
// set only on create).
//
// Supabase addition: each seed person also gets a Supabase Auth user
// (same passwords, email_confirm: true) and a public.profiles row
// (owner -> 'owner', kiosk -> 'kiosk', staff -> 'staff',
// members -> 'member'), so they can sign in. Auth users are looked up
// before creation, so a re-run creates none. Every seeded profile gets
// must_change_password=true (H7) — the seed passwords are temporary
// and must be changed on first login.

import bcrypt from "bcryptjs";
import type { SupabaseClient } from "@supabase/supabase-js";
import { ApiError, errorResponse, handleOptions, jsonResponse, ok } from "../_shared/http.ts";
import { encryptText, sha256Hex, timingSafeEqual } from "../_shared/crypto.ts";
import { setMustChangePassword } from "../_shared/auth.ts";
import { recordAudit } from "../_shared/audit.ts";
import { getServiceClient } from "../_shared/supabase.ts";

type Db = SupabaseClient;

async function ensureAuthUser(
  admin: Db,
  email: string,
  password: string,
  fullName: string,
  // Role metadata the FRONTEND routes on (normalizeUser reads app_metadata).
  // The profiles table stays the backend source of truth (RLS/RPC never
  // trust this); app_metadata is only a routing cache for the browser.
  appMeta: { role: string; userType: string; permissions: Record<string, boolean> },
): Promise<{ id: string; created: boolean }> {
  const { data, error } = await admin.auth.admin.createUser({
    email,
    password,
    email_confirm: true,
    user_metadata: { full_name: fullName },
    app_metadata: appMeta,
  });
  if (!error && data.user) return { id: data.user.id, created: true };
  // Supabase's real message is "already been registered" (with "been"),
  // so the pattern must allow it — "already registered" alone never matches.
  if (error && /already (been )?registered|already exists/i.test(error.message)) {
    const { data: listed, error: listErr } = await admin.auth.admin.listUsers({
      page: 1,
      perPage: 1000,
    });
    if (listErr) throw new ApiError(listErr.message, 500);
    const found = listed?.users?.find((u) => (u.email ?? "").toLowerCase() === email.toLowerCase());
    if (found) {
      // Re-runs must refresh metadata too, or a user created before this
      // fix keeps routing wrong forever.
      const { error: updErr } = await admin.auth.admin.updateUserById(found.id, {
        app_metadata: appMeta,
      });
      if (updErr) throw new ApiError(updErr.message, 500);
      return { id: found.id, created: false };
    }
  }
  throw new ApiError(error?.message ?? "Failed to create Auth user.", 500);
}

async function upsertProfile(
  admin: Db,
  authUserId: string,
  profile: Record<string, unknown>,
): Promise<void> {
  const { error } = await admin.from("profiles").upsert(
    { id: authUserId, updated_at: new Date().toISOString(), ...profile },
    { onConflict: "id" },
  );
  if (error) throw new ApiError(error.message, 500);
}

async function seedInitialData(db: Db) {
  const now = new Date();
  const nowStr = now.toISOString();
  let authUsersCreated = 0;

  // 1. Seed Branch (scoped by branch_code — never a bare limit(1)).
  let { data: branch, error: branchErr } = await db
    .from("gym_branches")
    .select("_id")
    .eq("branch_code", "LKO-01")
    .maybeSingle();
  if (branchErr) throw new ApiError(branchErr.message, 500);
  if (!branch) {
    const res = await db
      .from("gym_branches")
      .insert({
        branch_code: "LKO-01",
        name: "Gomti Nagar Flagship",
        status: "open",
        location: { address: "12 Vibhuti Khand", city: "Lucknow", postal_code: "226010" },
        zones: ["Cardio", "Free Weights", "CrossFit"],
      })
      .select("_id")
      .single();
    if (res.error) throw new ApiError(res.error.message, 500);
    branch = res.data;
  }
  const branchId = String(branch._id);

  // 2. Seed Plans (scoped by plan name — never a bare limit(1)).
  // Annual Pro stays exactly as before: the seeded demo memberships
  // below reference its plan id. The other six are the default plans
  // every gym starts with. Each is created only if its name is
  // missing, so re-running the seed never duplicates or resets one.
  const SEED_PLANS = [
    { name: "Annual Pro", duration_type: "annual", price: 15000.0, features: { freeze_days_allowed: 30, multi_branch_access: true, pt_sessions_included: 5 } },
    { name: "Monthly", duration_type: "monthly", price: 1000.0, features: { freeze_days_allowed: 0, multi_branch_access: false, pt_sessions_included: 0 } },
    { name: "Quarterly", duration_type: "quarterly", price: 2500.0, features: { freeze_days_allowed: 7, multi_branch_access: false, pt_sessions_included: 0 } },
    { name: "Half-Yearly", duration_type: "half_yearly", price: 4500.0, features: { freeze_days_allowed: 15, multi_branch_access: false, pt_sessions_included: 0 } },
    { name: "Annual", duration_type: "annual", price: 8000.0, features: { freeze_days_allowed: 30, multi_branch_access: false, pt_sessions_included: 0 } },
    { name: "Student Monthly", duration_type: "monthly", price: 700.0, features: { freeze_days_allowed: 0, multi_branch_access: false, pt_sessions_included: 0 } },
    { name: "Monthly Pro", duration_type: "monthly", price: 2000.0, features: { freeze_days_allowed: 7, multi_branch_access: false, pt_sessions_included: 4 } },
  ];
  let planId = "";
  for (const seedPlan of SEED_PLANS) {
    const { data: existing, error: planErr } = await db
      .from("membership_plans")
      .select("_id")
      .eq("name", seedPlan.name)
      .maybeSingle();
    if (planErr) throw new ApiError(planErr.message, 500);
    let planRow = existing;
    if (!planRow) {
      const res = await db
        .from("membership_plans")
        .insert({
          name: seedPlan.name,
          duration_type: seedPlan.duration_type,
          price: seedPlan.price,
          is_active: true,
          features: seedPlan.features,
        })
        .select("_id")
        .single();
      if (res.error) throw new ApiError(res.error.message, 500);
      planRow = res.data;
    }
    if (seedPlan.name === "Annual Pro") planId = String(planRow._id);
  }

  // H1: ALL seed passwords come from env and fail closed when unset or
  // short — owner, kiosk, staff, and members alike. No password is
  // hardcoded anywhere in this file.
  const seedOwnerPassword = Deno.env.get("SEED_OWNER_PASSWORD") ?? "";
  const seedKioskPassword = Deno.env.get("SEED_KIOSK_PASSWORD") ?? "";
  const seedStaffPassword = Deno.env.get("SEED_STAFF_PASSWORD") ?? "";
  const seedMemberPassword = Deno.env.get("SEED_MEMBER_PASSWORD") ?? "";
  if (!seedOwnerPassword || seedOwnerPassword.length < 8) {
    throw new ApiError("SEED_OWNER_PASSWORD must be set and be at least 8 characters.", 500);
  }
  if (!seedKioskPassword || seedKioskPassword.length < 8) {
    throw new ApiError("SEED_KIOSK_PASSWORD must be set and be at least 8 characters.", 500);
  }
  if (!seedStaffPassword || seedStaffPassword.length < 8) {
    throw new ApiError("SEED_STAFF_PASSWORD must be set and be at least 8 characters.", 500);
  }
  if (!seedMemberPassword || seedMemberPassword.length < 8) {
    throw new ApiError("SEED_MEMBER_PASSWORD must be set and be at least 8 characters.", 500);
  }

  const insertProvider = async (row: Record<string, unknown>) => {
    const res = await db.from("service_providers").insert(row).select("_id").single();
    if (res.error) throw new ApiError(res.error.message, 500);
    return res.data;
  };

  // 3. Seed Owner (owner@gym.com; password from SEED_OWNER_PASSWORD)
  const ownerHash = await sha256Hex("owner@gym.com");
  let { data: staff, error: staffErr } = await db
    .from("service_providers")
    .select("_id")
    .eq("email_hash", ownerHash)
    .maybeSingle();
  if (staffErr) throw new ApiError(staffErr.message, 500);
  if (!staff) {
    staff = await insertProvider({
      provider_code: "STF-1001",
      name: "Rohan Sharma",
      role: "service_provider",
      status: "active",
      assigned_branch_ids: [branchId],
      email_encrypted: await encryptText("owner@gym.com"),
      email_hash: ownerHash,
      password_or_pin_hash: await bcrypt.hash(seedOwnerPassword, 10),
      failed_attempts: 0,
      last_login_at: null,
      locked_until: null,
      created_at: nowStr,
      permissions: {
        can_log_kiosk_attendance: true,
        can_manage_billing: true,
        can_view_analytics: true,
        can_view_demographics: true,
      },
    });
  }
  const ownerPermissions = {
    can_log_kiosk_attendance: true,
    can_manage_billing: true,
    can_view_analytics: true,
    can_view_demographics: true,
  };
  const ownerAuth = await ensureAuthUser(db, "owner@gym.com", seedOwnerPassword, "Rohan Sharma", {
    role: "owner",
    userType: "staff",
    permissions: ownerPermissions,
  });
  if (ownerAuth.created) authUsersCreated++;
  await upsertProfile(db, ownerAuth.id, {
    role: "owner",
    permissions: ownerPermissions,
    member_id: null,
    provider_id: String(staff._id),
    branch_ids: [branchId],
  });
  // H7: seed passwords are temporary — force a change on first login.
  await setMustChangePassword(db, ownerAuth.id, true);

  // 4. Seed Dedicated Kiosk Account (kiosk@gym.com; password from SEED_KIOSK_PASSWORD)
  const kioskHash = await sha256Hex("kiosk@gym.com");
  let { data: kioskStaff, error: kioskErr } = await db
    .from("service_providers")
    .select("_id")
    .eq("email_hash", kioskHash)
    .maybeSingle();
  if (kioskErr) throw new ApiError(kioskErr.message, 500);
  if (!kioskStaff) {
    kioskStaff = await insertProvider({
      provider_code: "STF-1002",
      name: "Front Desk Kiosk",
      role: "kiosk_terminal",
      status: "active",
      assigned_branch_ids: [branchId],
      email_encrypted: await encryptText("kiosk@gym.com"),
      email_hash: kioskHash,
      password_or_pin_hash: await bcrypt.hash(seedKioskPassword, 10),
      failed_attempts: 0,
      last_login_at: null,
      locked_until: null,
      created_at: nowStr,
      permissions: {
        can_log_kiosk_attendance: true,
        can_manage_billing: false,
        can_view_analytics: false,
        can_view_demographics: false,
      },
    });
  }
  const kioskPermissions = {
    can_log_kiosk_attendance: true,
    can_manage_billing: false,
    can_view_analytics: false,
    can_view_demographics: false,
  };
  const kioskAuth = await ensureAuthUser(db, "kiosk@gym.com", seedKioskPassword, "Front Desk Kiosk", {
    role: "kiosk",
    userType: "staff",
    permissions: kioskPermissions,
  });
  if (kioskAuth.created) authUsersCreated++;
  await upsertProfile(db, kioskAuth.id, {
    role: "kiosk",
    permissions: kioskPermissions,
    member_id: null,
    provider_id: String(kioskStaff._id),
    branch_ids: [branchId],
  });
  // H7: seed passwords are temporary — force a change on first login.
  await setMustChangePassword(db, kioskAuth.id, true);

  // 4b. Seed Mid-Level Staff Account (staff@gym.com; password from
  // SEED_STAFF_PASSWORD). Insert-if-absent like owner/kiosk/members:
  // a re-run NEVER resets the stored password hash and NEVER clears
  // failed_attempts/locked_until (the old upsert did both, silently
  // resetting the staff DB password to a public default on every run).
  const staffMidHash = await sha256Hex("staff@gym.com");
  let { data: midStaff, error: midErr } = await db
    .from("service_providers")
    .select("_id")
    .eq("email_hash", staffMidHash)
    .maybeSingle();
  if (midErr) throw new ApiError(midErr.message, 500);
  if (!midStaff) {
    const midPassHash = await bcrypt.hash(seedStaffPassword, 10);
    midStaff = await insertProvider({
      provider_code: "STF-1003",
      name: "Alex Morgan",
      role: "service_provider",
      status: "active",
      assigned_branch_ids: [branchId],
      email_encrypted: await encryptText("staff@gym.com"),
      email_hash: staffMidHash,
      password_or_pin_hash: midPassHash,
      failed_attempts: 0,
      last_login_at: null,
      locked_until: null,
      created_at: nowStr,
      permissions: {
        can_log_kiosk_attendance: true,
        can_manage_billing: false,
        can_view_analytics: false,
        can_view_demographics: true,
      },
    });
  }
  const midPermissions = {
    can_log_kiosk_attendance: true,
    can_manage_billing: false,
    can_view_analytics: false,
    can_view_demographics: true,
  };
  const staffAuth = await ensureAuthUser(db, "staff@gym.com", seedStaffPassword, "Alex Morgan", {
    role: "staff",
    userType: "staff",
    permissions: midPermissions,
  });
  if (staffAuth.created) authUsersCreated++;
  await upsertProfile(db, staffAuth.id, {
    role: "staff",
    permissions: midPermissions,
    member_id: null,
    provider_id: String(midStaff._id),
    branch_ids: [branchId],
  });
  // H7: seed passwords are temporary — force a change on first login.
  await setMustChangePassword(db, staffAuth.id, true);

  // 5. Seed Default Member (member@gym.com; password from SEED_MEMBER_PASSWORD) + Active Membership
  const memberEmailHash = await sha256Hex("member@gym.com");
  let { data: member, error: memberErr } = await db
    .from("members")
    .select("_id")
    .eq("email_hash", memberEmailHash)
    .maybeSingle();
  if (memberErr) throw new ApiError(memberErr.message, 500);
  let membershipId: string;
  if (!member) {
    const memberPasswordHash = await bcrypt.hash(seedMemberPassword, 10);
    const joinedDate = new Date(now);
    joinedDate.setMonth(joinedDate.getMonth() - 8);
    const res = await db
      .from("members")
      .insert({
        member_code: "MEM-100001",
        full_name: "Maya Thompson",
        email_encrypted: await encryptText("member@gym.com"),
        email_hash: memberEmailHash,
        phone_encrypted: await encryptText("9876543210"),
        phone_hash: await sha256Hex("9876543210"),
        phone_last4: "3210",
        status: "active",
        joined_at: joinedDate.toISOString(),
        last_checkin_at: nowStr,
        auth: { failed_attempts: 0, password_hash: memberPasswordHash },
        fitness_profile: { goal: "Strength & Conditioning", height_cm: 168, weight_kg: 62, date_of_birth: "1998-05-14" },
      })
      .select("_id")
      .single();
    if (res.error) throw new ApiError(res.error.message, 500);
    member = res.data;

    const expiryDate = new Date(now);
    expiryDate.setMonth(expiryDate.getMonth() + 4);
    const membership = await db
      .from("memberships")
      .insert({
        member_id: member._id,
        plan_id: planId,
        home_branch_id: branchId,
        start_date: joinedDate.toISOString(),
        expiry_date: expiryDate.toISOString(),
        status: "active",
        auto_renew: true,
        remaining_pt_sessions: 5,
      })
      .select("_id")
      .single();
    if (membership.error) throw new ApiError(membership.error.message, 500);
    membershipId = String(membership.data._id);
  } else {
    const { data: existingSub, error: subErr } = await db
      .from("memberships")
      .select("_id")
      .eq("member_id", String(member._id))
      .limit(1)
      .maybeSingle();
    if (subErr) throw new ApiError(subErr.message, 500);
    membershipId = existingSub ? String(existingSub._id) : crypto.randomUUID();
  }
  const memberId = String(member._id);
  const mayaAuth = await ensureAuthUser(db, "member@gym.com", seedMemberPassword, "Maya Thompson", {
    role: "member",
    userType: "member",
    permissions: {},
  });
  if (mayaAuth.created) authUsersCreated++;
  await upsertProfile(db, mayaAuth.id, {
    role: "member",
    permissions: {},
    member_id: memberId,
    provider_id: null,
    branch_ids: [branchId],
  });
  // H7: seed passwords are temporary — force a change on first login.
  await setMustChangePassword(db, mayaAuth.id, true);

  // 6. Seed Sample Attendance Logs (77 rows)
  const { count: existingLogs, error: logsErr } = await db
    .from("gym_usage_logs")
    .select("*", { count: "exact", head: true })
    .eq("member_id", memberId);
  if (logsErr) throw new ApiError(logsErr.message, 500);
  if ((existingLogs ?? 0) === 0) {
    const activities = ["qr_checkin", "kiosk_phone_checkin", "pt_session", "group_class", "sauna"];
    const sampleLogs: Record<string, unknown>[] = [];
    for (let d = 0; d < 4; d++) {
      const dt = new Date(now);
      dt.setDate(dt.getDate() - d);
      dt.setHours(8, 30, 0, 0);
      sampleLogs.push({
        member_id: memberId,
        membership_id: membershipId,
        branch_id: branchId,
        activity_type: activities[d % activities.length],
        checkin_at: dt.toISOString(),
        duration_mins: 55 + (d % 3) * 10,
        logged_by_provider_id: String(staff._id),
      });
    }
    // Even days 2..28 give at most 14 distinct days per month; a count
    // above 14 repeats day 28 (Math.min caps it) and violates
    // gym_usage_logs_member_day_uidx (one check-in per member per day),
    // failing the whole insert. Keep every count <= 14.
    const monthlyVisitCounts = [14, 11, 14, 12, 9, 13];
    monthlyVisitCounts.forEach((visitCount, index) => {
      const monthsBack = index + 1;
      for (let i = 0; i < visitCount; i++) {
        const dt = new Date(now.getFullYear(), now.getMonth() - monthsBack, Math.min(28, 2 + i * 2), 18, 15);
        sampleLogs.push({
          member_id: memberId,
          membership_id: membershipId,
          branch_id: branchId,
          activity_type: activities[i % activities.length],
          checkin_at: dt.toISOString(),
          duration_mins: 60,
          logged_by_provider_id: String(staff._id),
        });
      }
    });
    const { error: insErr } = await db.from("gym_usage_logs").insert(sampleLogs);
    if (insErr) throw new ApiError(insErr.message, 500);
  }

  // 7. Seed Sample Invoices (6 rows)
  const { count: existingInvoices, error: invCountErr } = await db
    .from("invoices")
    .select("*", { count: "exact", head: true });
  if (invCountErr) throw new ApiError(invCountErr.message, 500);
  if ((existingInvoices ?? 0) === 0) {
    const sampleInvoices: Record<string, unknown>[] = [];
    for (let m = 0; m < 6; m++) {
      const paidDate = new Date(now.getFullYear(), now.getMonth() - m, 5, 11, 0);
      const subtotal = 15000 + m * 2500;
      const tax = +(subtotal * 0.18).toFixed(2);
      const total = +(subtotal + tax).toFixed(2);
      sampleInvoices.push({
        invoice_number: "INV-" + (202600 + m),
        member_id: memberId,
        membership_id: membershipId,
        issued_at: paidDate.toISOString(),
        paid_at: paidDate.toISOString(),
        payment_mode: "UPI",
        status: "paid",
        subtotal,
        tax_amount: tax,
        total_amount: total,
        line_items: [
          {
            item_type: "membership",
            description: "Annual Pro Membership",
            quantity: 1,
            unit_price: subtotal,
            amount: subtotal,
          },
        ],
      });
    }
    const { error: insErr } = await db.from("invoices").insert(sampleInvoices);
    if (insErr) throw new ApiError(insErr.message, 500);
  }

  // 8. Seed Expiring & At-Risk Member (aarav@gym.com; password from SEED_MEMBER_PASSWORD)
  const demoAlertHash = await sha256Hex("aarav@gym.com");
  const { data: existingAlertMember, error: alertErr } = await db
    .from("members")
    .select("_id")
    .eq("email_hash", demoAlertHash)
    .maybeSingle();
  if (alertErr) throw new ApiError(alertErr.message, 500);
  let aaravId: string | null = existingAlertMember ? String(existingAlertMember._id) : null;
  if (!existingAlertMember) {
    const pwHash = await bcrypt.hash(seedMemberPassword, 10);
    const lastCheckin = new Date(now);
    lastCheckin.setDate(lastCheckin.getDate() - 18);
    const res = await db
      .from("members")
      .insert({
        member_code: "MEM-100002",
        full_name: "Aarav Verma",
        email_encrypted: await encryptText("aarav@gym.com"),
        email_hash: demoAlertHash,
        phone_encrypted: await encryptText("9123456789"),
        phone_hash: await sha256Hex("9123456789"),
        phone_last4: "6789",
        status: "active",
        joined_at: new Date(now.getFullYear(), now.getMonth() - 11, 10).toISOString(),
        last_checkin_at: lastCheckin.toISOString(),
        auth: { failed_attempts: 0, password_hash: pwHash },
        fitness_profile: { goal: "Weight Loss", height_cm: 175, weight_kg: 82, date_of_birth: "2001-09-02" },
      })
      .select("_id")
      .single();
    if (res.error) throw new ApiError(res.error.message, 500);
    aaravId = String(res.data._id);

    const soonExpiry = new Date(now);
    soonExpiry.setDate(soonExpiry.getDate() + 5);
    const { error: subErr } = await db.from("memberships").insert({
      member_id: aaravId,
      plan_id: planId,
      home_branch_id: branchId,
      start_date: new Date(now.getFullYear(), now.getMonth() - 11, 10).toISOString(),
      expiry_date: soonExpiry.toISOString(),
      status: "active",
      auto_renew: false,
      remaining_pt_sessions: 1,
    });
    if (subErr) throw new ApiError(subErr.message, 500);
  }
  if (aaravId) {
    const aaravAuth = await ensureAuthUser(db, "aarav@gym.com", seedMemberPassword, "Aarav Verma", {
      role: "member",
      userType: "member",
      permissions: {},
    });
    if (aaravAuth.created) authUsersCreated++;
    await upsertProfile(db, aaravAuth.id, {
      role: "member",
      permissions: {},
      member_id: aaravId,
      provider_id: null,
      branch_ids: [branchId],
    });
    // H7: seed passwords are temporary — force a change on first login.
    await setMustChangePassword(db, aaravAuth.id, true);
  }

  // Final counts (same numbers the Express seed test asserted).
  const countTable = async (table: string): Promise<number> => {
    const { count, error } = await db.from(table).select("*", { count: "exact", head: true });
    if (error) throw new ApiError(error.message, 500);
    return count ?? 0;
  };
  const counts = {
    branches: await countTable("gym_branches"),
    plans: await countTable("membership_plans"),
    providers: await countTable("service_providers"),
    members: await countTable("members"),
    memberships: await countTable("memberships"),
    invoices: await countTable("invoices"),
    usage_logs: await countTable("gym_usage_logs"),
  };

  return {
    branchId,
    planId,
    staffId: String(staff._id),
    kioskStaffId: String(kioskStaff._id),
    memberId,
    counts,
    auth_users_created: authUsersCreated,
  };
}

Deno.serve(async (req: Request) => {
  const options = handleOptions(req);
  if (options) return options;
  let service: SupabaseClient | null = null;
  let statusCode = 201;
  try {
    if (req.method !== "POST") {
      return jsonResponse(req, { error: "Method not allowed." }, 405);
    }
    const seedToken = Deno.env.get("SEED_TOKEN");
    if (!seedToken) {
      return jsonResponse(req, { error: "Seeding disabled: SEED_TOKEN is not set." }, 403);
    }
    // L12: constant-time comparison of the seed token (never ===).
    const provided = req.headers.get("x-seed-token") ?? "";
    if (!(await timingSafeEqual(provided, seedToken))) {
      return jsonResponse(req, { error: "Invalid seed token." }, 403);
    }
    service = getServiceClient();
    const result = await seedInitialData(service);
    // M3: audit the seed run (success).
    await recordAudit(service, { type: "edge_function", code: "seed", statusCode: 201, userId: null });
    return ok(req, { message: "Seed verified/completed", ...result }, 201);
  } catch (err) {
    statusCode = err instanceof ApiError ? err.statusCode : 400;
    if (service) {
      await recordAudit(service, { type: "edge_function", code: "seed", statusCode, userId: null });
    }
    return errorResponse(req, err);
  }
});
