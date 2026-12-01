#!/usr/bin/env node
/**
 * PulseFit — import an existing member list into the live database.
 *
 * Reads a CSV of the gym's current members and registers each one through
 * the existing register-member Edge Function — so every imported member gets
 * a real login (Auth user + profile), a membership, an invoice and a 6-digit
 * first-login OTP, exactly like a member registered at the desk.
 *
 * The demo seed is untouched: this script only ADDS members. It never
 * changes the seed, the schema, or any existing data.
 *
 *   node import-members.mjs --file members.csv
 *   node import-members.mjs --file members.csv --dry-run
 *
 * Config — from .env in the folder you run it from (or next to this script),
 * from the environment, or from CLI flags (flags win):
 *   SUPABASE_URL, SUPABASE_ANON_KEY, SUPABASE_SERVICE_ROLE_KEY (required)
 *   OWNER_EMAIL (default owner@gym.com)
 *   OWNER_PASSWORD (default $SEED_OWNER_PASSWORD from .env) — the
 *     staff/owner account used to call register-member (it needs the
 *     can_manage_billing permission). The sign-in goes through the login
 *     function, so the session is recorded and passes the session check.
 *   BRANCH_NAME — only needed if the gym has more than one branch.
 *
 * CSV columns (header row required; see members-template.csv):
 *   full_name, phone, email, date_of_birth, plan_name,
 *   start_date, expiry_date, payment_mode
 * Only full_name, phone and plan_name are required.
 *
 * What happens per row:
 *   1. register-member creates the member + membership + invoice (fresh
 *      term from today) and the OTP — a 6-digit code this script generates
 *      and records. The WhatsApp message the function builds is NOT sent;
 *      the owner hands the OTP to the member in person (see the results file).
 *   2. If start_date / expiry_date are given, the membership dates are
 *      corrected to the real ones from the owner's register (via the data API
 *      with the service key). Blank dates = keep the fresh term.
 *   3. The result of every row is appended to import-results-<timestamp>.csv
 *      (member_code + OTP included) as it is processed — that file is the
 *      hand-out list. If the script is interrupted, the rows already done
 *      keep their OTPs in the file.
 *
 * Notes:
 *   - The OTP is a first-login password: the member must set their own
 *     password on first sign-in. Import OTPs do not expire in 7 days (they
 *     are supplied passwords, like the seed's), so there is no rush to hand
 *     them out — but hand them out in person, never in a group chat.
 *   - A row whose phone or email already exists is reported as a duplicate
 *     and skipped. Re-running the script is safe: already-imported members
 *     are just reported as duplicates.
 *   - Email is required by register-member. If a row has no email, the
 *     script uses <phone>@import.local as a placeholder and flags it in the
 *     results file — collect the real email later and update the member.
 *   - The invoice created is for the plan's current price (18% GST math):
 *     a record of the membership, not of the payment the member made in
 *     the past.
 *   - Dates are read as IST calendar days (a date in the CSV means that day
 *     in India, midnight onwards).
 * Requires Node 18+ (uses the built-in fetch). No dependencies.
 */

import { readFileSync, appendFileSync, existsSync } from "node:fs";
import { randomInt } from "node:crypto";
import { fileURLToPath } from "node:url";
import { dirname, join, basename } from "node:path";

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));

// ---------- small helpers ----------

function fail(msg) {
  console.error(`ERROR: ${msg}`);
  process.exit(1);
}

function usage(code = 0) {
  console.log(`Usage:
  node import-members.mjs --file members.csv [--dry-run]
  node import-members.mjs --file members.csv --url <url> --anon-key <key> --service-key <key> --owner-email <email> --owner-password <pw> --branch <name>

Options:
  --file <csv>        Member list to import (default: members.csv)
  --dry-run           Validate the CSV and show what would happen; create nothing
  --url, --anon-key, --service-key, --owner-email, --owner-password, --branch
                      Override the matching .env / environment value
  --help              Show this help`);
  process.exit(code);
}

function parseArgs(argv) {
  const args = { file: "members.csv", dryRun: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => {
      const v = argv[++i];
      if (v === undefined) fail(`Missing value for ${a}.`);
      return v;
    };
    if (a === "--file") args.file = next();
    else if (a.startsWith("--file=")) args.file = a.slice("--file=".length);
    else if (a === "--dry-run") args.dryRun = true;
    else if (a === "--help" || a === "-h") usage(0);
    else if (a === "--url") args.url = next();
    else if (a === "--anon-key") args.anonKey = next();
    else if (a === "--service-key") args.serviceKey = next();
    else if (a === "--owner-email") args.ownerEmail = next();
    else if (a === "--owner-password") args.ownerPassword = next();
    else if (a === "--branch") args.branchName = next();
    else {
      console.error(`Unknown argument: ${a}`);
      usage(1);
    }
  }
  return args;
}

function unescapeAnsiC(s) {
  return s.replace(/\\(n|t|r|\\|'|"|a|v|0|\$|`)/g, (_, c) =>
    ({ n: "\n", t: "\t", r: "\r", "\\": "\\", "'": "'", '"': '"', a: "\x07", v: "\v", 0: "\0", $: "$", "`": "`" }[c] ?? c));
}

function parseDotEnv(text) {
  const out = {};
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim();
    let val = line.slice(eq + 1).trim();
    if (val.startsWith("$'") && val.endsWith("'") && val.length >= 3) val = unescapeAnsiC(val.slice(2, -1));
    else if (val.startsWith('"') && val.endsWith('"') && val.length >= 2) val = val.slice(1, -1).replace(/\\n/g, "\n").replace(/\\"/g, '"').replace(/\\\\/g, "\\");
    else if (val.startsWith("'") && val.endsWith("'") && val.length >= 2) val = val.slice(1, -1);
    out[key] = val;
  }
  return out;
}

function loadConfig(args) {
  let env = {};
  const cwdEnv = join(process.cwd(), ".env");
  const scriptEnv = join(SCRIPT_DIR, ".env");
  if (existsSync(cwdEnv)) env = parseDotEnv(readFileSync(cwdEnv, "utf8"));
  else if (existsSync(scriptEnv)) env = parseDotEnv(readFileSync(scriptEnv, "utf8"));
  const cfg = {
    url: args.url || process.env.SUPABASE_URL || env.SUPABASE_URL || "",
    anonKey: args.anonKey || process.env.SUPABASE_ANON_KEY || env.SUPABASE_ANON_KEY || "",
    serviceKey: args.serviceKey || process.env.SUPABASE_SERVICE_ROLE_KEY || env.SUPABASE_SERVICE_ROLE_KEY || "",
    ownerEmail: args.ownerEmail || process.env.OWNER_EMAIL || env.OWNER_EMAIL || "owner@gym.com",
    ownerPassword: args.ownerPassword || process.env.OWNER_PASSWORD || env.OWNER_PASSWORD || env.SEED_OWNER_PASSWORD || "",
    branchName: args.branchName || process.env.BRANCH_NAME || env.BRANCH_NAME || "",
  };
  cfg.url = cfg.url.replace(/\/$/, "");
  if (!cfg.url) fail("SUPABASE_URL is missing (set it in .env or pass --url).");
  if (!cfg.anonKey) fail("SUPABASE_ANON_KEY is missing (set it in .env or pass --anon-key).");
  if (!cfg.serviceKey) fail("SUPABASE_SERVICE_ROLE_KEY is missing (set it in .env or pass --service-key).");
  if (!cfg.ownerPassword) fail("OWNER_PASSWORD is missing (set OWNER_PASSWORD or SEED_OWNER_PASSWORD in .env, or pass --owner-password).");
  return cfg;
}

// Minimal CSV parser: handles quoted fields, commas inside quotes, "" escapes.
function parseCsv(text) {
  const rows = [];
  let row = [];
  let field = "";
  let inQuotes = false;
  const pushField = () => { row.push(field); field = ""; };
  const pushRow = () => { pushField(); rows.push(row); row = []; };
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inQuotes) {
      if (c === '"') {
        if (text[i + 1] === '"') { field += '"'; i++; }
        else inQuotes = false;
      } else field += c;
    } else if (c === '"') inQuotes = true;
    else if (c === ",") pushField();
    else if (c === "\n") pushRow();
    else if (c === "\r") { /* \n follows */ }
    else field += c;
  }
  if (field !== "" || row.length > 0) pushRow();
  return rows.filter((r) => r.some((c) => String(c).trim() !== "") && !String(r[0] || "").trim().startsWith("#"));
}

function csvEscape(v) {
  const s = String(v ?? "");
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function normalizePhone(raw) {
  let d = String(raw || "").replace(/\D/g, "");
  if (d.length === 12 && d.startsWith("91")) d = d.slice(2);
  else if (d.length === 11 && d.startsWith("0")) d = d.slice(1);
  return d;
}

function isValidDate(s) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s);
  if (!m) return false;
  const d = new Date(`${s}T00:00:00Z`);
  return d.getUTCFullYear() === +m[1] && d.getUTCMonth() + 1 === +m[2] && d.getUTCDate() === +m[3];
}

// A YYYY-MM-DD date means that calendar day in India.
function toIstIso(dateStr) {
  return `${dateStr}T00:00:00+05:30`;
}

function genOtp() {
  return String(randomInt(100000, 1000000));
}

async function callJson(url, { method = "GET", headers = {}, body } = {}) {
  const res = await fetch(url, {
    method,
    headers: { "Content-Type": "application/json", ...headers },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = null; }
  return { ok: res.ok, status: res.status, data, text };
}

function errMessage(resp) {
  return resp.data?.error?.message || resp.data?.message || resp.data?.error || resp.text || `HTTP ${resp.status}`;
}

// ---------- main ----------

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const cfg = loadConfig(args);

  if (basename(args.file) === "members-template.csv") {
    fail("That is the template file — copy it to members.csv, fill in your members, then run the script on your copy.");
  }
  if (!existsSync(args.file)) fail(`CSV file not found: ${args.file}`);
  const rows = parseCsv(readFileSync(args.file, "utf8").replace(/^\uFEFF/, ""));
  if (!rows.length) fail("The CSV is empty.");
  const header = rows[0].map((h) => String(h).trim().toLowerCase());
  const col = (name) => header.indexOf(name);
  for (const req of ["full_name", "phone", "plan_name"]) {
    if (col(req) === -1) fail(`CSV is missing the required column: ${req}`);
  }
  const dataRows = rows.slice(1);
  console.log(`PulseFit member import — ${dataRows.length} row(s) from ${args.file}${args.dryRun ? " (dry run — nothing will be created)" : ""}`);

  // 1. Sign in as the owner, through the login function (so the session is
  // recorded and passes the session check in register-member).
  console.log(`Signing in as ${cfg.ownerEmail} ...`);
  const login = await callJson(`${cfg.url}/functions/v1/login`, {
    method: "POST",
    headers: { apikey: cfg.anonKey, Authorization: `Bearer ${cfg.anonKey}` },
    body: { email: cfg.ownerEmail, password: cfg.ownerPassword },
  });
  if (!login.ok || !login.data?.access_token) {
    fail(`Owner sign-in failed (${login.status}): ${errMessage(login)}`);
  }
  const token = login.data.access_token;
  console.log("  OK: signed in.");

  // 2. Plans + branches (read with the service key).
  const plansRes = await callJson(`${cfg.url}/rest/v1/membership_plans?select=_id,name,duration_type,is_active`, {
    headers: { apikey: cfg.serviceKey, Authorization: `Bearer ${cfg.serviceKey}` },
  });
  if (!plansRes.ok) fail(`Could not read plans (${plansRes.status}): ${errMessage(plansRes)}`);
  const plans = plansRes.data || [];
  const branchesRes = await callJson(`${cfg.url}/rest/v1/gym_branches?select=_id,name,branch_code`, {
    headers: { apikey: cfg.serviceKey, Authorization: `Bearer ${cfg.serviceKey}` },
  });
  if (!branchesRes.ok) fail(`Could not read branches (${branchesRes.status}): ${errMessage(branchesRes)}`);
  const branches = branchesRes.data || [];
  let branch;
  if (cfg.branchName) {
    branch = branches.find((b) => b.name.toLowerCase() === cfg.branchName.toLowerCase() || b.branch_code.toLowerCase() === cfg.branchName.toLowerCase());
    if (!branch) fail(`Branch not found: ${cfg.branchName}`);
  } else if (branches.length === 1) branch = branches[0];
  if (!branch) {
    fail(branches.length === 0
      ? "No branches found — run the seed/bootstrap first."
      : "More than one branch found — set BRANCH_NAME (name or code) in .env or pass --branch.");
  }
  console.log(`  Branch: ${branch.name} (${branch.branch_code}); ${plans.length} plan(s) found.`);

  // 3. Results file (appended per row, so an interrupted run keeps its OTPs).
  const stamp = new Date().toISOString().replace(/[-:T]/g, "").slice(0, 14);
  const resultsFile = `import-results-${stamp}.csv`;
  if (!args.dryRun) appendFileSync(resultsFile, "full_name,phone,email,member_code,otp,status,note\n");
  const counts = { imported: 0, duplicate: 0, failed: 0, skipped: 0 };

  for (const [i, r] of dataRows.entries()) {
    const lineNo = i + 2;
    const get = (name) => {
      const idx = col(name);
      return idx === -1 ? "" : String(r[idx] ?? "").trim();
    };
    const fullName = get("full_name");
    const phone = normalizePhone(get("phone"));
    const emailRaw = get("email");
    const dob = get("date_of_birth");
    const planName = get("plan_name");
    const startDate = get("start_date");
    const expiryDate = get("expiry_date");
    const paymentMode = get("payment_mode") || "UPI";

    const record = (status, memberCode, otp, note) => {
      counts[status] += 1;
      if (!args.dryRun) {
        appendFileSync(resultsFile, [fullName, phone, emailRaw, memberCode, otp, status, note].map(csvEscape).join(",") + "\n");
      }
      console.log(`  [${lineNo}] ${fullName || "(no name)"} — ${status}${note ? ` (${note})` : ""}${memberCode ? ` — ${memberCode}` : ""}`);
    };

    if (!fullName || fullName.toLowerCase().startsWith("example")) {
      record("skipped", "", "", fullName ? "example row — replace with a real member" : "missing full_name");
      continue;
    }
    if (phone.length < 4) { record("failed", "", "", "phone number missing or too short"); continue; }
    if (dob && !isValidDate(dob)) { record("failed", "", "", `bad date_of_birth: ${dob} (use YYYY-MM-DD)`); continue; }
    if (startDate && !isValidDate(startDate)) { record("failed", "", "", `bad start_date: ${startDate}`); continue; }
    if (expiryDate && !isValidDate(expiryDate)) { record("failed", "", "", `bad expiry_date: ${expiryDate}`); continue; }
    if (startDate && expiryDate && startDate > expiryDate) { record("failed", "", "", "start_date is after expiry_date"); continue; }
    const plan = plans.find((p) => p.name.toLowerCase() === planName.toLowerCase());
    if (!plan) { record("failed", "", "", `plan not found: ${planName}`); continue; }
    if (!plan.is_active) { record("failed", "", "", `plan is not active: ${planName}`); continue; }

    const email = emailRaw ? emailRaw.toLowerCase() : `${phone}@import.local`;
    const emailNote = emailRaw ? "" : "email missing — placeholder used";
    const otp = genOtp();

    if (args.dryRun) {
      record("skipped", "", "", `dry run — would register on ${plan.name}${startDate ? `, ${startDate} to ${expiryDate || "(fresh term)"}` : ""}`);
      continue;
    }

    let reg;
    try {
      reg = await callJson(`${cfg.url}/functions/v1/register-member`, {
        method: "POST",
        headers: { apikey: cfg.anonKey, Authorization: `Bearer ${token}` },
        body: {
          full_name: fullName, email, phone, password: otp,
          plan_id: plan._id, home_branch_id: branch._id,
          payment_mode: paymentMode,
          ...(dob ? { date_of_birth: dob } : {}),
        },
      });
    } catch (e) {
      record("failed", "", "", `network error: ${e.message}`);
      continue;
    }
    if (!reg.ok) {
      if (reg.status === 409) { record("duplicate", "", "", "a member with this email or phone already exists"); continue; }
      record("failed", "", "", `${reg.status}: ${errMessage(reg)}`);
      continue;
    }
    const memberCode = reg.data?.member_code || "";
    const membershipId = reg.data?.membership_id || "";

    // Correct the dates to the real ones from the owner's register, if given.
    const sameDay = (iso, d) => iso && String(iso).slice(0, 10) === d;
    const patch = {};
    if (startDate && !sameDay(reg.data?.start_date, startDate)) patch.start_date = toIstIso(startDate);
    if (expiryDate && !sameDay(reg.data?.expiry_date, expiryDate)) patch.expiry_date = toIstIso(expiryDate);
    if (Object.keys(patch).length > 0 && membershipId) {
      const pr = await callJson(`${cfg.url}/rest/v1/memberships?_id=eq.${membershipId}`, {
        method: "PATCH",
        headers: { apikey: cfg.serviceKey, Authorization: `Bearer ${cfg.serviceKey}`, Prefer: "return=minimal" },
        body: patch,
      });
      if (!pr.ok) {
        record("failed", memberCode, otp, `member created but date correction failed (${pr.status}): ${errMessage(pr)} — fix the dates from the dashboard`);
        continue;
      }
    }
    record("imported", memberCode, otp, emailNote || (Object.keys(patch).length > 0 ? "dates set from register" : "fresh term from today"));
  }

  console.log(`\nDone: ${counts.imported} imported, ${counts.duplicate} duplicate, ${counts.failed} failed, ${counts.skipped} skipped.`);
  if (!args.dryRun) {
    console.log(`Results (with OTPs): ${resultsFile}`);
    console.log("Hand each member their OTP in person. On first sign-in they must set their own password.");
  }
  if (counts.failed > 0) process.exitCode = 1;
}

main().catch((e) => {
  console.error(`ERROR: ${e.message}`);
  process.exit(1);
});
