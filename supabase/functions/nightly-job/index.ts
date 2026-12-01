// PulseFit — nightly job Edge Function.
//
// POST /functions/v1/nightly-job  { date? }  (optional ISO date = targetDate)
// Auth: ONLY the `x-nightly-secret` header matching NIGHTLY_JOB_SECRET
// (M9/L16 — the old Bearer service_role-key path is REMOVED: the key
// bypasses RLS entirely and must never travel in request headers where
// it can land in logs). The comparison is constant-time (L12). When
// NIGHTLY_JOB_SECRET is unset, NOTHING is accepted (fail closed).
// Anything else -> 403.
//   * 200 { message: 'Nightly job executed successfully', result }
//     where result is the same summary object as Express executeNightlyJob:
//     { expired_memberships_updated, expired_members_updated,
//       audit_logs_pruned, snapshot }
// Steps (unchanged): expire past-due memberships (strict < on expiry_date —
// the sync method uses <=; both kept exactly), sync member statuses,
// upsert the daily platform_analytics snapshot, prune api_audit_logs
// older than 24h. Schedule it for 00:05 Asia/Kolkata (the old node-cron
// schedule) via Supabase scheduled functions / pg_cron — the cron job
// must send x-nightly-secret (004_cron.sql), never the service_role key.
// Every call is audit-logged (M3).

import type { SupabaseClient } from "@supabase/supabase-js";
import { ApiError, errorResponse, handleOptions, ok, parseJsonBody } from "../_shared/http.ts";
import { getServiceClient, requireEnv } from "../_shared/supabase.ts";
import { executeNightlyJob } from "../_shared/service.ts";
import { timingSafeEqual } from "../_shared/crypto.ts";
import { recordAudit } from "../_shared/audit.ts";

/**
 * Only x-nightly-secret is accepted (M9). Constant-time compare (L12).
 * Exported for tests.
 */
export async function isAuthorized(req: Request): Promise<boolean> {
  const secret = Deno.env.get("NIGHTLY_JOB_SECRET") ?? "";
  if (!secret) return false;
  const provided = req.headers.get("x-nightly-secret") ?? "";
  return await timingSafeEqual(provided, secret);
}

Deno.serve(async (req: Request) => {
  const options = handleOptions(req);
  if (options) return options;
  let service: SupabaseClient | null = null;
  let statusCode = 200;
  try {
    if (req.method !== "POST") {
      throw new ApiError("Method not allowed.", 405);
    }
    if (!(await isAuthorized(req))) {
      throw new ApiError("Access denied. Nightly job requires x-nightly-secret.", 403);
    }
    const body = await parseJsonBody<Record<string, unknown>>(req);
    const targetDate = body.date ? new Date(String(body.date)) : new Date();
    if (isNaN(targetDate.getTime())) {
      throw new ApiError("Invalid date.", 400);
    }
    // Touch the env helper so a missing SUPABASE_URL fails loudly, not silently.
    requireEnv("SUPABASE_URL");
    service = getServiceClient();
    const result = await executeNightlyJob(service, targetDate);
    await recordAudit(service, { type: "edge_function", code: "nightly-job", statusCode: 200, userId: null });
    return ok(req, { message: "Nightly job executed successfully", result });
  } catch (err) {
    statusCode = err instanceof ApiError ? err.statusCode : 400;
    if (service) {
      await recordAudit(service, { type: "edge_function", code: "nightly-job", statusCode, userId: null });
    }
    return errorResponse(req, err);
  }
});
