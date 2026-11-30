// PulseFit — nightly job Edge Function.
//
// POST /functions/v1/nightly-job  { date? }  (optional ISO date = targetDate)
// Auth: EITHER the service_role key as the Bearer token (Supabase
// scheduled-function / cron invocation) OR the `x-nightly-secret` header
// matching NIGHTLY_JOB_SECRET. When NIGHTLY_JOB_SECRET is set, the header
// is required for non-service_role callers; when it is unset, only the
// service_role key is accepted. Anything else -> 403.
//   * 200 { message: 'Nightly job executed successfully', result }
//     where result is the same summary object as Express executeNightlyJob:
//     { expired_memberships_updated, expired_members_updated,
//       audit_logs_pruned, snapshot }
// Steps (unchanged): expire past-due memberships (strict < on expiry_date —
// the sync method uses <=; both kept exactly), sync member statuses,
// upsert the daily platform_analytics snapshot, prune api_audit_logs
// older than 24h. Schedule it for 00:05 Asia/Kolkata (the old node-cron
// schedule) via Supabase scheduled functions / pg_cron.

import { ApiError, errorResponse, handleOptions, ok, parseJsonBody } from "../_shared/http.ts";
import { getServiceClient, requireEnv } from "../_shared/supabase.ts";
import { executeNightlyJob } from "../_shared/service.ts";

function isAuthorized(req: Request): boolean {
  const authHeader = req.headers.get("Authorization") ?? "";
  const token = authHeader.replace(/^Bearer\s+/i, "");
  if (token && token === (Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "")) return true;
  const secret = Deno.env.get("NIGHTLY_JOB_SECRET");
  if (secret && req.headers.get("x-nightly-secret") === secret) return true;
  return false;
}

Deno.serve(async (req: Request) => {
  const options = handleOptions(req);
  if (options) return options;
  try {
    if (req.method !== "POST") {
      return errorResponse(req, new ApiError("Method not allowed.", 405));
    }
    if (!isAuthorized(req)) {
      throw new ApiError("Access denied. Nightly job requires the service_role key or NIGHTLY_JOB_SECRET.", 403);
    }
    const body = await parseJsonBody<Record<string, unknown>>(req);
    const targetDate = body.date ? new Date(String(body.date)) : new Date();
    if (isNaN(targetDate.getTime())) {
      throw new ApiError("Invalid date.", 400);
    }
    // Touch the env helper so a missing SUPABASE_URL fails loudly, not silently.
    requireEnv("SUPABASE_URL");
    const service = getServiceClient();
    const result = await executeNightlyJob(service, targetDate);
    return ok(req, { message: "Nightly job executed successfully", result });
  } catch (err) {
    return errorResponse(req, err);
  }
});
