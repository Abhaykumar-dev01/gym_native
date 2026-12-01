// PulseFit — audit-log Edge Function (H6 fix).
//
// POST /functions/v1/audit-log  { type: string, code: string, status: number, message?: string }
//   * Authenticated users only (verify_jwt stays ON — the default; this
//     function has no verify_jwt=false override in config.toml). The
//     user_id comes from the verified JWT, never from the request body.
//   * Inserts exactly ONE row into api_audit_logs via the service client
//     (through the shared recordAudit helper, which uses log_api_audit()
//     with a direct-insert fallback). This is what the frontend calls on
//     RPC 403/500s, because the in-transaction audit rows the SQL RPCs
//     write are rolled back when the RPC re-raises — the failure rows
//     (the ones an audit trail exists to record) otherwise leave no
//     trace. Fire-and-forget from the caller's side; here the insert
//     itself is awaited and a failure is a 500.
//   * Privacy: only type/code/status are stored. `message`, when sent,
//     is IGNORED entirely (api_audit_logs has no message column, and a
//     caller-supplied string must never be written to a log). Request
//     bodies, phones, passwords, tokens, and keys are never logged.
//   * 200 { ok: true } on success; 400 on a bad type/code/status.

import type { SupabaseClient } from "@supabase/supabase-js";
import { ApiError, errorResponse, handleOptions, ok, parseJsonBody } from "../_shared/http.ts";
import { getCallerProfile } from "../_shared/auth.ts";
import { recordAudit } from "../_shared/audit.ts";
import { getServiceClient } from "../_shared/supabase.ts";

Deno.serve(async (req: Request) => {
  const options = handleOptions(req);
  if (options) return options;
  let service: SupabaseClient | null = null;
  try {
    if (req.method !== "POST") {
      throw new ApiError("Method not allowed.", 405);
    }
    // verify_jwt=true at the gateway + a verified caller profile here:
    // anonymous callers cannot write audit rows.
    // N1 exemption: audit-log is write-only telemetry whose failures the
    // frontend already swallows, and it is the second of only two
    // getCallerProfile exemptions from the forced-password-change 403
    // (the other is login change-password). A user mid-forced-change
    // must still be able to log the 403 that blocked them — if this
    // function enforced the flag, the audit trail would lose exactly
    // the failures it exists to record.
    const profile = await getCallerProfile(req, { allowMustChangePassword: true });
    const body = await parseJsonBody<Record<string, unknown>>(req);

    const type = typeof body.type === "string" ? body.type.trim().slice(0, 64) : "";
    const code = typeof body.code === "string" ? body.code.trim().slice(0, 128) : "";
    const status = typeof body.status === "number" ? Math.trunc(body.status) : NaN;
    if (!type || !code || !Number.isInteger(status) || status < 100 || status > 599) {
      throw new ApiError("type, code, and a numeric HTTP status are required.", 400);
    }
    // NOTE: body.message is deliberately ignored — api_audit_logs has no
    // message column, and caller-supplied free text is never logged.

    service = getServiceClient();
    await recordAudit(service, {
      type,
      code,
      statusCode: status,
      userId: profile.id,
    });
    return ok(req, { ok: true }, 200);
  } catch (err) {
    return errorResponse(req, err);
  }
});
