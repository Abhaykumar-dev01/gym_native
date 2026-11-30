// PulseFit — audit logging for Edge Functions.
//
// Port of ExecutionLogService (server.js lines 2688-2715). Every query /
// command execution is recorded in api_audit_logs with:
//   seq        — from the Postgres sequence api_audit_logs_seq_seq (see
//                supabase/migrations/005_login_attempts.sql, which also
//                creates it with IF NOT EXISTS; the 001_schema.sql table
//                has no sequence/default of its own).
//                The sequence is SHARED with 003_rpc.sql, which creates it
//                under this exact name for its _audit_rpc(); do not rename
//                it or create a second sequence.
//   code_seq   — per-code run counter (1st run of this code = 1, ...)
//   type/code/status_code/user_id/timestamp
//
// Fire-and-forget: logging NEVER fails the request. If the log function is
// missing (migration not applied yet) the call falls back to a direct insert
// with a millisecond-epoch seq, and if even that fails the error is only
// written to console — the request still succeeds.
//
// NOTE: unlike the Express version, the counters are NOT in-memory (Edge
// Function instances are ephemeral and would reset them on every cold
// start). seq comes from the database sequence and code_seq is computed in
// the log_api_audit() SQL function, so counts survive restarts.

import type { SupabaseClient } from "@supabase/supabase-js";

export interface AuditEntry {
  type: string;
  code: string;
  statusCode: number;
  userId?: string | null;
}

/** Fire-and-forget audit insert. Never throws. */
export async function recordAudit(
  service: SupabaseClient,
  entry: AuditEntry,
): Promise<void> {
  const timestamp = new Date().toISOString();
  console.log(
    `[AUDIT] [${timestamp}] ${entry.type.toUpperCase()} ${entry.code} -> ${entry.statusCode}`,
  );
  try {
    const { error } = await service.rpc("log_api_audit", {
      p_type: entry.type,
      p_code: entry.code,
      p_status_code: entry.statusCode,
      p_user_id: entry.userId ?? null,
      p_timestamp: timestamp,
    });
    if (error) throw error;
  } catch (_rpcError) {
    // Fallback: direct insert (seq from the millisecond epoch — unique
    // enough for an audit trail; only used when log_api_audit() has not
    // been created yet). Still never fails the request.
    try {
      const { error } = await service.from("api_audit_logs").insert({
        seq: Date.now(),
        code_seq: 1,
        type: entry.type,
        code: entry.code,
        status_code: entry.statusCode,
        user_id: entry.userId ?? null,
        timestamp,
      });
      if (error) console.error("[AUDIT] insert failed:", error.message);
    } catch (e) {
      console.error("[AUDIT] insert failed:", e instanceof Error ? e.message : e);
    }
  }
}
