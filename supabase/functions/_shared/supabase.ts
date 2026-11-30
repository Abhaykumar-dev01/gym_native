// PulseFit — Supabase client factory for Edge Functions.
//
// Two clients, kept strictly separate:
//   * anon client  — built from the request's Authorization header, so it
//     acts AS the caller (RLS applies). Used for auth.getUser() and any
//     caller-scoped read.
//   * service_role client — from env, bypasses RLS. Used ONLY where the
//     logic requires it (admin ops: creating Auth users / profiles, and all
//     table writes below, because the gym tables are administered
//     server-side; the browser is never trusted with the service key).
//
// Env required in every function: SUPABASE_URL, SUPABASE_ANON_KEY,
// SUPABASE_SERVICE_ROLE_KEY (Supabase injects these into Edge Functions).

import { createClient, type SupabaseClient } from "@supabase/supabase-js";

export function requireEnv(name: string): string {
  const value = Deno.env.get(name);
  if (!value) throw new Error(`Missing required environment variable: ${name}`);
  return value;
}

/** Anon client carrying the caller's JWT (from the Authorization header). */
export function getAnonClient(req: Request): SupabaseClient {
  const url = requireEnv("SUPABASE_URL");
  const anonKey = requireEnv("SUPABASE_ANON_KEY");
  const authHeader = req.headers.get("Authorization") ?? "";
  return createClient(url, anonKey, {
    global: { headers: { Authorization: authHeader } },
    auth: { persistSession: false, autoRefreshToken: false },
  });
}

/** Service-role client (RLS bypass). Server-side only — never expose its key. */
export function getServiceClient(): SupabaseClient {
  const url = requireEnv("SUPABASE_URL");
  const serviceKey = requireEnv("SUPABASE_SERVICE_ROLE_KEY");
  return createClient(url, serviceKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });
}
