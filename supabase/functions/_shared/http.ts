// PulseFit — HTTP helpers for Edge Functions: JSON responses, CORS,
// input validation, and the ApiError type (carries the status code, as the
// Express handlers did with err.statusCode).

export class ApiError extends Error {
  statusCode: number;
  constructor(message: string, statusCode = 400) {
    super(message);
    this.name = "ApiError";
    this.statusCode = statusCode;
  }
}

export function corsHeaders(req?: Request): Record<string, string> {
  // The frontend origin is FRONTEND_URL (default http://localhost:5173, same
  // as the Express server). Echo it when it matches; otherwise fall back to
  // '*' so the functions stay callable from the Supabase dashboard / curl.
  const allowed = Deno.env.get("FRONTEND_URL") || "http://localhost:5173";
  const origin = req?.headers.get("Origin");
  return {
    "Access-Control-Allow-Origin": origin === allowed ? allowed : "*",
    "Access-Control-Allow-Headers":
      "authorization, x-client-info, apikey, content-type, x-seed-token, x-nightly-secret",
    "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
    "Access-Control-Max-Age": "86400",
  };
}

/** Preflight response. Every function should answer OPTIONS with this. */
export function handleOptions(req: Request): Response | null {
  if (req.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: corsHeaders(req) });
  }
  return null;
}

export function jsonResponse(
  req: Request,
  body: unknown,
  status = 200,
  extraHeaders: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
      ...corsHeaders(req),
      ...extraHeaders,
    },
  });
}

/** Success envelope. Plain data (no wrapper) unless the Express route wrapped it. */
export function ok(req: Request, data: unknown, status = 200): Response {
  return jsonResponse(req, data, status);
}

export function errorResponse(req: Request, err: unknown): Response {
  if (err instanceof ApiError) {
    return jsonResponse(req, { error: err.message }, err.statusCode);
  }
  if (err instanceof Error) {
    // Plain Errors from the service layer map to 400 in the Express routes
    // (REST routes returned 400 for service errors); callers that need a
    // different code throw ApiError explicitly.
    return jsonResponse(req, { error: err.message }, 400);
  }
  return jsonResponse(req, { error: "Internal server error." }, 500);
}

/** Parse a JSON body; 400 on empty/malformed JSON (Express express.json behaviour). */
export async function parseJsonBody<T = Record<string, unknown>>(req: Request): Promise<T> {
  try {
    const text = await req.text();
    if (!text.trim()) return {} as T;
    return JSON.parse(text) as T;
  } catch (_e) {
    throw new ApiError("Invalid JSON body.", 400);
  }
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function isValidUuid(value: unknown): value is string {
  return typeof value === "string" && UUID_RE.test(value);
}

/** Throw ApiError(400) unless every named field is present and non-empty. */
export function requireFields(
  body: Record<string, unknown>,
  fields: string[],
  message?: string,
): void {
  for (const field of fields) {
    const value = body[field];
    if (value === undefined || value === null || String(value).trim() === "") {
      throw new ApiError(message ?? `Field "${field}" is required.`, 400);
    }
  }
}

/** HTML-escape for the printable invoice page (same esc() as the Express route). */
export function escapeHtml(value: unknown): string {
  return String(value ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" } as Record<string, string>)[c]);
}

/** en-IN date like Express fmtDate: '5 Jan 2026'. */
export function fmtDateEnIn(d: string | Date | null | undefined): string {
  if (!d) return "-";
  return new Date(d).toLocaleDateString("en-IN", { day: "numeric", month: "short", year: "numeric" });
}
