// PulseFit — printable invoice Edge Function.
//
// GET /functions/v1/invoice-view?invoice_id=<uuid>&exp=<unix>&sig=<hmac>
// Public (no auth), but the link is now a SHORT-LIVED SIGNED token (M6),
// not a permanent bearer UUID: invoiceViewUrl() signs the link with
// HMAC-SHA-256(key, invoice_id + '.' + exp), exp = now + 7 days, key =
// INVOICE_LINK_SECRET else ENCRYPTION_KEY. This function verifies the
// signature with a constant-time compare and the expiry before rendering:
//   * 403 on a missing/bad signature or an expired link.
//   * 200 text/html for a known id.
//   * 404 'Invoice not found.' ONLY when the invoice truly doesn't exist
//     (or the id is not a UUID) — DB errors are 500, not 404 (L13).
// Same fields and layout as getInvoiceForView renders: PulseFit heading,
// member + code, branch, plan, issued/paid dates, payment mode, status,
// line-items table, subtotal / GST (18%) / total, Print button.
// Quantity is parsed with parseInt in getInvoiceForView and escaped here
// (L13). Every call is audit-logged (M3) — the invoice id is a UUID, so
// logging the outcome leaks nothing.

import type { SupabaseClient } from "@supabase/supabase-js";
import { escapeHtml, fmtDateEnIn, handleOptions } from "../_shared/http.ts";
import { getServiceClient } from "../_shared/supabase.ts";
import { getInvoiceForView } from "../_shared/service.ts";
import { getInvoiceSigningKey, hmacSha256Hex, timingSafeEqual } from "../_shared/crypto.ts";
import { recordAudit } from "../_shared/audit.ts";

const NOT_FOUND = "Invoice not found.";

Deno.serve(async (req: Request) => {
  const options = handleOptions(req);
  if (options) return options;
  let service: SupabaseClient | null = null;
  let statusCode = 200;
  try {
    if (req.method !== "GET") {
      return new Response("Method not allowed.", { status: 405 });
    }
    const params = new URL(req.url).searchParams;
    const invoiceId = params.get("invoice_id") ?? "";
    const expRaw = params.get("exp") ?? "";
    const sig = params.get("sig") ?? "";

    // M6: verify the signed link FIRST (constant-time compare + expiry).
    const exp = Number(expRaw);
    const key = getInvoiceSigningKey();
    let verified = false;
    if (invoiceId && sig && key && Number.isInteger(exp) && exp > 0) {
      const expected = await hmacSha256Hex(key, `${invoiceId}.${exp}`);
      const notExpired = Math.floor(Date.now() / 1000) <= exp;
      verified = notExpired && (await timingSafeEqual(sig, expected));
    }
    if (!verified) {
      statusCode = 403;
      service = getServiceClient();
      await recordAudit(service, { type: "edge_function", code: "invoice-view", statusCode, userId: null });
      return new Response("Invalid or expired invoice link.", {
        status: 403,
        headers: { "Content-Type": "text/plain; charset=utf-8" },
      });
    }

    service = getServiceClient();
    const data = await getInvoiceForView(service, invoiceId);
    const rows = data.line_items
      .map((item) =>
        `<tr><td>${escapeHtml(item.description)}</td><td>${escapeHtml(item.quantity)}</td><td>\u20B9${item.unit_price.toFixed(2)}</td><td>\u20B9${item.amount.toFixed(2)}</td></tr>`
      )
      .join("");
    const html = `<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Invoice ${escapeHtml(data.invoice_number)} - PulseFit</title><style>body{font-family:system-ui,sans-serif;max-width:640px;margin:32px auto;padding:0 16px;color:#111}h1{font-size:22px}table{width:100%;border-collapse:collapse;margin:16px 0}th,td{border:1px solid #ccc;padding:8px;text-align:left}th{background:#f3f3f3}.totals{text-align:right;line-height:1.7}@media print{button{display:none}}</style></head>
<body><h1>PulseFit - Invoice ${escapeHtml(data.invoice_number)}</h1><p><strong>${escapeHtml(data.member_name)}</strong>${data.member_code ? " (" + escapeHtml(data.member_code) + ")" : ""}<br>${escapeHtml(data.branch_name)}<br>${escapeHtml(data.plan_name)}</p><p>Issued: ${fmtDateEnIn(data.issued_at)}<br>Paid: ${fmtDateEnIn(data.paid_at)} (${escapeHtml(data.payment_mode)})<br>Status: ${escapeHtml(data.status)}</p><table><tr><th>Item</th><th>Qty</th><th>Unit price</th><th>Amount</th></tr>${rows}</table><p class="totals">Subtotal: \u20B9${data.subtotal.toFixed(2)}<br>GST (18%): \u20B9${data.tax_amount.toFixed(2)}<br><strong>Total: \u20B9${data.total_amount.toFixed(2)}</strong></p><button onclick="window.print()">Print / Save as PDF</button></body></html>`;
    await recordAudit(service, { type: "edge_function", code: "invoice-view", statusCode: 200, userId: null });
    return new Response(html, {
      status: 200,
      headers: { "Content-Type": "text/html; charset=utf-8" },
    });
  } catch (err) {
    // L13: 404 ONLY when the invoice truly doesn't exist; anything else
    // (DB failure, bad data) is a 500 so outages stop being masked.
    const message = err instanceof Error ? err.message : "";
    const isNotFound = message === "Invoice not found." || message === "Invalid invoice id.";
    statusCode = isNotFound ? 404 : 500;
    if (service) {
      await recordAudit(service, { type: "edge_function", code: "invoice-view", statusCode, userId: null });
    }
    return new Response(isNotFound ? NOT_FOUND : "Internal server error.", {
      status: statusCode,
      headers: { "Content-Type": "text/plain; charset=utf-8" },
    });
  }
});
