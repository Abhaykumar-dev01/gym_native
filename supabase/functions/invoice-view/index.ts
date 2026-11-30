// PulseFit — printable invoice Edge Function.
//
// GET /functions/v1/invoice-view?invoice_id=<uuid>
// Public (no auth — the id is an unguessable UUID and the page carries no
// credentials), exactly as the Express route GET /api/invoices/:invoiceId/view.
// Same fields and layout as getInvoiceForView renders: PulseFit heading,
// member + code, branch, plan, issued/paid dates, payment mode, status,
// line-items table, subtotal / GST (18%) / total, Print button.
//   * 200 text/html for a known id.
//   * 404 'Invoice not found.' for an unknown id or an invalid UUID
//     (the Express route mapped every getInvoiceForView error to 404).

import { escapeHtml, fmtDateEnIn, handleOptions } from "../_shared/http.ts";
import { getServiceClient } from "../_shared/supabase.ts";
import { getInvoiceForView } from "../_shared/service.ts";

Deno.serve(async (req: Request) => {
  const options = handleOptions(req);
  if (options) return options;
  try {
    if (req.method !== "GET") {
      return new Response("Method not allowed.", { status: 405 });
    }
    const invoiceId = new URL(req.url).searchParams.get("invoice_id") ?? "";
    const service = getServiceClient();
    const data = await getInvoiceForView(service, invoiceId);
    const rows = data.line_items
      .map((item) =>
        `<tr><td>${escapeHtml(item.description)}</td><td>${item.quantity}</td><td>\u20B9${item.unit_price.toFixed(2)}</td><td>\u20B9${item.amount.toFixed(2)}</td></tr>`
      )
      .join("");
    const html = `<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Invoice ${escapeHtml(data.invoice_number)} - PulseFit</title><style>body{font-family:system-ui,sans-serif;max-width:640px;margin:32px auto;padding:0 16px;color:#111}h1{font-size:22px}table{width:100%;border-collapse:collapse;margin:16px 0}th,td{border:1px solid #ccc;padding:8px;text-align:left}th{background:#f3f3f3}.totals{text-align:right;line-height:1.7}@media print{button{display:none}}</style></head>
<body><h1>PulseFit - Invoice ${escapeHtml(data.invoice_number)}</h1><p><strong>${escapeHtml(data.member_name)}</strong>${data.member_code ? " (" + escapeHtml(data.member_code) + ")" : ""}<br>${escapeHtml(data.branch_name)}<br>${escapeHtml(data.plan_name)}</p><p>Issued: ${fmtDateEnIn(data.issued_at)}<br>Paid: ${fmtDateEnIn(data.paid_at)} (${escapeHtml(data.payment_mode)})<br>Status: ${escapeHtml(data.status)}</p><table><tr><th>Item</th><th>Qty</th><th>Unit price</th><th>Amount</th></tr>${rows}</table><p class="totals">Subtotal: \u20B9${data.subtotal.toFixed(2)}<br>GST (18%): \u20B9${data.tax_amount.toFixed(2)}<br><strong>Total: \u20B9${data.total_amount.toFixed(2)}</strong></p><button onclick="window.print()">Print / Save as PDF</button></body></html>`;
    return new Response(html, {
      status: 200,
      headers: { "Content-Type": "text/html; charset=utf-8" },
    });
  } catch (_err) {
    return new Response("Invoice not found.", {
      status: 404,
      headers: { "Content-Type": "text/plain; charset=utf-8" },
    });
  }
});
