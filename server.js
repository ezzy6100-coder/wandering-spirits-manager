import "dotenv/config";
import express from "express";
import helmet from "helmet";
import crypto from "node:crypto";
import { createClient } from "@supabase/supabase-js";

const app = express();
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.static("public"));
app.use(express.json({
  limit: "1mb",
  verify: (req, res, buf) => {
    if (req.originalUrl === "/api/square/webhook") {
      req.rawBody = Buffer.from(buf);
    }
  }
}));
const required = ["SUPABASE_URL", "SUPABASE_SERVICE_ROLE_KEY"];
for (const key of required) {
  if (!process.env[key]) console.warn(`Missing environment variable: ${key}`);
}
const supabase = createClient(
  process.env.SUPABASE_URL || "https://invalid.local",
  process.env.SUPABASE_SERVICE_ROLE_KEY || "missing",
  { auth: { persistSession: false, autoRefreshToken: false } }
);

const squareBase = process.env.SQUARE_ENVIRONMENT === "production"
  ? "https://connect.squareup.com"
  : "https://connect.squareupsandbox.com";

async function squareRequest(path, body) {
  if (!process.env.SQUARE_ACCESS_TOKEN) throw new Error("Square credentials are not configured.");
  const response = await fetch(`${squareBase}${path}`, {
    method: "POST",
    headers: {
      "Square-Version": "2026-11-18",
      "Authorization": `Bearer ${process.env.SQUARE_ACCESS_TOKEN}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify(body)
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.errors?.map(e => e.detail || e.code).join("; ") || "Square request failed.");
  return data;
}

async function requireUser(req, res, next) {
  try {
    const header = req.headers.authorization || "";
    const token = header.startsWith("Bearer ") ? header.slice(7) : "";
    if (!token) return res.status(401).json({ error: "Sign in required." });
    const { data, error } = await supabase.auth.getUser(token);
    if (error || !data.user) return res.status(401).json({ error: "Invalid session." });
    const allowed = (process.env.ADMIN_USER_IDS || "").split(",").map(x => x.trim()).filter(Boolean);
    if (allowed.length && !allowed.includes(data.user.id)) return res.status(403).json({ error: "Not authorized." });
    req.user = data.user;
    next();
  } catch {
    res.status(401).json({ error: "Authentication failed." });
  }
}

app.get("/api/health", (_req, res) => {
  res.json({
    ok: true,
    supabaseConfigured: Boolean(process.env.SUPABASE_URL && process.env.SUPABASE_SERVICE_ROLE_KEY),
    squareConfigured: Boolean(process.env.SQUARE_ACCESS_TOKEN && process.env.SQUARE_LOCATION_ID)
  });
});

app.get("/api/me", requireUser, (req, res) => {
  res.json({ id: req.user.id, email: req.user.email });
});

for (const table of ["customers", "quotes", "bookings", "payments"]) {
  app.get(`/api/${table}`, requireUser, async (_req, res) => {
    const { data, error } = await supabase.from(table).select("*").order("created_at", { ascending: false }).limit(500);
    if (error) return res.status(500).json({ error: error.message });
    res.json(data);
  });
}

app.post("/api/quotes", requireUser, async (req, res) => {
  const q = req.body || {};
  if (!q.customer_name || !Number.isFinite(Number(q.total_cents)) || Number(q.total_cents) < 0) {
    return res.status(400).json({ error: "Customer name and a valid non-negative total are required." });
  }
  const row = {
    quote_number: q.quote_number || `WS-${Date.now()}`,
    customer_name: q.customer_name,
    customer_email: q.customer_email || null,
    customer_phone: q.customer_phone || null,
    event_date: q.event_date || null,
    event_location: q.event_location || null,
    event_type: q.event_type || null,
    guest_count: Number(q.guest_count || 0),
    package_name: q.package_name || "Custom package",
    total_cents: Math.round(Number(q.total_cents)),
    estimated_cost_cents: Math.round(Number(q.estimated_cost_cents || 0)),
    internal_notes: q.internal_notes || null,
    status: "draft",
    created_by: req.user.id
  };
  const { data, error } = await supabase.from("quotes").insert(row).select().single();
  if (error) return res.status(500).json({ error: error.message });
  res.status(201).json(data);
});


app.post("/api/bookings/from-quote/:quoteId", requireUser, async (req, res) => {
  const { data: quote, error: qe } = await supabase
    .from("quotes")
    .select("*")
    .eq("id", req.params.quoteId)
    .single();

  if (qe || !quote) {
    return res.status(404).json({ error: "Quote not found." });
  }

  if (quote.status === "accepted" || quote.status === "booked") {
    return res.status(409).json({ error: "This quote has already been accepted." });
  }

  const depositPercent = Number(req.body?.deposit_percent ?? 20);

  if (!Number.isFinite(depositPercent) || depositPercent < 0 || depositPercent > 100) {
    return res.status(400).json({ error: "Deposit percentage must be between 0 and 100." });
  }

  const { data: booking, error: bookingError } = await supabase
    .from("bookings")
    .insert({
      quote_id: quote.id,
      customer_name: quote.customer_name,
      customer_email: quote.customer_email,
      customer_phone: quote.customer_phone,
      event_date: quote.event_date,
      event_location: quote.event_location,
      event_type: quote.event_type,
      guest_count: quote.guest_count,
      package_name: quote.package_name,
      total_cents: quote.total_cents,
      deposit_due_cents: Math.round(
        quote.total_cents * depositPercent / 100
      ),
      amount_paid_cents: 0,
      status: "booked"
    })
    .select()
    .single();

  if (bookingError) {
    return res.status(500).json({ error: bookingError.message });
  }

  const { error: updateError } = await supabase
    .from("quotes")
    .update({ status: "accepted" })
    .eq("id", quote.id);

  if (updateError) {
    return res.status(500).json({
      error: "Booking was created, but quote status could not be updated: " + updateError.message,
      booking
    });
  }

  res.status(201).json(booking);
});

app.post("/api/square/payment-link", requireUser, async (req, res) => {
  try {
    const { booking_id, amount_cents, purpose = "Booking payment" } = req.body || {};
    if (!booking_id || !Number.isInteger(Number(amount_cents)) || Number(amount_cents) < 1) {
      return res.status(400).json({ error: "A booking and positive amount in cents are required." });
    }
    const { data: booking, error: be } = await supabase.from("bookings").select("*").eq("id", booking_id).single();
    if (be || !booking) return res.status(404).json({ error: "Booking not found." });
    const idem = crypto.randomUUID();
    const result = await squareRequest("/v2/online-checkout/payment-links", {
      idempotency_key: idem,
      quick_pay: {
        name: `Wandering Spirits - ${purpose} - ${booking.customer_name}`,
        price_money: { amount: Number(amount_cents), currency: "USD" },
        location_id: process.env.SQUARE_LOCATION_ID
      },
      checkout_options: { redirect_url: process.env.APP_BASE_URL },
      payment_note: `Booking ${booking.id}: ${purpose}`
    });
    const link = result.payment_link;
    const { data: payment, error: pe } = await supabase.from("payments").insert({
      booking_id: booking.id,
      square_payment_link_id: link.id,
      square_order_id: link.order_id || null,
      checkout_url: link.url,
      amount_cents: Number(amount_cents),
      purpose,
      status: "link_created"
    }).select().single();
    if (pe) return res.status(500).json({ error: pe.message, checkout_url: link.url });
    res.status(201).json({ checkout_url: link.url, payment });
  } catch (e) {
    res.status(502).json({ error: e.message || "Could not create Square checkout link." });
  }
});

// Square webhooks require the unmodified request body for signature verification.
app.post("/api/square/webhook", async (req, res) => {
  try {
    const signature = req.headers["x-square-hmacsha256-signature"];
    const key = process.env.SQUARE_WEBHOOK_SIGNATURE_KEY;
    const notificationUrl = process.env.SQUARE_WEBHOOK_NOTIFICATION_URL;
    if (!signature || !key || !notificationUrl) return res.status(401).send("Webhook not configured.");
    const hmac = crypto.createHmac("sha256", key)
      .update(notificationUrl + req.rawBody.toString("utf8"))
      .digest("base64");
    const a = Buffer.from(signature), b = Buffer.from(hmac);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.status(401).send("Invalid signature.");
    const event = JSON.parse(req.rawBody.toString("utf8"));
    if (event.type === "payment.updated" || event.type === "payment.created") {
      const payment = event.data?.object?.payment;
      if (payment?.order_id && payment?.status) {
        const { data: records } = await supabase.from("payments").select("*").eq("square_order_id", payment.order_id);
        for (const record of records || []) {
          await supabase.from("payments").update({
            square_payment_id: payment.id,
            status: payment.status.toLowerCase(),
            paid_at: payment.status === "COMPLETED" ? payment.updated_at : null
          }).eq("id", record.id);
          if (payment.status === "COMPLETED") {
            const { data: all } = await supabase.from("payments").select("amount_cents,status").eq("booking_id", record.booking_id);
            const paid = (all || []).reduce((sum, p) => sum + (p.status === "completed" ? Number(p.amount_cents) : 0), 0);
            const { data: booking } = await supabase.from("bookings").select("total_cents").eq("id", record.booking_id).single();
            await supabase.from("bookings").update({
              amount_paid_cents: paid,
              status: paid >= Number(booking?.total_cents || 0) ? "paid" : "deposit_paid"
            }).eq("id", record.booking_id);
          }
        }
      }
    }
    res.status(200).send("ok");
  } catch (e) {
    console.error("Square webhook error:", e);
    res.status(500).send("Webhook processing error.");
  }
});

app.get('/{*splat}', (_req, res) => res.sendFile(process.cwd() + "/public/index.html"));
const port = Number(process.env.PORT || 3000);
app.listen(port, () => console.log(`Wandering Spirits Manager listening on ${port}`));
