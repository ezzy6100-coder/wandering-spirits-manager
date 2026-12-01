import PDFDocument from "pdfkit";
import "dotenv/config";
import express from "express";
import helmet from "helmet";
import crypto from "node:crypto";
import { createClient } from "@supabase/supabase-js";
import { ConfidentialClientApplication } from "@azure/msal-node";

function buildWSQuotePDF(q) {
 return new Promise((resolve,reject)=>{
 const d=new PDFDocument({size:"LETTER",margin:48});
 const chunks=[]; d.on("data",c=>chunks.push(c)); d.on("end",()=>resolve(Buffer.concat(chunks))); d.on("error",reject);
 const blue="#087BFF", dark="#172033";
 const money=n=>Number(n).toLocaleString("en-US",{style:"currency",currency:"USD"});
 const total=Number(q.total_cents||0), sub=Math.round(total/1.075);
 const created=new Date(q.created_at||Date.now()), expires=new Date(created); expires.setDate(expires.getDate()+30);
 d.polygon([0,0],[612,0],[612,15],[0,65]).fill(blue);
 d.fillColor(dark).font("Helvetica-Bold").fontSize(30).text("QUOTE",48,78);
 d.fontSize(10).text("WANDERING SPIRITS",48,118);
 d.font("Helvetica").fontSize(9).text("Wichita, KS 67228",48,134).text("(316) 452-4306").text("ecall@wanderingspirits.shop");
 d.fontSize(10).text("Quote: "+(q.quote_number||""),355,82,{width:209}).text("Date: "+created.toLocaleDateString("en-US")).text("Expires: "+expires.toLocaleDateString("en-US"));
 d.font("Helvetica-Bold").fontSize(11).text("CLIENT",48,190);
 d.font("Helvetica").fontSize(10).text(String(q.customer_name||""),48,207,{width:245}).text(String(q.customer_email||"")).text(String(q.customer_phone||""));
 const clientBottom=d.y;
 d.font("Helvetica-Bold").fontSize(11).text("EVENT",310,190);
 d.font("Helvetica").fontSize(10).text(String(q.event_date||"To be determined"),310,207,{width:254}).text(String(q.event_location||"")).text("Guests: "+(q.guest_count||""));
 let y=Math.max(clientBottom,d.y)+24;
 function header(){d.rect(48,y,516,24).fill(blue);d.fillColor("white").font("Helvetica-Bold").fontSize(9).text("QTY",55,y+8).text("DESCRIPTION",102,y+8).text("UNIT PRICE",375,y+8).text("LINE TOTAL",475,y+8);y+=34;}
 header();
 const items=Array.isArray(q.quote_items)&&q.quote_items.length?q.quote_items:[{quantity:1,description:q.package_name||"Mobile bartending",unitPrice:total/100,lineTotal:total/100}];
 for(const i of items){
 const qty=Number(i.quantity||1), desc=String(i.description||"Service"), amount=Number(i.lineTotal||0);
 d.font("Helvetica").fontSize(9);
 const height=Math.max(25,d.heightOfString(desc,{width:255})+12);
 if(y+height>700){d.addPage();y=48;header();}
 d.fillColor(dark).font("Helvetica").fontSize(9).text(String(qty),55,y,{width:40}).text(desc,102,y,{width:255}).text(money(i.unitPrice??amount/qty),365,y,{width:90,align:"right"}).text(money(amount),465,y,{width:90,align:"right"});
 d.moveTo(48,y+height-5).lineTo(564,y+height-5).strokeColor("#DCE5F0").stroke();y+=height;
 }
 if(y+230>740){d.addPage();y=48;}
 y+=12;
 d.fillColor(dark).font("Helvetica").fontSize(10).text("Subtotal: "+money(sub/100),300,y,{width:264,align:"right"}).text("Sales tax (7.5% included): "+money((total-sub)/100),300,y+18,{width:264,align:"right"});
 d.fillColor(blue).font("Helvetica-Bold").fontSize(15).text("TOTAL: "+money(total/100),300,y+40,{width:264,align:"right"});
 d.fillColor(dark).font("Helvetica-Bold").fontSize(10).text("TERMS & CONDITIONS",48,y+80);
 d.font("Helvetica").fontSize(9).text("Quote valid for 30 days. A 20% deposit is required to secure the event date. The booking fee, minus the deposit, is 100% refundable if cancelled at least 20 business days before the event. The remaining balance is due 14 days before the event. Alcohol is not included and must be supplied by the client. Alcohol quantity and ordering assistance is complimentary.",48,y+98,{width:516,lineGap:3});
 d.end();
 });
}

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

function getMicrosoftEncryptionKey() {
  const key = Buffer.from(process.env.MS_TOKEN_ENCRYPTION_KEY || "", "base64");
  if (key.length !== 32) {
    throw new Error("Microsoft token encryption key must be 32 bytes.");
  }
  return key;
}

function encryptMicrosoftCache(value) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(
    "aes-256-gcm",
    getMicrosoftEncryptionKey(),
    iv
  );

  const encrypted = Buffer.concat([
    cipher.update(value, "utf8"),
    cipher.final()
  ]);

  return JSON.stringify({
    iv: iv.toString("base64"),
    tag: cipher.getAuthTag().toString("base64"),
    data: encrypted.toString("base64")
  });
}

function decryptMicrosoftCache(value) {
  const saved = JSON.parse(value);
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    getMicrosoftEncryptionKey(),
    Buffer.from(saved.iv, "base64")
  );

  decipher.setAuthTag(Buffer.from(saved.tag, "base64"));

  return Buffer.concat([
    decipher.update(Buffer.from(saved.data, "base64")),
    decipher.final()
  ]).toString("utf8");
}

function createMicrosoftClient(ownerUserId) {
  const cachePlugin = {
    beforeCacheAccess: async (context) => {
      const { data, error } = await supabase
        .from("microsoft_connections")
        .select("encrypted_token_cache")
        .eq("owner_user_id", ownerUserId)
        .maybeSingle();

      if (error) throw error;

      if (data?.encrypted_token_cache) {
        context.tokenCache.deserialize(
          decryptMicrosoftCache(data.encrypted_token_cache)
        );
      }
    },

    afterCacheAccess: async (context) => {
      if (!context.cacheHasChanged) return;

      const encrypted = encryptMicrosoftCache(
        context.tokenCache.serialize()
      );

      const { error } = await supabase
        .from("microsoft_connections")
        .upsert({
          owner_user_id: ownerUserId,
          encrypted_token_cache: encrypted,
          updated_at: new Date().toISOString()
        }, {
          onConflict: "owner_user_id"
        });

      if (error) throw error;
    }
  };

  return new ConfidentialClientApplication({
    auth: {
      clientId: process.env.MS_CLIENT_ID,
      authority: `https://login.microsoftonline.com/${process.env.MS_TENANT_ID}`,
      clientSecret: process.env.MS_CLIENT_SECRET
    },
    cache: { cachePlugin }
  });
}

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


app.post("/api/quote-pdf", requireUser, async (req,res)=>{
 try {
   const q=req.body;
   if(!q || !Number.isFinite(q.total_cents) || q.total_cents<0) return res.status(400).json({error:"Invalid quote"});
   const pdf=await buildWSQuotePDF(q);
   res.set("Content-Type","application/pdf");
   res.set("Content-Disposition",'attachment; filename="Wandering-Spirits-Quote.pdf"');
   res.send(pdf);
 } catch(e){console.error("Quote PDF error:",e.message);res.status(500).json({error:"Could not generate quote PDF."});}
});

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
  app.get(`/api/${table}`, requireUser, async (req, res) => {
    let query = supabase
      .from(table)
      .select("*")
      .order("created_at", { ascending: false })
      .limit(500);

    if (table === "bookings") {
      if (req.query.archived === "true") {
        query = query.not("archived_at", "is", null);
      } else {
        query = query.is("archived_at", null);
      }
    }

    const { data, error } = await query;

    if (error) {
      return res.status(500).json({ error: error.message });
    }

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
    quote_items: Array.isArray(q.quote_items) ? q.quote_items : [],
      internal_notes: q.internal_notes || null,
    status: "draft",
    created_by: req.user.id
  };
  const { data, error } = await supabase.from("quotes").insert(row).select().single();
  if (error) return res.status(500).json({ error: error.message });
  res.status(201).json(data);
});

app.put("/api/quotes/:quoteId", requireUser, async (req, res) => {
  try {
    const q = req.body || {};

    if (!q.customer_name || !Number.isFinite(Number(q.total_cents)) || Number(q.total_cents) < 0) {
      return res.status(400).json({
        error: "Customer name and a valid non-negative total are required."
      });
    }

    const { data: existing, error: findError } = await supabase
      .from("quotes")
      .select("id, status")
      .eq("id", req.params.quoteId)
      .eq("created_by", req.user.id)
      .maybeSingle();

    if (findError) throw findError;

    if (!existing) {
      return res.status(404).json({ error: "Quote not found." });
    }

    if (existing.status !== "draft") {
      return res.status(409).json({
        error: "Only draft quotes can be edited."
      });
    }

    const updates = {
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
      quote_items: Array.isArray(q.quote_items) ? q.quote_items : [],
      internal_notes: q.internal_notes || null
    };

    const { data, error } = await supabase
      .from("quotes")
      .update(updates)
      .eq("id", req.params.quoteId)
      .eq("created_by", req.user.id)
      .select()
      .single();

    if (error) throw error;

    res.json(data);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});
app.delete("/api/quotes/:quoteId", requireUser, async (req, res) => {
  try {
    const quoteId = req.params.quoteId;

    const { data: quote, error: quoteError } = await supabase
      .from("quotes")
      .select("id, status")
      .eq("id", quoteId)
      .eq("created_by", req.user.id)
      .maybeSingle();

    if (quoteError) throw quoteError;

    if (!quote) {
      return res.status(404).json({ error: "Quote not found." });
    }

    if (String(quote.status).toLowerCase() !== "draft") {
      return res.status(409).json({
        error: "Only draft quotes can be deleted."
      });
    }

    const { data: booking, error: bookingError } = await supabase
      .from("bookings")
      .select("id")
      .eq("quote_id", quoteId)
      .limit(1)
      .maybeSingle();

    if (bookingError) throw bookingError;

    if (booking) {
      return res.status(409).json({
        error: "This quote is connected to a booking and cannot be deleted."
      });
    }

    const { data: deleted, error: deleteError } = await supabase
      .from("quotes")
      .delete()
      .eq("id", quoteId)
      .eq("created_by", req.user.id)
      .eq("status", "draft")
      .select("id")
      .maybeSingle();

    if (deleteError) throw deleteError;

    if (!deleted) {
      return res.status(409).json({
        error: "Quote could not be deleted. It may have changed status."
      });
    }

    res.json({ success: true, message: "Draft quote deleted." });

  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post("/api/quotes/:quoteId/email", requireUser, async (req, res) => {
  try {
    // Retrieve the saved quote belonging to the signed-in user.
    const { data: quote, error: quoteError } = await supabase
      .from("quotes")
      .select("*")
      .eq("id", req.params.quoteId)
      .eq("created_by", req.user.id)
      .maybeSingle();

    if (quoteError) throw quoteError;

    if (!quote) {
      return res.status(404).json({ error: "Quote not found." });
    }

    if (
      typeof quote.customer_email !== "string" ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(quote.customer_email.trim())
    ) {
      return res.status(400).json({
        error: "This quote does not have a valid customer email address."
      });
    }

    // Verify Microsoft 365 is connected.
    const { data: connection, error: connectionError } = await supabase
      .from("microsoft_connections")
      .select("microsoft_email, encrypted_token_cache")
      .eq("owner_user_id", req.user.id)
      .maybeSingle();

    if (connectionError) throw connectionError;

    if (!connection?.encrypted_token_cache || !connection.microsoft_email) {
      return res.status(401).json({
        error: "Microsoft 365 is not connected. Please reconnect."
      });
    }

    const client = createMicrosoftClient(req.user.id);
    const accounts = await client.getTokenCache().getAllAccounts();

    if (!accounts.length) {
      return res.status(401).json({
        error: "Microsoft authorization was not found. Please reconnect."
      });
    }

    const tokenResult = await client.acquireTokenSilent({
      account: accounts[0],
      scopes: ["Mail.Send"]
    });

    // Calculate the standard 20% booking deposit.
    const totalCents = Number(quote.total_cents || 0);
    const depositCents = Math.round(totalCents * 0.20);
    const balanceCents = totalCents - depositCents;

    const money = cents =>
      (Number(cents) / 100).toLocaleString("en-US", {
        style: "currency",
        currency: "USD"
      });

    const eventDate = quote.event_date
      ? new Date(quote.event_date + "T12:00:00").toLocaleDateString("en-US")
      : "To be determined";

    const message = [
      `Hello ${quote.customer_name},`,
      "",
      "Thank you for considering Wandering Spirits for your upcoming event!",
      "",
      "Here is your bartending service quote:",
      "",
      `Quote Number: ${quote.quote_number || "N/A"}`,
      `Event Date: ${eventDate}`,
      `Event Location: ${quote.event_location || "To be determined"}`,
      `Event Type: ${quote.event_type || "Not specified"}`,
      `Guest Count: ${quote.guest_count || "Not specified"}`,
      `Package: ${quote.package_name || "Custom package"}`,
      "",
      `Total Quote: ${money(totalCents)}`,
      `Booking Deposit (20%): ${money(depositCents)}`,
      `Remaining Balance: ${money(balanceCents)}`,
      "",
      "A 20% deposit is required to secure your event date. The remaining balance is due according to your booking agreement.",
      "",
      "Please reply to this email if you have any questions or would like to move forward with your booking.",
      "",
      "We look forward to helping make your event memorable!",
      "",
      "Wandering Spirits",
      "Mobile Bartending Services",
      "www.wanderingspirits.shop"
    ].join("\n");

    const graphResponse = await fetch(
      "https://graph.microsoft.com/v1.0/me/sendMail",
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${tokenResult.accessToken}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          message: {
            subject: `Your Wandering Spirits Quote - ${quote.quote_number || "Event Quote"}`,
            body: {
              contentType: "Text",
              content: message
            },
            attachments: [{"@odata.type":"#microsoft.graph.fileAttachment",name:"Wandering-Spirits-Quote.pdf",contentType:"application/pdf",contentBytes:(await buildWSQuotePDF(quote)).toString("base64")}],
            toRecipients: [
              {
                emailAddress: {
                  address: quote.customer_email.trim()
                }
              }
            ]
          },
          saveToSentItems: true
        })
      }
    );

    if (!graphResponse.ok) {
      const details = await graphResponse.text();
      console.error("Quote email error:", details);

      return res.status(502).json({
        error: "Microsoft could not send the quote email."
      });
    }

    res.json({
      success: true,
      message: `Quote emailed successfully to ${quote.customer_email}.`
    });

  } catch (e) {
    console.error("Email quote error:", e.message);

    res.status(500).json({
      error: "Could not email this quote. Check your Microsoft 365 connection."
    });
  }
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

  
  // Send booking confirmation through Microsoft 365.
  let emailMessage = "Booking created. Confirmation email was not sent.";

  try {
    if (booking.customer_email) {
      const client = createMicrosoftClient(req.user.id);
      const accounts = await client.getTokenCache().getAllAccounts();

      if (accounts.length) {
        const tokenResult = await client.acquireTokenSilent({
          account: accounts[0],
          scopes: ["Mail.Send"]
        });

        const money = cents =>
          (Number(cents || 0) / 100).toLocaleString("en-US", {
            style: "currency",
            currency: "USD"
          });

        const eventDate = booking.event_date
          ? new Date(booking.event_date + "T12:00:00").toLocaleDateString("en-US")
          : "To be determined";

        const message = [
          `Hello ${booking.customer_name},`,
          "",
          "Your event booking with Wandering Spirits is confirmed!",
          "",
          `Event Date: ${eventDate}`,
          `Event Location: ${booking.event_location || "To be determined"}`,
          `Package: ${booking.package_name || "Custom package"}`,
          `Guest Count: ${booking.guest_count || "Not specified"}`,
          "",
          `Total Booking: ${money(booking.total_cents)}`,
          `Deposit Due: ${money(booking.deposit_due_cents)}`,
          `Remaining Balance: ${money(Number(booking.total_cents) - Number(booking.deposit_due_cents))}`,
          "",
          "Thank you for choosing Wandering Spirits. We look forward to being part of your event!",
          "",
          "Wandering Spirits",
          "Mobile Bartending Services",
          "www.wanderingspirits.shop"
        ].join("\n");

        const response = await fetch(
          "https://graph.microsoft.com/v1.0/me/sendMail",
          {
            method: "POST",
            headers: {
              Authorization: `Bearer ${tokenResult.accessToken}`,
              "Content-Type": "application/json"
            },
            body: JSON.stringify({
              message: {
                subject: "Booking Confirmation - Wandering Spirits",
                body: {
                  contentType: "Text",
                  content: message
                },
                toRecipients: [{
                  emailAddress: {
                    address: booking.customer_email
                  }
                }]
              },
              saveToSentItems: true
            })
          }
        );

        if (response.ok) {
          emailMessage = "Booking confirmation email sent.";
        } else {
          console.error("Booking confirmation email failed:", await response.text());
        }
      }
    }
  } catch (emailError) {
    console.error("Booking confirmation email error:", emailError.message);
  }

  res.status(201).json({
    ...booking,
    email_message: emailMessage
  });

});
app.patch("/api/bookings/:bookingId/archive", requireUser, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from("bookings")
      .update({ archived_at: new Date().toISOString() })
      .eq("id", req.params.bookingId)
      .select()
      .single();

    if (error) throw error;

    res.json({ success: true, message: "Booking archived.", booking: data });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.patch("/api/bookings/:bookingId/restore", requireUser, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from("bookings")
      .update({ archived_at: null })
      .eq("id", req.params.bookingId)
      .select()
      .single();

    if (error) throw error;

    res.json({ success: true, message: "Booking restored.", booking: data });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});
app.put("/api/bookings/:bookingId", requireUser, async (req, res) => {
  try {
    const bookingId = req.params.bookingId;

    const allowedFields = [
      "customer_name",
      "customer_email",
      "customer_phone",
      "event_date",
      "event_location",
      "event_type",
      "guest_count",
      "package_name",
      "total_cents"
    ];

    const updates = {};

    for (const field of allowedFields) {
      if (Object.prototype.hasOwnProperty.call(req.body || {}, field)) {
        updates[field] = req.body[field];
      }
    }

    if (Object.keys(updates).length === 0) {
      return res.status(400).json({ error: "No booking details provided." });
    }

    if (updates.customer_name !== undefined && !String(updates.customer_name).trim()) {
      return res.status(400).json({ error: "Customer name is required." });
    }

    if (updates.guest_count !== undefined &&
        (!Number.isInteger(Number(updates.guest_count)) || Number(updates.guest_count) < 1)) {
      return res.status(400).json({ error: "Guest count must be at least 1." });
    }

    if (updates.total_cents !== undefined &&
        (!Number.isInteger(Number(updates.total_cents)) || Number(updates.total_cents) < 0)) {
      return res.status(400).json({ error: "Booking total must be a valid amount." });
    }

    if (updates.event_date === "") {
      updates.event_date = null;
    }

    if (updates.total_cents !== undefined) {
      updates.total_cents = Number(updates.total_cents);
    }

    if (updates.guest_count !== undefined) {
      updates.guest_count = Number(updates.guest_count);
    }

    const { data: booking, error } = await supabase
      .from("bookings")
      .update(updates)
      .eq("id", bookingId)
      .select()
      .single();

    if (error) throw error;

    res.json({
      success: true,
      message: "Booking updated successfully.",
      booking
    });

  } catch (error) {
    res.status(500).json({ error: error.message });
  }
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
            // Claim this payment's confirmation email to prevent duplicates.
            try {
              const { data: claimed, error: claimError } = await supabase
                .from("payments")
                .update({
                  confirmation_email_sent_at: new Date().toISOString()
                })
                .eq("id", record.id)
                .is("confirmation_email_sent_at", null)
                .select()
                .maybeSingle();

              if (claimError) throw claimError;

              if (claimed) {
                const { data: bookingDetails } = await supabase
                  .from("bookings")
                  .select("*")
                  .eq("id", record.booking_id)
                  .single();

                const { data: quote } = await supabase
                  .from("quotes")
                  .select("created_by")
                  .eq("id", bookingDetails?.quote_id)
                  .maybeSingle();

                const ownerId = quote?.created_by;

                if (!ownerId || !bookingDetails?.customer_email) {
                  throw new Error("Booking owner or customer email not found.");
                }

                const { data: connection } = await supabase
                  .from("microsoft_connections")
                  .select("microsoft_email")
                  .eq("owner_user_id", ownerId)
                  .maybeSingle();

                if (!connection?.microsoft_email) {
                  throw new Error("Microsoft 365 is not connected.");
                }

                const client = createMicrosoftClient(ownerId);
                const accounts = await client.getTokenCache().getAllAccounts();

                const account = accounts.find(
                  a => a.username.toLowerCase() ===
                    connection.microsoft_email.toLowerCase()
                );

                if (!account) {
                  throw new Error("Microsoft account authorization not found.");
                }

                const tokenResult = await client.acquireTokenSilent({
                  account,
                  scopes: ["Mail.Send"]
                });

                const money = cents =>
                  (Number(cents || 0) / 100).toLocaleString("en-US", {
                    style: "currency",
                    currency: "USD"
                  });

                const total = Number(bookingDetails.total_cents || 0);
                const remaining = Math.max(0, total - paid);

                const message = [
                  `Hello ${bookingDetails.customer_name},`,
                  "",
                  "Great news! Wandering Spirits has received your payment.",
                  "",
                  `Payment Amount: ${money(record.amount_cents)}`,
                  `Payment Purpose: ${record.purpose || "Booking payment"}`,
                  `Total Booking: ${money(total)}`,
                  `Total Paid: ${money(paid)}`,
                  `Remaining Balance: ${money(remaining)}`,
                  "",
                  `Event Date: ${bookingDetails.event_date || "To be determined"}`,
                  "",
                  "Thank you for choosing Wandering Spirits!",
                  "",
                  "Wandering Spirits",
                  "Mobile Bartending Services",
                  "www.wanderingspirits.shop"
                ].join("\n");

                const emailResponse = await fetch(
                  "https://graph.microsoft.com/v1.0/me/sendMail",
                  {
                    method: "POST",
                    headers: {
                      Authorization: `Bearer ${tokenResult.accessToken}`,
                      "Content-Type": "application/json"
                    },
                    body: JSON.stringify({
                      message: {
                        subject: "Payment Confirmation - Wandering Spirits",
                        body: {
                          contentType: "Text",
                          content: message
                        },
                        toRecipients: [{
                          emailAddress: {
                            address: bookingDetails.customer_email
                          }
                        }]
                      },
                      saveToSentItems: true
                    })
                  }
                );

                if (!emailResponse.ok) {
                  throw new Error(
                    "Microsoft email failed: " + await emailResponse.text()
                  );
                }

                console.log(
                  "Payment confirmation email sent for payment:",
                  record.id
                );
              }
            } catch (emailError) {
              console.error(
                "Payment confirmation email error:",
                emailError.message
              );

              // Allow a later webhook retry to attempt the email again.
              await supabase
                .from("payments")
                .update({ confirmation_email_sent_at: null })
                .eq("id", record.id);
            }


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

app.post("/api/reminders/run", async (req, res) => {
  try {
    const suppliedSecret = req.headers["x-cron-secret"] || "";
    const expectedSecret = process.env.CRON_SECRET || "";

    if (
      !expectedSecret ||
      suppliedSecret.length !== expectedSecret.length ||
      !crypto.timingSafeEqual(
        Buffer.from(suppliedSecret),
        Buffer.from(expectedSecret)
      )
    ) {
      return res.status(401).json({ error: "Unauthorized." });
    }

    // Find the event date exactly 21 days from today (UTC).
    const targetDate = new Date();
    targetDate.setUTCHours(0, 0, 0, 0);
    targetDate.setUTCDate(targetDate.getUTCDate() + 21);

    const eventDate = targetDate.toISOString().slice(0, 10);

    const { data: bookings, error } = await supabase
      .from("bookings")
      .select("*")
      .eq("event_date", eventDate)
      .is("balance_reminder_sent_at", null);

    if (error) throw error;

    let sent = 0;
    let skipped = 0;
    const errors = [];

    for (const booking of bookings || []) {
      let claimed = false;

      try {
        const total = Number(booking.total_cents || 0);
        const paid = Number(booking.amount_paid_cents || 0);
        const remaining = Math.max(0, total - paid);

        if (remaining < 1 || !booking.customer_email) {
          skipped++;
          continue;
        }

        // Claim this reminder so overlapping runs cannot send duplicates.
        const { data: claim, error: claimError } = await supabase
          .from("bookings")
          .update({
            balance_reminder_sent_at: new Date().toISOString()
          })
          .eq("id", booking.id)
          .is("balance_reminder_sent_at", null)
          .select("id")
          .maybeSingle();

        if (claimError) throw claimError;
        if (!claim) {
          skipped++;
          continue;
        }

        claimed = true;

        const { data: quote, error: quoteError } = await supabase
          .from("quotes")
          .select("created_by")
          .eq("id", booking.quote_id)
          .maybeSingle();

        if (quoteError) throw quoteError;
        if (!quote?.created_by) {
          throw new Error("Booking owner not found.");
        }

        const ownerId = quote.created_by;

        const { data: connection, error: connectionError } = await supabase
          .from("microsoft_connections")
          .select("microsoft_email")
          .eq("owner_user_id", ownerId)
          .maybeSingle();

        if (connectionError) throw connectionError;
        if (!connection?.microsoft_email) {
          throw new Error("Microsoft 365 is not connected.");
        }

        const client = createMicrosoftClient(ownerId);
        const accounts = await client.getTokenCache().getAllAccounts();

        const account = accounts.find(
          a => a.username.toLowerCase() ===
            connection.microsoft_email.toLowerCase()
        );

        if (!account) {
          throw new Error("Microsoft authorization not found.");
        }

        const tokenResult = await client.acquireTokenSilent({
          account,
          scopes: ["Mail.Send"]
        });

        // Reuse an existing unpaid balance link when possible.
        const { data: existingPayments, error: paymentsError } = await supabase
          .from("payments")
          .select("*")
          .eq("booking_id", booking.id)
          .eq("purpose", "Remaining balance")
          .eq("status", "link_created")
          .order("created_at", { ascending: false })
          .limit(1);

        if (paymentsError) throw paymentsError;

        let checkoutUrl = existingPayments?.[0]?.checkout_url;

        if (!checkoutUrl) {
          const result = await squareRequest(
            "/v2/online-checkout/payment-links",
            {
              idempotency_key: crypto.randomUUID(),
              quick_pay: {
                name: `Wandering Spirits - Remaining Balance - ${booking.customer_name}`,
                price_money: {
                  amount: remaining,
                  currency: "USD"
                },
                location_id: process.env.SQUARE_LOCATION_ID
              },
              checkout_options: {
                redirect_url: process.env.APP_BASE_URL
              },
              payment_note: `Booking ${booking.id}: Remaining balance`
            }
          );

          const link = result.payment_link;

          const { error: insertError } = await supabase
            .from("payments")
            .insert({
              booking_id: booking.id,
              square_payment_link_id: link.id,
              square_order_id: link.order_id || null,
              checkout_url: link.url,
              amount_cents: remaining,
              purpose: "Remaining balance",
              status: "link_created"
            });

          if (insertError) throw insertError;

          checkoutUrl = link.url;
        }

        const money = cents =>
          (Number(cents || 0) / 100).toLocaleString("en-US", {
            style: "currency",
            currency: "USD"
          });

        const message = [
          `Hello ${booking.customer_name},`,
          "",
          "This is a friendly reminder from Wandering Spirits that your remaining event balance is due 14 days before your event.",
          "",
          `Event Date: ${booking.event_date}`,
          `Total Booking: ${money(total)}`,
          `Amount Paid: ${money(paid)}`,
          `Remaining Balance Due: ${money(remaining)}`,
          "",
          "Please use the secure Square checkout link below to pay your remaining balance:",
          checkoutUrl,
          "",
          "Thank you for choosing Wandering Spirits!",
          "",
          "Wandering Spirits",
          "Mobile Bartending Services",
          "www.wanderingspirits.shop"
        ].join("\n");

        const emailResponse = await fetch(
          "https://graph.microsoft.com/v1.0/me/sendMail",
          {
            method: "POST",
            headers: {
              Authorization: `Bearer ${tokenResult.accessToken}`,
              "Content-Type": "application/json"
            },
            body: JSON.stringify({
              message: {
                subject: "Your Event Balance Reminder - Wandering Spirits",
                body: {
                  contentType: "Text",
                  content: message
                },
                toRecipients: [{
                  emailAddress: {
                    address: booking.customer_email
                  }
                }]
              },
              saveToSentItems: true
            })
          }
        );

        if (!emailResponse.ok) {
          throw new Error(
            "Microsoft email failed: " + await emailResponse.text()
          );
        }

        sent++;
        console.log("Balance reminder sent for booking:", booking.id);

      } catch (bookingError) {
        console.error(
          "Balance reminder failed for booking:",
          booking.id,
          bookingError.message
        );

        if (claimed) {
          await supabase
            .from("bookings")
            .update({ balance_reminder_sent_at: null })
            .eq("id", booking.id);
        }

        errors.push({
          booking_id: booking.id,
          error: bookingError.message
        });
      }
    }

    res.json({
      success: true,
      event_date_checked: eventDate,
      reminders_sent: sent,
      skipped,
      errors
    });

  } catch (error) {
    console.error("Balance reminder job error:", error.message);
    res.status(500).json({ error: "Balance reminder job failed." });
  }
});

app.post("/api/microsoft/email-quote/:quoteId", requireUser, async (req, res) => {
  try {
    // Retrieve the saved quote belonging to the signed-in user.
    const { data: quote, error: quoteError } = await supabase
      .from("quotes")
      .select("*")
      .eq("id", req.params.quoteId)
      .eq("created_by", req.user.id)
      .single();

    if (quoteError || !quote) {
      return res.status(404).json({ error: "Saved quote not found." });
    }

    if (
      !quote.customer_email ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(quote.customer_email)
    ) {
      return res.status(400).json({
        error: "This quote does not have a valid customer email address."
      });
    }

    // Retrieve the connected Microsoft account.
    const { data: connection, error: connectionError } = await supabase
      .from("microsoft_connections")
      .select("microsoft_email, encrypted_token_cache")
      .eq("owner_user_id", req.user.id)
      .maybeSingle();

    if (connectionError) throw connectionError;

    if (!connection?.encrypted_token_cache || !connection.microsoft_email) {
      return res.status(401).json({
        error: "Microsoft 365 is not connected. Please reconnect."
      });
    }

    const client = createMicrosoftClient(req.user.id);
    const accounts = await client.getTokenCache().then(cache =>
      cache.getAllAccounts()
    );

    const account = accounts.find(
      a => a.username.toLowerCase() === connection.microsoft_email.toLowerCase()
    );

    if (!account) {
      return res.status(401).json({
        error: "Microsoft authorization was not found. Please reconnect."
      });
    }

    const tokenResult = await client.acquireTokenSilent({
      account,
      scopes: ["Mail.Send"]
    });

    // Use the same 20% deposit rule as booking creation.
    const totalCents = Number(quote.total_cents || 0);
    const depositCents = Math.round(totalCents * 0.20);
    const balanceCents = totalCents - depositCents;

    const money = cents =>
      (cents / 100).toLocaleString("en-US", {
        style: "currency",
        currency: "USD"
      });

    const eventDate = quote.event_date
      ? new Date(quote.event_date + "T00:00:00").toLocaleDateString("en-US")
      : "To be determined";

    const subject = `Your Wandering Spirits Quote - ${quote.quote_number}`;

    const message = [
      `Hello ${quote.customer_name},`,
      "",
      "Thank you for considering Wandering Spirits for your event!",
      "We are pleased to provide your mobile bartending quote.",
      "",
      `Quote Number: ${quote.quote_number}`,
      `Event Date: ${eventDate}`,
      `Event Location: ${quote.event_location || "To be determined"}`,
      `Event Type: ${quote.event_type || "Not specified"}`,
      `Package: ${quote.package_name || "Custom package"}`,
      `Guest Count: ${quote.guest_count || "To be determined"}`,
      "",
      `TOTAL QUOTE: ${money(totalCents)}`,
      "",
      "BOOKING PAYMENT DETAILS",
      `Deposit if accepted (20%): ${money(depositCents)}`,
      `Remaining balance: ${money(balanceCents)}`,
      "",
      "The deposit is due upon acceptance to secure your event date. The remaining balance is due according to your booking agreement.",
      "",
      "Please reply to this email with any questions or to move forward with your booking.",
      "",
      "Thank you for choosing Wandering Spirits!",
      "",
      "Wandering Spirits",
      "Mobile Bartending Service",
      "www.wanderingspirits.shop"
    ].join("\n");

    const graphResponse = await fetch(
      "https://graph.microsoft.com/v1.0/me/sendMail",
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${tokenResult.accessToken}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          message: {
            subject,
            body: {
              contentType: "Text",
              content: message
            },
            attachments: [{"@odata.type":"#microsoft.graph.fileAttachment",name:"Wandering-Spirits-Quote.pdf",contentType:"application/pdf",contentBytes:(await buildWSQuotePDF(quote)).toString("base64")}],
            toRecipients: [
              {
                emailAddress: {
                  address: quote.customer_email
                }
              }
            ]
          },
          saveToSentItems: true
        })
      }
    );

    if (!graphResponse.ok) {
      const details = await graphResponse.text();
      console.error("Quote email Graph error:", details);

      return res.status(502).json({
        error: "Microsoft could not send the quote email."
      });
    }

    res.json({
      success: true,
      message: `Quote emailed successfully to ${quote.customer_email}.`
    });

  } catch (e) {
    console.error("Quote email error:", e.message);

    res.status(500).json({
      error: "Could not send quote email. Check your Microsoft 365 connection."
    });
  }
});

app.post("/api/microsoft/send-test", requireUser, async (req, res) => {
  try {
    const { to, subject, body } = req.body || {};

    if (
      typeof to !== "string" ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(to.trim()) ||
      typeof subject !== "string" ||
      !subject.trim() ||
      typeof body !== "string" ||
      !body.trim()
    ) {
      return res.status(400).json({
        error: "Enter a valid recipient, subject, and message."
      });
    }

    const { data: connection, error } = await supabase
      .from("microsoft_connections")
      .select("microsoft_email, encrypted_token_cache")
      .eq("owner_user_id", req.user.id)
      .maybeSingle();

    if (error) throw error;

    if (!connection?.encrypted_token_cache || !connection.microsoft_email) {
      return res.status(401).json({
        error: "Microsoft 365 is not connected. Please reconnect."
      });
    }

    const client = createMicrosoftClient(req.user.id);
   const accounts = await client.getTokenCache().getAllAccounts();

    if (!accounts.length) {
      return res.status(401).json({
        error: "Microsoft authorization was not found. Please reconnect."
      });
    }

    const tokenResult = await client.acquireTokenSilent({
      account: accounts[0],
      scopes: ["Mail.Send"]
    });

    const graphResponse = await fetch(
      "https://graph.microsoft.com/v1.0/me/sendMail",
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${tokenResult.accessToken}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          message: {
            subject: subject.trim(),
            body: {
              contentType: "Text",
              content: body.trim()
            },
            toRecipients: [
              {
                emailAddress: {
                  address: to.trim()
                }
              }
            ]
          },
          saveToSentItems: true
        })
      }
    );

    if (!graphResponse.ok) {
      const details = await graphResponse.text();
      console.error("Microsoft Graph send error:", details);
      return res.status(502).json({
        error: "Microsoft could not send the email. Please check the connection."
      });
    }

    res.json({ success: true, message: "Test email sent successfully." });

  } catch (e) {
    console.error("Microsoft email error:", e.message);

    res.status(500).json({
      error: "Could not send email. You may need to reconnect Microsoft 365."
    });
  }
});

app.get("/api/microsoft/status", requireUser, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from("microsoft_connections")
      .select("microsoft_email")
      .eq("owner_user_id", req.user.id)
      .maybeSingle();

    if (error) throw error;

    res.json({
      connected: Boolean(data?.microsoft_email),
      email: data?.microsoft_email || null
    });
  } catch (e) {
    res.status(500).json({ error: "Could not check Outlook connection." });
  }
});

app.post("/api/microsoft/connect", requireUser, async (req, res) => {
  try {
    const required = [
      "MS_CLIENT_ID",
      "MS_TENANT_ID",
      "MS_CLIENT_SECRET",
      "MS_REDIRECT_URI",
      "MS_TOKEN_ENCRYPTION_KEY"
    ];

    if (required.some(key => !process.env[key])) {
      return res.status(500).json({
        error: "Microsoft configuration is incomplete."
      });
    }

    const state = crypto.randomBytes(32).toString("hex");
    const stateHash = crypto.createHash("sha256")
      .update(state)
      .digest("hex");

    await supabase
      .from("microsoft_oauth_states")
      .delete()
      .lt("expires_at", new Date().toISOString());

    const { error } = await supabase
      .from("microsoft_oauth_states")
      .insert({
        state_hash: stateHash,
        owner_user_id: req.user.id,
        expires_at: new Date(Date.now() + 10 * 60 * 1000).toISOString()
      });

    if (error) throw error;

    const client = createMicrosoftClient(req.user.id);

    const authUrl = await client.getAuthCodeUrl({
      scopes: ["User.Read", "Mail.Send"],
      redirectUri: process.env.MS_REDIRECT_URI,
      state,
      prompt: "select_account"
    });

    res.json({ auth_url: authUrl });
  } catch (e) {
    console.error("Microsoft connection start error:", e.message);
    res.status(500).json({
      error: "Could not start Microsoft authorization."
    });
  }
});

app.get("/auth/microsoft/callback", async (req, res) => {
  try {
    const { code, state } = req.query;

    if (typeof code !== "string" || typeof state !== "string") {
      return res.redirect("/?microsoft=error");
    }

    const stateHash = crypto.createHash("sha256")
      .update(state)
      .digest("hex");

    const { data: savedState, error: stateError } = await supabase
      .from("microsoft_oauth_states")
      .select("*")
      .eq("state_hash", stateHash)
      .gt("expires_at", new Date().toISOString())
      .maybeSingle();

    if (stateError || !savedState) {
      return res.redirect("/?microsoft=error");
    }

    await supabase
      .from("microsoft_oauth_states")
      .delete()
      .eq("state_hash", stateHash);

    const client = createMicrosoftClient(savedState.owner_user_id);

    const result = await client.acquireTokenByCode({
      code,
      scopes: ["User.Read", "Mail.Send"],
      redirectUri: process.env.MS_REDIRECT_URI
    });

    const microsoftEmail = result.account?.username;

    if (!microsoftEmail) {
      throw new Error("Microsoft account email was not returned.");
    }

    const { error } = await supabase
      .from("microsoft_connections")
      .update({
        microsoft_email: microsoftEmail,
        updated_at: new Date().toISOString()
      })
      .eq("owner_user_id", savedState.owner_user_id);

    if (error) throw error;

    res.redirect("/?microsoft=connected");
  } catch (e) {
    console.error("Microsoft callback error:", e.message);
    res.redirect("/?microsoft=error");
  }
});

app.get('/{*splat}', (_req, res) => res.sendFile(process.cwd() + "/public/index.html"));
const port = Number(process.env.PORT || 3000);
app.listen(port, () => console.log(`Wandering Spirits Manager listening on ${port}`));
