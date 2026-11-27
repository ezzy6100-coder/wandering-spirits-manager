# Wandering Spirits Business Manager — cloud/Square starter

This is a deployment starter, not a live hosted application. It provides:
- Express server and Supabase Auth validation
- Cloud database schema for customers, quotes, bookings, and payments
- Square-hosted payment-link creation for a booking payment or balance
- Square payment webhook signature verification and basic payment status sync
- Starter login page and integration health check

## 1. Create the Supabase project
1. Create a project at https://supabase.com.
2. Open SQL Editor and run `sql/schema.sql`.
3. In Project Settings → API, copy the Project URL, anon/publishable key, and service-role key.
4. In Authentication settings, configure allowed signup/email-confirmation behavior.
5. Keep the service-role key secret. It is server-only.

## 2. Create Square developer credentials
1. Open https://developer.squareup.com/apps and create an application.
2. Start in Sandbox and copy the Sandbox access token and location ID.
3. Add a webhook subscription for `payment.created` and `payment.updated`.
4. Set the notification URL to `https://YOUR_PUBLIC_DOMAIN/api/square/webhook`.
5. Copy the webhook signature key.
6. Do not paste access tokens or signature keys into chat, email, or the frontend.

Official Square docs:
- Checkout/payment links: https://developer.squareup.com/docs/checkout-api
- Create payment link: https://developer.squareup.com/reference/square/checkout-api/create-payment-link
- Webhooks: https://developer.squareup.com/docs/webhooks/overview

## 3. Configure and run
1. Copy `.env.example` to `.env` and fill in your own values.
2. Use `SQUARE_ENVIRONMENT=sandbox` until test payments are confirmed.
3. Set `APP_BASE_URL` to the deployed app URL.
4. Set `SQUARE_WEBHOOK_NOTIFICATION_URL` to the exact public webhook URL registered in Square.
5. Install and run:
   ```
   npm install
   npm start
   ```
6. Open the site, enter Supabase URL + anon key, and create/sign into an Auth account.

## 4. Deploy
Deploy this Node app to a Node-compatible host such as Railway. Add every `.env` value in the host's server-side environment settings. Configure a persistent HTTPS domain before registering the Square webhook.

## 5. API flow
- `POST /api/quotes` — authenticated quote creation; amounts are integer cents.
- `POST /api/bookings/from-quote/:quoteId` — convert quote to booking.
- `POST /api/square/payment-link` — authenticated Square checkout link for a booking.
- `POST /api/square/webhook` — verifies Square HMAC signature and updates payment/booking state.
- `GET /api/customers|quotes|bookings|payments` — authenticated list endpoints.

The front-end is intentionally a setup/login shell. The complete quote builder, customer screens, PDF proposal, and booking workflow need to be connected to these APIs and tested against your actual pricing and Square sandbox before taking real customer payments.

## Important production checklist
- Add owner-only authorization and account-level data isolation before storing real customer records.
- Add webhook event de-duplication and reconciliation against Square's Payments API.
- Add customer consent, privacy notice, data retention, backups, and audit logging.
- Test partial payments, duplicate webhook deliveries, refunds, cancellations, and failed payments.
- Switch to Square production credentials only after end-to-end sandbox testing.
- Never store card numbers or CVV in this application.
