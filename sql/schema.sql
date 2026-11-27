-- Run in the Supabase SQL Editor.
create extension if not exists pgcrypto;

create table if not exists public.customers (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  email text,
  phone text,
  notes text,
  created_at timestamptz not null default now()
);

create table if not exists public.quotes (
  id uuid primary key default gen_random_uuid(),
  quote_number text unique not null,
  customer_name text not null,
  customer_email text,
  customer_phone text,
  event_date date,
  event_location text,
  event_type text,
  guest_count integer not null default 0,
  package_name text not null,
  total_cents bigint not null check (total_cents >= 0),
  estimated_cost_cents bigint not null default 0,
  internal_notes text,
  status text not null default 'quote',
  created_by uuid references auth.users(id),
  created_at timestamptz not null default now()
);

create table if not exists public.bookings (
  id uuid primary key default gen_random_uuid(),
  quote_id uuid references public.quotes(id) on delete set null,
  customer_name text not null,
  event_date date,
  total_cents bigint not null check (total_cents >= 0),
  deposit_due_cents bigint not null default 0,
  amount_paid_cents bigint not null default 0,
  status text not null default 'booked',
  created_at timestamptz not null default now()
);

create table if not exists public.payments (
  id uuid primary key default gen_random_uuid(),
  booking_id uuid not null references public.bookings(id) on delete cascade,
  square_payment_link_id text,
  square_order_id text,
  square_payment_id text,
  checkout_url text,
  amount_cents bigint not null check (amount_cents > 0),
  purpose text not null default 'Booking payment',
  status text not null default 'link_created',
  paid_at timestamptz,
  created_at timestamptz not null default now()
);

alter table public.customers enable row level security;
alter table public.quotes enable row level security;
alter table public.bookings enable row level security;
alter table public.payments enable row level security;

-- No public/anon policies. The server uses the service-role key after validating
-- the signed-in user's Supabase Auth session. Never expose that key in a browser.
