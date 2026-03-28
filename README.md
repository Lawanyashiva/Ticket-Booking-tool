# taski — Ticket Booking + Wallet + Admin System

A full-stack ticket booking app built as a single Cloudflare Worker.

## Features
- **Auth**: JWT-based signup/login (user + admin roles)
- **Wallet**: Credit/debit in paise (integer), transaction ledger
- **Events**: Browse events, visual seat map, 5-min reservation with auto-expiry
- **Booking**: Reserve → Pay (atomic wallet debit) → Confirm with idempotency keys
- **Admin**: Create/delete events, monitor bookings, cancel + refund, view transactions/users
- **Edge cases**: Concurrency-safe, no double booking, expired reservation detection, retry-safe APIs

## Deploy in ~2 minutes

### Prerequisites
```bash
npm install -g wrangler
wrangler login
```

### Step 1 — Create KV namespace
```bash
wrangler kv namespace create taski_db
```
Copy the `id` from the output.

### Step 2 — Update wrangler.toml
Replace `PLACEHOLDER_KV_ID` in `wrangler.toml` with your KV namespace id.

### Step 3 — Deploy
```bash
wrangler deploy
```

Your live URL will be: `https://taski-booking.<your-subdomain>.workers.dev`

## Demo Credentials
Auto-seeded on first visit:
- **Admin**: admin@taski.com / admin123
- **User**: demo@taski.com / demo123 (pre-loaded with ₹500 wallet balance)

## Design Decisions
- **Single Worker**: Backend API + Frontend HTML in one file — zero cold start, global edge deployment
- **Cloudflare KV**: Persistent key-value store; keys namespaced as `user:id`, `event:id`, `seat:eventId:seatId`, `booking:id`, `txn:userId:txnId`
- **Integer amounts**: All money stored in paise (1/100 of ₹) to avoid floating point errors
- **JWT**: Stateless auth signed with HMAC-SHA256 via Web Crypto API
- **Idempotency**: Booking endpoint accepts `Idempotency-Key` header; duplicate calls return cached result
- **Reservation expiry**: Checked and released on every event detail load (lazy expiry)
- **Atomicity**: KV doesn't support transactions, so the booking flow does: validate → debit wallet → mark seats BOOKED — all in sequence; if any step fails, error is returned and seat stays reserved until TTL expires

## API Reference

### Auth
- `POST /api/auth/signup` — `{ name, email, password }`
- `POST /api/auth/login` — `{ email, password }`

### Wallet
- `GET /api/wallet` — balance + transactions
- `POST /api/wallet/add` — `{ amount: <paise> }`

### Events
- `GET /api/events` — list all
- `GET /api/events/:id` — detail + seats
- `POST /api/events/:id/reserve` — `{ seatIds: [] }` (auth)
- `POST /api/events/:id/book` — `{ seatIds: [] }` + `Idempotency-Key` header (auth)

### Bookings
- `GET /api/bookings` — user's bookings (auth)

### Admin (admin role required)
- `POST /api/admin/events` — create event
- `DELETE /api/admin/events/:id` — delete event
- `GET /api/admin/bookings` — all bookings, filterable
- `GET /api/admin/transactions` — all transactions
- `GET /api/admin/users` — all users
- `POST /api/admin/bookings/:id/cancel` — cancel + refund
- `POST /api/admin/seed` — seed demo data (public)
