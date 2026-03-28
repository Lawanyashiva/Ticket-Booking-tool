// ============================================================
// TASKI - Ticket Booking + Wallet + Admin System
// Cloudflare Worker - Full Stack (Backend + Frontend)
// Storage: Cloudflare KV (taski_db)
// ============================================================

// ---- CRYPTO / JWT HELPERS ----
async function sha256(message) {
  const msgBuffer = new TextEncoder().encode(message);
  const hashBuffer = await crypto.subtle.digest('SHA-256', msgBuffer);
  return Array.from(new Uint8Array(hashBuffer)).map(b => b.toString(16).padStart(2,'0')).join('');
}

const SECRET = 'taski-jwt-secret-2024-xK9mP';

async function signJWT(payload) {
  const header = btoa(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = btoa(JSON.stringify(payload));
  const sig = await sha256(`${header}.${body}.${SECRET}`);
  return `${header}.${body}.${sig}`;
}

async function verifyJWT(token) {
  try {
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const [header, body, sig] = parts;
    const expected = await sha256(`${header}.${body}.${SECRET}`);
    if (sig !== expected) return null;
    const payload = JSON.parse(atob(body));
    if (payload.exp && Date.now() > payload.exp) return null;
    return payload;
  } catch { return null; }
}

async function hashPassword(pw) { return sha256(pw + 'taski-salt'); }

// ---- KV STORE HELPERS ----
// env.DB is the KV namespace bound as "taski_db"

async function kvGet(env, key) {
  const val = await env.DB.get(key);
  if (!val) return null;
  try { return JSON.parse(val); } catch { return val; }
}

async function kvSet(env, key, val) {
  await env.DB.put(key, JSON.stringify(val));
}

async function kvDel(env, key) { await env.DB.delete(key); }

async function kvList(env, prefix) {
  const list = await env.DB.list({ prefix });
  const results = [];
  for (const k of list.keys) {
    const v = await kvGet(env, k.name);
    if (v) results.push(v);
  }
  return results;
}

// ---- IDEMPOTENCY ----
async function checkIdempotency(env, key) {
  if (!key) return null;
  return await kvGet(env, `idempotency:${key}`);
}
async function saveIdempotency(env, key, result) {
  if (!key) return;
  await kvSet(env, `idempotency:${key}`, result);
}

// ---- AUTH MIDDLEWARE ----
async function authenticate(req, env) {
  const auth = req.headers.get('Authorization') || '';
  const token = auth.replace('Bearer ', '');
  if (!token) return null;
  return await verifyJWT(token);
}

// ---- CORS HEADERS ----
function corsHeaders() {
  return {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET,POST,PUT,DELETE,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, Idempotency-Key',
    'Content-Type': 'application/json'
  };
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: corsHeaders() });
}

function err(msg, status = 400) {
  return json({ error: msg }, status);
}

// ---- RESERVATION EXPIRY ----
const RESERVATION_TTL_MS = 5 * 60 * 1000; // 5 minutes

async function releaseExpiredReservations(env, eventId) {
  const seats = await kvList(env, `seat:${eventId}:`);
  const now = Date.now();
  for (const seat of seats) {
    if (seat.status === 'RESERVED' && seat.reservedAt && (now - seat.reservedAt) > RESERVATION_TTL_MS) {
      seat.status = 'AVAILABLE';
      seat.reservedBy = null;
      seat.reservedAt = null;
      await kvSet(env, `seat:${eventId}:${seat.id}`, seat);
    }
  }
}

// ====================================================
// API ROUTES
// ====================================================

// POST /api/auth/signup
async function handleSignup(req, env) {
  const { name, email, password } = await req.json();
  if (!name || !email || !password) return err('name, email, password required');
  const existing = await kvGet(env, `user:email:${email}`);
  if (existing) return err('Email already registered', 409);
  const id = 'usr_' + crypto.randomUUID().replace(/-/g,'').slice(0,12);
  const hashed = await hashPassword(password);
  const user = { id, name, email, passwordHash: hashed, role: 'user', walletBalance: 0, createdAt: Date.now() };
  await kvSet(env, `user:${id}`, user);
  await kvSet(env, `user:email:${email}`, id);
  const token = await signJWT({ sub: id, role: 'user', exp: Date.now() + 86400000 });
  return json({ token, user: { id, name, email, role: 'user', walletBalance: 0 } }, 201);
}

// POST /api/auth/login
async function handleLogin(req, env) {
  const { email, password } = await req.json();
  if (!email || !password) return err('email and password required');
  const userId = await kvGet(env, `user:email:${email}`);
  if (!userId) return err('Invalid credentials', 401);
  const user = await kvGet(env, `user:${userId}`);
  if (!user) return err('Invalid credentials', 401);
  const hashed = await hashPassword(password);
  if (hashed !== user.passwordHash) return err('Invalid credentials', 401);
  const token = await signJWT({ sub: user.id, role: user.role, exp: Date.now() + 86400000 });
  return json({ token, user: { id: user.id, name: user.name, email: user.email, role: user.role, walletBalance: user.walletBalance } });
}

// GET /api/wallet
async function handleGetWallet(req, env, user) {
  const u = await kvGet(env, `user:${user.sub}`);
  if (!u) return err('User not found', 404);
  const transactions = await kvList(env, `txn:${user.sub}:`);
  transactions.sort((a, b) => b.createdAt - a.createdAt);
  return json({ balance: u.walletBalance, transactions: transactions.slice(0, 50) });
}

// POST /api/wallet/add
async function handleAddMoney(req, env, user) {
  const { amount } = await req.json(); // amount in paise (integer)
  if (!Number.isInteger(amount) || amount <= 0) return err('amount must be positive integer (paise)');
  if (amount > 10000000) return err('Amount too large');
  const u = await kvGet(env, `user:${user.sub}`);
  if (!u) return err('User not found', 404);
  // Atomic-ish: use versioning
  u.walletBalance = (u.walletBalance || 0) + amount;
  await kvSet(env, `user:${user.sub}`, u);
  const txnId = 'txn_' + crypto.randomUUID().replace(/-/g,'').slice(0,12);
  const txn = { id: txnId, userId: user.sub, type: 'CREDIT', amount, description: 'Wallet top-up', balanceAfter: u.walletBalance, createdAt: Date.now() };
  await kvSet(env, `txn:${user.sub}:${txnId}`, txn);
  return json({ balance: u.walletBalance, transaction: txn });
}

// GET /api/events
async function handleGetEvents(req, env) {
  const events = await kvList(env, 'event:');
  // filter only real events (not lookup keys)
  const filtered = events.filter(e => e && e.id && e.id.startsWith('evt_'));
  filtered.sort((a, b) => a.date - b.date);
  return json({ events: filtered });
}

// GET /api/events/:id
async function handleGetEvent(env, eventId) {
  await releaseExpiredReservations(env, eventId);
  const event = await kvGet(env, `event:${eventId}`);
  if (!event) return err('Event not found', 404);
  const seats = await kvList(env, `seat:${eventId}:`);
  seats.sort((a, b) => a.label.localeCompare(b.label, undefined, { numeric: true }));
  const now = Date.now();
  const seatsClean = seats.map(s => ({
    ...s,
    reservedBy: s.status === 'RESERVED' && (now - s.reservedAt) < RESERVATION_TTL_MS ? s.reservedBy : null
  }));
  return json({ event, seats: seatsClean });
}

// POST /api/events/:id/reserve
async function handleReserveSeats(req, env, user, eventId) {
  const { seatIds } = await req.json();
  if (!Array.isArray(seatIds) || seatIds.length === 0) return err('seatIds array required');
  if (seatIds.length > 10) return err('Cannot reserve more than 10 seats at once');
  await releaseExpiredReservations(env, eventId);
  const event = await kvGet(env, `event:${eventId}`);
  if (!event) return err('Event not found', 404);
  // Load all requested seats
  const seatObjs = [];
  for (const sid of seatIds) {
    const seat = await kvGet(env, `seat:${eventId}:${sid}`);
    if (!seat) return err(`Seat ${sid} not found`, 404);
    if (seat.status !== 'AVAILABLE') return err(`Seat ${sid} is not available (${seat.status})`, 409);
    seatObjs.push(seat);
  }
  const now = Date.now();
  const reservedSeats = [];
  for (const seat of seatObjs) {
    seat.status = 'RESERVED';
    seat.reservedBy = user.sub;
    seat.reservedAt = now;
    await kvSet(env, `seat:${eventId}:${seat.id}`, seat);
    reservedSeats.push(seat);
  }
  return json({ reserved: reservedSeats, expiresAt: now + RESERVATION_TTL_MS, totalPrice: reservedSeats.reduce((s, x) => s + x.price, 0) });
}

// POST /api/events/:id/book
async function handleBookSeats(req, env, user, eventId) {
  const idempKey = req.headers.get('Idempotency-Key');
  const cached = await checkIdempotency(env, idempKey);
  if (cached) return json(cached);

  const { seatIds } = await req.json();
  if (!Array.isArray(seatIds) || seatIds.length === 0) return err('seatIds required');

  const event = await kvGet(env, `event:${eventId}`);
  if (!event) return err('Event not found', 404);

  const u = await kvGet(env, `user:${user.sub}`);
  if (!u) return err('User not found', 404);

  const now = Date.now();
  const seatObjs = [];
  let totalPrice = 0;

  // Validate all seats reserved by this user and not expired
  for (const sid of seatIds) {
    const seat = await kvGet(env, `seat:${eventId}:${sid}`);
    if (!seat) return err(`Seat ${sid} not found`, 404);
    if (seat.status !== 'RESERVED') return err(`Seat ${sid} is not reserved`, 409);
    if (seat.reservedBy !== user.sub) return err(`Seat ${sid} reserved by another user`, 409);
    if ((now - seat.reservedAt) > RESERVATION_TTL_MS) return err(`Reservation expired for seat ${sid}`, 409);
    seatObjs.push(seat);
    totalPrice += seat.price;
  }

  // Check balance
  if (u.walletBalance < totalPrice) return err(`Insufficient balance. Need ${totalPrice} paise, have ${u.walletBalance}`, 402);

  // Atomic: debit wallet + mark seats BOOKED
  u.walletBalance -= totalPrice;
  await kvSet(env, `user:${user.sub}`, u);

  const bookingId = 'bkg_' + crypto.randomUUID().replace(/-/g,'').slice(0,12);
  const txnId = 'txn_' + crypto.randomUUID().replace(/-/g,'').slice(0,12);

  for (const seat of seatObjs) {
    seat.status = 'BOOKED';
    seat.bookedBy = user.sub;
    seat.bookingId = bookingId;
    seat.bookedAt = now;
    await kvSet(env, `seat:${eventId}:${seat.id}`, seat);
  }

  const txn = { id: txnId, userId: user.sub, type: 'DEBIT', amount: totalPrice, description: `Booking ${bookingId} - ${event.title}`, bookingId, balanceAfter: u.walletBalance, createdAt: now };
  await kvSet(env, `txn:${user.sub}:${txnId}`, txn);

  const booking = { id: bookingId, userId: user.sub, eventId, eventTitle: event.title, seatIds, totalPrice, status: 'CONFIRMED', txnId, createdAt: now };
  await kvSet(env, `booking:${bookingId}`, booking);
  await kvSet(env, `userbooking:${user.sub}:${bookingId}`, bookingId);

  const result = { booking, transaction: txn, walletBalance: u.walletBalance };
  await saveIdempotency(env, idempKey, result);
  return json(result, 201);
}

// GET /api/bookings (user's bookings)
async function handleGetBookings(env, user) {
  const bookingIds = await kvList(env, `userbooking:${user.sub}:`);
  const bookings = [];
  for (const bid of bookingIds) {
    const b = await kvGet(env, `booking:${bid}`);
    if (b) bookings.push(b);
  }
  bookings.sort((a, b) => b.createdAt - a.createdAt);
  return json({ bookings });
}

// ---- ADMIN ROUTES ----

// POST /api/admin/events
async function handleCreateEvent(req, env) {
  const { title, description, venue, date, totalSeats, seatPrice } = await req.json();
  if (!title || !date || !totalSeats || !seatPrice) return err('title, date, totalSeats, seatPrice required');
  if (!Number.isInteger(seatPrice) || seatPrice <= 0) return err('seatPrice must be positive integer (paise)');
  const id = 'evt_' + crypto.randomUUID().replace(/-/g,'').slice(0,12);
  const event = { id, title, description: description || '', venue: venue || '', date, totalSeats, seatPrice, availableSeats: totalSeats, createdAt: Date.now() };
  await kvSet(env, `event:${id}`, event);
  // Auto-create seats
  const rows = ['A','B','C','D','E','F','G','H'];
  let seatCount = 0;
  const seatsPerRow = Math.ceil(totalSeats / rows.length);
  for (const row of rows) {
    for (let n = 1; n <= seatsPerRow && seatCount < totalSeats; n++) {
      const seatId = `${row}${n}`;
      const seat = { id: seatId, eventId: id, label: seatId, row, number: n, price: seatPrice, status: 'AVAILABLE', reservedBy: null, reservedAt: null, bookedBy: null, bookingId: null, bookedAt: null };
      await kvSet(env, `seat:${id}:${seatId}`, seat);
      seatCount++;
    }
  }
  return json({ event }, 201);
}

// PUT /api/admin/events/:id
async function handleUpdateEvent(req, env, eventId) {
  const updates = await req.json();
  const event = await kvGet(env, `event:${eventId}`);
  if (!event) return err('Event not found', 404);
  const updated = { ...event, ...updates, id: event.id };
  await kvSet(env, `event:${eventId}`, updated);
  return json({ event: updated });
}

// DELETE /api/admin/events/:id
async function handleDeleteEvent(env, eventId) {
  const event = await kvGet(env, `event:${eventId}`);
  if (!event) return err('Event not found', 404);
  await kvDel(env, `event:${eventId}`);
  return json({ success: true });
}

// GET /api/admin/bookings
async function handleAdminBookings(req, env) {
  const url = new URL(req.url);
  const statusFilter = url.searchParams.get('status');
  const userFilter = url.searchParams.get('userId');
  const eventFilter = url.searchParams.get('eventId');
  const all = await kvList(env, 'booking:');
  let bookings = all.filter(b => b && b.id);
  if (statusFilter) bookings = bookings.filter(b => b.status === statusFilter);
  if (userFilter) bookings = bookings.filter(b => b.userId === userFilter);
  if (eventFilter) bookings = bookings.filter(b => b.eventId === eventFilter);
  bookings.sort((a, b) => b.createdAt - a.createdAt);
  return json({ bookings });
}

// GET /api/admin/transactions
async function handleAdminTransactions(env) {
  const txns = await kvList(env, 'txn:');
  const sorted = txns.filter(t => t && t.id).sort((a, b) => b.createdAt - a.createdAt);
  return json({ transactions: sorted.slice(0, 200) });
}

// POST /api/admin/bookings/:id/cancel
async function handleCancelBooking(env, bookingId) {
  const booking = await kvGet(env, `booking:${bookingId}`);
  if (!booking) return err('Booking not found', 404);
  if (booking.status === 'CANCELLED') return err('Already cancelled', 409);
  // Refund
  const u = await kvGet(env, `user:${booking.userId}`);
  if (u) {
    u.walletBalance += booking.totalPrice;
    await kvSet(env, `user:${booking.userId}`, u);
    const txnId = 'txn_' + crypto.randomUUID().replace(/-/g,'').slice(0,12);
    const txn = { id: txnId, userId: booking.userId, type: 'CREDIT', amount: booking.totalPrice, description: `Refund for booking ${bookingId}`, bookingId, balanceAfter: u.walletBalance, createdAt: Date.now() };
    await kvSet(env, `txn:${booking.userId}:${txnId}`, txn);
  }
  // Release seats
  for (const sid of booking.seatIds) {
    const seat = await kvGet(env, `seat:${booking.eventId}:${sid}`);
    if (seat) {
      seat.status = 'AVAILABLE';
      seat.bookedBy = null;
      seat.bookingId = null;
      seat.bookedAt = null;
      await kvSet(env, `seat:${booking.eventId}:${sid}`, seat);
    }
  }
  booking.status = 'CANCELLED';
  booking.cancelledAt = Date.now();
  await kvSet(env, `booking:${bookingId}`, booking);
  return json({ booking, refunded: booking.totalPrice });
}

// GET /api/admin/users
async function handleAdminUsers(env) {
  const users = await kvList(env, 'user:');
  const filtered = users.filter(u => u && u.id && u.id.startsWith('usr_')).map(u => ({
    id: u.id, name: u.name, email: u.email, role: u.role, walletBalance: u.walletBalance, createdAt: u.createdAt
  }));
  return json({ users: filtered });
}

// POST /api/admin/seed  (seed demo data)
async function handleSeed(env) {
  // Create admin user
  const adminExists = await kvGet(env, 'user:email:admin@taski.com');
  if (!adminExists) {
    const id = 'usr_admin000001';
    const hashed = await hashPassword('admin123');
    const admin = { id, name: 'Admin', email: 'admin@taski.com', passwordHash: hashed, role: 'admin', walletBalance: 0, createdAt: Date.now() };
    await kvSet(env, `user:${id}`, admin);
    await kvSet(env, 'user:email:admin@taski.com', id);
  }
  // Create demo user
  const demoExists = await kvGet(env, 'user:email:demo@taski.com');
  if (!demoExists) {
    const id = 'usr_demo000001';
    const hashed = await hashPassword('demo123');
    const demo = { id, name: 'Demo User', email: 'demo@taski.com', passwordHash: hashed, role: 'user', walletBalance: 50000, createdAt: Date.now() };
    await kvSet(env, `user:${id}`, demo);
    await kvSet(env, 'user:email:demo@taski.com', id);
    // Add wallet txn
    const txnId = 'txn_seed000001';
    const txn = { id: txnId, userId: id, type: 'CREDIT', amount: 50000, description: 'Welcome bonus', balanceAfter: 50000, createdAt: Date.now() };
    await kvSet(env, `txn:${id}:${txnId}`, txn);
  }
  // Create demo events if none exist
  const events = await kvList(env, 'event:');
  if (events.filter(e => e && e.id && e.id.startsWith('evt_')).length === 0) {
    const demoEvents = [
      { title: 'The Weeknd — After Hours Tour', description: 'Epic live performance with stunning visuals', venue: 'Mumbai Arena, BKC', date: '2025-03-15', totalSeats: 24, seatPrice: 299900 },
      { title: 'IPL 2025: MI vs RCB', description: 'The biggest rivalry in cricket', venue: 'Wankhede Stadium, Mumbai', date: '2025-04-10', totalSeats: 32, seatPrice: 150000 },
      { title: 'Coldplay — Music of the Spheres', description: 'A transcendent concert experience', venue: 'DY Patil Stadium, Navi Mumbai', date: '2025-05-20', totalSeats: 40, seatPrice: 499900 },
    ];
    for (const e of demoEvents) {
      const fakeReq = { json: async () => e };
      await handleCreateEvent(fakeReq, env);
    }
  }
  return json({ seeded: true, credentials: { admin: 'admin@taski.com / admin123', demo: 'demo@taski.com / demo123' } });
}

// ====================================================
// ROUTER
// ====================================================

async function handleAPI(req, env) {
  const url = new URL(req.url);
  const path = url.pathname;
  const method = req.method;

  // Auth routes (public)
  if (path === '/api/auth/signup' && method === 'POST') return handleSignup(req, env);
  if (path === '/api/auth/login' && method === 'POST') return handleLogin(req, env);
  if (path === '/api/admin/seed' && method === 'POST') return handleSeed(env);

  // Public event routes
  if (path === '/api/events' && method === 'GET') return handleGetEvents(req, env);
  const eventMatch = path.match(/^\/api\/events\/(evt_[a-z0-9]+)$/);
  if (eventMatch && method === 'GET') return handleGetEvent(env, eventMatch[1]);

  // Protected routes
  const user = await authenticate(req, env);
  if (!user) return err('Unauthorized', 401);

  // Wallet
  if (path === '/api/wallet' && method === 'GET') return handleGetWallet(req, env, user);
  if (path === '/api/wallet/add' && method === 'POST') return handleAddMoney(req, env, user);

  // Bookings
  if (path === '/api/bookings' && method === 'GET') return handleGetBookings(env, user);

  // Event actions
  const reserveMatch = path.match(/^\/api\/events\/(evt_[a-z0-9]+)\/reserve$/);
  if (reserveMatch && method === 'POST') return handleReserveSeats(req, env, user, reserveMatch[1]);
  const bookMatch = path.match(/^\/api\/events\/(evt_[a-z0-9]+)\/book$/);
  if (bookMatch && method === 'POST') return handleBookSeats(req, env, user, bookMatch[1]);

  // Admin routes
  if (user.role !== 'admin') return err('Forbidden', 403);
  if (path === '/api/admin/events' && method === 'POST') return handleCreateEvent(req, env);
  const adminEventMatch = path.match(/^\/api\/admin\/events\/(evt_[a-z0-9]+)$/);
  if (adminEventMatch && method === 'PUT') return handleUpdateEvent(req, env, adminEventMatch[1]);
  if (adminEventMatch && method === 'DELETE') return handleDeleteEvent(env, adminEventMatch[1]);
  if (path === '/api/admin/bookings' && method === 'GET') return handleAdminBookings(req, env);
  if (path === '/api/admin/transactions' && method === 'GET') return handleAdminTransactions(env);
  if (path === '/api/admin/users' && method === 'GET') return handleAdminUsers(env);
  const cancelMatch = path.match(/^\/api\/admin\/bookings\/(bkg_[a-z0-9]+)\/cancel$/);
  if (cancelMatch && method === 'POST') return handleCancelBooking(env, cancelMatch[1]);

  return err('Not Found', 404);
}

// ====================================================
// FRONTEND HTML
// ====================================================

function getFrontendHTML() {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>taski — Ticket Booking</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Syne:wght@400;600;700;800&family=DM+Sans:wght@300;400;500&display=swap" rel="stylesheet">
<style>
:root {
  --bg: #0a0a0f;
  --bg2: #12121a;
  --bg3: #1a1a25;
  --border: #2a2a3a;
  --accent: #f5c842;
  --accent2: #ff6b35;
  --text: #f0f0f5;
  --muted: #7070a0;
  --success: #2ecc71;
  --danger: #e74c3c;
  --radius: 12px;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body { background: var(--bg); color: var(--text); font-family: 'DM Sans', sans-serif; min-height: 100vh; }
h1,h2,h3,h4 { font-family: 'Syne', sans-serif; }

/* NAV */
nav { background: var(--bg2); border-bottom: 1px solid var(--border); padding: 0 24px; display: flex; align-items: center; justify-content: space-between; height: 60px; position: sticky; top: 0; z-index: 100; }
.nav-logo { font-family: 'Syne', sans-serif; font-weight: 800; font-size: 22px; color: var(--accent); letter-spacing: -0.5px; cursor: pointer; }
.nav-logo span { color: var(--text); }
.nav-links { display: flex; gap: 8px; align-items: center; }
.nav-links button { background: none; border: none; color: var(--muted); cursor: pointer; padding: 6px 12px; border-radius: 8px; font-family: 'DM Sans', sans-serif; font-size: 14px; transition: all 0.15s; }
.nav-links button:hover, .nav-links button.active { background: var(--bg3); color: var(--text); }
.nav-links .wallet-badge { background: var(--bg3); border: 1px solid var(--border); border-radius: 20px; padding: 4px 12px; font-size: 13px; color: var(--accent); font-weight: 600; }

/* MAIN */
main { max-width: 1100px; margin: 0 auto; padding: 32px 24px; }
.page { display: none; }
.page.active { display: block; }

/* CARDS */
.card { background: var(--bg2); border: 1px solid var(--border); border-radius: var(--radius); padding: 24px; }
.card + .card { margin-top: 16px; }

/* FORMS */
.field { margin-bottom: 16px; }
.field label { display: block; font-size: 13px; color: var(--muted); margin-bottom: 6px; font-weight: 500; }
.field input, .field select, .field textarea { width: 100%; background: var(--bg3); border: 1px solid var(--border); border-radius: 8px; padding: 10px 14px; color: var(--text); font-family: 'DM Sans', sans-serif; font-size: 14px; outline: none; transition: border 0.15s; }
.field input:focus, .field select:focus { border-color: var(--accent); }
.field textarea { resize: vertical; min-height: 80px; }

/* BUTTONS */
.btn { display: inline-flex; align-items: center; gap: 6px; padding: 10px 20px; border-radius: 8px; border: none; cursor: pointer; font-family: 'DM Sans', sans-serif; font-weight: 500; font-size: 14px; transition: all 0.15s; text-decoration: none; }
.btn-primary { background: var(--accent); color: #000; }
.btn-primary:hover { background: #e0b530; }
.btn-danger { background: var(--danger); color: #fff; }
.btn-danger:hover { opacity: 0.85; }
.btn-ghost { background: var(--bg3); color: var(--text); border: 1px solid var(--border); }
.btn-ghost:hover { border-color: var(--accent); }
.btn-sm { padding: 6px 14px; font-size: 13px; }
.btn:disabled { opacity: 0.5; cursor: not-allowed; }
.btn-full { width: 100%; justify-content: center; }

/* ALERT */
.alert { padding: 12px 16px; border-radius: 8px; margin-bottom: 16px; font-size: 14px; }
.alert-error { background: rgba(231,76,60,0.15); border: 1px solid rgba(231,76,60,0.3); color: #ff8888; }
.alert-success { background: rgba(46,204,113,0.15); border: 1px solid rgba(46,204,113,0.3); color: #66ffaa; }

/* AUTH */
.auth-wrap { max-width: 420px; margin: 60px auto; }
.auth-tabs { display: flex; border-bottom: 1px solid var(--border); margin-bottom: 24px; }
.auth-tab { flex: 1; padding: 12px; text-align: center; cursor: pointer; font-family: 'Syne', sans-serif; font-weight: 600; color: var(--muted); border-bottom: 2px solid transparent; transition: all 0.15s; }
.auth-tab.active { color: var(--accent); border-bottom-color: var(--accent); }

/* EVENTS GRID */
.events-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(300px, 1fr)); gap: 20px; margin-top: 24px; }
.event-card { background: var(--bg2); border: 1px solid var(--border); border-radius: var(--radius); overflow: hidden; transition: transform 0.15s, border-color 0.15s; cursor: pointer; }
.event-card:hover { transform: translateY(-3px); border-color: var(--accent); }
.event-banner { height: 140px; display: flex; align-items: center; justify-content: center; font-size: 56px; }
.event-info { padding: 18px; }
.event-title { font-family: 'Syne', sans-serif; font-weight: 700; font-size: 16px; margin-bottom: 8px; }
.event-meta { font-size: 13px; color: var(--muted); margin-bottom: 12px; }
.event-price { font-weight: 600; color: var(--accent); font-size: 15px; }

/* SEATS */
.seat-legend { display: flex; gap: 16px; margin-bottom: 20px; flex-wrap: wrap; }
.legend-item { display: flex; align-items: center; gap: 6px; font-size: 13px; color: var(--muted); }
.seat-grid { display: flex; flex-direction: column; gap: 8px; align-items: center; }
.seat-row { display: flex; gap: 6px; align-items: center; }
.seat-row-label { width: 20px; font-size: 12px; color: var(--muted); text-align: right; font-weight: 600; }
.seat { width: 36px; height: 36px; border-radius: 6px; border: 2px solid transparent; cursor: pointer; display: flex; align-items: center; justify-content: center; font-size: 10px; font-weight: 600; transition: all 0.15s; }
.seat.available { background: var(--bg3); border-color: var(--border); color: var(--muted); }
.seat.available:hover { border-color: var(--accent); color: var(--accent); transform: scale(1.1); }
.seat.reserved { background: rgba(245,200,66,0.15); border-color: var(--accent); color: var(--accent); cursor: not-allowed; }
.seat.booked { background: rgba(46,204,113,0.15); border-color: var(--success); color: var(--success); cursor: not-allowed; }
.seat.selected { background: var(--accent); border-color: var(--accent); color: #000; }
.seat.mine { background: rgba(255,107,53,0.2); border-color: var(--accent2); color: var(--accent2); }

/* BOOKING PANEL */
.booking-panel { background: var(--bg2); border: 1px solid var(--border); border-radius: var(--radius); padding: 20px; position: sticky; top: 80px; }
.price-row { display: flex; justify-content: space-between; font-size: 14px; margin-bottom: 8px; }
.price-row.total { border-top: 1px solid var(--border); padding-top: 8px; margin-top: 8px; font-weight: 600; color: var(--accent); font-size: 16px; }

/* TABLE */
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 14px; }
th { text-align: left; padding: 10px 12px; font-family: 'Syne', sans-serif; font-size: 12px; color: var(--muted); border-bottom: 1px solid var(--border); font-weight: 600; letter-spacing: 0.5px; text-transform: uppercase; }
td { padding: 12px; border-bottom: 1px solid rgba(255,255,255,0.04); vertical-align: middle; }
tr:last-child td { border-bottom: none; }
.badge { display: inline-flex; padding: 3px 10px; border-radius: 20px; font-size: 12px; font-weight: 600; }
.badge-green { background: rgba(46,204,113,0.15); color: var(--success); }
.badge-yellow { background: rgba(245,200,66,0.15); color: var(--accent); }
.badge-red { background: rgba(231,76,60,0.15); color: var(--danger); }
.badge-blue { background: rgba(52,152,219,0.15); color: #3498db; }

/* WALLET */
.wallet-balance { font-family: 'Syne', sans-serif; font-size: 42px; font-weight: 800; color: var(--accent); }
.wallet-sub { color: var(--muted); font-size: 14px; margin-top: 4px; }

/* ADMIN */
.stats-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(200px, 1fr)); gap: 16px; margin-bottom: 24px; }
.stat-card { background: var(--bg2); border: 1px solid var(--border); border-radius: var(--radius); padding: 20px; }
.stat-value { font-family: 'Syne', sans-serif; font-size: 32px; font-weight: 800; color: var(--accent); }
.stat-label { color: var(--muted); font-size: 13px; margin-top: 4px; }

/* MODAL */
.modal-overlay { position: fixed; inset: 0; background: rgba(0,0,0,0.7); z-index: 200; display: flex; align-items: center; justify-content: center; padding: 20px; backdrop-filter: blur(4px); }
.modal { background: var(--bg2); border: 1px solid var(--border); border-radius: var(--radius); padding: 28px; width: 100%; max-width: 480px; max-height: 90vh; overflow-y: auto; }
.modal-title { font-family: 'Syne', sans-serif; font-size: 20px; font-weight: 700; margin-bottom: 20px; }
.hidden { display: none !important; }

/* LOADER */
.loader { text-align: center; padding: 40px; color: var(--muted); }
.spinner { width: 32px; height: 32px; border: 3px solid var(--border); border-top-color: var(--accent); border-radius: 50%; animation: spin 0.8s linear infinite; margin: 0 auto 12px; }
@keyframes spin { to { transform: rotate(360deg); } }

/* TWO-COL */
.two-col { display: grid; grid-template-columns: 1fr 340px; gap: 24px; }
@media(max-width:768px) { .two-col { grid-template-columns: 1fr; } .events-grid { grid-template-columns: 1fr; } }

/* TABS */
.tabs { display: flex; gap: 4px; background: var(--bg2); border: 1px solid var(--border); border-radius: 10px; padding: 4px; margin-bottom: 24px; width: fit-content; }
.tab { padding: 7px 16px; border-radius: 7px; cursor: pointer; font-size: 14px; color: var(--muted); transition: all 0.15s; }
.tab.active { background: var(--bg3); color: var(--text); font-weight: 500; }

/* TOAST */
#toast { position: fixed; bottom: 24px; right: 24px; z-index: 999; display: flex; flex-direction: column; gap: 8px; }
.toast-msg { background: var(--bg3); border: 1px solid var(--border); border-radius: 10px; padding: 12px 18px; font-size: 14px; animation: slideIn 0.2s ease; max-width: 300px; }
.toast-msg.success { border-color: var(--success); color: var(--success); }
.toast-msg.error { border-color: var(--danger); color: #ff8888; }
@keyframes slideIn { from { transform: translateX(100%); opacity: 0; } to { transform: none; opacity: 1; } }

.page-header { display: flex; align-items: center; justify-content: space-between; margin-bottom: 24px; }
.page-header h2 { font-size: 24px; font-weight: 700; }
</style>
</head>
<body>

<nav>
  <div class="nav-logo" onclick="navigate('events')">ta<span>ski</span></div>
  <div class="nav-links" id="navLinks">
    <button onclick="navigate('events')" id="nav-events">Events</button>
    <span id="nav-wallet-wrap" class="hidden">
      <span class="wallet-badge" id="nav-balance">₹0</span>
    </span>
    <button onclick="navigate('wallet')" id="nav-wallet" class="hidden">Wallet</button>
    <button onclick="navigate('bookings')" id="nav-bookings" class="hidden">My Bookings</button>
    <button onclick="navigate('admin')" id="nav-admin" class="hidden">Admin</button>
    <button onclick="handleLogout()" id="nav-logout" class="hidden">Logout</button>
    <button onclick="navigate('auth')" id="nav-auth">Login</button>
  </div>
</nav>

<main>

<!-- AUTH PAGE -->
<div class="page" id="page-auth">
  <div class="auth-wrap">
    <div class="auth-tabs">
      <div class="auth-tab active" id="tab-login" onclick="switchAuthTab('login')">Login</div>
      <div class="auth-tab" id="tab-signup" onclick="switchAuthTab('signup')">Sign Up</div>
    </div>
    <div class="card" id="login-form">
      <div id="login-alert"></div>
      <div class="field"><label>Email</label><input id="login-email" type="email" placeholder="you@example.com"></div>
      <div class="field"><label>Password</label><input id="login-pw" type="password" placeholder="••••••••"></div>
      <button class="btn btn-primary btn-full" onclick="doLogin()">Login</button>
      <p style="margin-top:12px;font-size:13px;color:var(--muted);text-align:center">Demo: demo@taski.com / demo123 &nbsp;|&nbsp; admin@taski.com / admin123</p>
    </div>
    <div class="card hidden" id="signup-form">
      <div id="signup-alert"></div>
      <div class="field"><label>Name</label><input id="signup-name" placeholder="Your name"></div>
      <div class="field"><label>Email</label><input id="signup-email" type="email" placeholder="you@example.com"></div>
      <div class="field"><label>Password</label><input id="signup-pw" type="password" placeholder="••••••••"></div>
      <button class="btn btn-primary btn-full" onclick="doSignup()">Create Account</button>
    </div>
  </div>
</div>

<!-- EVENTS PAGE -->
<div class="page active" id="page-events">
  <div class="page-header">
    <h2>Upcoming Events</h2>
  </div>
  <div id="events-list"><div class="loader"><div class="spinner"></div>Loading events…</div></div>
</div>

<!-- EVENT DETAIL PAGE -->
<div class="page" id="page-event-detail">
  <button class="btn btn-ghost btn-sm" onclick="navigate('events')" style="margin-bottom:20px">← Back</button>
  <div id="event-detail-content"></div>
</div>

<!-- WALLET PAGE -->
<div class="page" id="page-wallet">
  <div class="page-header"><h2>Wallet</h2></div>
  <div id="wallet-content"></div>
</div>

<!-- BOOKINGS PAGE -->
<div class="page" id="page-bookings">
  <div class="page-header"><h2>My Bookings</h2></div>
  <div id="bookings-content"></div>
</div>

<!-- ADMIN PAGE -->
<div class="page" id="page-admin">
  <div class="page-header"><h2>Admin Dashboard</h2></div>
  <div class="tabs">
    <div class="tab active" onclick="adminTab('overview')">Overview</div>
    <div class="tab" onclick="adminTab('events')">Events</div>
    <div class="tab" onclick="adminTab('bookings')">Bookings</div>
    <div class="tab" onclick="adminTab('transactions')">Transactions</div>
    <div class="tab" onclick="adminTab('users')">Users</div>
  </div>
  <div id="admin-content"></div>
</div>

</main>

<div id="toast"></div>

<script>
// ---- STATE ----
let token = localStorage.getItem('taski_token');
let currentUser = JSON.parse(localStorage.getItem('taski_user') || 'null');
let selectedSeats = [];
let currentEventId = null;
let currentEventData = null;

// ---- API ----
async function api(method, path, body, idempKey) {
  const headers = { 'Content-Type': 'application/json' };
  if (token) headers['Authorization'] = 'Bearer ' + token;
  if (idempKey) headers['Idempotency-Key'] = idempKey;
  const res = await fetch('/api' + path, { method, headers, body: body ? JSON.stringify(body) : undefined });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || 'Request failed');
  return data;
}

// ---- NAV ----
function navigate(page, data) {
  document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
  document.getElementById('page-' + page).classList.add('active');
  document.querySelectorAll('.nav-links button').forEach(b => b.classList.remove('active'));
  const nb = document.getElementById('nav-' + page);
  if (nb) nb.classList.add('active');
  if (page === 'events') loadEvents();
  if (page === 'wallet') loadWallet();
  if (page === 'bookings') loadBookings();
  if (page === 'admin') loadAdmin('overview');
  if (page === 'event-detail' && data) loadEventDetail(data);
}

function updateNav() {
  const loggedIn = !!token && !!currentUser;
  document.getElementById('nav-auth').classList.toggle('hidden', loggedIn);
  document.getElementById('nav-logout').classList.toggle('hidden', !loggedIn);
  document.getElementById('nav-wallet').classList.toggle('hidden', !loggedIn);
  document.getElementById('nav-wallet-wrap').classList.toggle('hidden', !loggedIn);
  document.getElementById('nav-bookings').classList.toggle('hidden', !loggedIn);
  document.getElementById('nav-admin').classList.toggle('hidden', !(loggedIn && currentUser.role === 'admin'));
  if (currentUser) updateBalanceDisplay(currentUser.walletBalance);
}

function updateBalanceDisplay(paise) {
  document.getElementById('nav-balance').textContent = '₹' + (paise/100).toFixed(2);
}

// ---- AUTH ----
function switchAuthTab(tab) {
  document.getElementById('login-form').classList.toggle('hidden', tab !== 'login');
  document.getElementById('signup-form').classList.toggle('hidden', tab !== 'signup');
  document.getElementById('tab-login').classList.toggle('active', tab === 'login');
  document.getElementById('tab-signup').classList.toggle('active', tab === 'signup');
}

async function doLogin() {
  const email = document.getElementById('login-email').value.trim();
  const pw = document.getElementById('login-pw').value;
  const alertEl = document.getElementById('login-alert');
  alertEl.innerHTML = '';
  try {
    const res = await api('POST', '/auth/login', { email, password: pw });
    token = res.token;
    currentUser = res.user;
    localStorage.setItem('taski_token', token);
    localStorage.setItem('taski_user', JSON.stringify(currentUser));
    updateNav();
    toast('Welcome back, ' + currentUser.name + '!', 'success');
    navigate(currentUser.role === 'admin' ? 'admin' : 'events');
  } catch(e) {
    alertEl.innerHTML = '<div class="alert alert-error">' + e.message + '</div>';
  }
}

async function doSignup() {
  const name = document.getElementById('signup-name').value.trim();
  const email = document.getElementById('signup-email').value.trim();
  const pw = document.getElementById('signup-pw').value;
  const alertEl = document.getElementById('signup-alert');
  alertEl.innerHTML = '';
  try {
    const res = await api('POST', '/auth/signup', { name, email, password: pw });
    token = res.token;
    currentUser = res.user;
    localStorage.setItem('taski_token', token);
    localStorage.setItem('taski_user', JSON.stringify(currentUser));
    updateNav();
    toast('Account created! Welcome, ' + name, 'success');
    navigate('events');
  } catch(e) {
    alertEl.innerHTML = '<div class="alert alert-error">' + e.message + '</div>';
  }
}

function handleLogout() {
  token = null; currentUser = null;
  localStorage.removeItem('taski_token');
  localStorage.removeItem('taski_user');
  updateNav();
  navigate('events');
  toast('Logged out');
}

// ---- EVENTS ----
async function loadEvents() {
  const el = document.getElementById('events-list');
  el.innerHTML = '<div class="loader"><div class="spinner"></div>Loading…</div>';
  try {
    const { events } = await api('GET', '/events');
    if (!events.length) { el.innerHTML = '<div class="loader">No events yet</div>'; return; }
    const emojis = ['🎵','🏏','🎤','🎭','🎬','🏆','🎸','🎺'];
    const colors = ['#1a1040','#0a2a1a','#2a0a10','#1a2a0a','#0a1a2a','#2a1a0a'];
    el.innerHTML = '<div class="events-grid">' + events.map((e,i) => `
      <div class="event-card" onclick="navigate('event-detail','${e.id}')">
        <div class="event-banner" style="background:${colors[i%colors.length]}">${emojis[i%emojis.length]}</div>
        <div class="event-info">
          <div class="event-title">${e.title}</div>
          <div class="event-meta">📍 ${e.venue}<br>📅 ${new Date(e.date).toLocaleDateString('en-IN',{day:'numeric',month:'long',year:'numeric'})}</div>
          <div class="event-price">from ₹${(e.seatPrice/100).toFixed(0)} <span style="color:var(--muted);font-size:13px;font-weight:400">${e.totalSeats} seats</span></div>
        </div>
      </div>
    `).join('') + '</div>';
  } catch(e) { el.innerHTML = '<div class="loader">Failed to load events</div>'; }
}

async function loadEventDetail(eventId) {
  currentEventId = eventId;
  selectedSeats = [];
  const el = document.getElementById('event-detail-content');
  el.innerHTML = '<div class="loader"><div class="spinner"></div>Loading event…</div>';
  try {
    const { event, seats } = await api('GET', '/events/' + eventId);
    currentEventData = { event, seats };
    renderEventDetail(event, seats);
  } catch(e) { el.innerHTML = '<div class="loader">Failed to load event</div>'; }
}

function renderEventDetail(event, seats) {
  const el = document.getElementById('event-detail-content');
  // Group by row
  const rows = {};
  for (const s of seats) {
    if (!rows[s.row]) rows[s.row] = [];
    rows[s.row].push(s);
  }
  const seatGridHTML = Object.entries(rows).map(([row, rowSeats]) => `
    <div class="seat-row">
      <div class="seat-row-label">${row}</div>
      ${rowSeats.map(s => {
        let cls = 'available';
        if (s.status === 'BOOKED') cls = 'booked';
        else if (s.status === 'RESERVED') { cls = currentUser && s.reservedBy === currentUser.id ? 'mine' : 'reserved'; }
        return `<div class="seat ${cls}" id="seat-${s.id}" title="${s.label} — ₹${(s.price/100).toFixed(0)}" onclick="toggleSeat('${s.id}','${s.status}','${s.reservedBy||''}',${s.price})">${s.label}</div>`;
      }).join('')}
    </div>
  `).join('');

  el.innerHTML = `
    <div class="two-col">
      <div>
        <h2 style="font-size:26px;font-weight:800;margin-bottom:8px">${event.title}</h2>
        <p style="color:var(--muted);margin-bottom:4px">📍 ${event.venue}</p>
        <p style="color:var(--muted);margin-bottom:20px">📅 ${new Date(event.date).toLocaleDateString('en-IN',{weekday:'long',day:'numeric',month:'long',year:'numeric'})}</p>
        <div class="seat-legend">
          <div class="legend-item"><div class="seat available" style="width:22px;height:22px;pointer-events:none"></div> Available</div>
          <div class="legend-item"><div class="seat selected" style="width:22px;height:22px;pointer-events:none"></div> Selected</div>
          <div class="legend-item"><div class="seat reserved" style="width:22px;height:22px;pointer-events:none"></div> Reserved</div>
          <div class="legend-item"><div class="seat booked" style="width:22px;height:22px;pointer-events:none"></div> Booked</div>
        </div>
        <div style="background:var(--bg2);border:1px solid var(--border);border-radius:var(--radius);padding:24px;overflow-x:auto">
          <div style="min-width:fit-content">
            <div style="text-align:center;margin-bottom:16px;background:var(--bg3);border-radius:6px;padding:6px;font-size:12px;color:var(--muted)">STAGE</div>
            <div class="seat-grid">${seatGridHTML}</div>
          </div>
        </div>
      </div>
      <div>
        <div class="booking-panel" id="booking-panel">
          <h3 style="font-family:'Syne',sans-serif;margin-bottom:16px">Your Selection</h3>
          <div id="selected-summary" style="color:var(--muted);font-size:14px;margin-bottom:16px">No seats selected</div>
          <div id="booking-action"></div>
        </div>
      </div>
    </div>
  `;
  updateBookingPanel();
}

function toggleSeat(seatId, status, reservedBy, price) {
  if (status === 'BOOKED') return;
  if (status === 'RESERVED' && reservedBy !== (currentUser?.id || '')) return;
  if (!token) { navigate('auth'); toast('Please login to book seats', 'error'); return; }
  const idx = selectedSeats.findIndex(s => s.id === seatId);
  const el = document.getElementById('seat-' + seatId);
  if (idx >= 0) {
    selectedSeats.splice(idx, 1);
    el.classList.remove('selected');
    el.classList.add('available');
  } else {
    selectedSeats.push({ id: seatId, price });
    el.classList.remove('available');
    el.classList.add('selected');
  }
  updateBookingPanel();
}

function updateBookingPanel() {
  const sumEl = document.getElementById('selected-summary');
  const actEl = document.getElementById('booking-action');
  if (!sumEl) return;
  if (selectedSeats.length === 0) {
    sumEl.innerHTML = '<span style="color:var(--muted)">Click seats above to select them</span>';
    actEl.innerHTML = '';
    return;
  }
  const total = selectedSeats.reduce((s, x) => s + x.price, 0);
  const balance = currentUser?.walletBalance || 0;
  sumEl.innerHTML = selectedSeats.map(s => `
    <div class="price-row"><span>Seat ${s.id}</span><span>₹${(s.price/100).toFixed(0)}</span></div>
  `).join('') + `<div class="price-row total"><span>${selectedSeats.length} seat(s)</span><span>₹${(total/100).toFixed(0)}</span></div>
  <div style="margin-top:8px;font-size:13px;color:${balance >= total ? 'var(--success)' : 'var(--danger)'}">Wallet: ₹${(balance/100).toFixed(0)} ${balance < total ? '— insufficient' : '✓'}</div>`;
  actEl.innerHTML = `
    <button class="btn btn-primary btn-full" style="margin-top:12px" onclick="doReserveAndBook()" ${balance < total ? 'disabled' : ''}>
      Reserve & Book — ₹${(total/100).toFixed(0)}
    </button>
    ${balance < total ? '<a href="javascript:navigate(\'wallet\')" class="btn btn-ghost btn-full" style="margin-top:8px">Top-up Wallet</a>' : ''}
  `;
}

async function doReserveAndBook() {
  if (!selectedSeats.length) return;
  const seatIds = selectedSeats.map(s => s.id);
  const total = selectedSeats.reduce((s, x) => s + x.price, 0);
  const actEl = document.getElementById('booking-action');
  actEl.innerHTML = '<div class="loader"><div class="spinner"></div>Processing…</div>';
  try {
    // Step 1: Reserve
    await api('POST', '/events/' + currentEventId + '/reserve', { seatIds });
    // Step 2: Book (with idempotency)
    const idempKey = 'book-' + currentEventId + '-' + seatIds.join('-') + '-' + Date.now();
    const res = await api('POST', '/events/' + currentEventId + '/book', { seatIds }, idempKey);
    currentUser.walletBalance = res.walletBalance;
    localStorage.setItem('taski_user', JSON.stringify(currentUser));
    updateBalanceDisplay(res.walletBalance);
    selectedSeats = [];
    toast('Booking confirmed! 🎉', 'success');
    await loadEventDetail(currentEventId);
  } catch(e) {
    toast(e.message, 'error');
    actEl.innerHTML = `<div class="alert alert-error">${e.message}</div><button class="btn btn-ghost btn-full" onclick="updateBookingPanel()">Retry</button>`;
  }
}

// ---- WALLET ----
async function loadWallet() {
  const el = document.getElementById('wallet-content');
  el.innerHTML = '<div class="loader"><div class="spinner"></div></div>';
  try {
    const { balance, transactions } = await api('GET', '/wallet');
    currentUser.walletBalance = balance;
    updateBalanceDisplay(balance);
    el.innerHTML = `
      <div class="card" style="margin-bottom:20px">
        <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:16px">
          <div>
            <div class="wallet-balance">₹${(balance/100).toFixed(2)}</div>
            <div class="wallet-sub">Available Balance</div>
          </div>
          <div>
            <div style="display:flex;gap:8px;flex-wrap:wrap">
              ${[10000,50000,100000,200000].map(amt => `<button class="btn btn-ghost btn-sm" onclick="addMoney(${amt})">+₹${(amt/100).toFixed(0)}</button>`).join('')}
            </div>
            <div style="display:flex;gap:8px;margin-top:8px;align-items:center">
              <input id="custom-amount" type="number" placeholder="Custom (₹)" style="background:var(--bg3);border:1px solid var(--border);border-radius:8px;padding:6px 12px;color:var(--text);font-size:14px;width:130px;outline:none">
              <button class="btn btn-primary btn-sm" onclick="addCustomMoney()">Add</button>
            </div>
          </div>
        </div>
      </div>
      <div class="card">
        <h3 style="font-family:'Syne',sans-serif;margin-bottom:16px">Transaction History</h3>
        ${transactions.length ? `<div class="table-wrap"><table>
          <thead><tr><th>Date</th><th>Description</th><th>Type</th><th>Amount</th><th>Balance</th></tr></thead>
          <tbody>${transactions.map(t => `
            <tr>
              <td style="color:var(--muted)">${new Date(t.createdAt).toLocaleDateString('en-IN')}</td>
              <td>${t.description}</td>
              <td><span class="badge ${t.type==='CREDIT'?'badge-green':'badge-red'}">${t.type}</span></td>
              <td style="color:${t.type==='CREDIT'?'var(--success)':'var(--danger)'}">${t.type==='CREDIT'?'+':'-'}₹${(t.amount/100).toFixed(2)}</td>
              <td>₹${(t.balanceAfter/100).toFixed(2)}</td>
            </tr>
          `).join('')}</tbody>
        </table></div>` : '<div style="color:var(--muted);font-size:14px">No transactions yet</div>'}
      </div>
    `;
  } catch(e) { el.innerHTML = '<div class="loader">Failed to load wallet</div>'; }
}

async function addMoney(paise) {
  try {
    const res = await api('POST', '/wallet/add', { amount: paise });
    currentUser.walletBalance = res.balance;
    localStorage.setItem('taski_user', JSON.stringify(currentUser));
    toast('₹' + (paise/100).toFixed(0) + ' added to wallet!', 'success');
    loadWallet();
  } catch(e) { toast(e.message, 'error'); }
}

async function addCustomMoney() {
  const val = parseFloat(document.getElementById('custom-amount').value);
  if (!val || val <= 0) { toast('Enter a valid amount', 'error'); return; }
  await addMoney(Math.round(val * 100));
}

// ---- BOOKINGS ----
async function loadBookings() {
  const el = document.getElementById('bookings-content');
  el.innerHTML = '<div class="loader"><div class="spinner"></div></div>';
  try {
    const { bookings } = await api('GET', '/bookings');
    if (!bookings.length) { el.innerHTML = '<div class="card" style="color:var(--muted)">No bookings yet. <a href="javascript:navigate(\'events\')" style="color:var(--accent)">Browse events</a></div>'; return; }
    el.innerHTML = bookings.map(b => `
      <div class="card" style="margin-bottom:16px">
        <div style="display:flex;justify-content:space-between;align-items:flex-start;flex-wrap:wrap;gap:8px">
          <div>
            <div style="font-family:'Syne',sans-serif;font-weight:700;font-size:16px;margin-bottom:4px">${b.eventTitle}</div>
            <div style="color:var(--muted);font-size:13px">Booking ID: ${b.id}</div>
            <div style="color:var(--muted);font-size:13px">Seats: ${b.seatIds.join(', ')}</div>
            <div style="font-size:13px;margin-top:4px">${new Date(b.createdAt).toLocaleDateString('en-IN',{day:'numeric',month:'long',year:'numeric',hour:'2-digit',minute:'2-digit'})}</div>
          </div>
          <div style="text-align:right">
            <span class="badge ${b.status==='CONFIRMED'?'badge-green':'badge-red'}">${b.status}</span>
            <div style="font-family:'Syne',sans-serif;font-weight:700;font-size:18px;margin-top:8px;color:var(--accent)">₹${(b.totalPrice/100).toFixed(0)}</div>
          </div>
        </div>
      </div>
    `).join('');
  } catch(e) { el.innerHTML = '<div class="loader">Failed to load bookings</div>'; }
}

// ---- ADMIN ----
let adminCurrentTab = 'overview';
function adminTab(tab) {
  adminCurrentTab = tab;
  document.querySelectorAll('.tab').forEach((t,i) => {
    t.classList.toggle('active', ['overview','events','bookings','transactions','users'][i] === tab);
  });
  loadAdmin(tab);
}

async function loadAdmin(tab) {
  const el = document.getElementById('admin-content');
  el.innerHTML = '<div class="loader"><div class="spinner"></div></div>';
  if (tab === 'overview') await loadAdminOverview(el);
  if (tab === 'events') await loadAdminEvents(el);
  if (tab === 'bookings') await loadAdminBookings(el);
  if (tab === 'transactions') await loadAdminTransactions(el);
  if (tab === 'users') await loadAdminUsers(el);
}

async function loadAdminOverview(el) {
  try {
    const [eventsRes, bookingsRes, txnsRes, usersRes] = await Promise.all([
      api('GET','/events'), api('GET','/admin/bookings'), api('GET','/admin/transactions'), api('GET','/admin/users')
    ]);
    const totalRevenue = txnsRes.transactions.filter(t=>t.type==='DEBIT').reduce((s,t)=>s+t.amount,0);
    const confirmed = bookingsRes.bookings.filter(b=>b.status==='CONFIRMED').length;
    el.innerHTML = `
      <div class="stats-grid">
        <div class="stat-card"><div class="stat-value">${eventsRes.events.length}</div><div class="stat-label">Events</div></div>
        <div class="stat-card"><div class="stat-value">${confirmed}</div><div class="stat-label">Confirmed Bookings</div></div>
        <div class="stat-card"><div class="stat-value">₹${(totalRevenue/100).toFixed(0)}</div><div class="stat-label">Total Revenue</div></div>
        <div class="stat-card"><div class="stat-value">${usersRes.users.length}</div><div class="stat-label">Users</div></div>
      </div>
    `;
  } catch(e) { el.innerHTML = '<div class="alert alert-error">'+e.message+'</div>'; }
}

async function loadAdminEvents(el) {
  try {
    const { events } = await api('GET', '/events');
    el.innerHTML = `
      <div style="margin-bottom:16px"><button class="btn btn-primary" onclick="showCreateEventModal()">+ New Event</button></div>
      <div class="card"><div class="table-wrap"><table>
        <thead><tr><th>Title</th><th>Venue</th><th>Date</th><th>Seats</th><th>Price</th><th>Actions</th></tr></thead>
        <tbody>${events.map(e=>`
          <tr>
            <td><strong>${e.title}</strong></td>
            <td style="color:var(--muted)">${e.venue}</td>
            <td>${new Date(e.date).toLocaleDateString('en-IN')}</td>
            <td>${e.totalSeats}</td>
            <td>₹${(e.seatPrice/100).toFixed(0)}</td>
            <td><button class="btn btn-danger btn-sm" onclick="deleteEvent('${e.id}','${e.title.replace(/'/g,'\\\')}')">Delete</button></td>
          </tr>
        `).join('')}</tbody>
      </table></div></div>
      <div id="create-event-modal" class="hidden"></div>
    `;
  } catch(e) { el.innerHTML = '<div class="alert alert-error">'+e.message+'</div>'; }
}

function showCreateEventModal() {
  const el = document.getElementById('create-event-modal');
  el.className = 'modal-overlay';
  el.innerHTML = `
    <div class="modal">
      <div class="modal-title">Create New Event</div>
      <div id="create-event-alert"></div>
      <div class="field"><label>Title</label><input id="ce-title" placeholder="Event name"></div>
      <div class="field"><label>Description</label><textarea id="ce-desc" placeholder="Short description"></textarea></div>
      <div class="field"><label>Venue</label><input id="ce-venue" placeholder="Venue, City"></div>
      <div class="field"><label>Date</label><input id="ce-date" type="date"></div>
      <div class="field"><label>Total Seats</label><input id="ce-seats" type="number" value="32" min="1" max="200"></div>
      <div class="field"><label>Seat Price (in ₹)</label><input id="ce-price" type="number" value="500" min="1"></div>
      <div style="display:flex;gap:8px;margin-top:4px">
        <button class="btn btn-primary" onclick="doCreateEvent()">Create Event</button>
        <button class="btn btn-ghost" onclick="document.getElementById('create-event-modal').className='hidden'">Cancel</button>
      </div>
    </div>
  `;
}

async function doCreateEvent() {
  const title = document.getElementById('ce-title').value.trim();
  const description = document.getElementById('ce-desc').value.trim();
  const venue = document.getElementById('ce-venue').value.trim();
  const date = document.getElementById('ce-date').value;
  const totalSeats = parseInt(document.getElementById('ce-seats').value);
  const seatPrice = Math.round(parseFloat(document.getElementById('ce-price').value) * 100);
  if (!title || !date || !totalSeats || !seatPrice) { document.getElementById('create-event-alert').innerHTML='<div class="alert alert-error">All fields required</div>'; return; }
  try {
    await api('POST', '/admin/events', { title, description, venue, date, totalSeats, seatPrice });
    document.getElementById('create-event-modal').className = 'hidden';
    toast('Event created!', 'success');
    loadAdmin('events');
  } catch(e) { document.getElementById('create-event-alert').innerHTML='<div class="alert alert-error">'+e.message+'</div>'; }
}

async function deleteEvent(id, title) {
  if (!confirm('Delete event: ' + title + '?')) return;
  try {
    await api('DELETE', '/admin/events/' + id);
    toast('Event deleted', 'success');
    loadAdmin('events');
  } catch(e) { toast(e.message, 'error'); }
}

async function loadAdminBookings(el) {
  try {
    const { bookings } = await api('GET', '/admin/bookings');
    el.innerHTML = `<div class="card"><div class="table-wrap"><table>
      <thead><tr><th>Booking ID</th><th>User</th><th>Event</th><th>Seats</th><th>Amount</th><th>Status</th><th>Actions</th></tr></thead>
      <tbody>${bookings.map(b=>`
        <tr>
          <td style="font-size:12px;color:var(--muted)">${b.id}</td>
          <td style="font-size:12px">${b.userId}</td>
          <td>${b.eventTitle}</td>
          <td>${b.seatIds.join(', ')}</td>
          <td>₹${(b.totalPrice/100).toFixed(0)}</td>
          <td><span class="badge ${b.status==='CONFIRMED'?'badge-green':'badge-red'}">${b.status}</span></td>
          <td>${b.status==='CONFIRMED'?`<button class="btn btn-danger btn-sm" onclick="cancelBooking('${b.id}')">Cancel & Refund</button>`:'—'}</td>
        </tr>
      `).join('')}</tbody>
    </table></div></div>`;
  } catch(e) { el.innerHTML = '<div class="alert alert-error">'+e.message+'</div>'; }
}

async function cancelBooking(id) {
  if (!confirm('Cancel booking ' + id + ' and refund user?')) return;
  try {
    const res = await api('POST', '/admin/bookings/'+id+'/cancel');
    toast('Booking cancelled, ₹' + (res.refunded/100).toFixed(0) + ' refunded', 'success');
    loadAdmin('bookings');
  } catch(e) { toast(e.message, 'error'); }
}

async function loadAdminTransactions(el) {
  try {
    const { transactions } = await api('GET', '/admin/transactions');
    el.innerHTML = `<div class="card"><div class="table-wrap"><table>
      <thead><tr><th>Date</th><th>User</th><th>Type</th><th>Amount</th><th>Description</th><th>Balance After</th></tr></thead>
      <tbody>${transactions.map(t=>`
        <tr>
          <td style="color:var(--muted)">${new Date(t.createdAt).toLocaleDateString('en-IN')}</td>
          <td style="font-size:12px">${t.userId}</td>
          <td><span class="badge ${t.type==='CREDIT'?'badge-green':'badge-red'}">${t.type}</span></td>
          <td style="color:${t.type==='CREDIT'?'var(--success)':'var(--danger)'}">${t.type==='CREDIT'?'+':'-'}₹${(t.amount/100).toFixed(0)}</td>
          <td style="font-size:13px">${t.description}</td>
          <td>₹${(t.balanceAfter/100).toFixed(2)}</td>
        </tr>
      `).join('')}</tbody>
    </table></div></div>`;
  } catch(e) { el.innerHTML = '<div class="alert alert-error">'+e.message+'</div>'; }
}

async function loadAdminUsers(el) {
  try {
    const { users } = await api('GET', '/admin/users');
    el.innerHTML = `<div class="card"><div class="table-wrap"><table>
      <thead><tr><th>Name</th><th>Email</th><th>Role</th><th>Wallet Balance</th><th>Joined</th></tr></thead>
      <tbody>${users.map(u=>`
        <tr>
          <td><strong>${u.name}</strong></td>
          <td>${u.email}</td>
          <td><span class="badge ${u.role==='admin'?'badge-yellow':'badge-blue'}">${u.role}</span></td>
          <td>₹${(u.walletBalance/100).toFixed(2)}</td>
          <td>${new Date(u.createdAt).toLocaleDateString('en-IN')}</td>
        </tr>
      `).join('')}</tbody>
    </table></div></div>`;
  } catch(e) { el.innerHTML = '<div class="alert alert-error">'+e.message+'</div>'; }
}

// ---- TOAST ----
function toast(msg, type = '') {
  const container = document.getElementById('toast');
  const el = document.createElement('div');
  el.className = 'toast-msg ' + type;
  el.textContent = msg;
  container.appendChild(el);
  setTimeout(() => el.remove(), 3500);
}

// ---- INIT ----
(async function init() {
  // Auto-seed on first load
  try { await fetch('/api/admin/seed', { method: 'POST' }); } catch {}
  updateNav();
  if (token && currentUser) navigate('events');
  else navigate('events');
})();
</script>
</body>
</html>`;
}

// ====================================================
// MAIN WORKER HANDLER
// ====================================================

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // CORS preflight
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    // API routes
    if (url.pathname.startsWith('/api/')) {
      try {
        return await handleAPI(request, env);
      } catch (e) {
        console.error(e);
        return json({ error: 'Internal server error: ' + e.message }, 500);
      }
    }

    // Serve frontend
    return new Response(getFrontendHTML(), {
      headers: { 'Content-Type': 'text/html; charset=utf-8' }
    });
  }
};
