// Sphere service. One Cloudflare Worker + one SQLite Durable Object.
// Serves the app and stores each customer's contacts. Accounts sign in with email + password.
// The password never leaves the device: the app derives a sign-in check value and a separate
// encryption key from it. The server stores only a salted hash of the check value and each
// account's data as ciphertext it cannot read.
//
// Accounts: the first account is the owner (the seller of the service). The owner creates customer
// accounts (email + temporary password + optional trial end date) from /admin.html, and can pause,
// resume, reset or delete them. Customers choose their own password the first time they sign in.
// Paused accounts (or trials past their end date) can still sign in and see or export their contacts,
// but cannot save changes.
import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';

// Cloudflare caps one SQLite row at 8 MB; keep each saved vault safely under that. A phone browser holds
// about 5 MB of app data, which encrypts to about 6.7 MB, so real accounts never reach this.
const MAX_VAULT = 7.5 * 1024 * 1024; // characters of base64 ciphertext
const SESSION_DAYS = 90;
const USER_RE = /^(?:[^\s@<>",;]+@[^\s@<>",;]+\.[a-z]{2,}|[a-z0-9._-]{2,40})$/i;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const SALT_RE = /^[0-9a-f]{32}$/, AUTH_RE = /^[0-9a-f]{64}$/;
// New accounts and changed sign-ins must be email addresses. Older username accounts can still sign in.
const EMAIL_RE = /^[^\s@<>",;]+@[^\s@<>",;]+\.[a-z]{2,}$/i;
const RESET_MIN = 60;          // a reset link works for an hour
const CARD_GRACE_DAYS = 7;     // a card customer pauses this long after their paid-through date
const STRIPE_TOLERANCE_S = 300;
const formBody = o => Object.entries(o).filter(([, v]) => v !== undefined && v !== '').map(([k, v]) => encodeURIComponent(k) + '=' + encodeURIComponent(v)).join('&');
const plusDays = (d, n) => new Date(Date.parse(d + 'T00:00:00Z') + n * 864e5).toISOString().slice(0, 10);

const enc = new TextEncoder();
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const sha = async s => hex(await crypto.subtle.digest('SHA-256', enc.encode(s)));
const rand = n => hex(crypto.getRandomValues(new Uint8Array(n)));
const today = () => new Date().toISOString().slice(0, 10);
const txt = (v, max) => typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f\u2028\u2029]/g, ' ').trim().slice(0, max) : '';
function same(a, b) {
  const x = enc.encode(String(a)), y = enc.encode(String(b));
  if (x.length !== y.length) return false;
  return crypto.subtle.timingSafeEqual(x, y);
}

// ---------- 2-step sign-in (authenticator app codes, RFC 6238: SHA-1, 6 digits, 30 seconds) ----------
// The server keeps each account's authenticator secret so it can check codes. It only gates sign-in: the contacts
// stay locked with the password as before. Backup codes are stored only as hashes and each works once.
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const b32 = bytes => { let bits = 0, v = 0, out = ''; for (const b of bytes) { v = (v << 8) | b; bits += 8; while (bits >= 5) { out += B32[(v >>> (bits - 5)) & 31]; bits -= 5; } } if (bits) out += B32[(v << (5 - bits)) & 31]; return out; };
const unb32 = s => { let bits = 0, v = 0; const out = []; for (const c of String(s).toUpperCase().replace(/[^A-Z2-7]/g, '')) { v = (v << 5) | B32.indexOf(c); bits += 5; if (bits >= 8) { out.push((v >>> (bits - 8)) & 255); bits -= 8; } } return new Uint8Array(out); };
async function totpAt(secret, step) {
  const key = await crypto.subtle.importKey('raw', unb32(secret), { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const msg = new Uint8Array(8); let x = step; for (let i = 7; i >= 0; i--) { msg[i] = x & 255; x = Math.floor(x / 256); }
  const h = new Uint8Array(await crypto.subtle.sign('HMAC', key, msg)), o = h[19] & 15;
  return String((((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3]) % 1e6).padStart(6, '0');
}
// The time step a 6-digit code matches (allowing 30 seconds of clock drift either way), or 0. A step at or before
// `after` was already used, so the same code can't be used twice.
async function totpStep(secret, code, after) {
  if (!/^\d{6}$/.test(code)) return 0;
  const now = Math.floor(Date.now() / 30000);
  for (const s of [now, now - 1, now + 1]) if (s > (after || 0) && same(await totpAt(secret, s), code)) return s;
  return 0;
}
const BACKUP_ABC = 'abcdefghjkmnpqrstuvwxyz23456789';
const newBackups = () => Array.from({ length: 10 }, () => { const a = crypto.getRandomValues(new Uint8Array(8)); let s = ''; for (let i = 0; i < 8; i++) { s += BACKUP_ABC[a[i] % BACKUP_ABC.length]; if (i === 3) s += '-'; } return s; });
const normBackup = c => String(c || '').toLowerCase().replace(/[^a-z0-9]/g, '');

function cors(req, env) {
  const origin = req.headers.get('Origin') || '';
  const allowed = String(env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
  const h = { 'Vary': 'Origin' };
  if (allowed.includes(origin)) {
    h['Access-Control-Allow-Origin'] = origin;
    h['Access-Control-Allow-Headers'] = 'Authorization, Content-Type';
    h['Access-Control-Allow-Methods'] = 'GET, POST, PUT, OPTIONS';
    h['Access-Control-Max-Age'] = '86400';
  }
  return h;
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname.startsWith('/api/')) {
      const h = cors(req, env);
      if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: h });
      const res = await env.STORE.get(env.STORE.idFromName('main')).fetch(req);
      const out = new Response(res.body, res);
      for (const [k, v] of Object.entries(h)) out.headers.set(k, v);
      return out;
    }
    if (url.pathname === '/stripe/webhook' && req.method === 'POST') return env.STORE.get(env.STORE.idFromName('main')).fetch(req);
    // Server code and setup notes are not part of the app.
    if (/^\/(cloud|deploy)\/|^\/(wrangler(\.test)?\.jsonc|SETUP\.md|README\.md)$/.test(url.pathname)) return new Response('Not found', { status: 404 });
    // Frank's own Sphere manages customers from the shared admin console on his Deal Manager, so its old
    // /admin page sends him there. Copies made for others (deploy/build.mjs) don't set ADMIN_URL and keep /admin.
    if (env.ADMIN_URL && /^\/admin(\.html)?\/?$/.test(url.pathname)) return Response.redirect(env.ADMIN_URL, 302);
    return env.ASSETS.fetch(req);
  }
};

// Owner tools for the admin console on Frank's Deal Manager (deals Worker). Only reachable through a
// Cloudflare service binding from a Worker on the same Cloudflare account, never from the internet,
// so no password or secret is needed. It can do exactly what the owner can do on /admin.html.
export class Admin extends WorkerEntrypoint {
  async call(action, body) { return this.env.STORE.get(this.env.STORE.idFromName('main')).adminCall(String(action || ''), body || null); }
  // One sign-in: the Deal Manager has already signed this person in (with its own 2-step code when they have it on)
  // and asks for a Sphere session for the same email. The Sphere password check value must still match.
  async sso(body) { return this.env.STORE.get(this.env.STORE.idFromName('main')).sso(body || {}); }
}

const json = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
const err = (m, status = 400) => json({ error: m }, status);
// Owners are always active. A trial past its end date counts as paused.
// A card customer whose payments stopped pauses CARD_GRACE_DAYS after their paid-through date.
const effective = u => u.role === 'owner' ? 'active' : u.status === 'trial' && u.trial_ends && u.trial_ends < today() ? 'paused'
  : u.status === 'active' && u.stripe_sub && u.paid_through && plusDays(u.paid_through, CARD_GRACE_DAYS) < today() ? 'paused' : (u.status || 'active');

export class Store extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(`CREATE TABLE IF NOT EXISTS users(email TEXT PRIMARY KEY, salt TEXT, hsalt TEXT, hash TEXT, created INTEGER);
      CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, email TEXT, exp INTEGER);
      CREATE TABLE IF NOT EXISTS vaults(email TEXT PRIMARY KEY, ver INTEGER, data TEXT, updated INTEGER);
      CREATE TABLE IF NOT EXISTS tries(k TEXT PRIMARY KEY, n INTEGER, t INTEGER);
      CREATE TABLE IF NOT EXISTS resets(token TEXT PRIMARY KEY, email TEXT, exp INTEGER);
      CREATE TABLE IF NOT EXISTS payments(inv TEXT PRIMARY KEY, email TEXT, amount TEXT, through TEXT, at INTEGER);`);
    // Columns added when Sphere became a multi-customer service. Older stores get them here.
    const cols = new Set(this.sql.exec('PRAGMA table_info(users)').toArray().map(c => c.name));
    for (const [c, def] of [['role', "TEXT DEFAULT 'customer'"], ['status', "TEXT DEFAULT 'active'"], ['trial_ends', "TEXT DEFAULT ''"], ['must_change', 'INTEGER DEFAULT 0'], ['name', "TEXT DEFAULT ''"], ['last_seen', 'INTEGER DEFAULT 0'],
      ['stripe_customer', "TEXT DEFAULT ''"], ['stripe_sub', "TEXT DEFAULT ''"], ['paid_through', "TEXT DEFAULT ''"], ['last_export', 'INTEGER DEFAULT 0'],
      ['totp', "TEXT DEFAULT ''"], ['totp_new', "TEXT DEFAULT ''"], ['totp_step', 'INTEGER DEFAULT 0'], ['backups', "TEXT DEFAULT ''"]])
      if (!cols.has(c)) this.sql.exec(`ALTER TABLE users ADD COLUMN ${c} ${def}`);
    // The earliest account is the owner if none is marked yet (stores made before owners existed).
    if (!this.one("SELECT email FROM users WHERE role='owner'")) {
      const first = this.one('SELECT email FROM users ORDER BY created LIMIT 1');
      if (first) this.sql.exec("UPDATE users SET role='owner', status='active' WHERE email=?", first.email);
    }
  }
  one(q, ...a) { const r = this.sql.exec(q, ...a).toArray(); return r[0] || null; }
  limited(k, max, mins) {
    const now = Date.now(), r = this.one('SELECT n,t FROM tries WHERE k=?', k);
    return !!(r && now - r.t < mins * 60000 && r.n >= max);
  }
  hit(k, mins) {
    const now = Date.now(), r = this.one('SELECT n,t FROM tries WHERE k=?', k);
    if (!r || now - r.t >= mins * 60000) this.sql.exec('INSERT OR REPLACE INTO tries(k,n,t) VALUES(?,?,?)', k, 1, now);
    else this.sql.exec('UPDATE tries SET n=n+1 WHERE k=?', k);
  }
  async session(req) {
    const t = (req.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '');
    if (!t) return null;
    const s = this.one('SELECT email,exp FROM sessions WHERE token=?', await sha(t));
    if (!s || s.exp < Date.now()) return null;
    return this.one('SELECT * FROM users WHERE email=?', s.email);
  }
  async newSession(email) {
    const t = rand(32);
    this.sql.exec('INSERT INTO sessions(token,email,exp) VALUES(?,?,?)', await sha(t), email, Date.now() + SESSION_DAYS * 864e5);
    this.sql.exec('UPDATE users SET last_seen=? WHERE email=?', Date.now(), email);
    return t;
  }
  support() { return txt(this.env.SUPPORT, 200); }
  // Checks a 2-step code for an account that has it on: a 6-digit code from the authenticator app, or a backup code
  // (each backup code works once).
  async secondOk(u, code) {
    code = String(code || '').trim().replace(/\s+/g, '');
    if (/^\d{6}$/.test(code)) {
      const st = await totpStep(u.totp, code, u.totp_step);
      if (st) this.sql.exec('UPDATE users SET totp_step=? WHERE email=?', st, u.email);
      return !!st;
    }
    const n = normBackup(code); if (n.length !== 8) return false;
    let list = []; try { list = JSON.parse(u.backups || '[]'); } catch {}
    const h = await sha('sphere-backup:' + n), i = list.findIndex(x => same(x, h));
    if (i < 0) return false;
    list.splice(i, 1); this.sql.exec('UPDATE users SET backups=? WHERE email=?', JSON.stringify(list), u.email);
    return true;
  }
  backupsLeft(u) { try { return JSON.parse(u.backups || '[]').length; } catch { return 0; } }
  async saveBackups(email) { const codes = newBackups(); this.sql.exec('UPDATE users SET backups=? WHERE email=?', JSON.stringify(await Promise.all(codes.map(c => sha('sphere-backup:' + normBackup(c))))), email); return codes; }
  clear2fa(email) { this.sql.exec("UPDATE users SET totp='', totp_new='', totp_step=0, backups='' WHERE email=?", email); }
  // Asks for the 2-step code when the account has it on. Returns an error response, or null when it's fine to go on.
  async need2fa(u, code, k) {
    if (!u.totp) return null;
    if (!String(code || '').trim()) return json({ error: 'Type the 6-digit code from your authenticator app.', twofa: true }, 401);
    if (this.limited(k, 8, 15)) return err('Too many wrong tries. Wait 15 minutes.', 429);
    if (!(await this.secondOk(u, code))) { this.hit(k, 15); return json({ error: 'That code didn\'t work. Use the newest code in your authenticator app, or one of your backup codes.', twofa: true }, 401); }
    return null;
  }
  info(u) {
    return { email: u.email, name: u.name || '', role: u.role, status: effective(u), trialEnds: u.trial_ends || '', mustChange: !!u.must_change, support: this.support(),
      card: this.cardOn(), hasCard: !!u.stripe_customer, cardActive: !!u.stripe_sub && u.stripe_sub !== 'ended', paidThrough: u.paid_through || '', isEmail: EMAIL_RE.test(u.email),
      twofa: !!u.totp, backupsLeft: u.totp ? this.backupsLeft(u) : 0 };
  }
  cardOn() { return !!(this.env.STRIPE_SECRET_KEY && this.env.STRIPE_PRICE_ID); }
  mailOn() { return !!(this.env.RESEND_API_KEY && this.env.MAIL_FROM); }
  async stripe(path, params) {
    let r; try { r = await fetch((this.env.STRIPE_API || 'https://api.stripe.com') + '/v1/' + path, { method: 'POST', headers: { Authorization: 'Bearer ' + this.env.STRIPE_SECRET_KEY, 'Content-Type': 'application/x-www-form-urlencoded' }, body: formBody(params) }); }
    catch { return { error: 'Couldn\'t reach Stripe. Try again in a minute.' }; }
    const d = await r.json().catch(() => ({}));
    if (!r.ok) { console.log('stripe error', r.status, JSON.stringify(d).slice(0, 300)); return { error: 'Stripe said no (' + r.status + ').' }; }
    return d;
  }
  // Stripe tells us about card payments here. Only events signed with STRIPE_WEBHOOK_SECRET count.
  async stripeWebhook(req) {
    const secret = this.env.STRIPE_WEBHOOK_SECRET; if (!secret) return err('Not set up.', 503);
    const raw = await req.text(); if (raw.length > 512000) return err('Too large.', 413);
    const parts = {}; for (const kv of (req.headers.get('stripe-signature') || '').split(',')) { const i = kv.indexOf('='); if (i > 0) (parts[kv.slice(0, i)] = parts[kv.slice(0, i)] || []).push(kv.slice(i + 1)); }
    const ts = Number((parts.t || [])[0]); if (!ts || Math.abs(Date.now() / 1000 - ts) > STRIPE_TOLERANCE_S) return err('Bad signature.', 400);
    const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const want = hex(await crypto.subtle.sign('HMAC', key, enc.encode(ts + '.' + raw)));
    if (!(parts.v1 || []).some(v => v.length === want.length && same(v, want))) return err('Bad signature.', 400);
    let ev; try { ev = JSON.parse(raw); } catch { return err('Bad request.'); }
    const o = ev && ev.data && ev.data.object || {};
    const who = () => { const m = (o.parent && o.parent.subscription_details && o.parent.subscription_details.metadata) || (o.subscription_details && o.subscription_details.metadata) || o.metadata || {};
      for (const e of [m.email, o.client_reference_id]) if (e) { const u = this.one('SELECT * FROM users WHERE email=?', String(e).toLowerCase()); if (u) return u; }
      return o.customer ? this.one('SELECT * FROM users WHERE stripe_customer=?', o.customer) : null; };
    const u = who();
    if (!u || u.role === 'owner') { if (ev.type) console.log('stripe event for unknown account', ev.type, o.id); return json({ received: true }); }
    if (ev.type === 'checkout.session.completed') {
      this.sql.exec('UPDATE users SET stripe_customer=?, stripe_sub=COALESCE(?, stripe_sub) WHERE email=?', o.customer || u.stripe_customer, o.subscription || null, u.email);
    } else if (ev.type === 'invoice.paid' || ev.type === 'invoice.payment_succeeded') {
      if (!o.id || this.one('SELECT inv FROM payments WHERE inv=?', o.id)) return json({ received: true });
      const line = (o.lines && o.lines.data || [])[0] || {};
      const end = line.period && line.period.end ? new Date(line.period.end * 1000).toISOString().slice(0, 10) : plusDays(today(), 31);
      const through = u.paid_through && u.paid_through > end ? u.paid_through : end;
      const sub = o.subscription || (o.parent && o.parent.subscription_details && o.parent.subscription_details.subscription) || u.stripe_sub || 'card';
      const cur = String(o.currency || '').toUpperCase(), amount = '$' + (Number(o.amount_paid || 0) / 100).toFixed(2) + (cur && cur !== 'USD' ? ' ' + cur : '');
      this.sql.exec('INSERT INTO payments(inv,email,amount,through,at) VALUES(?,?,?,?,?)', o.id, u.email, amount, through, Date.now());
      // A paid card turns a trial or a lapsed card account back on. An account the owner paused by hand stays paused.
      this.sql.exec("UPDATE users SET paid_through=?, stripe_sub=?, stripe_customer=COALESCE(NULLIF(?,''), stripe_customer), trial_ends='', status=CASE WHEN status='paused' THEN 'paused' ELSE 'active' END WHERE email=?",
        through, sub, o.customer || '', u.email);
    } else if (ev.type === 'customer.subscription.deleted') {
      // Card payments stopped: the account keeps working to the paid-through date, then pauses.
      this.sql.exec("UPDATE users SET stripe_sub='ended' WHERE email=?", u.email);
    }
    return json({ received: true });
  }
  async sendMail(to, subject, lines, link, button) {
    const e = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    const html = `<div style="font-family:Arial,sans-serif;font-size:15px;line-height:1.5;color:#222;max-width:520px">${lines.map(l => `<p>${e(l)}</p>`).join('')}` +
      `<p><a href="${e(link)}" style="display:inline-block;background:#1f78c1;color:#fff;padding:11px 20px;border-radius:6px;text-decoration:none">${e(button)}</a></p><p style="font-size:13px;color:#555">Or copy this link: ${e(link)}</p></div>`;
    const r = await fetch(this.env.RESEND_URL || 'https://api.resend.com/emails', { method: 'POST', headers: { Authorization: 'Bearer ' + this.env.RESEND_API_KEY, 'Content-Type': 'application/json' },
      body: JSON.stringify({ from: 'Sphere <' + this.env.MAIL_FROM + '>', to: [to], subject, html, text: lines.join('\n\n') + '\n\n' + button + ': ' + link }) });
    if (!r.ok) console.log('resend error', r.status, (await r.text().catch(() => '')).slice(0, 300));
    return r.ok;
  }
  pausedMsg() { const s = this.support(); return 'This account is paused, so changes are not being saved.' + (s ? ' Contact ' + s + '.' : ''); }

  async fetch(req) {
    try { return await this.route(req); }
    catch (e) { console.error(e && e.stack || e); return err('Something went wrong on the server. Please try again.', 500); }
  }
  // Runs one admin/<action> request as the owner account (for the Admin entrypoint above).
  async adminCall(action, body) {
    if (!/^[a-z0-9]{2,20}$/.test(action)) return { status: 400, data: { error: 'Bad request.' } };
    const owner = this.one("SELECT * FROM users WHERE role='owner'");
    if (!owner) return { status: 409, data: { error: 'Sphere has no owner account yet.' } };
    const req = new Request('https://sphere.internal/api/admin/' + action, body ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) } : {});
    let r; try { r = await this.route(req, owner); } catch (e) { console.error(e && e.stack || e); return { status: 500, data: { error: 'Something went wrong in Sphere.' } }; }
    return { status: r.status, data: await r.json().catch(() => ({})) };
  }
  // See Admin.sso. verified = the caller checked a 2-step code for this email. If it didn't and the Sphere account has
  // 2-step sign-in on, the Sphere code is needed (code). Answers none (no Sphere account) or wrong (password differs).
  async sso(b) {
    const email = String(b.email || '').trim().toLowerCase(), auth = String(b.auth || ''), k = 'login:' + email;
    if (!USER_RE.test(email) || !AUTH_RE.test(auth)) return { status: 400, data: { error: 'Bad request.' } };
    if (this.limited(k, 8, 15)) return { status: 429, data: { error: 'Too many wrong tries. Wait 15 minutes.' } };
    const u = this.one('SELECT * FROM users WHERE email=?', email);
    if (!u) return { status: 404, data: { none: true } };
    if (!same(await sha(u.hsalt + auth), u.hash)) { this.hit(k, 15); return { status: 401, data: { wrong: true, error: 'Your Sphere password is different.' } }; }
    if (!b.verified) { const stop = await this.need2fa(u, b.code, k); if (stop) return { status: stop.status, data: await stop.json() }; }
    this.sql.exec('DELETE FROM tries WHERE k=?', k);
    return { status: 200, data: { token: await this.newSession(email), ...this.info(u) } };
  }
  async route(req, asOwner) {
    if (new URL(req.url).pathname === '/stripe/webhook') return this.stripeWebhook(req);
    const path = new URL(req.url).pathname.replace(/^\/api\//, '');
    let b = null;
    if (req.method === 'POST' || req.method === 'PUT') {
      const len = +(req.headers.get('Content-Length') || 0);
      if (len > MAX_VAULT + 4096) return err('That is too much data to save in one go.', 413);
      try { b = await req.json(); } catch { return err('Bad request.'); }
    }
    const ip = req.headers.get('CF-Connecting-IP') || 'x';
    const hasOwner = () => !!this.one("SELECT email FROM users WHERE role='owner'");

    // ---------- no sign-in needed ----------
    if (path === 'ping') return json({ ok: true, accounts: hasOwner(), signup: !hasOwner() || !!this.env.INVITE_CODE, support: this.support(), reset: this.mailOn() });

    if (path === 'forgot' && b) {
      // Always the same answer, so nobody can use this to find out who has an account.
      const email = String(b.email || '').trim().toLowerCase(), done = json({ ok: true, mail: this.mailOn() });
      if (!this.mailOn() || !EMAIL_RE.test(email)) return done;
      if (this.limited('forgot:' + email, 3, 60) || this.limited('forgotip:' + ip, 10, 60)) return done;
      this.hit('forgot:' + email, 60); this.hit('forgotip:' + ip, 60);
      const u = this.one('SELECT email FROM users WHERE email=?', email);
      if (!u) return done;
      const t = rand(32);
      this.sql.exec('DELETE FROM resets WHERE email=? OR exp<?', email, Date.now());
      this.sql.exec('INSERT INTO resets(token,email,exp) VALUES(?,?,?)', await sha(t), email, Date.now() + RESET_MIN * 60000);
      const link = new URL(req.url).origin + '/#reset=' + t;
      await this.sendMail(email, 'Reset your Sphere password', ['Someone (hopefully you) asked to reset the password for your Sphere account.',
        'Tap the button within the next hour to choose a new password. If you did not ask for this, ignore this email and nothing changes.'], link, 'Choose a new password');
      return done;
    }

    if (path === 'reset' && b) {
      const r = this.one('SELECT email,exp FROM resets WHERE token=?', await sha(String(b.token || '')));
      if (!r || r.exp < Date.now()) return err('This reset link has expired or was already used. Ask for a new one.', 410);
      if (!SALT_RE.test(String(b.salt)) || !AUTH_RE.test(String(b.auth))) return err('Bad request.');
      const u = this.one('SELECT * FROM users WHERE email=?', r.email); if (!u) return err('This reset link has expired or was already used. Ask for a new one.', 410);
      // A reset link alone is not enough for an account with 2-step sign-in: the code is needed too.
      const stop = await this.need2fa(u, b.code, 'login:' + u.email); if (stop) return stop;
      // Contacts saved online were locked with the old password and can't be opened any more, so they are
      // cleared. The person's phone or computer puts its own copy back once they sign in.
      const hsalt = rand(16);
      this.sql.exec('UPDATE users SET salt=?,hsalt=?,hash=?,must_change=0 WHERE email=?', b.salt, hsalt, await sha(hsalt + b.auth), u.email);
      for (const t of ['vaults', 'sessions', 'resets']) this.sql.exec(`DELETE FROM ${t} WHERE email=?`, u.email);
      this.sql.exec('DELETE FROM tries WHERE k=?', 'login:' + u.email);
      return json({ token: await this.newSession(u.email), ...this.info(this.one('SELECT * FROM users WHERE email=?', u.email)) });
    }

    if (path === 'prelogin' && b) {
      const email = String(b.email || '').trim().toLowerCase();
      const u = this.one('SELECT salt FROM users WHERE email=?', email);
      // Unknown emails get a stable made-up salt so the answer does not reveal who has an account.
      return json({ salt: u ? u.salt : (await sha('sphere-salt:' + email + (this.env.SALT_SECRET || ''))).slice(0, 32) });
    }

    if (path === 'signup' && b) {
      // The very first account becomes the owner. After that, sign-up needs the INVITE_CODE secret
      // (optional; the owner normally creates customer accounts from the admin page instead).
      const email = String(b.email || '').trim().toLowerCase();
      if (!EMAIL_RE.test(email) || email.length > 120) return err('Use your email address to sign up.');
      if (!SALT_RE.test(String(b.salt)) || !AUTH_RE.test(String(b.auth))) return err('Bad request.');
      if (this.limited('signup:' + ip, 10, 60)) return err('Too many tries. Wait an hour.', 429);
      this.hit('signup:' + ip, 60);
      const owner = hasOwner();
      const code = String(this.env.INVITE_CODE || '');
      if (owner && (!code || !same(String(b.invite || '').trim(), code))) return err(code ? 'That invite code is not right.' : 'New accounts are set up by the owner. Ask them for a sign-in.', 403);
      if (this.one('SELECT email FROM users WHERE email=?', email)) return err('There is already an account for that email. Sign in instead.', 409);
      const days = Math.max(0, Math.min(365, parseInt(this.env.TRIAL_DAYS || '14', 10) || 0));
      const ends = owner && days ? new Date(Date.now() + days * 864e5).toISOString().slice(0, 10) : '';
      const hsalt = rand(16);
      this.sql.exec('INSERT INTO users(email,salt,hsalt,hash,created,role,status,trial_ends,must_change,name) VALUES(?,?,?,?,?,?,?,?,0,?)',
        email, b.salt, hsalt, await sha(hsalt + b.auth), Date.now(), owner ? 'customer' : 'owner', ends ? 'trial' : 'active', ends, txt(b.name, 80));
      const u = this.one('SELECT * FROM users WHERE email=?', email);
      return json({ token: await this.newSession(email), ...this.info(u) });
    }

    if (path === 'login' && b) {
      const email = String(b.email || '').trim().toLowerCase();
      const k = 'login:' + email;
      if (this.limited(k, 8, 15)) return err('Too many wrong tries. Wait 15 minutes.', 429);
      const u = this.one('SELECT * FROM users WHERE email=?', email);
      if (!u || !same(await sha(u.hsalt + String(b.auth || '')), u.hash)) { this.hit(k, 15); return err('That email or password didn\'t work.', 401); }
      // Owner locked out of 2-step sign-in (lost phone and backup codes): set the OWNER_2FA_RESET variable in Cloudflare to
      // the owner's email, sign in with the password, then delete the variable and set 2-step sign-in up again.
      const off = String(this.env.OWNER_2FA_RESET || '').trim().toLowerCase();
      if (u.totp && u.role === 'owner' && off && off === u.email) { this.clear2fa(u.email); u.totp = ''; }
      const stop = await this.need2fa(u, b.code, k); if (stop) return stop;
      this.sql.exec('DELETE FROM tries WHERE k=?', k);
      this.sql.exec('DELETE FROM sessions WHERE exp<?', Date.now());
      return json({ token: await this.newSession(email), ...this.info(u) });
    }

    // ---------- signed in ----------
    const me = asOwner || await this.session(req);
    if (!me) return err('Please sign in again.', 401);
    const status = effective(me);

    if (path === 'me') return json(this.info(me));

    // The app tells us when someone downloads a backup or CSV, so the owner can check before deleting an account.
    if (path === 'exported' && b) { this.sql.exec('UPDATE users SET last_export=? WHERE email=?', Date.now(), me.email); return json({ ok: true }); }

    if (path === 'logout') {
      const t = (req.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '');
      this.sql.exec('DELETE FROM sessions WHERE token=?', await sha(t));
      return json({ ok: true });
    }

    if (path === 'vault' && req.method === 'GET') {
      const v = this.one('SELECT ver,data,updated FROM vaults WHERE email=?', me.email);
      return json({ ...(v ? { ver: v.ver, data: v.data, updated: v.updated } : { ver: 0, data: null }), status });
    }

    if (path === 'vault' && req.method === 'PUT' && b) {
      if (me.must_change) return err('Choose your own password first.', 403);
      if (status === 'paused') return json({ error: this.pausedMsg(), paused: true }, 403);
      if (typeof b.data !== 'string' || b.data.length > MAX_VAULT) return err('That is too much data to save.', 413);
      const cur = this.one('SELECT ver FROM vaults WHERE email=?', me.email);
      const ver = cur ? cur.ver : 0;
      if (+b.base !== ver) return json({ error: 'conflict', ver }, 409);
      const nv = ver + 1, now = Date.now();
      this.sql.exec('INSERT OR REPLACE INTO vaults(email,ver,data,updated) VALUES(?,?,?,?)', me.email, nv, b.data, now);
      return json({ ver: nv, updated: now });
    }

    // ---------- 2-step sign-in ----------
    if (path.startsWith('2fa/') && b) {
      const k = 'login:' + me.email;
      if (this.limited(k, 8, 15)) return err('Too many wrong tries. Wait 15 minutes.', 429);
      const pwOk = async () => { if (same(await sha(me.hsalt + String(b.auth || '')), me.hash)) return true; this.hit(k, 15); return false; };
      const codeOk = async () => { if (await this.secondOk(me, b.code)) return true; this.hit(k, 15); return false; };
      if (path === '2fa/start') {
        // Moving 2-step sign-in to a new phone needs a code from the old one (or a backup code) as well as the password.
        if (!(await pwOk())) return err('Your password is not right.', 403);
        if (me.totp && !(await codeOk())) return err('That code didn\'t work. Use a code from your current authenticator app or a backup code.', 403);
        const secret = b32(crypto.getRandomValues(new Uint8Array(20)));
        this.sql.exec('UPDATE users SET totp_new=? WHERE email=?', secret, me.email);
        const issuer = txt(this.env.TWOFA_NAME, 40) || 'Sphere';
        return json({ secret, uri: 'otpauth://totp/' + encodeURIComponent(issuer + ':' + me.email) + '?secret=' + secret + '&issuer=' + encodeURIComponent(issuer) + '&algorithm=SHA1&digits=6&period=30' });
      }
      if (path === '2fa/enable') {
        if (!me.totp_new) return err('Start again: tap Set up 2-step sign-in.', 400);
        const st = await totpStep(me.totp_new, String(b.code || '').trim(), 0);
        if (!st) { this.hit(k, 15); return err('That code didn\'t work. Type the 6-digit code your authenticator app shows for this account now.', 403); }
        this.sql.exec("UPDATE users SET totp=totp_new, totp_new='', totp_step=? WHERE email=?", st, me.email);
        const codes = await this.saveBackups(me.email);
        // Other devices signed in before 2-step sign-in was turned on have to sign in again with a code.
        const t = (req.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '');
        this.sql.exec('DELETE FROM sessions WHERE email=? AND token<>?', me.email, await sha(t));
        return json({ ok: true, backups: codes });
      }
      if (!me.totp) return err('2-step sign-in is not on for this account.', 400);
      if (path === '2fa/backups') {
        if (!(await codeOk())) return err('That code didn\'t work.', 403);
        return json({ ok: true, backups: await this.saveBackups(me.email) });
      }
      if (path === '2fa/off') {
        if (me.role === 'owner') return err('The owner account has to keep 2-step sign-in on. To move it to a new phone, use Set up on a new phone.', 403);
        if (!(await pwOk())) return err('Your password is not right.', 403);
        if (!(await codeOk())) return err('That code didn\'t work.', 403);
        this.clear2fa(me.email);
        return json({ ok: true });
      }
    }

    if (path === 'email' && b) {
      // Change the sign-in to an email address. Contacts are not tied to it, so nothing is lost.
      const ne = String(b.newEmail || '').trim().toLowerCase();
      if (!EMAIL_RE.test(ne) || ne.length > 120) return err('Type a full email address.');
      if (!same(await sha(me.hsalt + String(b.auth || '')), me.hash)) return err('Your password is not right.', 403);
      if (ne === me.email) return json({ ok: true, email: ne });
      if (this.one('SELECT email FROM users WHERE email=?', ne)) return err('Another account already uses that email.', 409);
      for (const t of ['users', 'vaults', 'sessions', 'payments', 'resets']) this.sql.exec(`UPDATE ${t} SET email=? WHERE email=?`, ne, me.email);
      return json({ ok: true, email: ne });
    }

    if ((path === 'pay/checkout' || path === 'pay/portal') && b) {
      if (me.role === 'owner') return err('The owner account doesn\'t pay.', 400);
      if (!this.cardOn()) return err('Card payments aren\'t set up yet.' + (this.support() ? ' Contact ' + this.support() + '.' : ''), 503);
      const back = String(b.back || '').startsWith('https://') ? String(b.back).split('#')[0] : new URL(req.url).origin + '/';
      if (path === 'pay/portal') {
        if (!me.stripe_customer) return err('No card on file yet.', 400);
        const r = await this.stripe('billing_portal/sessions', { customer: me.stripe_customer, return_url: back });
        return r.url ? json({ url: r.url }) : err(r.error || 'Couldn\'t open the card page.', 502);
      }
      const r = await this.stripe('checkout/sessions', { mode: 'subscription', 'line_items[0][price]': this.env.STRIPE_PRICE_ID, 'line_items[0][quantity]': '1',
        client_reference_id: me.email, 'metadata[email]': me.email, 'subscription_data[metadata][email]': me.email,
        ...(me.stripe_customer ? { customer: me.stripe_customer } : EMAIL_RE.test(me.email) ? { customer_email: me.email } : {}),
        success_url: back + '#paid', cancel_url: back });
      return r.url ? json({ url: r.url }) : err(r.error || 'Couldn\'t start the card payment.', 502);
    }

    if (path === 'password' && b) {
      // Re-encrypted data and the new sign-in check arrive together.
      if (!SALT_RE.test(String(b.salt)) || !AUTH_RE.test(String(b.auth)) || typeof b.data !== 'string' || b.data.length > MAX_VAULT) return err('Bad request.');
      if (!same(await sha(me.hsalt + String(b.oldAuth || '')), me.hash)) return err('Your current password is not right.', 403);
      const hsalt = rand(16), cur = this.one('SELECT ver FROM vaults WHERE email=?', me.email), nv = (cur ? cur.ver : 0) + 1;
      this.sql.exec('UPDATE users SET salt=?,hsalt=?,hash=?,must_change=0 WHERE email=?', b.salt, hsalt, await sha(hsalt + b.auth), me.email);
      this.sql.exec('INSERT OR REPLACE INTO vaults(email,ver,data,updated) VALUES(?,?,?,?)', me.email, nv, b.data, Date.now());
      this.sql.exec('DELETE FROM sessions WHERE email=?', me.email);
      return json({ token: await this.newSession(me.email), ver: nv });
    }

    // ---------- owner only ----------
    if (path.startsWith('admin/')) {
      if (me.role !== 'owner') return err('Only the owner can do that.', 403);
      // The owner pages need 2-step sign-in. (The admin console on the Deal Manager calls in through the Admin
      // entrypoint, asOwner, and has its own sign-in.)
      if (!asOwner && !me.totp) return json({ error: 'Turn on 2-step sign-in for the owner account first.', setup2fa: true }, 403);
      const a = path.slice(6);
      if (a === 'customers') {
        const rows = this.sql.exec(`SELECT u.email,u.name,u.status,u.trial_ends,u.must_change,u.created,u.last_seen,u.role,u.stripe_customer,u.stripe_sub,u.paid_through,u.last_export,u.totp,v.updated,LENGTH(v.data) size,
          (SELECT amount||' on '||date(at/1000,'unixepoch') FROM payments p WHERE p.email=u.email ORDER BY at DESC LIMIT 1) lastpay
          FROM users u LEFT JOIN vaults v ON v.email=u.email WHERE u.role!='owner' ORDER BY u.created`).toArray();
        return json({ customers: rows.map(r => ({ email: r.email, name: r.name || '', status: r.status, effective: effective(r), trialEnds: r.trial_ends || '',
          mustChange: !!r.must_change, created: r.created, lastSeen: r.last_seen || 0, saved: r.updated || 0, size: r.size || 0,
          card: !!r.stripe_sub && r.stripe_sub !== 'ended', hasCard: !!r.stripe_customer, paidThrough: r.paid_through || '', lastPay: r.lastpay || '', lastExport: r.last_export || 0, twofa: !!r.totp })), support: this.support(), cardOn: this.cardOn(), mailOn: this.mailOn() });
      }
      if (!b) return err('Bad request.');
      const email = String(b.email || '').trim().toLowerCase();
      if (!USER_RE.test(email) || email.length > 120) return err('Use an email address, or 2 to 40 letters or numbers with no spaces.');
      const u = this.one('SELECT * FROM users WHERE email=?', email);
      if (a === 'create') {
        if (!EMAIL_RE.test(email)) return err('Use the customer\'s email address.');
        if (u) return err('There is already an account for that email.', 409);
        if (!SALT_RE.test(String(b.salt)) || !AUTH_RE.test(String(b.auth))) return err('Bad request.');
        const ends = DATE_RE.test(String(b.trialEnds || '')) ? b.trialEnds : '';
        const hsalt = rand(16);
        this.sql.exec('INSERT INTO users(email,salt,hsalt,hash,created,role,status,trial_ends,must_change,name) VALUES(?,?,?,?,?,?,?,?,1,?)',
          email, b.salt, hsalt, await sha(hsalt + b.auth), Date.now(), 'customer', ends ? 'trial' : 'active', ends, txt(b.name, 80));
        return json({ ok: true });
      }
      if (!u || u.role === 'owner') return err('No such customer.', 404);
      if (a === 'status') {
        if (!['trial', 'active', 'paused'].includes(b.status)) return err('Bad status.');
        const ends = b.trialEnds === undefined ? u.trial_ends : DATE_RE.test(String(b.trialEnds)) ? b.trialEnds : '';
        this.sql.exec('UPDATE users SET status=?,trial_ends=?,name=COALESCE(?,name) WHERE email=?', b.status, ends || '', b.name === undefined ? null : txt(b.name, 80), email);
        // Marked paid by hand (e-Transfer etc.): a stopped or overdue card no longer pauses the account.
        if (b.status === 'active') this.sql.exec("UPDATE users SET stripe_sub=CASE WHEN stripe_sub='ended' THEN '' ELSE stripe_sub END, paid_through=CASE WHEN paid_through<>'' AND paid_through<? THEN '' ELSE paid_through END WHERE email=?", today(), email);
        return json({ ok: true });
      }
      if (a === 'reset') {
        // A new temporary password. The stored contacts were locked with the old password and can no
        // longer be opened, so they are removed; the customer's devices push their copy back after sign-in.
        if (!SALT_RE.test(String(b.salt)) || !AUTH_RE.test(String(b.auth))) return err('Bad request.');
        const hsalt = rand(16);
        this.sql.exec('UPDATE users SET salt=?,hsalt=?,hash=?,must_change=1 WHERE email=?', b.salt, hsalt, await sha(hsalt + b.auth), email);
        this.sql.exec('DELETE FROM vaults WHERE email=?', email);
        this.sql.exec('DELETE FROM sessions WHERE email=?', email);
        return json({ ok: true });
      }
      if (a === 'reset2fa') {
        // The customer lost their phone and backup codes: turn 2-step sign-in off so they can sign in with the password.
        this.clear2fa(email);
        this.sql.exec('DELETE FROM sessions WHERE email=?', email);
        return json({ ok: true });
      }
      if (a === 'delete') {
        for (const t of ['users', 'vaults', 'sessions']) this.sql.exec(`DELETE FROM ${t} WHERE email=?`, email);
        return json({ ok: true });
      }
    }
    return err('Not found.', 404);
  }
}
