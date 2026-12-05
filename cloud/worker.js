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
import { DurableObject } from 'cloudflare:workers';

const MAX_VAULT = 8 * 1024 * 1024; // characters of base64 ciphertext
const SESSION_DAYS = 90;
const USER_RE = /^(?:[^\s@<>",;]+@[^\s@<>",;]+\.[a-z]{2,}|[a-z0-9._-]{2,40})$/i;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const SALT_RE = /^[0-9a-f]{32}$/, AUTH_RE = /^[0-9a-f]{64}$/;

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
    return env.ASSETS.fetch(req);
  }
};

const json = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
const err = (m, status = 400) => json({ error: m }, status);
// Owners are always active. A trial past its end date counts as paused.
const effective = u => u.role === 'owner' ? 'active' : u.status === 'trial' && u.trial_ends && u.trial_ends < today() ? 'paused' : (u.status || 'active');

export class Store extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(`CREATE TABLE IF NOT EXISTS users(email TEXT PRIMARY KEY, salt TEXT, hsalt TEXT, hash TEXT, created INTEGER);
      CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, email TEXT, exp INTEGER);
      CREATE TABLE IF NOT EXISTS vaults(email TEXT PRIMARY KEY, ver INTEGER, data TEXT, updated INTEGER);
      CREATE TABLE IF NOT EXISTS tries(k TEXT PRIMARY KEY, n INTEGER, t INTEGER);`);
    // Columns added when Sphere became a multi-customer service. Older stores get them here.
    const cols = new Set(this.sql.exec('PRAGMA table_info(users)').toArray().map(c => c.name));
    for (const [c, def] of [['role', "TEXT DEFAULT 'customer'"], ['status', "TEXT DEFAULT 'active'"], ['trial_ends', "TEXT DEFAULT ''"], ['must_change', 'INTEGER DEFAULT 0'], ['name', "TEXT DEFAULT ''"], ['last_seen', 'INTEGER DEFAULT 0']])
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
  info(u) {
    return { email: u.email, name: u.name || '', role: u.role, status: effective(u), trialEnds: u.trial_ends || '', mustChange: !!u.must_change, support: this.support() };
  }
  pausedMsg() { const s = this.support(); return 'This account is paused, so changes are not being saved.' + (s ? ' Contact ' + s + '.' : ''); }

  async fetch(req) {
    try { return await this.route(req); }
    catch (e) { console.error(e && e.stack || e); return err('Something went wrong on the server. Please try again.', 500); }
  }
  async route(req) {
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
    if (path === 'ping') return json({ ok: true, accounts: hasOwner(), signup: !hasOwner() || !!this.env.INVITE_CODE, support: this.support() });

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
      if (!USER_RE.test(email) || email.length > 120) return err('Use an email address, or 2 to 40 letters or numbers with no spaces.');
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
      this.sql.exec('DELETE FROM tries WHERE k=?', k);
      this.sql.exec('DELETE FROM sessions WHERE exp<?', Date.now());
      return json({ token: await this.newSession(email), ...this.info(u) });
    }

    // ---------- signed in ----------
    const me = await this.session(req);
    if (!me) return err('Please sign in again.', 401);
    const status = effective(me);

    if (path === 'me') return json(this.info(me));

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

    if (path === 'password' && b) {
      // Re-encrypted data and the new sign-in check arrive together.
      if (!SALT_RE.test(String(b.salt)) || !AUTH_RE.test(String(b.auth)) || typeof b.data !== 'string' || b.data.length > MAX_VAULT) return err('Bad request.');
      if (!same(await sha(me.hsalt + String(b.oldAuth || '')), me.hash)) return err('Your current password is not right.', 401);
      const hsalt = rand(16), cur = this.one('SELECT ver FROM vaults WHERE email=?', me.email), nv = (cur ? cur.ver : 0) + 1;
      this.sql.exec('UPDATE users SET salt=?,hsalt=?,hash=?,must_change=0 WHERE email=?', b.salt, hsalt, await sha(hsalt + b.auth), me.email);
      this.sql.exec('INSERT OR REPLACE INTO vaults(email,ver,data,updated) VALUES(?,?,?,?)', me.email, nv, b.data, Date.now());
      this.sql.exec('DELETE FROM sessions WHERE email=?', me.email);
      return json({ token: await this.newSession(me.email), ver: nv });
    }

    // ---------- owner only ----------
    if (path.startsWith('admin/')) {
      if (me.role !== 'owner') return err('Only the owner can do that.', 403);
      const a = path.slice(6);
      if (a === 'customers') {
        const rows = this.sql.exec(`SELECT u.email,u.name,u.status,u.trial_ends,u.must_change,u.created,u.last_seen,u.role,v.updated,LENGTH(v.data) size
          FROM users u LEFT JOIN vaults v ON v.email=u.email WHERE u.role!='owner' ORDER BY u.created`).toArray();
        return json({ customers: rows.map(r => ({ email: r.email, name: r.name || '', status: r.status, effective: effective(r), trialEnds: r.trial_ends || '',
          mustChange: !!r.must_change, created: r.created, lastSeen: r.last_seen || 0, saved: r.updated || 0, size: r.size || 0 })), support: this.support() });
      }
      if (!b) return err('Bad request.');
      const email = String(b.email || '').trim().toLowerCase();
      if (!USER_RE.test(email) || email.length > 120) return err('Use an email address, or 2 to 40 letters or numbers with no spaces.');
      const u = this.one('SELECT * FROM users WHERE email=?', email);
      if (a === 'create') {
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
      if (a === 'delete') {
        for (const t of ['users', 'vaults', 'sessions']) this.sql.exec(`DELETE FROM ${t} WHERE email=?`, email);
        return json({ ok: true });
      }
    }
    return err('Not found.', 404);
  }
}
