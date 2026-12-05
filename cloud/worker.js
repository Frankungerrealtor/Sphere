// Sphere sync service. One Cloudflare Worker + one SQLite Durable Object.
// Accounts sign in with email + password. The password never leaves the device: the app derives
// a sign-in check value and a separate encryption key from it. The server stores only a salted hash
// of the check value and each account's data as ciphertext it cannot read.
import { DurableObject } from 'cloudflare:workers';

const MAX_VAULT = 8 * 1024 * 1024; // characters of base64 ciphertext
const SESSION_DAYS = 90;
const EMAIL_RE = /^[^\s@<>",;]+@[^\s@<>",;]+\.[a-z]{2,}$/i;
const USER_RE = /^(?:[^\s@<>",;]+@[^\s@<>",;]+\.[a-z]{2,}|[a-z0-9._-]{2,40})$/i;

const enc = new TextEncoder();
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const sha = async s => hex(await crypto.subtle.digest('SHA-256', enc.encode(s)));
const rand = n => hex(crypto.getRandomValues(new Uint8Array(n)));
function same(a, b) {
  const x = enc.encode(String(a)), y = enc.encode(String(b));
  if (x.length !== y.length) return false;
  return crypto.subtle.timingSafeEqual(x, y);
}

function cors(req, env) {
  const origin = req.headers.get('Origin') || '';
  const allowed = String(env.ALLOWED_ORIGINS || 'https://frankungerrealtor.github.io').split(',').map(s => s.trim()).filter(Boolean);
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

export class Store extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(`CREATE TABLE IF NOT EXISTS users(email TEXT PRIMARY KEY, salt TEXT, hsalt TEXT, hash TEXT, created INTEGER);
      CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, email TEXT, exp INTEGER);
      CREATE TABLE IF NOT EXISTS vaults(email TEXT PRIMARY KEY, ver INTEGER, data TEXT, updated INTEGER);
      CREATE TABLE IF NOT EXISTS tries(k TEXT PRIMARY KEY, n INTEGER, t INTEGER);`);
  }
  one(q, ...a) { const r = this.sql.exec(q, ...a).toArray(); return r[0] || null; }
  limited(k, max, mins) {
    const now = Date.now(), r = this.one('SELECT n,t FROM tries WHERE k=?', k);
    if (r && now - r.t < mins * 60000 && r.n >= max) return true;
    return false;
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
    return s.email;
  }
  async newSession(email) {
    const t = rand(32);
    this.sql.exec('INSERT INTO sessions(token,email,exp) VALUES(?,?,?)', await sha(t), email, Date.now() + SESSION_DAYS * 864e5);
    return t;
  }
  async fetch(req) {
    const path = new URL(req.url).pathname.replace(/^\/api\//, '');
    let b = null;
    if (req.method === 'POST' || req.method === 'PUT') {
      const len = +(req.headers.get('Content-Length') || 0);
      if (len > MAX_VAULT + 4096) return err('That is too much data to save in one go.', 413);
      try { b = await req.json(); } catch { return err('Bad request.'); }
    }
    const ip = req.headers.get('CF-Connecting-IP') || 'x';

    if (path === 'ping') return json({ ok: true, accounts: this.one('SELECT COUNT(*) n FROM users').n > 0 });

    if (path === 'prelogin' && b) {
      const email = String(b.email || '').trim().toLowerCase();
      const u = this.one('SELECT salt FROM users WHERE email=?', email);
      // Unknown emails get a stable made-up salt so the answer does not reveal who has an account.
      return json({ salt: u ? u.salt : (await sha('sphere-salt:' + email + (this.env.SALT_SECRET || ''))).slice(0, 32) });
    }

    if (path === 'signup' && b) {
      const email = String(b.email || '').trim().toLowerCase();
      if (!USER_RE.test(email) || email.length > 120) return err('Use an email address, or 2 to 40 letters or numbers with no spaces.');
      if (!/^[0-9a-f]{32}$/.test(String(b.salt)) || !/^[0-9a-f]{64}$/.test(String(b.auth))) return err('Bad request.');
      if (this.limited('signup:' + ip, 10, 60)) return err('Too many tries. Wait an hour.', 429);
      this.hit('signup:' + ip, 60);
      const any = this.one('SELECT COUNT(*) n FROM users').n > 0;
      const code = String(this.env.INVITE_CODE || '');
      if (any && (!code || !same(String(b.invite || '').trim(), code))) return err(code ? 'That invite code is not right.' : 'New accounts need an invite code from the owner.', 403);
      if (this.one('SELECT email FROM users WHERE email=?', email)) return err('There is already an account for that email. Sign in instead.', 409);
      const hsalt = rand(16);
      this.sql.exec('INSERT INTO users(email,salt,hsalt,hash,created) VALUES(?,?,?,?,?)', email, b.salt, hsalt, await sha(hsalt + b.auth), Date.now());
      return json({ token: await this.newSession(email), email });
    }

    if (path === 'login' && b) {
      const email = String(b.email || '').trim().toLowerCase();
      const k = 'login:' + email;
      if (this.limited(k, 8, 15)) return err('Too many wrong tries. Wait 15 minutes.', 429);
      const u = this.one('SELECT hsalt,hash FROM users WHERE email=?', email);
      if (!u || !same(await sha(u.hsalt + String(b.auth || '')), u.hash)) { this.hit(k, 15); return err('That email or password didn\'t work.', 401); }
      this.sql.exec('DELETE FROM tries WHERE k=?', k);
      this.sql.exec('DELETE FROM sessions WHERE exp<?', Date.now());
      return json({ token: await this.newSession(email), email });
    }

    const me = await this.session(req);
    if (!me) return err('Please sign in again.', 401);

    if (path === 'logout') {
      const t = (req.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '');
      this.sql.exec('DELETE FROM sessions WHERE token=?', await sha(t));
      return json({ ok: true });
    }

    if (path === 'vault' && req.method === 'GET') {
      const v = this.one('SELECT ver,data,updated FROM vaults WHERE email=?', me);
      return json(v ? { ver: v.ver, data: v.data, updated: v.updated } : { ver: 0, data: null });
    }

    if (path === 'vault' && req.method === 'PUT' && b) {
      if (typeof b.data !== 'string' || b.data.length > MAX_VAULT) return err('That is too much data to save.', 413);
      const cur = this.one('SELECT ver FROM vaults WHERE email=?', me);
      const ver = cur ? cur.ver : 0;
      if (+b.base !== ver) return json({ error: 'conflict', ver }, 409);
      const nv = ver + 1, now = Date.now();
      this.sql.exec('INSERT OR REPLACE INTO vaults(email,ver,data,updated) VALUES(?,?,?,?)', me, nv, b.data, now);
      return json({ ver: nv, updated: now });
    }

    if (path === 'password' && b) {
      // Re-encrypted data and the new sign-in check arrive together.
      if (!/^[0-9a-f]{32}$/.test(String(b.salt)) || !/^[0-9a-f]{64}$/.test(String(b.auth)) || typeof b.data !== 'string') return err('Bad request.');
      const u = this.one('SELECT hsalt,hash FROM users WHERE email=?', me);
      if (!same(await sha(u.hsalt + String(b.oldAuth || '')), u.hash)) return err('Your current password is not right.', 401);
      const hsalt = rand(16), cur = this.one('SELECT ver FROM vaults WHERE email=?', me), nv = (cur ? cur.ver : 0) + 1;
      this.sql.exec('UPDATE users SET salt=?,hsalt=?,hash=? WHERE email=?', b.salt, hsalt, await sha(hsalt + b.auth), me);
      this.sql.exec('INSERT OR REPLACE INTO vaults(email,ver,data,updated) VALUES(?,?,?,?)', me, nv, b.data, Date.now());
      this.sql.exec('DELETE FROM sessions WHERE email=?', me);
      return json({ token: await this.newSession(me), ver: nv });
    }

    return err('Not found.', 404);
  }
}
