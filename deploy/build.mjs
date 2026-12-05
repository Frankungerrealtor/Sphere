// Sphere build for a separate copy (one per customer or brokerage). Runs on Cloudflare Workers Builds.
// The Cloudflare project is connected to a GitHub repository that holds only a README. This script downloads
// the app and the service code from Frankungerrealtor/Sphere (pinned to one commit), so every copy always runs
// the current version and nobody can change the app through the connected repository.
//
// Cloudflare settings (Workers & Pages > the Worker > Settings > Build):
//   Build command:  curl -fsSL https://raw.githubusercontent.com/Frankungerrealtor/Sphere/main/deploy/build.mjs -o /tmp/b.mjs && node /tmp/b.mjs
//   Deploy command: npx wrangler deploy
//   Build variables: CUSTOMER_ID (Worker name = sphere-<CUSTOMER_ID>) or WORKER_NAME, SKIP_DEPENDENCY_INSTALL=1
import fs from 'node:fs';
import path from 'node:path';

const env = process.env;
const REPO = env.SPHERE_REPO || 'Frankungerrealtor/Sphere';
const ROOT = process.cwd();
const die = m => { console.error('BUILD STOPPED: ' + m); process.exit(1); };
const UA = { 'User-Agent': 'sphere-build' };

const ALLOWED_ROOT = new Set(['README.md', '.git', '.gitignore', '.gitattributes']);
const extra = fs.readdirSync(ROOT).filter(n => !ALLOWED_ROOT.has(n));
if (!env.LOCAL_SPHERE && extra.length) die('the connected repository may only hold a README. Remove: ' + extra.join(', '));
const NAME = env.WORKER_NAME || (env.CUSTOMER_ID ? 'sphere-' + env.CUSTOMER_ID.toLowerCase() : '');
if (!/^[a-z0-9][a-z0-9-]{1,60}$/.test(NAME)) die('set the CUSTOMER_ID or WORKER_NAME build variable (letters, numbers and dashes).');

// Files in the Sphere repository that are not part of the app itself.
const SKIP = new Set(['cloud', 'deploy', 'wrangler.jsonc', 'README.md', 'SETUP.md', 'SETUP-SYNC.md', '.assetsignore', '.gitignore', 'config.js']);

let REF = env.SPHERE_REF || 'main', files;
if (env.LOCAL_SPHERE) {
  files = fs.readdirSync(env.LOCAL_SPHERE, { withFileTypes: true }).filter(d => d.isFile() && !SKIP.has(d.name) && !d.name.startsWith('.')).map(d => d.name);
} else {
  try { const c = await fetch(`https://api.github.com/repos/${REPO}/commits/${REF}`, { headers: { ...UA, Accept: 'application/vnd.github.sha' } });
  if (c.ok) { const t = (await c.text()).trim(); if (/^[0-9a-f]{40}$/.test(t)) REF = t; } } catch {}
  // deploy/files.json lists the app files. Add any new app file there.
  const fl = await fetch(`https://raw.githubusercontent.com/${REPO}/${REF}/deploy/files.json`, { headers: UA });
  if (!fl.ok) die('could not read deploy/files.json (' + fl.status + ').');
  files = (await fl.json()).filter(f => typeof f === 'string' && /^[\w.-]+$/.test(f) && !SKIP.has(f));
}
async function get(p) {
  if (env.LOCAL_SPHERE) return fs.readFileSync(path.join(env.LOCAL_SPHERE, p));
  const r = await fetch(`https://raw.githubusercontent.com/${REPO}/${REF}/${p}`, { headers: UA });
  if (!r.ok) die(`could not fetch ${p} (${r.status}).`);
  return Buffer.from(await r.arrayBuffer());
}
if (!files.includes('index.html')) die('index.html is missing from the Sphere repository.');

const OUT = path.join(ROOT, 'public');
fs.rmSync(OUT, { recursive: true, force: true }); fs.mkdirSync(OUT);
for (const f of files) fs.writeFileSync(path.join(OUT, f), await get(f));
// This copy serves its own sign-in service, so the app talks to the address it is opened from.
fs.writeFileSync(path.join(OUT, 'config.js'), "window.SPHERE_API='';\n");
fs.writeFileSync(path.join(ROOT, '_service.js'), await get('cloud/worker.js'));
fs.writeFileSync(path.join(ROOT, 'wrangler.jsonc'), JSON.stringify({ name: NAME, main: '_service.js', compatibility_date: '2026-11-01',
  assets: { directory: './public', binding: 'ASSETS' },
  durable_objects: { bindings: [{ name: 'STORE', class_name: 'Store' }] }, migrations: [{ tag: 'v1', new_sqlite_classes: ['Store'] }],
  observability: { enabled: true } }, null, 1));
console.log(`Built Sphere ${NAME} from ${REPO}@${REF.slice(0, 7)} (${files.length} app files).`);
