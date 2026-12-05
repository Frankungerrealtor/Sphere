# Sphere sign-in and sync: setup

Sphere can run on its own on one device, or with email + password accounts that keep contacts in sync across devices.
Sync runs on one Cloudflare Worker with one SQLite Durable Object (`cloud/worker.js`, `wrangler.jsonc`). The same Worker also serves the app.

Contacts are encrypted in the browser with a key made from the account password. The server stores only a salted hash of a separate check value and the ciphertext. A forgotten password cannot be reset, so keep backups (More, Back up everything).

## Deploy (one time)

1. In the Cloudflare dashboard open **Workers & Pages**, then **Create**, then **Import a repository**, and pick this repository.
2. Project name `sphere`. Build command: leave empty. Deploy command: `npx wrangler deploy`. Root directory: `/`.
3. Deploy. The app and sync service are then at `https://sphere.<your-subdomain>.workers.dev`.
4. To use sync from the GitHub Pages copy too, put that address in `config.js` (`window.SPHERE_API='https://sphere.<your-subdomain>.workers.dev'`). The Worker allows calls from the origins in `ALLOWED_ORIGINS` (wrangler.jsonc).

## Accounts

- The first account created becomes the owner and needs no code.
- Later accounts need an invite code: in Cloudflare open the project, **Settings**, **Variables and Secrets**, add a **Secret** named `INVITE_CODE`, and give that code to the people you invite.
- Optional: a **Secret** `SALT_SECRET` (any long random text) hardens the answers given for unknown emails.
