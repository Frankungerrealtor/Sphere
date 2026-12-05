# Sphere service: setup and selling

One Cloudflare Worker (`cloud/worker.js`, `wrangler.jsonc`) serves the app and the sign-in service, with one SQLite Durable Object for storage.
Everyone signs in with an email and password. Contacts are encrypted in the browser with a key made from the password, so the server only ever holds ciphertext. A password reset (Forgot password or the owner's Reset password) clears the cloud copy, and the person's own phone or computer puts its copy back when they sign in.

- App: `https://sphere.<subdomain>.workers.dev/`
- Customer accounts (owner only): `https://sphere.<subdomain>.workers.dev/admin`

## Accounts

- **Owner**: the first account ever created (Frank). Stores made before this change mark their earliest account as owner automatically.
- **Customers**: created by the owner on `/admin` with an email, a name and an optional free-trial end date. Sphere makes a temporary password and a welcome message to send. The customer picks their own password the first time they sign in.
- **Status**: Trial, Active (paid) or Paused. A trial past its end date pauses by itself. Paused customers can still sign in, see and export their contacts, but nothing new is saved to the cloud until they are resumed (their changes wait on their device).
- **Reset password**: gives a new temporary password. Cloud data locked with the old password is cleared, and the customer's phone or computer puts its copy back after they sign in.
- **Self sign-up (optional)**: with a Secret `INVITE_CODE`, people who have the code can create their own account. They start on a free trial of `TRIAL_DAYS` days (default 14). Without the secret, only the owner can create accounts.

## Settings (Cloudflare: Workers & Pages › the Worker › Settings › Variables and Secrets)

| Name | Type | What it does |
| --- | --- | --- |
| `SUPPORT` | Text | How customers reach you, shown on paused accounts and trials (for example `frank@example.com or 604-555-0100`). |
| `INVITE_CODE` | Secret | Optional. Lets people with the code sign themselves up. |
| `TRIAL_DAYS` | Text | Optional. Trial length for self sign-ups. Default 14. |
| `SALT_SECRET` | Secret | Optional. Any long random text; hardens answers for unknown emails. |
| `STRIPE_SECRET_KEY` | Secret | Optional. Turns on "Pay by card" for customers. Stripe › Developers › API keys › Secret key. |
| `STRIPE_PRICE_ID` | Secret | The monthly price customers pay (Stripe › Product catalog › your product › the price's ID, starts with `price_`). |
| `STRIPE_WEBHOOK_SECRET` | Secret | Signing secret of the webhook below (starts with `whsec_`). |
| `RESEND_API_KEY` | Secret | Optional. Turns on the "Forgot password" email. From resend.com › API Keys. |
| `MAIL_FROM` | Secret | The address reset emails come from, on a domain verified in Resend (for example `sphere@yourdomain.com`). |
| `TWOFA_NAME` | Text | Optional. The name shown in authenticator apps. Default `Sphere`. |
| `OWNER_2FA_RESET` | Text | Only if the owner loses their phone and backup codes: set it to the owner's email, sign in with the password (2-step sign-in turns off), then delete it and set 2-step sign-in up again. |
| `ALLOWED_ORIGINS` | Text | Other web addresses allowed to call the service (the GitHub Pages copy). Set in `wrangler.jsonc`. |

## Card payments (Stripe)

1. In Stripe, create a product "Sphere" with a monthly price. Copy the price ID.
2. Stripe › Developers › Webhooks › Add endpoint: URL `https://sphere.<subdomain>.workers.dev/stripe/webhook`, events `checkout.session.completed`, `invoice.paid` and `customer.subscription.deleted`. Copy its signing secret.
3. Add the three `STRIPE_` secrets above to the Worker.

Customers then see **Pay by card** under More › Account. A paid card marks them Active with a paid-through date, every month, with no Mark paid needed. If card payments stop, the account keeps working until 7 days after the paid-through date, then pauses. **Mark paid** is still how you record e-Transfers, and it also clears an overdue card.

## 2-step sign-in

Accounts can add a code from an authenticator app (Google Authenticator, Microsoft Authenticator, the iPhone Passwords app) under More › Account › **Turn on 2-step sign-in**: scan the QR code (or open the link on the phone, or type the setup key), type the 6-digit code, and save the 10 backup codes. After that, signing in on a device (and the Forgot password link) needs the code too. Each backup code works once.

- **Owner:** required. `/admin.html` won't run owner actions until it's on, and walks the owner through setting it up after sign-in. The owner can move it to a new phone but can't turn it off. Lost phone and backup codes: see `OWNER_2FA_RESET` above.
- **Customers:** optional. They can turn it off with their password and a code. If they lose their phone and backup codes, the owner uses **Turn off 2-step** on their row in `/admin.html` (or the `reset2fa` action through the shared admin console), and they sign in with just their password.
- The server keeps each account's authenticator secret to check codes. 2-step sign-in only guards sign-in: contacts stay locked with the password as before.

## Sign-ins are email addresses

New accounts must use an email address. Older accounts that signed up with a username can still sign in, and More › Account offers **Use my email to sign in** so Forgot password can reach them. Contacts and password stay the same.

## Frank's main service (already deployed)

The Worker `sphere` is connected to this repository with Workers Builds and redeploys on every push to `main`. Build command empty, deploy command `npx wrangler deploy`.

## A separate copy for a customer or brokerage

Like the deal manager: each copy is its own Worker with its own accounts and storage, and always runs the current Sphere code from this repository.

1. Create an empty GitHub repository holding only a `README.md`.
2. In Cloudflare: **Workers & Pages › Create › Import a repository**, pick that repository.
3. Build command: `curl -fsSL https://raw.githubusercontent.com/Frankungerrealtor/Sphere/main/deploy/build.mjs -o /tmp/b.mjs && node /tmp/b.mjs`
4. Deploy command: `npx wrangler deploy`
5. Build variables: `CUSTOMER_ID` = a short name such as `acme` (the Worker is called `sphere-acme`), and `SKIP_DEPENDENCY_INSTALL` = `1`.
6. Deploy, open `https://sphere-acme.<subdomain>.workers.dev/`, and create the first account. That account is the owner of that copy.

After a change to Sphere is merged, open that Worker's **Deployments** and click **Retry build** to update the copy.
App files that copies include are listed in `deploy/files.json`. Add any new app file there.

## Shared admin console

Frank's Deal Manager has one owner page for both products at `https://deals.<subdomain>.workers.dev/admin`. Its Sphere tab reaches this Worker through a Cloudflare service binding to the `Admin` entrypoint in `cloud/worker.js` (binding `SPHERE` on the `deals` Worker, added by its build). Only Workers on the same Cloudflare account can use a service binding, so there is no secret to set. It runs the same `admin/*` actions as `/admin.html`, as the owner (including `reset2fa`). That console has its own sign-in, so the owner 2-step requirement in this Worker does not cover it; it has to be added in the console itself. On Frank's own `sphere` Worker, `/admin` now redirects to that console (`ADMIN_URL` in `wrangler.jsonc`). Copies made with `deploy/build.mjs` don't set it, so their owners keep `/admin.html`.
