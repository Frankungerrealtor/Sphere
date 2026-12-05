# Sphere service: setup and selling

One Cloudflare Worker (`cloud/worker.js`, `wrangler.jsonc`) serves the app and the sign-in service, with one SQLite Durable Object for storage.
Everyone signs in with an email and password. Contacts are encrypted in the browser with a key made from the password, so the server only ever holds ciphertext. A forgotten password can't recover cloud data; the customer's own devices put their copy back after a reset.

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
| `ALLOWED_ORIGINS` | Text | Other web addresses allowed to call the service (the GitHub Pages copy). Set in `wrangler.jsonc`. |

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
