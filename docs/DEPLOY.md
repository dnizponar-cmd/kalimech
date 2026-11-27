# KaliMech

Parametric parts and gearbox generator, run by Kaligram. Everything runs on Cloudflare: a Worker serves the page and the API, and a D1 (SQLite) database holds accounts, saved designs, projects and download history.

```
public/          the site (index.html, 404.html, icons, robots.txt, sitemap.xml, manifest)
src/worker.js    the Worker: API, security headers, emails, hourly clean-up
migrations/      database schema for D1
dev/local.mjs    runs the Worker on your computer with a local SQLite file (no Cloudflare needed)
wrangler.toml    Cloudflare settings
```

## Launch mode: accounts off (default)

`ACCOUNTS = "off"` in `wrangler.toml`. There are no logins, emails or database; everyone can download for free, and the privacy page, terms and cookie page switch to their short "no accounts" versions automatically. Nothing about users is stored, so there are no KVKK contracts to sign.

All the account code is still here. To turn accounts on later, see "Turning accounts on" below.

## What you need

- A Cloudflare account (the free plan is enough with accounts off). It should be in an adult's name.
- Your domain on Cloudflare (nameservers pointed to Cloudflare).
- Node.js 22 or newer.

## Deploy

```sh
npm install
npx wrangler login
# edit BASE_URL in wrangler.toml to your real address, e.g. https://kalimech.com
npx wrangler deploy
```

Then in the Cloudflare dashboard, under **Workers & Pages → kalimech → Settings → Domains & Routes**, add your domain as a custom domain. Cloudflare issues the HTTPS certificate and compresses pages automatically.

After deploying, open `https://your-domain/healthz` (it should answer `{"ok":true}`), check the site on your phone, and submit `https://your-domain/sitemap.xml` in Google Search Console. Visitor numbers for sponsors are in the Cloudflare dashboard under your domain's **Analytics**; no tracking code is needed.

## Sponsors

Edit `public/sponsors.json` and run `npx wrangler deploy` again. Each sponsor has a `name`, a `text` (one string, or one per language: en, tr, es, zh, it), an `https://` `url`, and an optional `logo` (a PNG, JPG or WEBP in `public/sponsors/`). Up to 6 are shown. While the list is empty, a "Your company here" tab invites companies to email you.

Sponsor tabs are plain links marked "Sponsored": no scripts from sponsors, no cookies, no tracking. If a sponsor wants to count visits, add `?utm_source=kalimech` to their link; they see it in their own analytics.

## Turning accounts on

Do this only after the KVKK steps (standard contracts with Cloudflare and Resend, notification to the Authority). You'll also need Workers Paid ($5/month) for password hashing, and a Resend account.

1. In `wrangler.toml`: set `ACCOUNTS = "on"` and uncomment the `[[d1_databases]]`, `[triggers]` and `[limits]` blocks.
2. Create the database in the EU and apply the schema:
   ```sh
   npx wrangler d1 create kalimech --jurisdiction eu     # copy the database_id into wrangler.toml
   npx wrangler d1 migrations apply kalimech --remote
   ```
3. Set `MAIL_FROM` to an address on your own domain (not Gmail), then the secrets:
   ```sh
   node -e "console.log(require('crypto').randomBytes(32).toString('hex'))" | npx wrangler secret put SECRET_KEY
   npx wrangler secret put RESEND_API_KEY
   ```
   Keep `SECRET_KEY` safe and never change it: it encrypts two-step login secrets.
4. In Resend, add your domain and create its SPF, DKIM and DMARC records in Cloudflare DNS.
5. `npx wrangler deploy`. The site switches back to login-at-download, saved designs, projects and the full privacy policy.

## Backups (accounts on only)

D1 keeps a 30-day restore history (Time Travel) automatically.

```sh
npx wrangler d1 time-travel info kalimech                    # current bookmark
npx wrangler d1 time-travel restore kalimech --timestamp=2026-11-25T10:00:00Z
npx wrangler d1 export kalimech --remote --output=backup.sql   # a copy for your own storage
```

Keep exported copies encrypted: they contain users' emails.

## Run it on your computer

```sh
node dev/local.mjs 8787
```

Open http://localhost:8787. It runs with accounts off; start it with `ACCOUNTS=on node dev/local.mjs 8787` to test accounts (emails are printed in the terminal). The local database is `dev/local.db`; delete it to start fresh. Never upload it.

## Security in short

- Passwords: PBKDF2-SHA256, 600,000 rounds. Session and device codes are stored only as hashes.
- Two-step login (authenticator app) with one-use recovery codes; secrets encrypted with AES-GCM.
- Rate limits on log-in, sign-up, resets and two-step codes, stored as keyed hashes, never raw IPs.
- Strict Content Security Policy with a per-page nonce, HSTS, no framing, same-origin checks on every write.
- Only the files in the Worker's allowlist are served; `/admin`, `/.env`, `/.git`, source files and anything else return the 404 page.

## Legal checklist

With accounts off:
- [ ] Put the responsible adult's name in "Operated by" on the Business details page.
- [ ] Keep the contact email working and answer privacy questions within 30 days.
- [ ] Sponsor deals and payments are signed and received by an adult.

Before turning accounts or payments on, follow the compliance pack (KVKK standard contracts, VERBİS note, İYS, ETBİS, invoices).

## Contact form (sponsorship, feedback, reviews)

The "Feedback" tab, the footer "Contact us" link and every sponsorship button open a small window on the page.
Messages are emailed to the inbox behind hello@kalimech.com. Nothing is stored on the site.

- **Static upload (dist-static, dashboard upload):** there is no server code, so the window opens the visitor's
  own email app with the message filled in, addressed to hello@kalimech.com.
- **Worker deploy (this folder, `npx wrangler deploy`):** the window sends the email itself and the visitor never leaves the page.
  One-time setup:
  1. Cloudflare dashboard → Compute → Email Service → Email Sending → Onboard Domain → kalimech.com → Done.
  2. Check that your own inbox (CONTACT_TO) is a verified destination address (Email Routing → Destination addresses). It already is if hello@ forwards there.
  3. In this folder: `npx wrangler login`, then `npx wrangler deploy`.
  4. Open kalimech.com, send yourself a test message from the Feedback tab.
  Sending only to your own verified address is free on the Workers Free plan.

## Claude API proxy

`src/ai.js` lets your site or your own apps use Claude without ever showing your Anthropic API key. Only the Worker talks to `api.anthropic.com`. The key is kept as a Cloudflare secret, never in a file and never sent to a browser.

**Endpoints**

- `POST /api/ai/messages`: the same body as Anthropic's Messages API (`messages`, optional `model`, `max_tokens`, `system`, `temperature`, `stream`). Only text is allowed. Tools, images, files and metadata are dropped. `max_tokens` is capped at `AI_MAX_TOKENS`, and the model must be in `AI_MODELS`.
- `POST /api/ai/session`: for visitors on kalimech.com. Send `{ "turnstile": "<token from the Turnstile widget>" }` and you get a signed, HttpOnly cookie that lasts 30 minutes.

**Who is let in**

1. **Your own apps and scripts:** send `Authorization: Bearer <token>`, where the token is one of `AI_CLIENT_TOKENS`. Keep app tokens on servers, not in web pages or mobile apps.
2. **Visitors:** must pass Cloudflare Turnstile first. Their requests must also come from kalimech.com (`Origin` and `X-KaliMech: 1` headers), so other sites can't use a visitor's cookie. Visitors always get the site's own `AI_SYSTEM` prompt. Only app tokens can set their own `system`.

**Limits** (in `wrangler.toml`, checked before anything is sent to Anthropic):

- `AI_RL`: 10 requests a minute per app token, per visitor session and per visitor IP.
- `AI_RL_ALL`: 60 a minute for the whole site.
- `AI_SESSION_RL`: 5 new visitor sessions a minute per IP.

If a secret or limit binding is missing, the proxy answers 503 instead of running unprotected.

**Errors:** Anthropic's error text and response headers are never passed on. Callers get a short message. If Anthropic rejects the key, `ALERT_WEBHOOK_URL` (if set) gets an alert.

**Logs:** the logs record the caller id, model and token counts only, never the messages.

**Set up** (in this folder, on a computer with Node.js):

```
npx wrangler login
npx wrangler secret put ANTHROPIC_API_KEY                 # paste the key from console.anthropic.com
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))" | npx wrangler secret put AI_SESSION_KEY
node -e "console.log(require('crypto').randomBytes(24).toString('base64url'))"   # make an app token, then:
npx wrangler secret put AI_CLIENT_TOKENS                  # paste one or more tokens, comma-separated
npx wrangler secret put TURNSTILE_SECRET                  # only if visitors will use it (Cloudflare > Turnstile > add widget)
```

Then set `AI_PROXY = "on"` in `wrangler.toml` and run `npm run deploy`. That builds `dist-static` (the site plus one page per tool) and uploads it together with the Worker code.

From then on, deploy the site with `npm run deploy`, not the dashboard zip upload. The zip upload only has the static files, so it would replace this Worker code.

Also set a monthly spend limit in the Anthropic Console (Settings, Limits), and use a key made just for this site. Then even a leaked app token can't run up a big bill.

**Calling it from your app:**

```
curl https://kalimech.com/api/ai/messages \
  -H "Authorization: Bearer $KALIMECH_AI_TOKEN" -H "Content-Type: application/json" \
  -d '{"messages":[{"role":"user","content":"Which module for a 40-tooth PLA gear?"}]}'
```

**From the site** (after the Turnstile widget gives you `token`):

```
await fetch('/api/ai/session', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-KaliMech': '1' }, body: JSON.stringify({ turnstile: token }) });
const r = await fetch('/api/ai/messages', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-KaliMech': '1' },
  body: JSON.stringify({ messages: [{ role: 'user', content: 'Hello' }] }) });
```

The Turnstile widget needs `https://challenges.cloudflare.com` added to `script-src` and `frame-src` in `csp()` in `src/worker.js`.
