# CaptchaGate

**One API to verify every CAPTCHA.**

CaptchaGate is a monetizable micro-SaaS that gives developers a single verification endpoint for Cloudflare Turnstile, hCaptcha, reCAPTCHA v2/v3, Friendly Captcha, ALTCHA and a built-in privacy-first proof-of-work widget — plus a usage dashboard, API keys, quotas, and Stripe-ready billing.

- **Live app:** https://captchagate.fly.dev
- **Docs:** https://captchagate.fly.dev/docs
- **Dashboard:** https://captchagate.fly.dev/dashboard

> **Compliance note:** CaptchaGate is a CAPTCHA *verification* API for site owners. It validates tokens that a human has already produced with a CAPTCHA widget. It is **not** a CAPTCHA solver, bypass or farming tool, and it does not break any provider's terms of service.

---

## Why it exists

Adding a CAPTCHA to a form means wiring up a different backend, request format and response shape for every provider. If you switch providers or run several sites, that glue code multiplies. CaptchaGate normalizes it:

- One endpoint (`POST /v1/verify`) and one response shape for six providers.
- Bring your own provider keys (encrypted at rest), or skip third parties entirely with the built-in proof-of-work challenge.
- Dashboard with API keys, provider configuration, a test console, usage chart, success rate, latency and recent verification log.
- Plans, quotas, per-key rate limits and Stripe Checkout subscriptions already built in.

## Features

| Area | What you get |
| --- | --- |
| Verification API | `POST /v1/verify` returning `success`, `error_codes`, normalized `details`, `latency_ms` and `verification_id` |
| Providers | CaptchaGate Challenge (built-in), Cloudflare Turnstile, hCaptcha, reCAPTCHA v2/v3, Friendly Captcha v2, ALTCHA v1 |
| Built-in widget | Embeddable iframe widget (`widget.js`) with cookie-free SHA-256 proof-of-work, one-time HMAC pass tokens, optional origin allowlist |
| Dashboard | Overview stats + 14-day chart, API key management, provider secrets, test console, billing page |
| Security | scrypt password hashing, AES-256-GCM provider secrets, SHA-256 hashed API keys, signed one-time pass tokens, CSRF origin checks, strict CSP, per-IP / per-key sliding-window rate limits |
| Billing | Free / Pro / Business plans, hard monthly quotas, Stripe Checkout + webhook handling (`checkout.session.completed`, `customer.subscription.updated/deleted`) |
| Ops | Zero npm dependencies, Node.js 22 built-in `node:sqlite` + `node:test`, single Docker image, persistent Fly.io volume, `/healthz` check |

## Plans

| Plan | Price | Verifications / month | Requests / minute | Active API keys |
| --- | --- | --- | --- | --- |
| Free | $0 | 1,000 | 60 | 3 |
| Pro | $19 / month | 50,000 | 600 | 20 |
| Business | $99 / month | 500,000 | 3,000 | 100 |

Every plan includes all six providers and the built-in widget. Quotas and rate limits are hard caps — there are no surprise overage charges. Admins can switch a user's plan manually in SQLite (`UPDATE users SET plan = 'pro' WHERE email = '...'`) until Stripe products are connected.

---

## Architecture

```
Browser (customer site)                    Your backend                     CaptchaGate (Fly.io)
┌──────────────────────────┐        ┌────────────────────────┐        ┌──────────────────────────────┐
│ <div class="captchagate">│        │ form POST /submit      │        │ POST /v1/verify              │
│  iframe widget           │        │   │                    │        │  ├─ authenticate API key     │
│  PoW: SHA-256(salt+nonce)│        │   ├─ POST /v1/verify ──┼───────►│  ├─ rate limit + quota       │
│  ◄─ pass token ──────────┼───────►│   │  Bearer cg_live_…  │        │  ├─ captchagate: HMAC check  │
└──────────────────────────┘        │   ▼                    │        │  ├─ turnstile/hcaptcha/… ────┼──► Provider siteverify
                                    │ accept only if success │◄───────┤  └─ log (no token stored)    │
                                    └────────────────────────┘  JSON  └──────────────┬───────────────┘
                                                                                    │
                                                                    SQLite on Fly volume /data/captchagate.db
```

- **Single process:** `src/server.js` → `src/app.js` (HTTP router, auth, widget, dashboard API, verification engine).
- **Storage:** SQLite (`node:sqlite`, WAL mode) on a Fly.io volume mounted at `/data`. The app is intended to run as **one machine**.
- **No build step:** plain HTML/CSS/JS frontend served from `src/static/`, no npm dependencies anywhere.

### Project structure

```
captchagate/
├── Dockerfile              # node:22-bookworm-slim, non-root user, zero install step
├── fly.toml                # app, region sin, volume mount /data, health check
├── package.json            # scripts: start, dev, test
├── src/
│   ├── server.js           # HTTP server entry + graceful shutdown
│   ├── app.js              # routes, auth, verification engine, widget, dashboard API
│   ├── config.js           # env config, plans, provider ids
│   ├── providers.js        # external provider verification + local ALTCHA verifier
│   ├── crypto.js           # scrypt, AES-256-GCM, HMAC tokens, PoW helpers
│   ├── db.js               # SQLite schema
│   ├── billing.js          # Stripe Checkout session + signature + webhook events
│   ├── rateLimit.js        # in-memory sliding-window limiter
│   ├── http.js             # router, body parsing, cookies, JSON/buffer responses
│   └── static/
│       ├── index.html      # landing page with live demo
│       ├── docs.html       # API documentation
│       ├── dashboard.html  # dashboard SPA shell (login, signup, app)
│       ├── widget-frame.html
│       ├── robots.txt, favicon.svg
│       └── assets/         # styles.css, dashboard.js, site.js, landing.js,
│                           # sha256.js, widget.js, widget-frame.js
└── test/
    ├── crypto.test.js      # hashing, encryption, signed tokens, PoW
    ├── providers.test.js   # provider adapters with mocked fetch, ALTCHA
    ├── billing.test.js     # Stripe signature, webhook events, checkout
    └── api.test.js         # full HTTP integration tests
```

### Data model

`users` (plan, site key, allowed origins, Stripe customer id) · `sessions` · `api_keys` (hash + prefix, never the full key) · `provider_configs` (encrypted secret, hint, options) · `verifications` (provider, success, error code, latency, source — **no tokens**) · `challenges` (PoW challenges) · `consumed_tokens` (one-time pass token JTIs).

---

## Quick start (local)

Requirements: Node.js **22.13+** (uses the built-in `node:sqlite` module and `node:test`).

```bash
git clone https://github.com/nithiyarasanb/captchagate.git
cd captchagate

# APP_SECRET is optional in development (a dev fallback is used)
APP_SECRET=change-me-to-a-long-random-string npm start
# → http://localhost:8080
```

Open http://localhost:8080, click **Start free**, and create an account. The first API key is shown once after sign-up.

Run the test suite (35 tests, no dependencies to install):

```bash
npm test
```

### Environment variables

| Variable | Default | Description |
| --- | --- | --- |
| `APP_SECRET` | dev fallback (required in production, ≥16 chars) | Signs pass tokens and derives the AES-256-GCM key for provider secrets. Use `openssl rand -hex 32`. |
| `BASE_URL` | `http://localhost:8080` | Public URL. Used for the always-allowed dashboard origin and Stripe redirect URLs. |
| `PORT` | `8080` | HTTP listen port. |
| `HOST` | `0.0.0.0` | HTTP listen host. |
| `DATA_DIR` | `./data` | Directory containing the SQLite database. |
| `DB_PATH` | `$DATA_DIR/captchagate.db` | Explicit database path override. |
| `NODE_ENV` | `development` | Set to `production` on servers; enforces `APP_SECRET`. |
| `WIDGET_DIFFICULTY` | `4` | Leading hex zeros required by the built-in widget (≈65k hashes, well under a second in a browser). |
| `DEMO_DIFFICULTY` | `3` | Difficulty for the public landing-page demo. |
| `STRIPE_SECRET_KEY` | — | Enables Stripe Checkout when set with at least one price id. |
| `STRIPE_PRICE_PRO` | — | Stripe recurring Price ID for Pro. |
| `STRIPE_PRICE_BUSINESS` | — | Stripe recurring Price ID for Business. |
| `STRIPE_WEBHOOK_SECRET` | — | Signing secret for `POST /v1/stripe/webhook`. |

---

## API

Base URL: `https://captchagate.fly.dev`

### Authentication

Send your API key (`cg_live_…`) with every server-to-server call:

```
Authorization: Bearer cg_live_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
```

or `X-API-Key: cg_live_…`. Keys are stored only as SHA-256 hashes and can be revoked instantly in the dashboard.

### `POST /v1/verify`

```bash
curl https://captchagate.fly.dev/v1/verify \
  -H "Authorization: Bearer $CAPTCHAGATE_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "provider": "turnstile",
    "token": "<token from your frontend>",
    "remoteip": "203.0.113.10"
  }'
```

**Request fields**

| Field | Type | Description |
| --- | --- | --- |
| `provider` | string | **Required.** `captchagate`, `turnstile`, `hcaptcha`, `recaptcha`, `friendly` or `altcha`. |
| `token` | string | **Required.** Token from the frontend widget (for `altcha`: the base64 payload). |
| `secret` | string | Optional per-request secret override (otherwise the encrypted secret saved in the dashboard is used). |
| `remoteip` | string | Optional end-user IP forwarded to Turnstile, hCaptcha and reCAPTCHA. |
| `min_score` | number | Optional reCAPTCHA minimum score `0–1` (default `0.5` or the dashboard value). |
| `expected_action` | string | Optional reCAPTCHA v3 action that must match. |

**Response (`200`)**

```json
{
  "success": true,
  "provider": "turnstile",
  "verification_id": 42,
  "latency_ms": 138,
  "error_codes": [],
  "details": {
    "hostname": "example.com",
    "challenge_ts": "2026-12-19T08:21:04.000Z",
    "action": "login"
  },
  "timestamp": "2026-12-19T08:21:04.412Z"
}
```

Always branch on the boolean `success` field — an HTTP `200` means the verification ran, not that the token passed.

**HTTP errors**

| Status | `error` | Meaning |
| --- | --- | --- |
| 400 | `invalid_json`, `missing_provider`, `unknown_provider`, `missing_token`, `invalid_min_score` | Malformed request fields. |
| 401 | `invalid_api_key` | Missing, malformed, revoked or unknown API key. |
| 422 | `provider_not_configured` | No saved secret and no `secret` in the request. Not counted against quota. |
| 429 | `rate_limited` | Per-key request limit exceeded — see `Retry-After`. |
| 429 | `quota_exceeded` | Monthly verification quota reached. |

Every accepted call returns `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`, `X-Quota-Limit`, `X-Quota-Used` and `X-Quota-Remaining`.

**Verification `error_codes`** (inside a `200` response) include `token_invalid`, `token_expired`, `token_already_used`, `token_wrong_account` (built-in tokens), `score-below-threshold`, `action-mismatch` (reCAPTCHA), `invalid_payload`, `unsupported_algorithm`, `invalid_solution`, `expired` (ALTCHA), `upstream_unreachable` / `upstream_error` (with `upstream_error: true`), and provider codes such as `invalid-input-response`, `timeout-or-duplicate` or `response_invalid`.

### `GET /v1/me`

Returns the account tied to the API key, including plan, quota, usage, rate limit and widget site key.

### Built-in widget

No third-party account, no cookies, no third-party requests. The browser finds a nonce so that `SHA-256(salt + nonce)` starts with a number of zero hex digits; the server checks it in microseconds.

```html
<script src="https://captchagate.fly.dev/widget.js" defer></script>

<form method="POST" action="/submit">
  <div class="captchagate" data-sitekey="cg_site_your_site_key"></div>
  <button type="submit">Submit</button>
</form>
```

The script renders a challenge inside an iframe and adds a hidden input named `captchagate-token`. When solved, it sets the input value and dispatches a `captchagate:verified` DOM event. Verify server-side:

```js
const token = req.body['captchagate-token'];
const res = await fetch('https://captchagate.fly.dev/v1/verify', {
  method: 'POST',
  headers: {
    Authorization: `Bearer ${process.env.CAPTCHAGATE_API_KEY}`,
    'Content-Type': 'application/json',
  },
  body: JSON.stringify({ provider: 'captchagate', token }),
});
const result = await res.json();
if (!result.success) return res.status(400).send('Human verification failed.');
```

- Site key (`cg_site_…`) lives in **Dashboard → Providers → Built-in CaptchaGate widget**.
- Optionally restrict which origins may solve challenges for your site key. The deployment's own origin is always allowed so you can test from the dashboard console.
- Pass tokens are valid for 10 minutes and can be verified once. A token is bound to the account that issued it.
- Dynamic forms: call `CaptchaGate.render(element)` or `CaptchaGate.scan(root)` after inserting markup. Use `data-input-name="my_token"` to rename the hidden input.

### Provider setup

Save each secret once in **Dashboard → Providers** (encrypted with AES-256-GCM), or pass `secret` per request.

| Provider id | Secret | Options |
| --- | --- | --- |
| `turnstile` | Cloudflare Turnstile secret key | — |
| `hcaptcha` | hCaptcha secret key | — |
| `recaptcha` | Google reCAPTCHA secret key | default `min_score`, `expected_action` |
| `friendly` | Friendly Captcha API key (`A1…`) | `siteKey` is sent in the siteverify request when saved |
| `altcha` | HMAC key used to create your ALTCHA v1 challenges | verified locally (SHA-1, SHA-256, SHA-512, honours `expires`) |

---

## Monetization (Stripe)

Billing is built in but ships **disabled** until you connect Stripe:

1. In Stripe, create two recurring products/prices: **Pro** ($19/month) and **Business** ($99/month).
2. Add a webhook endpoint pointing to `https://captchagate.fly.dev/v1/stripe/webhook` with events:
   - `checkout.session.completed`
   - `customer.subscription.updated`
   - `customer.subscription.deleted`
3. Set the secrets and redeploy:

```bash
fly secrets set \
  STRIPE_SECRET_KEY=sk_live_... \
  STRIPE_PRICE_PRO=price_... \
  STRIPE_PRICE_BUSINESS=price_... \
  STRIPE_WEBHOOK_SECRET=whsec_... \
  -a captchagate
```

Now **Dashboard → Billing → Upgrade** creates a Stripe Checkout subscription session. On `checkout.session.completed` the account is upgraded and the Stripe customer id is stored; subscription updates/deletions downgrade back to Free. Without Stripe configured the dashboard explains that checkout is unavailable and the product keeps working.

---

## Deploying to Fly.io

The repository ships with a ready `Dockerfile` and `fly.toml` for app `captchagate` in region `sin` (Singapore), using a persistent volume for SQLite.

```bash
fly auth login
fly launch --no-deploy --copy-config=false   # or create app manually: fly apps create captchagate
fly volumes create captchagate_data --region sin --size 1 -a captchagate
fly secrets set APP_SECRET="$(openssl rand -hex 32)" -a captchagate
fly deploy --remote-only --ha=false
```

Notes:

- Keep the app to **one machine**: SQLite on a single Fly volume is the source of truth. `fly.toml` does not define multi-machine scaling.
- To enable paid plans, also set the four `STRIPE_*` secrets above.
- `GET /healthz` reports `{ "ok": true, "uptime_s": … }` and is wired to Fly's HTTP health check.
- The container runs as the non-root `node` user and needs no npm install at build time.

---

## Security notes

- **Passwords:** scrypt with random 16-byte salts, verified with `timingSafeEqual`.
- **Provider secrets:** AES-256-GCM with a random IV and auth tag; key derived from `APP_SECRET` via scrypt. Only a `••••1234` hint is ever returned to the dashboard.
- **API keys:** `cg_live_` + 32 random bytes, stored as SHA-256 hashes, shown once at creation.
- **Pass tokens:** HMAC-SHA256 signed payload (`typ`, user id, site key, JTI, issue/expiry time), verified timing-safely, expired after 10 minutes and consumed once via a `consumed_tokens` table.
- **CSRF:** dashboard mutations and widget endpoints require same-origin `Origin` headers when present.
- **HTTP headers:** strict CSP on pages (external scripts only, `frame-ancestors 'none'`), relaxed framing only on `/widget/frame`, `nosniff`, `Referrer-Policy`, `X-Frame-Options: DENY` on pages, and `Strict-Transport-Security` on HTTPS deployments.
- **Logs:** verification rows store provider, result, error code and latency — never the CAPTCHA token.
- **Rate limits:** per-API-key sliding window (60/600/3000 rpm by plan), per-IP limits on sign-up, login, demo and widget endpoints.
- **Cookies:** `HttpOnly`, `SameSite=Lax`, and `Secure` on HTTPS deployments.

## Roadmap

- Paid-plan self-serve downgrade/cancel portal via Stripe Billing Portal.
- Email verification and password reset (currently no outbound mail dependency).
- Per-provider usage breakdown and CSV export.
- Custom domains / white-label widget branding.
- Multi-user organizations and audit log.
- Additional providers (Arkose Labs, GeeTest, Cloudflare Turnstile Enterprise).

## License

UNLICENSED — proprietary source published for transparency and self-hosting evaluation. © 2026 Nithiyarasan B.
