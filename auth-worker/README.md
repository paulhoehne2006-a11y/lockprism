# LockPrism Auth Worker (`lockprism-auth`)

Stateless Cloudflare Worker that exchanges a GitHub App OAuth authorization code (with PKCE) for a short-lived user-to-server access token. It stores no data, logs no codes/tokens/secrets, drops `refresh_token`, accepts requests only from configured origins, and never sees lockfiles.

[English](#english) · [Deutsch](#deutsch)

---

## English

### 1. Create the GitHub App

Open **GitHub → Settings → Developer settings → GitHub Apps → New GitHub App** and configure:

| Setting | Value |
| --- | --- |
| GitHub App name | e.g. `LockPrism Lockfile Reader` (must be globally unique) |
| Homepage URL | `https://paulhoehne2006-a11y.github.io/lockprism/` |
| Callback URL | `https://paulhoehne2006-a11y.github.io/lockprism/` |
| Additional Callback URL (local dev, optional) | `http://localhost:5173/` |
| Expire user authorization tokens | **Checked** (recommended; keeps user tokens short-lived) |
| Request user authorization (OAuth) during installation | **Unchecked** (recommended — users sign in cleanly via the button with PKCE + `state`, and clicking "Grant repository access" will not return a stateless callback) |
| Webhook → Active | **Unchecked** |
| Repository permissions → **Contents** | **Read-only** |
| Repository permissions → **Metadata** | **Read-only** (mandatory, auto-selected) |
| All other permissions | **No access** |
| Where can this GitHub App be installed? | `Any account` (for public users) or `Only on this account` |

After creating the app:

1. Note the **Client ID** (starts with `Iv23li...`) and the URL **slug** (from `https://github.com/apps/<slug>`).
2. Click **Generate a new client secret** and copy the secret once (do not commit it).

### 2. Deploy the Cloudflare Worker

```bash
cd auth-worker
npm install
npx wrangler login
npx wrangler secret put GITHUB_CLIENT_SECRET
```

Set `GITHUB_CLIENT_ID` (and adjust `ALLOWED_ORIGINS` if hosting on another domain) in `auth-worker/wrangler.toml`, then deploy:

```bash
npm run deploy
```

Note the deployed Worker URL, e.g. `https://lockprism-auth.<subdomain>.workers.dev`.

For local development:

```bash
npm run dev
```

### 3. Configure GitHub Pages Repository Variables

In your GitHub repository under **Settings → Secrets and variables → Actions → Variables** (public variables, **not** secrets), add:

- `LOCKPRISM_GH_APP_CLIENT_ID` — GitHub App Client ID
- `LOCKPRISM_GH_APP_SLUG` — GitHub App URL slug
- `LOCKPRISM_AUTH_WORKER_URL` — `https://lockprism-auth.<subdomain>.workers.dev`
- `LOCKPRISM_AUTH_WORKER_ORIGIN` — bare origin `https://lockprism-auth.<subdomain>.workers.dev` (no trailing slash or path; injected into CSP `connect-src`)

### API Contract

- `POST /exchange` with `Content-Type: application/json` and body `<= 4 KB`:
  `{ "code": "...", "code_verifier": "...", "redirect_uri": "..." }`
- Returns `200` with `{ "access_token", "expires_in", "token_type" }` only (`Cache-Control: no-store`, `Vary: Origin`).
- `OPTIONS /exchange` responds `204` for allowed `Origin` headers; disallowed or missing origins receive `403`. All other paths return `404`.

---

## Deutsch

### 1. GitHub App anlegen

Öffnen Sie **GitHub → Settings → Developer settings → GitHub Apps → New GitHub App** mit folgenden Einstellungen:

| Einstellung | Wert |
| --- | --- |
| GitHub App name | z. B. `LockPrism Lockfile Reader` (muss global eindeutig sein) |
| Homepage URL | `https://paulhoehne2006-a11y.github.io/lockprism/` |
| Callback URL | `https://paulhoehne2006-a11y.github.io/lockprism/` |
| Zusätzliche Callback URL (lokal, optional) | `http://localhost:5173/` |
| Expire user authorization tokens | **Aktiv** (empfohlen; kurzlebige Benutzer-Tokens) |
| Request user authorization (OAuth) during installation | **Aus** (empfohlen — Anmeldung läuft sauber mit PKCE + `state` über den Button; „Repositories freigeben“ erzeugt keinen Callback ohne `state`) |
| Webhook → Active | **Aus** |
| Repository permissions → **Contents** | **Read-only** |
| Repository permissions → **Metadata** | **Read-only** (Pflicht, automatisch gesetzt) |
| Alle übrigen Berechtigungen | **No access** |
| Where can this GitHub App be installed? | `Any account` (für alle) oder `Only on this account` |

Nach dem Erstellen:

1. **Client ID** (beginnt mit `Iv23li...`) und den **Slug** aus der App-URL (`https://github.com/apps/<slug>`) notieren.
2. **Generate a new client secret** klicken und das Secret einmalig kopieren (niemals committen).

### 2. Cloudflare Worker deployen

```bash
cd auth-worker
npm install
npx wrangler login
npx wrangler secret put GITHUB_CLIENT_SECRET
```

Anschließend `GITHUB_CLIENT_ID` (und bei anderer Domain `ALLOWED_ORIGINS`) in `auth-worker/wrangler.toml` eintragen und deployen:

```bash
npm run deploy
```

Notieren Sie die Worker-URL, z. B. `https://lockprism-auth.<subdomain>.workers.dev`.

### 3. Repository-Variablen für GitHub Pages setzen

Unter **Settings → Secrets and variables → Actions → Variables** (öffentliche Variablen, **keine** Secrets) anlegen:

- `LOCKPRISM_GH_APP_CLIENT_ID` — Client ID der GitHub App
- `LOCKPRISM_GH_APP_SLUG` — URL-Slug der GitHub App
- `LOCKPRISM_AUTH_WORKER_URL` — `https://lockprism-auth.<subdomain>.workers.dev`
- `LOCKPRISM_AUTH_WORKER_ORIGIN` — reine Origin `https://lockprism-auth.<subdomain>.workers.dev` (ohne abschließenden Slash oder Pfad; wird in CSP `connect-src` eingetragen)
