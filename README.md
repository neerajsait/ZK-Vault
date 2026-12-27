# 🔒 ZK-Vault

[![CI](https://github.com/neerajsait/ZK-Vault/actions/workflows/ci.yml/badge.svg)](https://github.com/neerajsait/ZK-Vault/actions/workflows/ci.yml)
[![Coverage](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/neerajsait/ZK-Vault/badges/coverage.json)](https://github.com/neerajsait/ZK-Vault/actions/workflows/ci.yml)

Zero-knowledge encrypted vault for credentials, notes, and files. Encryption and key derivation run in the browser; the server stores ciphertext and a hashed login verifier only.

> [!CAUTION]
> **NO PASSWORD RESET — BY DESIGN.** Your master password never leaves your device. If you lose it, your vault contents are permanently unrecoverable.

---

## The Problem

Server-side password managers expose all secrets if the database or admin is compromised. ZK-Vault keeps keys on the client so a database breach yields only ciphertext.

---

## Threat Model

| Asset | Adversary | Mitigation |
|---|---|---|
| Vault contents | DB thief / curious admin | Versioned (`0x01`) AES-256-GCM client-side with record/file AAD; server never sees the key |
| Wrong-password / OTP takeover | Attacker with email OTP only | Locked endpoints return `403` until `/unlock`; wrong password enters **encrypted-only Decoy Mode** isolated in Redis + owner alert email (throttled 5 min) |
| Master password | Offline cracker with DB | Argon2id (client) + Argon2id over optional HMAC'd verifier (server pepper) |
| Login verifier | DB thief | Argon2id server-side hash + optional `VERIFIER_HMAC_KEY` pepper ties hash to server secret |
| Email addresses | DB thief | AES-GCM encrypted at rest + HMAC-indexed (plaintext never stored) |
| Sessions | XSS, CSRF, fixation | Nonce-based CSP, SRI on `hash-wasm.js`, CSRF tokens, HttpOnly/`SameSite=Strict` cookies (`Secure` + HSTS when `FORCE_HTTPS=true`), Redis server-side sessions |
| Accounts & rate limits | Online brute force / header spoofing | Opt-in `ProxyFix` (`TRUST_PROXY_HOPS=0` default), normalized per-email rate limits, persistent OTP attempt counters, escalating lockouts on password change and secret vault (30 min → 24 h → 7 d → 1 yr) |

### Known Limits (read these)

- **A malicious or compromised server can serve modified JavaScript and steal your key.** This is the standard limit of all browser-based E2EE. Vendored `static/vendor/hash-wasm.js` is pinned with SHA-384 Subresource Integrity (SRI), but a browser extension or native client remains future work.
- **No password recovery.** By design.
- **Ciphertext byte-size is stored in cleartext** for quota enforcement — metadata leak.
- **GeoIP lookup sends alert-email IPs to `ipapi.co`** over HTTPS. Drop `get_ip_location` if you consider this a privacy issue.
- **Not independently audited.** Use accordingly.

---

## 📊 Cryptographic Sequence Diagrams

The vault divides its operations into three distinct flows, designed so that raw passwords never touch the wire.

### 1. Account Creation & Onboarding

Establishes the user identity, generates the client salt, and registers the server-side login verifiers.

```mermaid
sequenceDiagram
    autonumber
    actor User as 👤 User
    participant Browser as 🌐 Browser (Client-side JS)
    participant Server as 🖥️ Server (Flask App)
    participant DB as 🗄️ MySQL Database

    User->>Browser: Enters Name & Email
    Browser->>Server: POST /request_signup_otp
    Server->>User: Sends OTP Code via Email
    User->>Browser: Enters OTP Code
    Browser->>Server: POST /verify_signup_otp
    Server-->>Browser: Session Verified!

    Browser->>Server: GET /set_password/get_salt
    Server-->>Browser: Returns Random Salt (16-byte base64)

    User->>Browser: Enters Master Password
    Browser->>Browser: Derive key1 = Argon2id(Password, Salt)
    Browser->>Browser: Derive Login Verifier = HKDF(key1, "login-verifier")

    Browser->>Server: POST /create_account (verifier)
    Server->>Server: verifier_hash = Argon2id(HMAC(server_key, verifier))
    Server->>DB: INSERT USER (salt, verifier_hash, encrypted_email)
```

---

### 2. Vault Unlocking & Local Session Keys

Logs the user into the server session and establishes the local cryptographic key inside browser memory.

```mermaid
sequenceDiagram
    autonumber
    actor User as 👤 User
    participant Browser as 🌐 Browser (Client-side JS)
    participant Server as 🖥️ Server (Flask App)
    participant DB as 🗄️ MySQL Database

    User->>Browser: Enters Email
    Browser->>Server: POST /send_login_otp
    Server->>User: Sends OTP Code via Email
    User->>Browser: Enters OTP Code
    Browser->>Server: POST /verify_login
    Server-->>Browser: OTP check passes. Sets temp session.

    Browser->>Browser: Retrieve user salt from page load config
    User->>Browser: Enters Master Password
    Browser->>Browser: Derive key1 = Argon2id(Password, Salt)
    Browser->>Browser: Derive Login Verifier = HKDF(key1, "login-verifier")

    Browser->>Server: POST /unlock (verifier)
    Server->>Server: Compare verifier_hash using Argon2id
    alt Verifier matches (real password)
        Server-->>Browser: Sets vault_unlocked=True, decoy_mode=False; clears decoy Redis key
    else Verifier mismatch (wrong password)
        Server-->>Browser: Sets vault_unlocked=False, decoy_mode=True; seeds fake 0x01 blobs in Redis; emails owner (5 min throttle)
    end
    Note over Browser: key1 resides strictly in-memory (never written to disk or LocalStorage)
```

---

### 3. Encrypted Vault Data Operations

Handles reading and writing of records. Payload data contains both metadata and file attachments.

```mermaid
sequenceDiagram
    autonumber
    participant Browser as 🌐 Browser (Client-side JS)
    participant Server as 🖥️ Server (Flask App)
    participant DB as 🗄️ MySQL Database

    Note over Browser: To Save or Update a Record:
    Browser->>Browser: Generate recordId (11-char URL-safe base64)
    Browser->>Browser: Serialize JSON(title, notes, file_payloads)
    Browser->>Browser: Encrypt with version byte 0x01 + AES-GCM AAD ("record:<id>" / "file:<id>:<idx>")
    Browser->>Server: POST /api/records (id, ciphertext)
    Server->>Server: Validate ID, quota limits, and record uniqueness
    Server->>DB: Save Record (id, encrypted_payload, size)

    Note over Browser: To List or Load Records:
    Browser->>Server: GET /api/records
    Server->>DB: Query real records (or Redis decoy blobs in Decoy Mode)
    DB-->>Server: Return encrypted record set
    Server-->>Browser: JSON list ({id, ciphertext, created_at})
    Browser->>Browser: Decrypt payload using local key1 (AES-GCM v1 + AAD)
    Browser->>Browser: Render cleartext records (or Encrypted Mode banner on decryption failure)
```

---

## Decoy Mode (Wrong-Password Isolation)

If someone passes email OTP verification and enters a **wrong master password** at `POST /unlock`:

- **Server-side response:** `POST /unlock` returns `200 {"success": true}` while keeping `session['vault_unlocked'] = False` and setting `session['decoy_mode'] = True` (never triggering account lockout on `/unlock`; rate-limited to `5/min` per IP and `20/hour` per user).
- **Encrypted-only Redis sandbox:** `GET/POST/PUT/DELETE /api/records`, file downloads, and `GET /api/user_quota` run strictly against Redis (`decoy_records:<vsid>`, seeded with 5 random `0x01`-prefixed fake ciphertext blobs, 8-hour TTL, capped at 50 entries and 128 KB per entry). Real MySQL records and user counters are never read or modified.
- **No readable decoy titles:** The API returns only `{id, ciphertext, created_at}` (no `preview` field). When decryption fails in the browser, the vault renders an **Encrypted Mode** banner with `🔒 Encrypted Record (<id>)` cards offering **View Payload / Unlock** only (no Edit/Delete buttons on undecryptable records).
- **Hard isolation:** In decoy mode, real record IDs return `404` on `PUT`/`DELETE`, `/api/user_quota` reports `has_secret: false`, and `/api/secret/get_salt`, `/secret/setup`, `/secret/unlock`, and `/delete_account` all return `403`.
- **Alerting & cleanup:** Entering decoy mode sends a security alert email to the real owner (throttled to once every 5 minutes per user). Entering the real password or logging out clears the Redis decoy key.

> [!NOTE]
> Ciphertexts created before the `0x01` + AAD format change cannot be decrypted by the current client and are shown in **Encrypted Mode** (read-only raw payload view) instead of silently failing.

---

## 🛡️ Security Features (as implemented)

- **Client-side KDF** — Argon2id (64 MB, 3 iterations, 1 parallelism) in WASM
- **HKDF-derived login verifier** — raw password never leaves the browser
- **Server-side HMAC pepper** — optional `VERIFIER_HMAC_KEY`; ties the verifier hash to a server secret so a stolen DB alone cannot run offline attacks
- **Versioned AES-256-GCM (`0x01`) with AAD binding** — fresh 12-byte IV per encryption, bound to `record:<id>` and `file:<id>:<idx>`
- **Encrypted-only Decoy Mode** — wrong master password enters an isolated Redis sandbox with 5-minute-throttled owner alerts and Encrypted Mode UI
- **Subresource Integrity (SRI)** — SHA-384 integrity pin on vendored `static/vendor/hash-wasm.js`
- **Signup anti-enumeration & persistent OTP counters** — identical response for existing vs new emails; `SET ... NX` prevents resetting attempt counts on reissue; normalized email rate-limit keys
- **Email encrypted at rest** — AES-GCM + HMAC index; plaintext email never stored in DB
- **Email addresses masked in log files** — logs show `u***@example.com`, not plaintext
- **OTP timing-safe comparison** — `hmac.compare_digest` used for all OTP checks
- **UTC timestamps** — Python UTC defaults on DB models and `_as_utc()` comparisons
- **CSRF** — Flask-WTF tokens on all mutating routes (`403` JSON for `/api/*`, redirect for HTML forms)
- **Nonce-based CSP** + `X-Frame-Options: DENY` + `X-Content-Type-Options: nosniff` (`SameSite=Strict`; `Secure` cookies and HSTS when `FORCE_HTTPS=true`)
- **Opt-in `ProxyFix`** — disabled by default (`TRUST_PROXY_HOPS=0`) to block `X-Forwarded-For` spoofing when no reverse proxy is present
- **Alembic schema migrations** — run via `alembic upgrade head` (no import-time `create_all()` or `ALTER TABLE`)
- **Redis server-side sessions** — session data never in browser cookie
- **Escalating lockouts** — 30 min → 24 h → 7 d → 1 yr on repeated password-change and secret-vault failures, with row locking (wrong `/unlock` password enters decoy mode instead)
- **Rate limiting** — Flask-Limiter on OTP, login, unlock, and API routes (per-IP and per-email/per-user)
- **Input-length validation** before hashing to prevent DoS via oversized inputs
- **SSRF hardening** on disposable-email check — hardcoded URL, no redirects, short timeout

---

## Architecture

```
Browser (Argon2id WASM · HKDF · AES-GCM)
    ↓ HTTPS
Flask (CSRF · CSP · rate-limit · session)
    ↓
MySQL  ←  ciphertext, verifier hashes, encrypted emails
Redis  ←  sessions, OTP codes, rate limits, activity logs
```

---

## 🛠️ Prerequisites

- Python 3.11+
- MySQL 8.0+ or MariaDB
- Redis 7+
- Node.js & npm (only if modifying frontend assets)
- Docker (only for the Docker setup below)

---

## 🚀 Installation & Setup

### 1. Generate cryptographic keys

Run this command **three times** to generate three independent 32-byte keys:

```bash
python -c "import os, base64; print(base64.b64encode(os.urandom(32)).decode())"
```

### 2. Configure `.env`

Copy `.env.example` to `.env` and fill in your generated keys and SMTP credentials.

```bash
cp .env.example .env        # bash/macOS/Linux
Copy-Item .env.example .env # PowerShell
```

> [!WARNING]
> Set `FORCE_HTTPS=true` in production. With `false`, session cookies are not marked `Secure` and HSTS is off. Keep `TRUST_PROXY_HOPS=0` when exposing port `5000` directly (such as the default `docker-compose.yml`); set it to `1` (or your exact hop count) **only** behind a trusted reverse proxy.

### 3. Run with Docker (Recommended)

Make sure Docker is running, then run:

```bash
docker compose up -d --build
```

Open [http://127.0.0.1:5000](http://127.0.0.1:5000). The container runs `alembic upgrade head` automatically before starting Gunicorn, and MySQL and Redis start alongside it.

---

### Alternative: Run manually without Docker

#### 1. Create the database

```sql
CREATE DATABASE secure_vault CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
```

#### 2. Set up Python virtual environment

```bash
python -m venv .venv

# Activate (PowerShell)
.venv\Scripts\Activate.ps1

# Activate (bash/macOS)
source .venv/bin/activate

pip install -r requirements.txt
```

#### 3. Generate cryptographic keys & configure `.env`

Generate three independent 32-byte keys, copy `.env.example` to `.env`, and fill in your values (on Windows, prefer `REDIS_URL=redis://127.0.0.1:6379/0` to avoid a ~2 s IPv6 `localhost` delay):

```bash
python -c "import os, base64; print(base64.b64encode(os.urandom(32)).decode())"
```

#### 4. Apply database migrations & run

```bash
alembic upgrade head
python app.py
```

Open [http://127.0.0.1:5000](http://127.0.0.1:5000).

---

## 🧪 Verification & Testing

### Run locally

```bash
# Offline Python unit, security, migration & static invariant tests
python -m unittest discover -s tests -v

# Client-side Web Crypto (v1 + AAD), UI error handling & SRI checks
node --test tests/test_crypto_and_ui.mjs

# Real Flask test_client() integration tests with coverage (requires MySQL + Redis + alembic upgrade head)
ENABLE_INTEGRATION_TESTS=1 TRUST_PROXY_HOPS=0 pytest tests/test_app_integration.py -v --cov=app --cov-report=term-missing
# PowerShell:
# $env:ENABLE_INTEGRATION_TESTS="1"; $env:TRUST_PROXY_HOPS="0"; pytest tests/test_app_integration.py -v --cov=app --cov-report=term-missing

# End-to-end live HTTP smoke test (against a running server on BASE_URL)
python tests/test_smoke.py
```

> [!IMPORTANT]
> Running `pytest tests/test_app_integration.py` or `python -m unittest discover -s tests` **without** `ENABLE_INTEGRATION_TESTS=1` skips all 10 Flask integration tests (`10 skipped`) instead of running them — don't treat skipped output as a pass. Likewise, `unittest discover` skips `tests/test_smoke.py` unless `ENABLE_SMOKE_TESTS=1` is set (or you invoke `python tests/test_smoke.py` / `python tests/test_app_integration.py` directly).

### CI (GitHub Actions)

Every push runs three jobs (see `.github/workflows/ci.yml`):

- **`security`** — `bandit -r app.py -ll` (fails on Medium/High), `pip-audit`, and `gitleaks`
- **`unit-tests`** — installs `requirements.txt`, runs `pytest tests/test_security_units.py -v` and `node --test tests/test_crypto_and_ui.mjs`
- **`test`** — starts MySQL 8.0 and Redis 7, runs `alembic upgrade head`, runs `pytest tests/test_app_integration.py -v --tb=short --cov=app`, uploads `coverage.xml`, writes the percentage to the job summary, and updates the live coverage badge on the `badges` branch on pushes to `main`

---

## Structure

```
ZK-Vault/
├── app.py               # Flask application
├── alembic.ini          # Alembic configuration
├── migrations/          # Database schema migrations
├── requirements.txt     # Python dependencies
├── package.json         # Frontend asset dependencies
├── .env.example         # Environment variable template
├── Dockerfile
├── docker-compose.yml
├── SECURITY.md
├── LICENSE
├── static/              # Client-side JS (Argon2 WASM, v1 AES-GCM + AAD)
├── templates/           # Jinja2 HTML templates
├── tests/               # Unit, crypto/UI, Flask integration & live smoke tests
└── .github/
    └── workflows/
        └── ci.yml       # CI pipeline
```

---

## 🔌 API Endpoint Reference

Real vault, secret vault, and account-deletion endpoints require `session['vault_unlocked'] == True`. In **Decoy Mode**, `/api/records`, file downloads, and `/api/user_quota` operate exclusively on isolated Redis decoy entries (never real DB records).

### Authentication

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/request_signup_otp` | Send OTP to email for signup |
| `POST` | `/verify_signup_otp` | Validate signup OTP |
| `GET` | `/set_password/get_salt` | Fetch random Argon2 salt for signup |
| `POST` | `/create_account` | Register verifier hash |
| `POST` | `/send_login_otp` | Send OTP to email for login |
| `POST` | `/verify_login` | Validate login OTP |
| `POST` | `/unlock` | Verify login verifier and unlock vault |

### Vault Operations

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/records` | List all records (ciphertext) |
| `POST` | `/api/records` | Create a new record |
| `PUT` | `/api/records/<id>` | Update a record |
| `DELETE` | `/api/records/<id>` | Delete a record |
| `GET` | `/api/records/<id>/file/<int:idx>` | Fetch file payload within a record |

### Secret Partition

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/secret/get_salt` | Fetch second vault salt (requires unlocked vault) |
| `GET`/`POST` | `/secret/setup` | Set up secret vault credentials (requires unlocked vault) |
| `POST` | `/secret/unlock` | Unlock secret partition (requires unlocked vault) |
| `GET`/`POST` | `/secret/reauth` | Request secret vault re-authentication OTP |
| `POST` | `/secret/reauth/verify` | Verify re-auth OTP and reset secret lockout |
| `GET` | `/api/secret/records` | List secret records |
| `POST` | `/api/secret/records` | Save secret record |
| `PUT` | `/api/secret/records/<id>` | Update secret record |
| `DELETE` | `/api/secret/records/<id>` | Delete secret record |

### Utilities

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/change_password` | Client-side re-encrypt + batch update |
| `GET` | `/api/user_quota` | Storage quota usage |
| `POST` | `/request_logout_link` | Email 2-hour session-termination link |
| `GET`/`POST` | `/terminate_sessions/<token>` | Terminate all sessions and lock for 2 hours |
| `POST` | `/delete_account` | Permanently delete account (JSON for fetch, redirect for forms) |
| `GET` | `/logout` | End session and clear decoy Redis state |

---

## 🔍 Troubleshooting

**`RedisError: Connection Refused`** — Redis is not running. Start it with `redis-server`.

**`OperationalError: Unknown database 'secure_vault'`** — Create the DB manually:

```sql
CREATE DATABASE secure_vault;
```

**OTP emails not arriving** — Ensure `MAIL_USERNAME` / `MAIL_PASSWORD` are correct. Gmail requires an [App Password](https://support.google.com/accounts/answer/185833) (not your main password).

---

## Author

**Tiruveedhi Neeraj Venkata Sai**

- GitHub: [@neerajsait](https://github.com/neerajsait)
- LinkedIn: [neerajsait](https://www.linkedin.com/in/neerajsait/)
- Portfolio: [neerajsait.netlify.app](https://neerajsait.netlify.app/)

## License

MIT — see [LICENSE](LICENSE).
