# Secure Cloud-Based Login and Authentication System

A full-stack, cybersecurity-focused B.Tech Computer Science mini project built with **Python**, **Flask**, **SQLAlchemy**, **Flask-Login**, **Flask-WTF**, **Flask-Limiter**, and responsive **HTML5 / CSS3 / JavaScript**.

The application implements defense-in-depth identity and access management with salted password hashing, 6-digit email OTP two-factor verification, brute-force account lockout, CSRF protection, role-based access control (RBAC), password reset tokens, and immutable security audit logging.

---

## Key Features

- **User Registration**: Input validation, email normalization, duplicate account check, live client-side & server-side strong password enforcement, and salted Werkzeug hashing.
- **Secure Login & Account Lockout**: Credential verification against hashed passwords, rate limiting via Flask-Limiter, and temporary account lockout after repeated failed attempts.
- **Two-Factor Email OTP Verification**: Cryptographically secure 6-digit OTP (`secrets.randbelow`), stored strictly as a hash (`OTPVerification.otp_hash`), with 5-minute expiration, 5-attempt limit, and 30-second resend cooldown.
- **Safe Local Development Fallback**: Runs locally without SMTP credentials using a clearly labeled **Development Mode Only** banner when `DEV_SHOW_OTP=true` and `FLASK_ENV=development` (automatically disabled in production).
- **Forgot & Reset Password**: Non-enumerating reset requests issuing URL-safe single-use tokens (`secrets.token_urlsafe`) stored as SHA-256 hashes with 15-minute expiration.
- **User Dashboard & Profile**: Protected workspace showing authentication status, account metadata, recent security events, profile editing, and password rotation.
- **Admin Security Console (RBAC)**: Role-restricted (`/admin`) panel displaying total/active/deactivated user statistics, search filtering, account deactivation/reactivation controls, and system-wide audit logs.
- **Session Hardening & Security Headers**: `HttpOnly`, `SameSite=Lax`, configurable `Secure` cookies, inactivity session expiration, and `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, and `HSTS` headers.

---

## Project Structure

```text
cyber_security_mp/
├── app.py                   # Flask application factory, routes, security headers & CLI
├── config.py                # Environment-specific configs (Development, Testing, Production)
├── database.py              # Shared Flask extensions (db, login_manager, csrf, limiter)
├── models.py                # ORM models: User, OTPVerification, LoginLog, PasswordReset
├── forms.py                 # Flask-WTF forms with CSRF and field validation
├── security.py              # Password policy, CSPRNG OTP/tokens, RBAC, audit logger
├── email_service.py         # SMTP email dispatcher with safe dev-only fallback
├── requirements.txt         # Python dependencies
├── Procfile                 # Gunicorn start command for cloud PaaS
├── render.yaml              # Render Blueprint (Web Service + PostgreSQL)
├── .env.example             # Environment variable template
├── .gitignore
├── templates/               # Jinja2 HTML templates (11 pages + error handler)
├── static/
│   ├── css/style.css        # Responsive Navy/White/Light-Blue cybersecurity UI
│   ├── js/script.js         # Password toggle, strength meter, OTP cooldown timer
│   └── images/              # Vector cybersecurity illustrations
├── instance/
│   └── users.db             # Local SQLite database (auto-created)
├── tests/
│   ├── conftest.py
│   ├── test_auth.py
│   └── test_security.py
└── docs/
    ├── database_design.md
    ├── project_report.md
    └── screenshots/
```

---

## Local Installation & Running

### 1. Clone / Open Project & Create Virtual Environment
```bash
python3 -m venv .venv
source .venv/bin/activate        # On Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Configure Environment Variables
```bash
cp .env.example .env
```
Open `.env` and set a strong `SECRET_KEY` (for example, generated via `python3 -c "import secrets; print(secrets.token_hex(32))"`).

- **Without SMTP credentials (local demo mode)**: Keep `FLASK_ENV=development` and `DEV_SHOW_OTP=true`. The application will display the generated 6-digit OTP and reset link inside a clearly marked **Development Mode Only** banner.
- **With live SMTP email**: Fill in `MAIL_SERVER`, `MAIL_PORT`, `MAIL_USERNAME`, `MAIL_PASSWORD`, and `MAIL_DEFAULT_SENDER`.

### 3. Initialize Database & Create an Admin Account
```bash
flask --app app init-db
flask --app app create-admin
```
Follow the interactive prompts to enter the administrator name, email, and strong password.

### 4. Run the Application
```bash
python app.py
```
Open `http://127.0.0.1:5000` in your browser.

---

## Running Automated Tests

Run the pytest suite covering authentication workflows, OTP limits/expiration, password reset, CSRF, SQL injection resistance, account lockout, RBAC, and session expiration:

```bash
pytest -v
```

---

## Cloud Deployment Guide (Render + PostgreSQL)

> **Note**: Deployment files (`Procfile`, `render.yaml`, `ProductionConfig`) are prepared and tested locally; you must connect your repository to Render and provision the service to complete a live cloud deployment.

1. Push this project to a GitHub/GitLab repository (ensure `.env` and `instance/users.db` are ignored via `.gitignore`).
2. Log in to [Render](https://render.com) and choose **New + -> Blueprint** (to use `render.yaml`) or **New Web Service**.
3. If configuring manually:
   - **Build Command**: `pip install -r requirements.txt`
   - **Start Command**: `gunicorn app:app --bind 0.0.0.0:$PORT --workers 2 --threads 4 --timeout 60`
   - **Health Check Path**: `/health`
4. Provision a **Render PostgreSQL** database and link its `Internal Database URL` to `DATABASE_URL` (the app automatically normalizes `postgres://` to `postgresql+psycopg://`).
5. Set the required production environment variables in Render Dashboard:
   - `FLASK_ENV=production`
   - `SECRET_KEY=<64-char-random-hex-secret>`
   - `SESSION_COOKIE_SECURE=true`
   - `ENABLE_EMAIL_OTP=true`
   - `DEV_SHOW_OTP=false`
   - `MAIL_SERVER`, `MAIL_PORT`, `MAIL_USERNAME`, `MAIL_PASSWORD`, `MAIL_DEFAULT_SENDER`
   - (Optional first boot) `ADMIN_NAME`, `ADMIN_EMAIL`, `ADMIN_PASSWORD` — remove `ADMIN_PASSWORD` after the first boot.
6. Render automatically provisions HTTPS/TLS certificates for your `.onrender.com` URL.

---

## College Practical / Viva Demonstration Guide

Follow this 5-minute walkthrough when demonstrating the project to faculty:

1. **Landing Page (`/`)**: Highlight the cybersecurity theme, feature overview, and responsive layout.
2. **Registration & Password Policy (`/register`)**:
   - First type a weak password to demonstrate the live strength bar and server-side rejection.
   - Then register a valid user account and explain Werkzeug salted password hashing.
3. **Login & 2FA Email OTP (`/login` -> `/verify-otp`)**:
   - Log in with an incorrect password once to show failed-attempt tracking and remaining attempts warning.
   - Log in with valid credentials to trigger 2FA OTP. Point out that OTPs are hashed in `otp_verifications` and never stored in plain text.
4. **User Dashboard & Profile (`/dashboard`, `/profile`)**:
   - Show welcome summary, authentication status, and live audit entries in the Recent Login Activity table.
5. **RBAC & Access Denied (`/admin` as regular user)**:
   - Attempt to visit `/admin` while signed in as a normal user to demonstrate the `403 Access Denied` page and audit log entry.
6. **Admin Console (`/admin` as admin)**:
   - Log out (POST + CSRF), sign in as the Admin account, view system-wide user metrics and logs, and demonstrate deactivating/reactivating a test user.
7. **Automated Verification**:
   - Run `pytest -v` in the terminal to prove all 17 security and functional test cases pass.
