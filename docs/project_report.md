# B.Tech Computer Science & Engineering Mini Project Report

---

## 1. Title Page

**Project Title:** Secure Cloud-Based Login and Authentication System  
**Degree:** Bachelor of Technology (B.Tech) in Computer Science & Engineering  
**Category:** Full-Stack Web Development & Cybersecurity  
**Technology Stack:** Python 3, Flask, SQLAlchemy, PostgreSQL / SQLite, HTML5, CSS3, JavaScript  

---

## 2. Abstract

Web and cloud applications rely on robust authentication systems to protect user identities, personal data, and administrative operations. Traditional username-and-password systems often suffer from weak password policies, insecure credential storage, missing multi-factor verification, vulnerable session handling, and lack of audit trails.

The **Secure Cloud-Based Login and Authentication System** addresses these gaps by implementing a full-stack, cloud-ready web platform built with the **Python Flask** framework. It incorporates salted password hashing (Werkzeug), six-digit email One-Time Password (OTP) two-factor authentication stored strictly in hashed form, brute-force rate limiting and temporary account lockouts, CSRF protection, parameterized SQLAlchemy ORM queries, time-limited single-use password reset tokens, Role-Based Access Control (RBAC), and comprehensive security audit logging. The system supports **SQLite** for local development and **PostgreSQL** for cloud deployment on platforms such as Render.

---

## 3. Introduction

With rapid adoption of cloud computing and web-based services, authentication serves as the primary security perimeter between legitimate users and malicious actors. Credential stuffing, brute-force guessing, phishing, Cross-Site Request Forgery (CSRF), SQL injection, and session hijacking represent the most common attack vectors targeting login portals.

This project designs and implements an end-to-end authentication architecture aligned with modern OWASP security practices. It combines clean, responsive cybersecurity UI/UX design with server-side enforcement across every step of the user lifecycle—from registration and two-step OTP verification to password recovery, session timeout enforcement, and administrator governance.

---

## 4. Problem Statement

Many academic and entry-level web applications implement basic login pages that exhibit critical security weaknesses:
1. Storing passwords in plain text or using unsalted fast hashes (e.g., raw MD5/SHA-1).
2. Relying solely on static passwords without second-factor verification (OTP).
3. Allowing unlimited login attempts, leaving accounts vulnerable to brute-force attacks.
4. Lacking CSRF tokens, rate limiting, and inactivity-based session expiration.
5. Providing no centralized audit trail of failed logins, lockouts, or unauthorized access attempts.
6. Hardcoding database credentials, secret keys, or SMTP passwords directly in source code.

Therefore, there is a clear need for a modular, secure, cloud-deployable authentication platform that resolves all of these vulnerabilities while remaining simple to operate and demonstrate.

---

## 5. Objectives

1. Build a responsive, modern web interface using HTML5, CSS3, and JavaScript.
2. Implement secure user registration with email validation, duplicate detection, and strong password complexity rules.
3. Protect stored passwords and OTPs using cryptographic hashing (never plain text).
4. Add 6-digit Email OTP verification with expiration, attempt limits, and resend cooldown.
5. Implement brute-force defenses using Flask-Limiter rate limiting and temporary account lockouts.
6. Provide a time-limited, single-use Forgot & Reset Password workflow.
7. Enforce Role-Based Access Control (RBAC) separating regular users and administrators.
8. Record login, logout, OTP, and security events in a structured audit table without logging secrets.
9. Support seamless local execution (SQLite + dev OTP mode) and cloud deployment (PostgreSQL + Render + HTTPS).

---

## 6. Existing System

In conventional basic login systems:
- Authentication stops after a single password check.
- Session cookies frequently lack `HttpOnly`, `SameSite`, and `Secure` flags.
- Password reset mechanisms sometimes reuse predictable tokens or fail to expire links after use.
- Admin routes may rely only on hiding UI links rather than enforcing server-side RBAC decorators.
- Database queries constructed via string concatenation expose the application to SQL injection.

**Drawbacks of Existing Systems:** High susceptibility to credential compromise, unauthorized privilege escalation, and inability to investigate security incidents due to missing logs.

---

## 7. Proposed System

The proposed **Secure Cloud-Based Login and Authentication System** introduces multi-layered security controls:
- **Salted Cryptographic Hashing**: Passwords and 6-digit OTPs are hashed with Werkzeug (`generate_password_hash` / `check_password_hash`); reset tokens use SHA-256 digests of 256-bit CSPRNG URL-safe tokens.
- **Two-Factor Email OTP**: Authenticates users via password followed by a time-bound 6-digit OTP challenge.
- **Brute-Force Protection**: IP-level rate limiting combined with per-account failure counters and automatic 15-minute lockouts after 5 consecutive failures.
- **Defense-in-Depth Web Security**: Mandatory CSRF tokens on all POST forms, parameterized SQLAlchemy ORM queries, Content Security Policy (CSP), `X-Frame-Options: DENY`, and inactivity session timeout.
- **Role-Based Admin Governance**: Dedicated `@admin_required` decorator protecting `/admin`, allowing administrators to inspect logs and deactivate/reactivate user accounts.

---

## 8. Hardware Requirements

| Component | Minimum Specification (Development / Evaluation) |
| :--- | :--- |
| Processor | Dual-Core 1.8 GHz or higher (Intel / Apple Silicon / AMD) |
| RAM | 4 GB minimum (8 GB recommended) |
| Storage | 500 MB free disk space |
| Network | Internet connection for cloud deployment and SMTP email delivery (optional offline local mode supported) |

---

## 9. Software Requirements

| Category | Specification |
| :--- | :--- |
| Operating System | Windows 10/11, macOS, or Linux (Ubuntu/Debian) |
| Programming Language | Python 3.11+ (Tested on Python 3.14.5) |
| Web Framework | Flask 3.1.0 |
| Database & ORM | SQLite (Local), PostgreSQL + `psycopg` 3.3.9 (Cloud), Flask-SQLAlchemy 3.1.1 |
| Security Libraries | Werkzeug 3.1.3, Flask-Login 0.6.3, Flask-WTF 1.2.2, Flask-Limiter 3.8.0 |
| Web Server (Production) | Gunicorn 23.0.0 |
| Testing Framework | Pytest 8.3.5 |
| Frontend | HTML5, CSS3, Vanilla JavaScript, SVG |

---

## 10. System Architecture

```mermaid
flowchart TB
    Client["Client Browser (HTML5 / CSS3 / JS)"]
    Proxy["Cloud Reverse Proxy / HTTPS (Render)"]
    App["Flask Web Application (app.py)"]
    Sec["Security Layer (Flask-WTF CSRF, Flask-Limiter, RBAC, Session Timeout)"]
    Auth["Auth & OTP Modules (security.py, forms.py, email_service.py)"]
    ORM["SQLAlchemy ORM (models.py, database.py)"]
    DB[("SQLite (Local) / PostgreSQL (Cloud)")]
    SMTP["External SMTP Server (Optional in Dev)"]

    Client -->|HTTPS / HTTP| Proxy
    Proxy --> App
    App --> Sec
    Sec --> Auth
    Auth --> ORM
    ORM --> DB
    Auth -->|Send OTP / Reset Email| SMTP
```

---

## 11. Data Flow Diagram (DFD Level 0 and Level 1)

### 11.1 DFD Level 0 (Context Diagram)

```mermaid
flowchart LR
    User(["Regular User"]) -->|Registration, Login, OTP, Reset Requests| System(("Secure Cloud Auth System"))
    System -->|Dashboard, OTP Challenge, Status Alerts| User
    Admin(["Administrator"]) -->|Manage Users, View Audit Logs| System
    System -->|User Directory, Security Logs, KPI Metrics| Admin
    System -->|OTP & Reset Emails| EmailSvc(["SMTP Email Service"])
```

### 11.2 DFD Level 1

```mermaid
flowchart TD
    U(["User / Admin"])
    P1(("1.0 Registration & Validation"))
    P2(("2.0 Credential Login & Lockout Check"))
    P3(("3.0 OTP Generation & Verification"))
    P4(("4.0 Password Reset Manager"))
    P5(("5.0 Dashboard & Admin RBAC"))
    P6(("6.0 Security Audit Logger"))

    D1[("Users Table")]
    D2[("OTP Verifications Table")]
    D3[("Password Resets Table")]
    D4[("Login Logs Table")]

    U -->|Signup Details| P1
    P1 -->|Store Hashed User| D1
    P1 -->|Log Register Event| P6

    U -->|Email & Password| P2
    D1 -->|Fetch Hash & Lock State| P2
    P2 -->|Valid Credentials| P3
    P2 -->|Log Success / Failure / Lock| P6

    P3 -->|Store Hashed OTP| D2
    U -->|Submit 6-Digit OTP| P3
    D2 -->|Verify Hash & Attempts| P3
    P3 -->|Authenticated Session| P5
    P3 -->|Log OTP Result| P6

    U -->|Forgot / New Password| P4
    P4 -->|Store Token Hash| D3
    P4 -->|Update Password Hash| D1
    P4 -->|Log Reset Event| P6

    U -->|Access Dashboard / Admin| P5
    D1 --> P5
    D4 --> P5
    P6 -->|Write Audit Row| D4
```

---

## 12. Use Case Diagram

```mermaid
flowchart LR
    User(["Regular User"])
    Admin(["Administrator"])

    subgraph AuthSystem ["Secure Cloud Authentication System"]
        UC1(["Register Account"])
        UC2(["Sign In with Password"])
        UC3(["Verify 6-Digit Email OTP"])
        UC4(["Forgot & Reset Password"])
        UC5(["View User Dashboard & Activity"])
        UC6(["Update Profile & Change Password"])
        UC7(["Secure Logout"])
        UC8(["View All Users & Security Logs"])
        UC9(["Deactivate / Reactivate User"])
    end

    User --> UC1
    User --> UC2
    User --> UC3
    User --> UC4
    User --> UC5
    User --> UC6
    User --> UC7

    Admin --> UC2
    Admin --> UC3
    Admin --> UC5
    Admin --> UC7
    Admin --> UC8
    Admin --> UC9
```

---

## 13. ER Diagram

```mermaid
erDiagram
    USERS ||--o{ OTP_VERIFICATIONS : "receives"
    USERS ||--o{ LOGIN_LOGS : "records"
    USERS ||--o{ PASSWORD_RESETS : "initiates"

    USERS {
        int user_id PK
        string full_name
        string email UK
        string password_hash
        string role
        boolean is_active
        int failed_login_attempts
        datetime locked_until
        datetime last_login_at
        datetime created_at
    }

    OTP_VERIFICATIONS {
        int otp_id PK
        int user_id FK
        string otp_hash
        datetime expires_at
        boolean is_verified
        int attempts
        datetime created_at
    }

    LOGIN_LOGS {
        int log_id PK
        int user_id FK
        string event_type
        datetime timestamp
        string status
        string ip_address
        string details
    }

    PASSWORD_RESETS {
        int reset_id PK
        int user_id FK
        string token_hash
        datetime expires_at
        boolean is_used
        datetime created_at
    }
```

---

## 14. Database Design

The schema contains four core relational tables defined in `models.py` (detailed column constraints are also documented in `docs/database_design.md`):

1. **`users`**: Stores `user_id` (PK), `full_name`, `email` (unique, indexed), `password_hash`, `role` (`user` / `admin`), `is_active`, `failed_login_attempts`, `locked_until`, `last_login_at`, and `created_at`.
2. **`otp_verifications`**: Stores `otp_id` (PK), `user_id` (FK with cascade delete), `otp_hash`, `expires_at`, `is_verified`, `attempts`, and `created_at`.
3. **`login_logs`**: Stores `log_id` (PK), `user_id` (nullable FK with `SET NULL` so events for unknown emails are still audited), `event_type`, `timestamp`, `status`, `ip_address`, and `details`.
4. **`password_resets`**: Stores `reset_id` (PK), `user_id` (FK with cascade delete), `token_hash`, `expires_at`, `is_used`, and `created_at`.

---

## 15. Module Description

1. **Module 1 – User Registration (`/register`)**: Validates full name, email format via `email-validator`, terms acceptance, and password complexity (minimum 8 characters, uppercase, lowercase, digit, special character) before creating a hashed user record.
2. **Module 2 – User Login (`/login`)**: Authenticates email and password, blocks deactivated or temporarily locked accounts, increments failed attempt counters, and initiates the OTP challenge.
3. **Module 3 – Password Security (`security.py`, `models.py`)**: Uses Werkzeug `generate_password_hash` and `check_password_hash` alongside live client-side strength indicators and server-side policy enforcement.
4. **Module 4 – Email OTP Authentication (`/verify-otp`, `/resend-otp`)**: Generates a 6-digit CSPRNG OTP (`secrets.randbelow`), hashes it before saving, sends it via SMTP (`email_service.py`) or displays a clearly labeled **Development Mode Only** fallback locally, enforces 5-minute expiration, caps guesses at 5 attempts, and applies a 30-second resend cooldown.
5. **Module 5 – User Dashboard (`/dashboard`, `/profile`)**: Protected by `@login_required`; displays user profile metadata, authentication method, security posture, personal login history, profile editing, password rotation, and CSRF-protected POST logout.
6. **Module 6 – Forgot & Reset Password (`/forgot-password`, `/reset-password/<token>`)**: Issues a URL-safe token (`secrets.token_urlsafe(32)`), stores only its SHA-256 digest with a 15-minute expiry, enforces single-use (`is_used`), and prevents email enumeration.
7. **Module 7 – Admin Dashboard (`/admin`, `/admin/users/<id>/toggle-status`)**: Enforces `@admin_required` RBAC; shows user counts, search filtering, account deactivation/reactivation controls, and system-wide audit logs.
8. **Module 8 – Login Activity & Security Logs**: Automatically logs registration, login success/failure, lockouts, OTP dispatch/verification/failure, password resets, logouts, session expirations, and RBAC `403` denials without ever persisting sensitive secrets.

---

## 16. Implementation Details

- **`app.py`**: Implements the `create_app()` factory pattern, `ProxyFix` middleware for cloud reverse proxies, `before_request` inactivity timeout enforcement, `after_request` security headers (`CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `HSTS`), CLI commands (`init-db`, `create-admin`), and route handlers.
- **`config.py`**: Separates `DevelopmentConfig`, `TestingConfig`, and `ProductionConfig`, reading secrets and database credentials strictly from environment variables and normalizing `postgres://` URLs for SQLAlchemy 2.x + `psycopg`.
- **`static/css/style.css` & `static/js/script.js`**: Provides a self-contained, CSP-safe navy/white/light-blue responsive UI with zero inline scripts, password visibility toggles, real-time password strength bar, OTP resend countdown timer, and collapsible mobile sidebar.

---

## 17. Security Features

| Security Control | Implementation |
| :--- | :--- |
| Password Hashing | Werkzeug salted hashing (`generate_password_hash` / `check_password_hash`) |
| CSRF Protection | `Flask-WTF` `CSRFProtect` across all forms including Logout and Admin actions |
| SQL Injection Prevention | Parameterized queries via SQLAlchemy ORM + input sanitization |
| Session Cookie Hardening | `HttpOnly=True`, `SameSite=Lax`, `SESSION_COOKIE_SECURE=True` in production |
| Session Expiration | `PERMANENT_SESSION_LIFETIME` + server-side `last_activity` inactivity check |
| Rate Limiting | `Flask-Limiter` per-route throttling on `/login`, `/register`, `/verify-otp`, `/forgot-password` |
| Account Lockout | Automatic 15-minute temporary lock after 5 consecutive failed logins |
| OTP Hardening | CSPRNG generation, hashed DB storage, 5-min expiry, 5-attempt cap, 30s resend cooldown |
| Reset Token Security | 256-bit `secrets.token_urlsafe(32)`, SHA-256 hashed DB storage, 15-min expiry, single-use |
| RBAC | `@admin_required` returning HTTP `403` and logging unauthorized attempts |
| HTTP Security Headers | `CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `HSTS` |

---

## 18. Testing and Test Cases

All automated tests were executed using `pytest -v` (`tests/test_auth.py` and `tests/test_security.py`), with **17 out of 17 tests passing**:

| Test Case ID | Scenario Tested | Expected Result | Observed Result |
| :--- | :--- | :--- | :--- |
| TC-01 | Valid user registration | Account created, password hashed, redirected to `/login` | Passed |
| TC-02 | Duplicate email registration | Rejected with HTTP 409 and error message | Passed |
| TC-03 | Invalid email format | Rejected during validation | Passed |
| TC-04 | Weak password submission | Rejected (missing complexity rules), user not created | Passed |
| TC-05 | Unauthenticated `/dashboard` access | Redirected (`302`) to `/login` | Passed |
| TC-06 | Login + valid 6-digit OTP + Logout | OTP hashed in DB, verified, dashboard loaded, session cleared on logout | Passed |
| TC-07 | Login with wrong password | Rejected (`401`) and `LOGIN_FAILED` logged | Passed |
| TC-08 | Incorrect OTP & attempt cap + Expiry | Blocked after 5 failed guesses (`429`); expired OTP rejected (`400`) | Passed |
| TC-09 | OTP resend cooldown | Immediate resend blocked with wait timer; allowed after cooldown | Passed |
| TC-10 | Forgot & Reset Password lifecycle | Token issued, invalid/reused/expired tokens rejected (`400`), valid token updates password | Passed |
| TC-11 | Profile update & password change | Name updated and password rotated cleanly | Passed |
| TC-12 | CSRF protection | POST without CSRF token rejected (`400`) | Passed |
| TC-13 | SQL injection payload in login | Rejected safely without authenticating | Passed |
| TC-14 | Brute-force lockout | Account locked after 5 failed attempts (`429`) | Passed |
| TC-15 | Role-Based Access Control (RBAC) | Regular user receives `403` on `/admin`; admin accesses console & toggles user status | Passed |
| TC-16 | Session inactivity expiration | Stale session invalidated and redirected to `/login` | Passed |
| TC-17 | Audit log secret hygiene | No plaintext passwords or OTPs present in `login_logs` | Passed |

---

## 19. Screenshots of Actual Application

All screenshots below were captured from the live locally running Flask application using headless Google Chrome:

### 19.1 Home / Landing Page
![Landing Page](screenshots/01_landing_page.png)

### 19.2 Registration Page with Live Password Strength Indicator
![Registration Page](screenshots/02_register_page.png)

### 19.3 Forgot Password Page
![Forgot Password Page](screenshots/03_forgot_password_page.png)

### 19.4 User Login Page
![Login Page](screenshots/04_login_page.png)

### 19.5 Two-Factor Email OTP Verification Page (Local Development Mode)
![OTP Verification Page](screenshots/05_verify_otp_page.png)

### 19.6 Authenticated User Dashboard & Login Activity
![User Dashboard](screenshots/06_user_dashboard.png)

### 19.7 User Profile & Password Rotation Page
![Profile Page](screenshots/07_profile_page.png)

### 19.8 Access Denied (`403`) on Regular User Accessing Admin Route
![Access Denied Page](screenshots/08_access_denied_page.png)

### 19.9 Administrator Security Console
![Admin Dashboard](screenshots/09_admin_dashboard.png)

---

## 20. Advantages

1. Strong multi-layered protection against brute-force, CSRF, SQL injection, and unauthorized privilege escalation.
2. Zero plain-text storage of passwords, OTP codes, or password reset tokens.
3. Seamless dual-mode operation: works locally with SQLite and development OTP preview, and scales to PostgreSQL + SMTP + HTTPS in cloud production.
4. Clean, responsive interface adaptable across desktop, tablet, and mobile devices.
5. Comprehensive automated test coverage verifying functional and security requirements.

---

## 21. Limitations

1. Default in-memory rate-limiting storage (`memory://`) is per-worker; multi-instance cloud deployments should configure Redis (`RATELIMIT_STORAGE_URI`).
2. Email OTP delivery in production requires external SMTP credentials (such as Gmail App Password, SendGrid, or Mailgun).
3. Currently supports email-based 2FA rather than authenticator-app TOTP or WebAuthn/FIDO2 hardware keys.

---

## 22. Future Enhancements

1. Add Time-based One-Time Password (TOTP) support for Google Authenticator / Authy apps.
2. Integrate Redis-backed distributed rate limiting and session storage for horizontal scaling.
3. Add WebAuthn / Passkey biometric login support.
4. Provide CSV/JSON security audit log export and real-time anomaly alerts for administrators.
5. Add automated email verification upon initial registration before first login.

---

## 23. Conclusion

The **Secure Cloud-Based Login and Authentication System** successfully demonstrates how modern cybersecurity engineering principles can be integrated into a practical full-stack Python Flask application. Every module—from registration and cryptographic password hashing to 2FA email OTP, password recovery, RBAC administration, and security audit logging—was implemented, integrated with a relational database, visually verified, and validated through 17 automated test cases.

---

## 24. References

1. Flask Documentation — Pallets Projects: https://flask.palletsprojects.com/
2. Werkzeug Security Utilities Documentation: https://werkzeug.palletsprojects.com/
3. OWASP Authentication Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
4. OWASP Session Management Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
5. SQLAlchemy 2.0 ORM Documentation: https://docs.sqlalchemy.org/
6. Render Cloud Platform Python/Flask Deployment Guide: https://render.com/docs/deploy-flask
