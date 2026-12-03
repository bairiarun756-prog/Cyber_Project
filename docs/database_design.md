# Database Design Document

## 1. Overview

The **Secure Cloud-Based Login and Authentication System** uses a normalized relational database managed through **SQLAlchemy ORM**. It supports:
- **SQLite** (`instance/users.db`) for local development and academic evaluation.
- **PostgreSQL** (`DATABASE_URL=postgresql+psycopg://...`) for cloud deployment on platforms such as Render.

All database interactions use parameterized ORM queries, preventing SQL injection attacks.

---

## 2. Entity-Relationship (ER) Diagram

```mermaid
erDiagram
    USERS ||--o{ OTP_VERIFICATIONS : "has"
    USERS ||--o{ LOGIN_LOGS : "generates"
    USERS ||--o{ PASSWORD_RESETS : "requests"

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

## 3. Table Specifications

### 3.1 `users`
| Column | Type | Constraints | Purpose |
| :--- | :--- | :--- | :--- |
| `user_id` | Integer | Primary Key, Auto-increment | Unique user identifier |
| `full_name` | String(120) | Not Null | User display name |
| `email` | String(255) | Unique, Not Null, Indexed | Normalized login identifier |
| `password_hash` | String(255) | Not Null | Salted Werkzeug password hash |
| `role` | String(20) | Not Null, Default `'user'` | RBAC role (`user` or `admin`) |
| `is_active` | Boolean | Not Null, Default `True` | Admin deactivation flag |
| `failed_login_attempts` | Integer | Not Null, Default `0` | Consecutive failure counter |
| `locked_until` | DateTime(TZ) | Nullable | Temporary brute-force lockout expiry |
| `last_login_at` | DateTime(TZ) | Nullable | Timestamp of most recent login |
| `created_at` | DateTime(TZ) | Not Null | Account creation timestamp (UTC) |

### 3.2 `otp_verifications`
| Column | Type | Constraints | Purpose |
| :--- | :--- | :--- | :--- |
| `otp_id` | Integer | Primary Key, Auto-increment | Unique OTP challenge ID |
| `user_id` | Integer | Foreign Key -> `users.user_id` (`CASCADE`), Not Null | Target account |
| `otp_hash` | String(255) | Not Null | Werkzeug hash of 6-digit OTP |
| `expires_at` | DateTime(TZ) | Not Null | OTP validity deadline |
| `is_verified` | Boolean | Not Null, Default `False` | Marks completed verification |
| `attempts` | Integer | Not Null, Default `0` | Failed guess counter |
| `created_at` | DateTime(TZ) | Not Null | Issuance time for resend cooldown |

### 3.3 `login_logs`
| Column | Type | Constraints | Purpose |
| :--- | :--- | :--- | :--- |
| `log_id` | Integer | Primary Key, Auto-increment | Unique audit entry ID |
| `user_id` | Integer | Foreign Key -> `users.user_id` (`SET NULL`), Nullable | Associated user (null for unknown email) |
| `event_type` | String(64) | Not Null | Event code (`LOGIN_SUCCESS`, `LOGIN_FAILED`, `LOGOUT`, etc.) |
| `timestamp` | DateTime(TZ) | Not Null, Indexed | Event occurrence timestamp (UTC) |
| `status` | String(20) | Not Null | `SUCCESS`, `FAILED`, `WARNING`, `BLOCKED` |
| `ip_address` | String(45) | Nullable | Client IPv4/IPv6 address |
| `details` | String(255) | Nullable | Non-sensitive operational summary |

### 3.4 `password_resets`
| Column | Type | Constraints | Purpose |
| :--- | :--- | :--- | :--- |
| `reset_id` | Integer | Primary Key, Auto-increment | Unique reset record ID |
| `user_id` | Integer | Foreign Key -> `users.user_id` (`CASCADE`), Not Null | Requesting user |
| `token_hash` | String(255) | Not Null, Indexed | SHA-256 digest of URL-safe reset token |
| `expires_at` | DateTime(TZ) | Not Null | Token expiration timestamp |
| `is_used` | Boolean | Not Null, Default `False` | Single-use enforcement flag |
| `created_at` | DateTime(TZ) | Not Null | Token generation timestamp |
