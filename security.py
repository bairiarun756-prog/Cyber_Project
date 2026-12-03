"""Security utilities: validation, OTP/token generation, RBAC, and audit logging."""

from functools import wraps
import hashlib
import re
import secrets
from typing import Callable

from email_validator import EmailNotValidError, validate_email
from flask import abort, current_app, request
from flask_login import current_user
from werkzeug.security import check_password_hash, generate_password_hash

from database import db
from email_service import is_smtp_configured
from models import LoginLog

PASSWORD_MIN_LENGTH = 8
SPECIAL_CHARS_PATTERN = re.compile(r"[!@#$%^&*(),.?\":{}|<>\-_+=\[\]\\/~`';]")


def sanitize_text(value: str | None, max_length: int = 120) -> str:
    """Strip leading/trailing whitespace and collapse internal control characters."""
    if not value:
        return ""
    cleaned = re.sub(r"[\x00-\x1f\x7f]", "", value).strip()
    return cleaned[:max_length]


def normalize_and_validate_email(raw_email: str | None) -> tuple[bool, str]:
    """Validate and normalize email address; returns (is_valid, normalized_or_error)."""
    if not raw_email:
        return False, "Email address is required."
    candidate = raw_email.strip()
    try:
        info = validate_email(candidate, check_deliverability=False)
        return True, info.normalized.lower()
    except EmailNotValidError as exc:
        return False, str(exc)


def validate_password_strength(password: str | None) -> tuple[bool, list[str]]:
    """Enforce strong password rules and return detailed feedback if weak."""
    errors: list[str] = []
    if not password:
        return False, ["Password is required."]

    if len(password) < PASSWORD_MIN_LENGTH:
        errors.append(f"Password must be at least {PASSWORD_MIN_LENGTH} characters long.")
    if not re.search(r"[A-Z]", password):
        errors.append("Password must include at least one uppercase letter.")
    if not re.search(r"[a-z]", password):
        errors.append("Password must include at least one lowercase letter.")
    if not re.search(r"\d", password):
        errors.append("Password must include at least one numeric digit.")
    if not SPECIAL_CHARS_PATTERN.search(password):
        errors.append("Password must include at least one special character.")

    return len(errors) == 0, errors


def generate_otp_code() -> str:
    """Generate a cryptographically secure 6-digit OTP code."""
    return f"{secrets.randbelow(1_000_000):06d}"


def hash_otp_code(otp_code: str) -> str:
    """Hash a 6-digit OTP using Werkzeug password hashing so plain OTPs are never stored."""
    return generate_password_hash(otp_code)


def verify_otp_hash(otp_hash: str, candidate_otp: str) -> bool:
    """Verify a submitted OTP against its stored hash."""
    return check_password_hash(otp_hash, candidate_otp)


def generate_reset_token() -> tuple[str, str]:
    """Generate a URL-safe reset token and its deterministic SHA-256 hex digest."""
    raw_token = secrets.token_urlsafe(32)
    return raw_token, hash_reset_token(raw_token)


def hash_reset_token(raw_token: str) -> str:
    """Hash a password reset token using SHA-256 for secure indexed database lookup."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def get_client_ip() -> str:
    """Extract sanitized client IP address safely."""
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        ip = forwarded.split(",")[0].strip()
    else:
        ip = request.remote_addr or "unknown"
    return ip[:45]


def record_security_event(
    event_type: str,
    status: str,
    user_id: int | None = None,
    details: str | None = None,
    commit: bool = True,
) -> LoginLog:
    """Persist a security/login audit event without logging any credentials or secrets."""
    safe_details = sanitize_text(details, max_length=255) if details else None
    entry = LoginLog(
        user_id=user_id,
        event_type=event_type[:64],
        status=status[:20],
        ip_address=get_client_ip(),
        details=safe_details,
    )
    db.session.add(entry)
    if commit:
        db.session.commit()
    return entry


def is_development_otp_preview_enabled() -> bool:
    """Allow dev-only OTP preview strictly outside production when SMTP is unconfigured."""
    mail_configured = is_smtp_configured()
    is_prod = not current_app.debug and not current_app.testing and current_app.config.get(
        "SESSION_COOKIE_SECURE", False
    )
    return bool(current_app.config.get("DEV_SHOW_OTP")) and not mail_configured and not is_prod


def admin_required(view_func: Callable) -> Callable:
    """Decorator enforcing administrator role-based access control."""

    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if not current_user.is_authenticated:
            abort(401)
        if not current_user.is_admin:
            record_security_event(
                event_type="ACCESS_DENIED",
                status="BLOCKED",
                user_id=current_user.user_id,
                details=f"Unauthorized admin route attempt: {request.path}",
            )
            abort(403)
        return view_func(*args, **kwargs)

    return wrapped
