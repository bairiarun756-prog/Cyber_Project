"""SQLAlchemy ORM database models for users, OTPs, security logs, and password resets."""

from datetime import datetime, timezone
from flask_login import UserMixin
from werkzeug.security import check_password_hash, generate_password_hash

from database import db


def utc_now() -> datetime:
    """Return timezone-aware current UTC timestamp."""
    return datetime.now(timezone.utc)


def ensure_utc(dt: datetime | None) -> datetime | None:
    """Normalize naive datetimes loaded from SQLite into UTC-aware datetimes."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class User(UserMixin, db.Model):
    """Registered user account supporting role-based access control and lockouts."""

    __tablename__ = "users"

    user_id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    full_name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="user")
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    failed_login_attempts = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime(timezone=True), nullable=True)
    last_login_at = db.Column(db.DateTime(timezone=True), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)

    otp_verifications = db.relationship(
        "OTPVerification",
        back_populates="user",
        cascade="all, delete-orphan",
        lazy="dynamic",
    )
    login_logs = db.relationship(
        "LoginLog",
        back_populates="user",
        passive_deletes=True,
        lazy="dynamic",
    )
    password_resets = db.relationship(
        "PasswordReset",
        back_populates="user",
        cascade="all, delete-orphan",
        lazy="dynamic",
    )

    def get_id(self) -> str:
        """Return primary key as string for Flask-Login."""
        return str(self.user_id)

    def set_password(self, raw_password: str) -> None:
        """Hash and store password using Werkzeug PBKDF2/scrypt."""
        self.password_hash = generate_password_hash(raw_password)

    def check_password(self, raw_password: str) -> bool:
        """Verify candidate password against stored hash."""
        return check_password_hash(self.password_hash, raw_password)

    def is_locked(self) -> bool:
        """Return True if account is currently within a temporary lockout window."""
        locked_until = ensure_utc(self.locked_until)
        return locked_until is not None and locked_until > utc_now()

    @property
    def is_admin(self) -> bool:
        """Return True when the user holds administrator privileges."""
        return self.role == "admin"

    def __repr__(self) -> str:
        return f"<User {self.user_id} {self.email} role={self.role}>"


class OTPVerification(db.Model):
    """Hashed six-digit OTP record with expiration and attempt tracking."""

    __tablename__ = "otp_verifications"

    otp_id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.user_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    otp_hash = db.Column(db.String(255), nullable=False)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False)
    is_verified = db.Column(db.Boolean, nullable=False, default=False)
    attempts = db.Column(db.Integer, nullable=False, default=0)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)

    user = db.relationship("User", back_populates="otp_verifications")

    def is_expired(self) -> bool:
        """Check whether this OTP has passed its expiration timestamp."""
        return ensure_utc(self.expires_at) <= utc_now()


class LoginLog(db.Model):
    """Audit trail for authentication, authorization, and account security events."""

    __tablename__ = "login_logs"

    log_id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.user_id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    event_type = db.Column(db.String(64), nullable=False)
    timestamp = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now, index=True)
    status = db.Column(db.String(20), nullable=False)
    ip_address = db.Column(db.String(45), nullable=True)
    details = db.Column(db.String(255), nullable=True)

    user = db.relationship("User", back_populates="login_logs")


class PasswordReset(db.Model):
    """Hashed, single-use, time-limited password reset token."""

    __tablename__ = "password_resets"

    reset_id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.user_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    token_hash = db.Column(db.String(255), nullable=False, index=True)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False)
    is_used = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)

    user = db.relationship("User", back_populates="password_resets")

    def is_expired(self) -> bool:
        """Check whether the reset token has expired."""
        return ensure_utc(self.expires_at) <= utc_now()
