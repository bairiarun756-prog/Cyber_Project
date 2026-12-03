"""Main Flask application for Secure Cloud-Based Login and Authentication System."""

from datetime import timedelta
import os

from dotenv import load_dotenv
from flask import (
    Flask,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_login import current_user, login_required, login_user, logout_user
from flask_wtf.csrf import CSRFError
from werkzeug.middleware.proxy_fix import ProxyFix
import click

from config import CONFIG_MAP, ProductionConfig
from database import csrf, db, limiter, login_manager
from email_service import is_smtp_configured, send_otp_email, send_password_reset_email, send_test_email
from forms import (
    ChangePasswordForm,
    ForgotPasswordForm,
    LoginForm,
    OTPVerificationForm,
    ProfileUpdateForm,
    RegistrationForm,
    ResetPasswordForm,
)
from models import LoginLog, OTPVerification, PasswordReset, User, ensure_utc, utc_now
from security import (
    admin_required,
    generate_otp_code,
    generate_reset_token,
    hash_otp_code,
    hash_reset_token,
    is_development_otp_preview_enabled,
    normalize_and_validate_email,
    record_security_event,
    sanitize_text,
    validate_password_strength,
    verify_otp_hash,
)

load_dotenv()


def _resolve_env_name(config_name: str | None) -> str:
    if config_name:
        return config_name
    env = os.environ.get("FLASK_ENV", "development").strip().lower()
    return env if env in CONFIG_MAP else "development"


def create_app(config_name: str | None = None) -> Flask:
    """Create and configure the Flask application instance."""
    env_name = _resolve_env_name(config_name)
    app = Flask(__name__, instance_relative_config=True)
    os.makedirs(app.instance_path, exist_ok=True)

    config_cls = CONFIG_MAP[env_name]
    app.config.from_object(config_cls)
    if env_name == "production":
        ProductionConfig.validate()

    # Respect X-Forwarded-* headers when deployed behind Render/cloud load balancers.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    @login_manager.user_loader
    def load_user(user_id: str) -> User | None:
        try:
            uid = int(user_id)
        except (TypeError, ValueError):
            return None
        user = db.session.get(User, uid)
        if user is None or not user.is_active:
            return None
        return user

    @app.before_request
    def enforce_session_timeout():
        """Expire inactive authenticated sessions and clear stale pending OTP state."""
        session.permanent = True
        now = utc_now()

        if current_user.is_authenticated:
            last_activity_raw = session.get("last_activity")
            if last_activity_raw:
                try:
                    from datetime import datetime

                    last_activity = ensure_utc(datetime.fromisoformat(last_activity_raw))
                    timeout = timedelta(minutes=app.config["SESSION_LIFETIME_MINUTES"])
                    if last_activity and (now - last_activity) > timeout:
                        uid = current_user.user_id
                        logout_user()
                        session.clear()
                        record_security_event(
                            event_type="SESSION_EXPIRED",
                            status="WARNING",
                            user_id=uid,
                            details="Session invalidated due to inactivity timeout.",
                        )
                        flash("Your session expired due to inactivity. Please sign in again.", "warning")
                        return redirect(url_for("login"))
                except ValueError:
                    pass
            session["last_activity"] = now.isoformat()

    @app.after_request
    def apply_security_headers(response):
        """Attach defense-in-depth HTTP security headers to every response."""
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Permissions-Policy", "geolocation=(), microphone=(), camera=()"
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
            "script-src 'self' https://cdn.jsdelivr.net; "
            "font-src 'self' https://fonts.gstatic.com https://cdn.jsdelivr.net data:; "
            "img-src 'self' data:; "
            "form-action 'self'; frame-ancestors 'none'; base-uri 'self'",
        )
        if request.is_secure or app.config.get("SESSION_COOKIE_SECURE"):
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
        return response

    @app.context_processor
    def inject_template_globals():
        return {
            "app_name": "SecureCloud Auth",
            "otp_enabled": app.config.get("ENABLE_EMAIL_OTP", True),
            "dev_preview_mode": is_development_otp_preview_enabled(),
        }

    # ------------------------------------------------------------------
    # Helper functions for OTP & Auth lifecycle
    # ------------------------------------------------------------------
    def _issue_otp_for_user(user: User) -> tuple[bool, str]:
        """Invalidate prior unverified OTPs, issue a fresh 6-digit OTP, and dispatch email."""
        now = utc_now()
        OTPVerification.query.filter_by(user_id=user.user_id, is_verified=False).update(
            {"expires_at": now}
        )

        otp_code = generate_otp_code()
        expiry_minutes = int(app.config["OTP_EXPIRY_MINUTES"])
        otp_record = OTPVerification(
            user_id=user.user_id,
            otp_hash=hash_otp_code(otp_code),
            expires_at=now + timedelta(minutes=expiry_minutes),
            is_verified=False,
            attempts=0,
        )
        db.session.add(otp_record)
        db.session.commit()

        dispatch = send_otp_email(user.email, user.full_name, otp_code, expiry_minutes)
        record_security_event(
            event_type="OTP_SENT",
            status="SUCCESS" if (dispatch.sent_via_smtp or dispatch.dev_fallback_used) else "FAILED",
            user_id=user.user_id,
            details=(
                f"6-digit OTP email sent via SMTP."
                if dispatch.sent_via_smtp
                else (
                    "6-digit OTP generated in dev fallback mode."
                    if dispatch.dev_fallback_used
                    else f"SMTP OTP send failed: {dispatch.error_detail or 'unknown error'}"
                )
            ),
        )

        if is_development_otp_preview_enabled():
            session["dev_otp_preview"] = otp_code
        else:
            session.pop("dev_otp_preview", None)

        return (dispatch.sent_via_smtp or dispatch.dev_fallback_used), dispatch.message

    def _complete_login(user: User, remember: bool) -> None:
        """Finalize authenticated session cleanly after credential + OTP checks."""
        dev_preview = session.pop("dev_otp_preview", None)
        session.clear()
        if dev_preview and is_development_otp_preview_enabled():
            # Ensure no lingering OTP preview remains after login completes
            session.pop("dev_otp_preview", None)
        login_user(user, remember=remember, fresh=True)
        session["last_activity"] = utc_now().isoformat()
        session["auth_verified_method"] = (
            "Password + Email OTP" if app.config.get("ENABLE_EMAIL_OTP", True) else "Password"
        )
        user.last_login_at = utc_now()
        user.failed_login_attempts = 0
        user.locked_until = None
        db.session.commit()
        record_security_event(
            event_type="LOGIN_SUCCESS",
            status="SUCCESS",
            user_id=user.user_id,
            details=f"Authenticated via {session['auth_verified_method']}.",
        )

    # ------------------------------------------------------------------
    # Public Routes
    # ------------------------------------------------------------------
    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/health")
    def health():
        return jsonify({"status": "ok", "service": "secure-cloud-auth"}), 200

    @app.route("/favicon.ico")
    def favicon():
        return "", 204

    @app.route("/register", methods=["GET", "POST"])
    @limiter.limit("10 per minute", methods=["POST"])
    def register():
        if current_user.is_authenticated:
            return redirect(url_for("dashboard"))

        form = RegistrationForm()
        if form.validate_on_submit():
            full_name = sanitize_text(form.full_name.data, max_length=120)
            email_ok, email_result = normalize_and_validate_email(form.email.data)
            if not email_ok:
                flash(f"Invalid email address: {email_result}", "danger")
                return render_template("register.html", form=form), 400

            if len(full_name) < 2:
                flash("Full name must contain at least 2 valid characters.", "danger")
                return render_template("register.html", form=form), 400

            strong_ok, pw_errors = validate_password_strength(form.password.data)
            if not strong_ok:
                for err in pw_errors:
                    flash(err, "danger")
                return render_template("register.html", form=form), 400

            existing = User.query.filter_by(email=email_result).first()
            if existing:
                record_security_event(
                    event_type="REGISTER_DUPLICATE",
                    status="WARNING",
                    user_id=existing.user_id,
                    details="Attempted registration using an already registered email.",
                )
                flash("An account with this email already exists. Please sign in instead.", "danger")
                return render_template("register.html", form=form), 409

            user = User(
                full_name=full_name,
                email=email_result,
                role="user",
                is_active=True,
            )
            user.set_password(form.password.data)
            db.session.add(user)
            db.session.commit()

            record_security_event(
                event_type="REGISTER_SUCCESS",
                status="SUCCESS",
                user_id=user.user_id,
                details="New user account created.",
            )
            flash("Account created successfully! Please sign in to continue.", "success")
            return redirect(url_for("login"))

        return render_template("register.html", form=form)

    @app.route("/login", methods=["GET", "POST"])
    @limiter.limit("15 per minute", methods=["POST"])
    def login():
        if current_user.is_authenticated:
            return redirect(url_for("dashboard"))

        form = LoginForm()
        if form.validate_on_submit():
            email_ok, email_or_err = normalize_and_validate_email(form.email.data)
            if not email_ok:
                record_security_event(
                    event_type="LOGIN_FAILED",
                    status="FAILED",
                    user_id=None,
                    details="Login attempted with malformed email format.",
                )
                flash("Invalid email or password.", "danger")
                return render_template("login.html", form=form), 401

            user = User.query.filter_by(email=email_or_err).first()
            if user is None:
                record_security_event(
                    event_type="LOGIN_FAILED",
                    status="FAILED",
                    user_id=None,
                    details="Login failed for unregistered email.",
                )
                flash("Invalid email or password.", "danger")
                return render_template("login.html", form=form), 401

            if not user.is_active:
                record_security_event(
                    event_type="LOGIN_FAILED",
                    status="BLOCKED",
                    user_id=user.user_id,
                    details="Login blocked because account is deactivated.",
                )
                flash(
                    "Your account has been deactivated by an administrator. Contact support for assistance.",
                    "danger",
                )
                return render_template("login.html", form=form), 403

            if user.is_locked():
                locked_until = ensure_utc(user.locked_until)
                remaining_secs = max(1, int((locked_until - utc_now()).total_seconds()))
                remaining_mins = max(1, (remaining_secs + 59) // 60)
                record_security_event(
                    event_type="LOGIN_LOCKED",
                    status="BLOCKED",
                    user_id=user.user_id,
                    details="Login attempt rejected during active temporary lockout.",
                )
                flash(
                    f"Account temporarily locked due to repeated failed attempts. Try again in ~{remaining_mins} minute(s).",
                    "danger",
                )
                return render_template("login.html", form=form), 429

            if not user.check_password(form.password.data):
                user.failed_login_attempts += 1
                threshold = int(app.config["LOGIN_LOCKOUT_THRESHOLD"])
                lockout_minutes = int(app.config["LOGIN_LOCKOUT_MINUTES"])
                if user.failed_login_attempts >= threshold:
                    user.locked_until = utc_now() + timedelta(minutes=lockout_minutes)
                    db.session.commit()
                    record_security_event(
                        event_type="LOGIN_LOCKED",
                        status="BLOCKED",
                        user_id=user.user_id,
                        details=f"Account locked for {lockout_minutes} min after {user.failed_login_attempts} failed attempts.",
                    )
                    flash(
                        f"Too many failed login attempts. Your account is locked for {lockout_minutes} minutes.",
                        "danger",
                    )
                    return render_template("login.html", form=form), 429

                db.session.commit()
                remaining_tries = threshold - user.failed_login_attempts
                record_security_event(
                    event_type="LOGIN_FAILED",
                    status="FAILED",
                    user_id=user.user_id,
                    details=f"Incorrect password attempt ({user.failed_login_attempts}/{threshold}).",
                )
                flash(
                    f"Invalid email or password. {remaining_tries} attempt(s) remaining before temporary lockout.",
                    "danger",
                )
                return render_template("login.html", form=form), 401

            # Password verified! Reset failure counters.
            user.failed_login_attempts = 0
            user.locked_until = None
            db.session.commit()

            remember = bool(form.remember_me.data)
            if app.config.get("ENABLE_EMAIL_OTP", True):
                session.clear()
                session["pending_otp_user_id"] = user.user_id
                session["pending_otp_remember"] = remember
                ok, dispatch_msg = _issue_otp_for_user(user)
                flash(dispatch_msg, "info" if ok else "warning")
                return redirect(url_for("verify_otp"))

            _complete_login(user, remember)
            flash(f"Welcome back, {user.full_name}!", "success")
            return redirect(url_for("dashboard"))

        return render_template("login.html", form=form)

    @app.route("/verify-otp", methods=["GET", "POST"])
    @limiter.limit("15 per minute", methods=["POST"])
    def verify_otp():
        if current_user.is_authenticated:
            return redirect(url_for("dashboard"))

        pending_user_id = session.get("pending_otp_user_id")
        if not pending_user_id:
            flash("Please sign in first to receive a verification OTP.", "warning")
            return redirect(url_for("login"))

        user = db.session.get(User, pending_user_id)
        if user is None or not user.is_active:
            session.clear()
            flash("Your authentication session is no longer valid. Please sign in again.", "danger")
            return redirect(url_for("login"))

        form = OTPVerificationForm()
        latest_otp = (
            OTPVerification.query.filter_by(user_id=user.user_id, is_verified=False)
            .order_by(OTPVerification.created_at.desc())
            .first()
        )
        max_attempts = int(app.config["OTP_MAX_ATTEMPTS"])
        cooldown_seconds = int(app.config["OTP_RESEND_COOLDOWN_SECONDS"])

        cooldown_remaining = 0
        expires_in_seconds = 0
        if latest_otp:
            now = utc_now()
            elapsed = (now - ensure_utc(latest_otp.created_at)).total_seconds()
            cooldown_remaining = max(0, int(cooldown_seconds - elapsed))
            expires_in_seconds = max(0, int((ensure_utc(latest_otp.expires_at) - now).total_seconds()))

        def _render_otp(status_code: int = 200):
            return (
                render_template(
                    "verify_otp.html",
                    form=form,
                    email=user.email,
                    attempts_used=latest_otp.attempts if latest_otp else 0,
                    max_attempts=max_attempts,
                    cooldown_remaining=cooldown_remaining,
                    expires_in_seconds=expires_in_seconds,
                    smtp_configured=is_smtp_configured(),
                    dev_otp=session.get("dev_otp_preview")
                    if is_development_otp_preview_enabled()
                    else None,
                ),
                status_code,
            )

        if form.validate_on_submit():
            submitted_code = form.otp_code.data.strip()

            if latest_otp is None:
                record_security_event(
                    event_type="OTP_FAILED",
                    status="FAILED",
                    user_id=user.user_id,
                    details="No active OTP record available.",
                )
                flash("No active OTP found. Please request a new verification code.", "danger")
                return redirect(url_for("verify_otp"))

            if latest_otp.is_expired():
                record_security_event(
                    event_type="OTP_FAILED",
                    status="FAILED",
                    user_id=user.user_id,
                    details="Expired OTP submitted.",
                )
                flash("This OTP has expired. Please click Resend OTP to receive a new code.", "danger")
                return _render_otp(400)

            if latest_otp.attempts >= max_attempts:
                record_security_event(
                    event_type="OTP_FAILED",
                    status="BLOCKED",
                    user_id=user.user_id,
                    details="Maximum OTP verification attempts exceeded.",
                )
                flash(
                    "Maximum OTP attempts exceeded. Please request a new OTP code.",
                    "danger",
                )
                return _render_otp(429)

            latest_otp.attempts += 1
            if verify_otp_hash(latest_otp.otp_hash, submitted_code):
                latest_otp.is_verified = True
                db.session.commit()
                record_security_event(
                    event_type="OTP_VERIFIED",
                    status="SUCCESS",
                    user_id=user.user_id,
                    details="Six-digit email OTP verified.",
                )
                remember = bool(session.get("pending_otp_remember", False))
                _complete_login(user, remember)
                flash(f"Verification successful! Welcome, {user.full_name}.", "success")
                return redirect(url_for("dashboard"))

            db.session.commit()
            remaining = max(0, max_attempts - latest_otp.attempts)
            record_security_event(
                event_type="OTP_FAILED",
                status="FAILED",
                user_id=user.user_id,
                details=f"Incorrect OTP entered ({latest_otp.attempts}/{max_attempts}).",
            )
            if remaining == 0:
                flash("Incorrect OTP. Maximum attempts reached—please resend a new OTP.", "danger")
                return _render_otp(429)

            flash(f"Invalid OTP code. {remaining} attempt(s) remaining.", "danger")
            return _render_otp(401)

        return _render_otp(200)

    @app.route("/resend-otp", methods=["POST"])
    @limiter.limit("6 per minute", methods=["POST"])
    def resend_otp():
        if current_user.is_authenticated:
            return redirect(url_for("dashboard"))

        pending_user_id = session.get("pending_otp_user_id")
        if not pending_user_id:
            flash("Please sign in first.", "warning")
            return redirect(url_for("login"))

        user = db.session.get(User, pending_user_id)
        if user is None or not user.is_active:
            session.clear()
            flash("Session invalid. Please sign in again.", "danger")
            return redirect(url_for("login"))

        cooldown_seconds = int(app.config["OTP_RESEND_COOLDOWN_SECONDS"])
        latest_otp = (
            OTPVerification.query.filter_by(user_id=user.user_id)
            .order_by(OTPVerification.created_at.desc())
            .first()
        )
        if latest_otp:
            elapsed = (utc_now() - ensure_utc(latest_otp.created_at)).total_seconds()
            if elapsed < cooldown_seconds:
                wait_secs = max(1, int(cooldown_seconds - elapsed))
                flash(f"Please wait {wait_secs} second(s) before requesting another OTP.", "warning")
                return redirect(url_for("verify_otp"))

        ok, dispatch_msg = _issue_otp_for_user(user)
        flash(f"New OTP issued. {dispatch_msg}", "info" if ok else "warning")
        return redirect(url_for("verify_otp"))

    @app.route("/forgot-password", methods=["GET", "POST"])
    @limiter.limit("8 per minute", methods=["POST"])
    def forgot_password():
        if current_user.is_authenticated:
            return redirect(url_for("dashboard"))

        form = ForgotPasswordForm()
        dev_reset_url = None
        if form.validate_on_submit():
            email_ok, email_result = normalize_and_validate_email(form.email.data)
            if email_ok:
                user = User.query.filter_by(email=email_result).first()
                if user and user.is_active:
                    now = utc_now()
                    PasswordReset.query.filter_by(user_id=user.user_id, is_used=False).update(
                        {"is_used": True}
                    )
                    raw_token, token_digest = generate_reset_token()
                    expiry_minutes = int(app.config["PASSWORD_RESET_EXPIRY_MINUTES"])
                    reset_record = PasswordReset(
                        user_id=user.user_id,
                        token_hash=token_digest,
                        expires_at=now + timedelta(minutes=expiry_minutes),
                        is_used=False,
                    )
                    db.session.add(reset_record)
                    db.session.commit()

                    reset_url = url_for("reset_password", token=raw_token, _external=True)
                    send_password_reset_email(
                        user.email, user.full_name, reset_url, expiry_minutes
                    )
                    record_security_event(
                        event_type="PASSWORD_RESET_REQUEST",
                        status="SUCCESS",
                        user_id=user.user_id,
                        details="Time-limited password reset token issued.",
                    )
                    if is_development_otp_preview_enabled():
                        dev_reset_url = reset_url

            # Always show non-enumerating confirmation message
            flash(
                "If an active account exists for that email, a password reset link has been sent.",
                "info",
            )
            return render_template("forgot_password.html", form=form, dev_reset_url=dev_reset_url)

        return render_template("forgot_password.html", form=form, dev_reset_url=dev_reset_url)

    @app.route("/reset-password/<token>", methods=["GET", "POST"])
    @limiter.limit("10 per minute", methods=["POST"])
    def reset_password(token: str):
        if current_user.is_authenticated:
            return redirect(url_for("dashboard"))

        token_digest = hash_reset_token(token)
        reset_record = PasswordReset.query.filter_by(token_hash=token_digest).first()

        if reset_record is None or reset_record.is_used or reset_record.is_expired():
            record_security_event(
                event_type="PASSWORD_RESET_INVALID",
                status="FAILED",
                user_id=reset_record.user_id if reset_record else None,
                details="Invalid, used, or expired password reset token accessed.",
            )
            flash("This password reset link is invalid, expired, or has already been used.", "danger")
            return render_template("reset_password.html", form=None, token_valid=False), 400

        form = ResetPasswordForm()
        if form.validate_on_submit():
            strong_ok, pw_errors = validate_password_strength(form.password.data)
            if not strong_ok:
                for err in pw_errors:
                    flash(err, "danger")
                return render_template("reset_password.html", form=form, token_valid=True), 400

            user = reset_record.user
            if user.check_password(form.password.data):
                flash("New password must be different from your previous password.", "danger")
                return render_template("reset_password.html", form=form, token_valid=True), 400
            user.set_password(form.password.data)
            user.failed_login_attempts = 0
            user.locked_until = None
            reset_record.is_used = True
            db.session.commit()

            record_security_event(
                event_type="PASSWORD_RESET_SUCCESS",
                status="SUCCESS",
                user_id=user.user_id,
                details="Password updated via verified reset token.",
            )
            flash("Your password has been reset successfully. Please sign in.", "success")
            return redirect(url_for("login"))

        return render_template("reset_password.html", form=form, token_valid=True)

    # ------------------------------------------------------------------
    # Authenticated User Routes
    # ------------------------------------------------------------------
    @app.route("/dashboard")
    @login_required
    def dashboard():
        recent_logs = (
            LoginLog.query.filter_by(user_id=current_user.user_id)
            .order_by(LoginLog.timestamp.desc())
            .limit(10)
            .all()
        )
        total_user_logins = LoginLog.query.filter_by(
            user_id=current_user.user_id, event_type="LOGIN_SUCCESS"
        ).count()
        failed_attempts_count = LoginLog.query.filter_by(
            user_id=current_user.user_id, event_type="LOGIN_FAILED"
        ).count()
        return render_template(
            "dashboard.html",
            recent_logs=recent_logs,
            total_user_logins=total_user_logins,
            failed_attempts_count=failed_attempts_count,
            auth_method=session.get("auth_verified_method", "Password + Email OTP"),
        )

    @app.route("/profile", methods=["GET", "POST"])
    @login_required
    def profile():
        profile_form = ProfileUpdateForm(obj=current_user)
        password_form = ChangePasswordForm()
        action = request.form.get("action", "")

        if request.method == "POST":
            if action == "update_profile" and profile_form.validate_on_submit():
                cleaned_name = sanitize_text(profile_form.full_name.data, max_length=120)
                if len(cleaned_name) < 2:
                    flash("Full name must be at least 2 characters.", "danger")
                else:
                    current_user.full_name = cleaned_name
                    db.session.commit()
                    record_security_event(
                        event_type="PROFILE_UPDATED",
                        status="SUCCESS",
                        user_id=current_user.user_id,
                        details="User updated full name.",
                    )
                    flash("Profile information updated successfully.", "success")
                    return redirect(url_for("profile"))

            elif action == "change_password" and password_form.validate_on_submit():
                if not current_user.check_password(password_form.current_password.data):
                    record_security_event(
                        event_type="PASSWORD_CHANGE_FAILED",
                        status="FAILED",
                        user_id=current_user.user_id,
                        details="Incorrect current password provided during password change.",
                    )
                    flash("Current password is incorrect.", "danger")
                else:
                    strong_ok, pw_errors = validate_password_strength(password_form.new_password.data)
                    if not strong_ok:
                        for err in pw_errors:
                            flash(err, "danger")
                    elif current_user.check_password(password_form.new_password.data):
                        flash("New password must be different from your current password.", "danger")
                    else:
                        active_user = db.session.get(User, current_user.user_id)
                        active_user.set_password(password_form.new_password.data)
                        db.session.commit()
                        login_user(active_user, fresh=True)
                        session["last_activity"] = utc_now().isoformat()
                        record_security_event(
                            event_type="PASSWORD_CHANGED",
                            status="SUCCESS",
                            user_id=active_user.user_id,
                            details="Password rotated from profile settings.",
                        )
                        flash("Password changed successfully.", "success")
                        return redirect(url_for("profile"))

        return render_template(
            "profile.html",
            profile_form=profile_form,
            password_form=password_form,
        )

    @app.route("/logout", methods=["POST"])
    @login_required
    def logout():
        uid = current_user.user_id
        record_security_event(
            event_type="LOGOUT",
            status="SUCCESS",
            user_id=uid,
            details="User logged out and session cleared.",
        )
        logout_user()
        session.clear()
        flash("You have been securely logged out.", "info")
        response = redirect(url_for("login"))
        remember_cookie = app.config.get("REMEMBER_COOKIE_NAME", "remember_token")
        response.delete_cookie(remember_cookie)
        return response

    # ------------------------------------------------------------------
    # Administrator Routes (Role-Based Access Control)
    # ------------------------------------------------------------------
    @app.route("/admin")
    @app.route("/admin/dashboard")
    @login_required
    @admin_required
    def admin_dashboard():
        search_q = sanitize_text(request.args.get("q", ""), max_length=120).lower()
        users_query = User.query.order_by(User.created_at.desc())
        if search_q:
            users_query = users_query.filter(
                (User.full_name.ilike(f"%{search_q}%")) | (User.email.ilike(f"%{search_q}%"))
            )
        users = users_query.all()

        total_users = User.query.count()
        active_users = User.query.filter_by(is_active=True).count()
        inactive_users = total_users - active_users
        failed_events_count = LoginLog.query.filter(
            LoginLog.status.in_(["FAILED", "BLOCKED"])
        ).count()
        recent_logs = LoginLog.query.order_by(LoginLog.timestamp.desc()).limit(25).all()

        return render_template(
            "admin_dashboard.html",
            users=users,
            total_users=total_users,
            active_users=active_users,
            inactive_users=inactive_users,
            failed_events_count=failed_events_count,
            recent_logs=recent_logs,
            search_q=search_q,
            smtp_configured=is_smtp_configured(),
            smtp_server=app.config.get("MAIL_SERVER") or "Not Configured",
        )

    @app.route("/admin/test-email", methods=["POST"])
    @login_required
    @admin_required
    def admin_test_email():
        result = send_test_email(current_user.email)
        record_security_event(
            event_type="SMTP_TEST",
            status="SUCCESS" if result.sent_via_smtp else "FAILED",
            user_id=current_user.user_id,
            details=result.message,
        )
        flash(result.message, "success" if result.sent_via_smtp else "warning")
        return redirect(url_for("admin_dashboard"))

    @app.route("/admin/users/<int:user_id>/toggle-status", methods=["POST"])
    @login_required
    @admin_required
    def toggle_user_status(user_id: int):
        target_user = db.session.get(User, user_id)
        if target_user is None:
            abort(404)

        if target_user.user_id == current_user.user_id:
            flash("Administrators cannot deactivate their own active account.", "warning")
            return redirect(url_for("admin_dashboard"))

        target_user.is_active = not target_user.is_active
        if target_user.is_active:
            target_user.failed_login_attempts = 0
            target_user.locked_until = None
        db.session.commit()

        event_type = "ACCOUNT_REACTIVATED" if target_user.is_active else "ACCOUNT_DEACTIVATED"
        record_security_event(
            event_type=event_type,
            status="SUCCESS" if target_user.is_active else "WARNING",
            user_id=target_user.user_id,
            details=f"Status updated by admin user_id={current_user.user_id}.",
        )
        state_label = "reactivated" if target_user.is_active else "deactivated"
        flash(f"User {target_user.email} has been {state_label}.", "success")
        return redirect(url_for("admin_dashboard"))

    @app.route("/access-denied")
    def access_denied():
        return render_template("access_denied.html"), 403

    # ------------------------------------------------------------------
    # Error Handlers
    # ------------------------------------------------------------------
    @app.errorhandler(403)
    def handle_forbidden(_err):
        return render_template("access_denied.html"), 403

    @app.errorhandler(404)
    def handle_not_found(_err):
        return render_template("error.html", code=404, title="Page Not Found", message="The requested page could not be found."), 404

    @app.errorhandler(429)
    def handle_rate_limit(_err):
        flash("Too many requests detected. Please wait a moment before trying again.", "danger")
        return render_template("error.html", code=429, title="Rate Limit Exceeded", message="Too many requests from your IP address. Please wait briefly and try again."), 429

    @app.errorhandler(CSRFError)
    def handle_csrf_error(err):
        flash("Security token validation failed (CSRF). Please refresh and submit again.", "danger")
        return render_template("error.html", code=400, title="CSRF Verification Failed", message=err.description), 400

    # ------------------------------------------------------------------
    # Database Initialization & CLI Commands
    # ------------------------------------------------------------------
    with app.app_context():
        db.create_all()
        _bootstrap_admin_from_env(app)

    @app.cli.command("init-db")
    def init_db_command():
        """Create database tables."""
        db.create_all()
        click.echo("Initialized database tables successfully.")

    @app.cli.command("create-admin")
    @click.option("--name", prompt="Admin Full Name", help="Full name of administrator.")
    @click.option("--email", prompt="Admin Email", help="Administrator email address.")
    @click.option(
        "--password",
        prompt=True,
        hide_input=True,
        confirmation_prompt=True,
        help="Strong administrator password.",
    )
    def create_admin_command(name: str, email: str, password: str):
        """Create or promote an administrator account securely."""
        email_ok, email_result = normalize_and_validate_email(email)
        if not email_ok:
            raise click.BadParameter(f"Invalid email: {email_result}")

        strong_ok, pw_errors = validate_password_strength(password)
        if not strong_ok:
            raise click.BadParameter(" ".join(pw_errors))

        existing = User.query.filter_by(email=email_result).first()
        if existing:
            existing.role = "admin"
            existing.is_active = True
            existing.set_password(password)
            db.session.commit()
            click.echo(f"Updated existing user {email_result} to admin role.")
        else:
            admin = User(
                full_name=sanitize_text(name, max_length=120),
                email=email_result,
                role="admin",
                is_active=True,
            )
            admin.set_password(password)
            db.session.add(admin)
            db.session.commit()
            click.echo(f"Created admin account: {email_result}")

    @app.cli.command("test-email")
    @click.argument("recipient")
    def test_email_command(recipient: str):
        """Send a test email using current SMTP settings in .env."""
        email_ok, email_result = normalize_and_validate_email(recipient)
        if not email_ok:
            raise click.BadParameter(f"Invalid recipient email: {email_result}")
        res = send_test_email(email_result)
        click.echo(res.message)
        if not res.sent_via_smtp:
            raise SystemExit(1)

    return app


def _bootstrap_admin_from_env(app: Flask) -> None:
    """Optionally bootstrap initial admin if ADMIN_EMAIL & ADMIN_PASSWORD env vars are supplied."""
    admin_email = (app.config.get("ADMIN_EMAIL") or "").strip()
    admin_password = app.config.get("ADMIN_PASSWORD") or ""
    admin_name = sanitize_text(app.config.get("ADMIN_NAME", "System Administrator"), max_length=120)

    if not admin_email or not admin_password:
        return

    email_ok, normalized_email = normalize_and_validate_email(admin_email)
    if not email_ok:
        app.logger.warning("ADMIN_EMAIL is invalid; skipping admin bootstrap.")
        return

    if User.query.filter_by(email=normalized_email).first() is None:
        admin = User(
            full_name=admin_name or "System Administrator",
            email=normalized_email,
            role="admin",
            is_active=True,
        )
        admin.set_password(admin_password)
        db.session.add(admin)
        db.session.commit()
        app.logger.info("Bootstrapped initial administrator account from environment.")


app = create_app()



if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5001)))