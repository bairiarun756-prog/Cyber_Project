"""Email delivery service with SMTP support, HTML escaping, and safe local fallback."""

from dataclasses import dataclass
from email.message import EmailMessage
import html
import smtplib
import ssl

from flask import current_app


@dataclass
class EmailDispatchResult:
    """Result returned after attempting email delivery."""

    sent_via_smtp: bool
    dev_fallback_used: bool
    message: str
    error_detail: str | None = None


def is_smtp_configured() -> bool:
    """Return True when minimum SMTP credentials are configured."""
    cfg = current_app.config
    return bool(
        (cfg.get("MAIL_SERVER") or "").strip()
        and (cfg.get("MAIL_USERNAME") or "").strip()
        and (cfg.get("MAIL_PASSWORD") or "").strip()
    )


def _resolve_sender() -> str:
    cfg = current_app.config
    username = (cfg.get("MAIL_USERNAME") or "").strip()
    configured_sender = (cfg.get("MAIL_DEFAULT_SENDER") or "").strip()
    if not configured_sender or configured_sender.endswith(".local") or configured_sender.endswith("@example.com"):
        return username or "noreply@securecloudauth.local"
    return configured_sender


def _resolve_smtp_password() -> str:
    cfg = current_app.config
    host = (cfg.get("MAIL_SERVER") or "").lower()
    raw_password = cfg.get("MAIL_PASSWORD") or ""
    # Google displays 16-char App Passwords in 4-char space-separated groups.
    if "gmail.com" in host:
        return raw_password.replace(" ", "")
    return raw_password


def _send_smtp_email(recipient: str, subject: str, text_body: str, html_body: str) -> None:
    cfg = current_app.config
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = _resolve_sender()
    msg["To"] = recipient
    msg.set_content(text_body)
    msg.add_alternative(html_body, subtype="html")

    host = cfg["MAIL_SERVER"].strip()
    port = int(cfg.get("MAIL_PORT", 587))
    use_ssl = bool(cfg.get("MAIL_USE_SSL", False))
    use_tls = bool(cfg.get("MAIL_USE_TLS", True))
    username = cfg["MAIL_USERNAME"].strip()
    password = _resolve_smtp_password()

    context = ssl.create_default_context()
    if use_ssl or port == 465:
        with smtplib.SMTP_SSL(host, port, context=context, timeout=15) as server:
            server.login(username, password)
            server.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=15) as server:
            server.ehlo()
            if use_tls:
                server.starttls(context=context)
                server.ehlo()
            server.login(username, password)
            server.send_message(msg)


def _format_smtp_error(exc: Exception) -> str:
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return (
            "SMTP authentication failed. For Gmail, enable 2-Step Verification and use a "
            "16-character App Password (not your regular Gmail password)."
        )
    if isinstance(exc, smtplib.SMTPConnectError):
        return "Could not connect to SMTP server. Check MAIL_SERVER and MAIL_PORT."
    return str(exc)


def send_otp_email(recipient: str, full_name: str, otp_code: str, expiry_minutes: int) -> EmailDispatchResult:
    """Send 6-digit OTP via SMTP, or fall back cleanly in local development."""
    safe_name = html.escape(full_name)
    subject = "SecureCloud Auth - Your Verification OTP Code"
    text_body = (
        f"Hello {full_name},\n\n"
        f"Your one-time verification code is: {otp_code}\n"
        f"This code expires in {expiry_minutes} minutes.\n\n"
        "If you did not initiate this login, please ignore this email and secure your account."
    )
    html_body = (
        "<div style='font-family:Arial,sans-serif;max-width:520px;margin:auto;padding:24px;"
        "border:1px solid #dbe4f0;border-radius:12px;'>"
        "<h2 style='color:#0b1f3a;margin-top:0;'>SecureCloud Auth Verification</h2>"
        f"<p>Hello <strong>{safe_name}</strong>,</p>"
        "<p>Use the following one-time verification code to complete your sign-in:</p>"
        f"<div style='font-size:28px;font-weight:700;letter-spacing:6px;color:#1d4ed8;"
        f"background:#eff6ff;padding:14px 20px;border-radius:8px;text-align:center;'>{otp_code}</div>"
        f"<p style='color:#475569;'>This code expires in <strong>{expiry_minutes} minutes</strong>.</p>"
        "<p style='color:#64748b;font-size:13px;'>If you did not request this login, please change your password immediately.</p>"
        "</div>"
    )

    if is_smtp_configured():
        try:
            _send_smtp_email(recipient, subject, text_body, html_body)
            return EmailDispatchResult(
                sent_via_smtp=True,
                dev_fallback_used=False,
                message=f"A 6-digit verification OTP has been sent to {recipient}.",
            )
        except Exception as exc:  # pragma: no cover - external SMTP network errors
            detail = _format_smtp_error(exc)
            current_app.logger.error("SMTP OTP delivery failed: %s", detail)
            return EmailDispatchResult(
                sent_via_smtp=False,
                dev_fallback_used=False,
                message="Email delivery failed. Please check SMTP configuration in .env or try again later.",
                error_detail=detail,
            )

    current_app.logger.info(
        "[DEV MODE ONLY] SMTP not configured; OTP generated for %s (valid %d min).",
        recipient,
        expiry_minutes,
    )
    return EmailDispatchResult(
        sent_via_smtp=False,
        dev_fallback_used=True,
        message="Development mode active: SMTP is not configured. Use the development OTP helper below.",
    )


def send_password_reset_email(
    recipient: str, full_name: str, reset_url: str, expiry_minutes: int
) -> EmailDispatchResult:
    """Send password reset link via SMTP, or fall back cleanly in local development."""
    safe_name = html.escape(full_name)
    safe_url = html.escape(reset_url, quote=True)
    subject = "SecureCloud Auth - Password Reset Request"
    text_body = (
        f"Hello {full_name},\n\n"
        f"We received a request to reset your password. Open the link below within {expiry_minutes} minutes:\n"
        f"{reset_url}\n\n"
        "If you did not request a password reset, you can safely ignore this message."
    )
    html_body = (
        "<div style='font-family:Arial,sans-serif;max-width:520px;margin:auto;padding:24px;"
        "border:1px solid #dbe4f0;border-radius:12px;'>"
        "<h2 style='color:#0b1f3a;margin-top:0;'>Password Reset Request</h2>"
        f"<p>Hello <strong>{safe_name}</strong>,</p>"
        f"<p>Click the button below to reset your password (valid for <strong>{expiry_minutes} minutes</strong>):</p>"
        f"<p style='text-align:center;margin:24px 0;'><a href='{safe_url}' "
        "style='background:#1d4ed8;color:#fff;padding:12px 22px;border-radius:8px;"
        "text-decoration:none;font-weight:600;display:inline-block;'>Reset Password</a></p>"
        "<p style='color:#64748b;font-size:13px;'>If you did not request this reset, please ignore this email.</p>"
        "</div>"
    )

    if is_smtp_configured():
        try:
            _send_smtp_email(recipient, subject, text_body, html_body)
            return EmailDispatchResult(
                sent_via_smtp=True,
                dev_fallback_used=False,
                message="Password reset instructions sent via email.",
            )
        except Exception as exc:  # pragma: no cover - external SMTP network errors
            detail = _format_smtp_error(exc)
            current_app.logger.error("SMTP reset email delivery failed: %s", detail)
            return EmailDispatchResult(
                sent_via_smtp=False,
                dev_fallback_used=False,
                message="Unable to send reset email right now.",
                error_detail=detail,
            )

    current_app.logger.info(
        "[DEV MODE ONLY] SMTP not configured; password reset requested for %s.",
        recipient,
    )
    return EmailDispatchResult(
        sent_via_smtp=False,
        dev_fallback_used=True,
        message="Development mode active: SMTP is not configured.",
    )


def send_test_email(recipient: str) -> EmailDispatchResult:
    """Send a diagnostic test email to verify live SMTP configuration."""
    if not is_smtp_configured():
        return EmailDispatchResult(
            sent_via_smtp=False,
            dev_fallback_used=True,
            message="SMTP is not configured. Set MAIL_SERVER, MAIL_USERNAME, and MAIL_PASSWORD in .env.",
        )

    subject = "SecureCloud Auth - SMTP Configuration Test"
    text_body = "Your SecureCloud Auth SMTP email configuration is working properly."
    html_body = (
        "<p><strong>Success!</strong> Your SecureCloud Auth SMTP email configuration is working properly.</p>"
    )
    try:
        _send_smtp_email(recipient, subject, text_body, html_body)
        return EmailDispatchResult(
            sent_via_smtp=True,
            dev_fallback_used=False,
            message=f"Test email sent successfully to {recipient}.",
        )
    except Exception as exc:  # pragma: no cover - external SMTP network errors
        detail = _format_smtp_error(exc)
        current_app.logger.error("SMTP test email failed: %s", detail)
        return EmailDispatchResult(
            sent_via_smtp=False,
            dev_fallback_used=False,
            message=f"SMTP test failed: {detail}",
            error_detail=detail,
        )
