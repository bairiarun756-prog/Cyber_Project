"""Functional authentication & workflow tests covering registration, login, OTP, reset, and dashboard."""

from datetime import timedelta
from unittest.mock import patch

from database import db
from models import LoginLog, OTPVerification, PasswordReset, User, utc_now
from tests.conftest import extract_csrf


def _register_user(client, full_name="Alice Johnson", email="alice@example.com", password="StrongPassword!1"):
    resp = client.get("/register")
    csrf_token = extract_csrf(resp.data)
    return client.post(
        "/register",
        data={
            "csrf_token": csrf_token,
            "full_name": full_name,
            "email": email,
            "password": password,
            "confirm_password": password,
            "accept_terms": "y",
        },
        follow_redirects=False,
    )


def test_successful_registration(app, client):
    resp = _register_user(client)
    assert resp.status_code == 302
    assert "/login" in resp.location

    with app.app_context():
        user = User.query.filter_by(email="alice@example.com").first()
        assert user is not None
        assert user.full_name == "Alice Johnson"
        assert user.password_hash != "StrongPassword!1"
        assert user.check_password("StrongPassword!1")


def test_registration_existing_email_rejected(client):
    _register_user(client)
    resp = _register_user(client)
    assert resp.status_code == 409
    assert b"already exists" in resp.data


def test_registration_invalid_email_rejected(client):
    resp = client.get("/register")
    csrf_token = extract_csrf(resp.data)
    res = client.post(
        "/register",
        data={
            "csrf_token": csrf_token,
            "full_name": "Invalid Email User",
            "email": "not-an-email",
            "password": "StrongPassword!1",
            "confirm_password": "StrongPassword!1",
            "accept_terms": "y",
        },
    )
    assert res.status_code in (200, 400)
    assert b"valid email" in res.data.lower()


def test_weak_password_rejected(app, client):
    resp = _register_user(client, email="weak@example.com", password="password123")
    assert resp.status_code == 400
    assert b"uppercase" in resp.data.lower() or b"special character" in resp.data.lower()
    with app.app_context():
        assert User.query.filter_by(email="weak@example.com").first() is None


def test_access_dashboard_without_login_redirects(client):
    resp = client.get("/dashboard", follow_redirects=False)
    assert resp.status_code == 302
    assert "/login" in resp.location


def test_successful_login_with_otp_verification_and_logout(app, client):
    _register_user(client)

    with patch("app.generate_otp_code", return_value="482913"):
        login_page = client.get("/login")
        csrf_token = extract_csrf(login_page.data)
        login_res = client.post(
            "/login",
            data={
                "csrf_token": csrf_token,
                "email": "alice@example.com",
                "password": "StrongPassword!1",
            },
            follow_redirects=False,
        )
        assert login_res.status_code == 302
        assert "/verify-otp" in login_res.location

    # Dashboard must remain inaccessible until OTP is verified
    dash_before_otp = client.get("/dashboard", follow_redirects=False)
    assert dash_before_otp.status_code == 302

    # Ensure OTP is stored as hash, never plaintext
    with app.app_context():
        otp_row = OTPVerification.query.first()
        assert otp_row is not None
        assert otp_row.otp_hash != "482913"

    otp_page = client.get("/verify-otp")
    otp_csrf = extract_csrf(otp_page.data)
    verify_res = client.post(
        "/verify-otp",
        data={"csrf_token": otp_csrf, "otp_code": "482913"},
        follow_redirects=True,
    )
    assert verify_res.status_code == 200
    assert b"Welcome, Alice Johnson" in verify_res.data

    # Logout and verify session invalidation
    logout_csrf = extract_csrf(verify_res.data)
    logout_res = client.post(
        "/logout",
        data={"csrf_token": logout_csrf},
        follow_redirects=False,
    )
    assert logout_res.status_code == 302
    assert "/login" in logout_res.location

    after_logout = client.get("/dashboard", follow_redirects=False)
    assert after_logout.status_code == 302
    assert "/login" in after_logout.location


def test_login_with_incorrect_password(app, client):
    _register_user(client)
    login_page = client.get("/login")
    csrf_token = extract_csrf(login_page.data)
    res = client.post(
        "/login",
        data={
            "csrf_token": csrf_token,
            "email": "alice@example.com",
            "password": "WrongPassword!9",
        },
    )
    assert res.status_code == 401
    assert b"Invalid email or password" in res.data

    with app.app_context():
        failed_log = LoginLog.query.filter_by(event_type="LOGIN_FAILED").first()
        assert failed_log is not None
        assert failed_log.status == "FAILED"


def test_otp_incorrect_attempt_limiting_and_expiration(app, client):
    _register_user(client)

    with patch("app.generate_otp_code", return_value="123456"):
        login_page = client.get("/login")
        csrf_token = extract_csrf(login_page.data)
        client.post(
            "/login",
            data={
                "csrf_token": csrf_token,
                "email": "alice@example.com",
                "password": "StrongPassword!1",
            },
        )

    # Incorrect OTP attempts up to limit (5)
    for i in range(5):
        otp_page = client.get("/verify-otp")
        otp_csrf = extract_csrf(otp_page.data)
        res = client.post("/verify-otp", data={"csrf_token": otp_csrf, "otp_code": "999999"})
        if i < 4:
            assert res.status_code == 401
        else:
            assert res.status_code == 429

    # Even submitting the real OTP after max attempts is blocked
    otp_page = client.get("/verify-otp")
    otp_csrf = extract_csrf(otp_page.data)
    blocked = client.post("/verify-otp", data={"csrf_token": otp_csrf, "otp_code": "123456"})
    assert blocked.status_code == 429

    # Test expired OTP rejection
    with app.app_context():
        otp_row = OTPVerification.query.order_by(OTPVerification.created_at.desc()).first()
        otp_row.attempts = 0
        otp_row.expires_at = utc_now() - timedelta(minutes=1)
        db.session.commit()

    otp_page = client.get("/verify-otp")
    otp_csrf = extract_csrf(otp_page.data)
    expired_res = client.post("/verify-otp", data={"csrf_token": otp_csrf, "otp_code": "123456"})
    assert expired_res.status_code == 400
    assert b"expired" in expired_res.data.lower()


def test_forgot_and_reset_password_lifecycle(app, client):
    _register_user(client)

    with patch("app.generate_reset_token", return_value=("raw-reset-token-abc", "digest-placeholder")):
        # Use real hashing via side effect instead so hash_reset_token matches
        pass

    forgot_page = client.get("/forgot-password")
    csrf_token = extract_csrf(forgot_page.data)

    captured_links = []

    def fake_send_reset(recipient, full_name, reset_url, expiry_minutes):
        captured_links.append(reset_url)
        from email_service import EmailDispatchResult
        return EmailDispatchResult(sent_via_smtp=False, dev_fallback_used=True, message="ok")

    with patch("app.send_password_reset_email", side_effect=fake_send_reset):
        res = client.post(
            "/forgot-password",
            data={"csrf_token": csrf_token, "email": "alice@example.com"},
        )
        assert res.status_code == 200
        assert len(captured_links) == 1

    reset_path = "/" + captured_links[0].split("/", 3)[3]

    # Invalid token rejected
    bad_reset = client.get("/reset-password/nonexistent-invalid-token")
    assert bad_reset.status_code == 400

    # Valid token resets password
    reset_page = client.get(reset_path)
    assert reset_page.status_code == 200
    reset_csrf = extract_csrf(reset_page.data)
    update_res = client.post(
        reset_path,
        data={
            "csrf_token": reset_csrf,
            "password": "NewStrongPassword!2",
            "confirm_password": "NewStrongPassword!2",
        },
        follow_redirects=False,
    )
    assert update_res.status_code == 302
    assert "/login" in update_res.location

    # Reusing the same reset link must fail
    reuse_res = client.get(reset_path)
    assert reuse_res.status_code == 400

    # Expired reset token must also fail
    with app.app_context():
        user = User.query.filter_by(email="alice@example.com").first()
        assert user.check_password("NewStrongPassword!2")
        reset_row = PasswordReset.query.first()
        reset_row.is_used = False
        reset_row.expires_at = utc_now() - timedelta(minutes=2)
        db.session.commit()

    expired_reuse = client.get(reset_path)
    assert expired_reuse.status_code == 400


def test_resend_otp_cooldown_and_profile_management(app, client):
    _register_user(client)

    with patch("app.generate_otp_code", return_value="111222"):
        login_page = client.get("/login")
        csrf_token = extract_csrf(login_page.data)
        client.post(
            "/login",
            data={
                "csrf_token": csrf_token,
                "email": "alice@example.com",
                "password": "StrongPassword!1",
            },
        )

    # Immediate resend should hit cooldown
    otp_page = client.get("/verify-otp")
    otp_csrf = extract_csrf(otp_page.data)
    cooldown_res = client.post(
        "/resend-otp", data={"csrf_token": otp_csrf}, follow_redirects=True
    )
    assert cooldown_res.status_code == 200
    assert b"wait" in cooldown_res.data.lower()

    # Age latest OTP beyond cooldown and resend
    with app.app_context():
        otp_row = OTPVerification.query.order_by(OTPVerification.created_at.desc()).first()
        otp_row.created_at = utc_now() - timedelta(seconds=60)
        db.session.commit()

    with patch("app.generate_otp_code", return_value="333444"):
        otp_page = client.get("/verify-otp")
        otp_csrf = extract_csrf(otp_page.data)
        resend_res = client.post(
            "/resend-otp", data={"csrf_token": otp_csrf}, follow_redirects=True
        )
        assert resend_res.status_code == 200
        assert b"New OTP issued" in resend_res.data

    # Complete login with new OTP
    otp_page = client.get("/verify-otp")
    otp_csrf = extract_csrf(otp_page.data)
    client.post(
        "/verify-otp",
        data={"csrf_token": otp_csrf, "otp_code": "333444"},
        follow_redirects=True,
    )

    # Update profile name & change password
    profile_page = client.get("/profile")
    assert profile_page.status_code == 200
    prof_csrf = extract_csrf(profile_page.data)
    upd = client.post(
        "/profile",
        data={"csrf_token": prof_csrf, "action": "update_profile", "full_name": "Alice Updated"},
        follow_redirects=True,
    )
    assert b"Profile information updated" in upd.data

    pw_csrf = extract_csrf(upd.data)
    pw_res = client.post(
        "/profile",
        data={
            "csrf_token": pw_csrf,
            "action": "change_password",
            "current_password": "StrongPassword!1",
            "new_password": "RotatedPassword!9",
            "confirm_new_password": "RotatedPassword!9",
        },
        follow_redirects=True,
    )
    assert b"Password changed successfully" in pw_res.data


def test_health_endpoint(client):
    res = client.get("/health")
    assert res.status_code == 200
    assert res.get_json()["status"] == "ok"


def test_smtp_email_dispatch_and_html_escaping(app):
    from unittest.mock import MagicMock
    from email_service import send_otp_email, send_password_reset_email

    app.config["MAIL_SERVER"] = "smtp.gmail.com"
    app.config["MAIL_PORT"] = 587
    app.config["MAIL_USE_TLS"] = True
    app.config["MAIL_USE_SSL"] = False
    app.config["MAIL_USERNAME"] = "sender@gmail.com"
    app.config["MAIL_PASSWORD"] = "abcd efgh ijkl mnop"
    app.config["MAIL_DEFAULT_SENDER"] = ""

    fake_smtp = MagicMock()
    with app.app_context(), patch("email_service.smtplib.SMTP") as smtp_cls:
        smtp_cls.return_value.__enter__.return_value = fake_smtp
        otp_res = send_otp_email("user@example.com", "<script>alert(1)</script>", "123456", 5)
        assert otp_res.sent_via_smtp is True
        assert otp_res.dev_fallback_used is False
        fake_smtp.starttls.assert_called_once()
        fake_smtp.login.assert_called_once_with("sender@gmail.com", "abcdefghijklmnop")
        sent_msg = fake_smtp.send_message.call_args[0][0]
        assert sent_msg["From"] == "sender@gmail.com"
        assert sent_msg["To"] == "user@example.com"
        html_part = sent_msg.get_body(preferencelist=("html",)).get_content()
        assert "<script>" not in html_part
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_part

        reset_res = send_password_reset_email(
            "user@example.com", "Alice", "http://127.0.0.1:5001/reset-password/tok", 15
        )
        assert reset_res.sent_via_smtp is True


def test_password_reuse_blocked_on_reset(app, client):
    _register_user(client, password="StrongPassword!1")

    forgot_page = client.get("/forgot-password")
    csrf_token = extract_csrf(forgot_page.data)
    captured_links = []

    def fake_send_reset(recipient, full_name, reset_url, expiry_minutes):
        captured_links.append(reset_url)
        from email_service import EmailDispatchResult
        return EmailDispatchResult(sent_via_smtp=False, dev_fallback_used=True, message="ok")

    with patch("app.send_password_reset_email", side_effect=fake_send_reset):
        client.post("/forgot-password", data={"csrf_token": csrf_token, "email": "alice@example.com"})

    reset_path = "/" + captured_links[0].split("/", 3)[3]
    reset_page = client.get(reset_path)
    reset_csrf = extract_csrf(reset_page.data)
    reuse_res = client.post(
        reset_path,
        data={
            "csrf_token": reset_csrf,
            "password": "StrongPassword!1",
            "confirm_password": "StrongPassword!1",
        },
    )
    assert reuse_res.status_code == 400
    assert b"different from your previous password" in reuse_res.data
