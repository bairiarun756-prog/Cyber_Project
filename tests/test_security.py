"""Security-focused tests: CSRF, SQL injection, RBAC, lockout, session expiry, and safe logging."""

from datetime import timedelta
from unittest.mock import patch

from database import db
from models import LoginLog, User, utc_now
from tests.conftest import extract_csrf


def _create_user_in_db(email: str, password: str, role: str = "user", active: bool = True) -> int:
    user = User(full_name="Test Account", email=email, role=role, is_active=active)
    user.set_password(password)
    db.session.add(user)
    db.session.commit()
    return user.user_id


def _authenticate_user(client, email: str, password: str):
    with patch("app.generate_otp_code", return_value="654321"):
        login_page = client.get("/login")
        csrf_token = extract_csrf(login_page.data)
        client.post(
            "/login",
            data={"csrf_token": csrf_token, "email": email, "password": password},
        )
    otp_page = client.get("/verify-otp")
    otp_csrf = extract_csrf(otp_page.data)
    return client.post(
        "/verify-otp",
        data={"csrf_token": otp_csrf, "otp_code": "654321"},
        follow_redirects=True,
    )


def test_csrf_protection_blocks_forged_post(client):
    res = client.post(
        "/login",
        data={"email": "attacker@example.com", "password": "SomePassword!1"},
    )
    assert res.status_code == 400
    assert b"CSRF" in res.data


def test_sql_injection_payload_safely_rejected(app, client):
    with app.app_context():
        _create_user_in_db("victim@example.com", "VictimPass!1")

    login_page = client.get("/login")
    csrf_token = extract_csrf(login_page.data)
    res = client.post(
        "/login",
        data={
            "csrf_token": csrf_token,
            "email": "victim@example.com' OR '1'='1",
            "password": "' OR '1'='1",
        },
        follow_redirects=True,
    )
    assert res.status_code in (200, 400, 401)
    assert b"Welcome," not in res.data
    assert client.get("/dashboard", follow_redirects=False).status_code == 302


def test_account_lockout_after_repeated_failures(app, client):
    with app.app_context():
        _create_user_in_db("lockme@example.com", "CorrectPass!1")

    for attempt in range(5):
        login_page = client.get("/login")
        csrf_token = extract_csrf(login_page.data)
        res = client.post(
            "/login",
            data={
                "csrf_token": csrf_token,
                "email": "lockme@example.com",
                "password": "WrongPassword!1",
            },
        )
        if attempt < 4:
            assert res.status_code == 401
        else:
            assert res.status_code == 429

    # Even correct password is blocked while locked
    login_page = client.get("/login")
    csrf_token = extract_csrf(login_page.data)
    blocked = client.post(
        "/login",
        data={
            "csrf_token": csrf_token,
            "email": "lockme@example.com",
            "password": "CorrectPass!1",
        },
    )
    assert blocked.status_code == 429
    assert b"locked" in blocked.data.lower()


def test_rbac_regular_user_cannot_access_admin_but_admin_can(app, client):
    with app.app_context():
        _create_user_in_db("regular@example.com", "RegularPass!1", role="user")
        target_id = _create_user_in_db("target@example.com", "TargetPass!1", role="user")
        _create_user_in_db("admin@example.com", "AdminPass!1", role="admin")

    # Regular user blocked from admin dashboard
    _authenticate_user(client, "regular@example.com", "RegularPass!1")
    denied = client.get("/admin")
    assert denied.status_code == 403
    assert b"Access Denied" in denied.data

    # Log out regular user
    dash = client.get("/dashboard")
    logout_csrf = extract_csrf(dash.data)
    client.post("/logout", data={"csrf_token": logout_csrf})

    # Admin user can access admin dashboard & deactivate target user
    _authenticate_user(client, "admin@example.com", "AdminPass!1")
    admin_res = client.get("/admin")
    assert admin_res.status_code == 200
    assert b"Administrator Security Console" in admin_res.data

    toggle_csrf = extract_csrf(admin_res.data)
    deact_res = client.post(
        f"/admin/users/{target_id}/toggle-status",
        data={"csrf_token": toggle_csrf},
        follow_redirects=True,
    )
    assert deact_res.status_code == 200
    assert b"deactivated" in deact_res.data.lower()

    with app.app_context():
        target = db.session.get(User, target_id)
        assert target.is_active is False


def test_session_inactivity_expiration(app, client):
    with app.app_context():
        _create_user_in_db("timeout@example.com", "TimeoutPass!1")

    _authenticate_user(client, "timeout@example.com", "TimeoutPass!1")

    # Simulate stale last_activity older than SESSION_LIFETIME_MINUTES
    with client.session_transaction() as sess:
        sess["last_activity"] = (utc_now() - timedelta(minutes=60)).isoformat()

    expired_resp = client.get("/dashboard", follow_redirects=False)
    assert expired_resp.status_code == 302
    assert "/login" in expired_resp.location


def test_security_logs_never_contain_sensitive_secrets(app, client):
    with app.app_context():
        _create_user_in_db("logsafe@example.com", "MySecretPass!99")

    with patch("app.generate_otp_code", return_value="778899"):
        _authenticate_user(client, "logsafe@example.com", "MySecretPass!99")

    with app.app_context():
        logs = LoginLog.query.all()
        assert len(logs) >= 2
        for entry in logs:
            combined = f"{entry.event_type} {entry.details or ''}"
            assert "MySecretPass!99" not in combined
            assert "778899" not in combined


def test_deactivated_user_cannot_login(app, client):
    with app.app_context():
        _create_user_in_db("disabled@example.com", "DisabledPass!1", active=False)

    login_page = client.get("/login")
    csrf_token = extract_csrf(login_page.data)
    res = client.post(
        "/login",
        data={
            "csrf_token": csrf_token,
            "email": "disabled@example.com",
            "password": "DisabledPass!1",
        },
    )
    assert res.status_code == 403
    assert b"deactivated" in res.data.lower()
