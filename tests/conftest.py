"""Pytest fixtures for SecureCloud Auth application tests."""

import re
import sys
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app import create_app  # noqa: E402
from database import db  # noqa: E402


@pytest.fixture()
def app():
    """Create a fresh Flask test app with an isolated in-memory SQLite database."""
    test_app = create_app("testing")
    with test_app.app_context():
        db.create_all()
    yield test_app
    with test_app.app_context():
        db.session.remove()
        db.drop_all()


@pytest.fixture()
def client(app):
    """Return a Flask test client."""
    return app.test_client()


def extract_csrf(response_data: bytes) -> str:
    """Extract CSRF token from rendered HTML form."""
    html = response_data.decode("utf-8")
    match = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html)
    assert match is not None, "CSRF token input not found in HTML response"
    return match.group(1)
