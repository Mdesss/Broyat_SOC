"""Test setup: always DEMO_MODE, a throwaway database, demo users for two clients.

Environment variables are set BEFORE the app is imported; settings.py never lets
backend/.env override them, so the tests never touch the real database or lab.
"""
import os
import secrets
import sys
import tempfile
import time
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND))

_tmp = tempfile.mkdtemp(prefix="broyat-test-")
os.environ.update({
    "DEMO_MODE": "true",
    "JWT_SECRET": secrets.token_hex(32),
    "DB_PATH": os.path.join(_tmp, "test.db"),
    "MOCK_FAIL": "",
    "TELEGRAM_BOT_TOKEN": "",
    "SHUFFLE_HELLO_WEBHOOK": "",
    "SHUFFLE_LOOKUP_WEBHOOK": "",
    "SHUFFLE_CALLBACK_SECRET": "",
    "THEHIVE_CLIENT_TAGS": "client-b=client-b,client-a=client-a",
    "PFSENSE_CLIENT": "client-b",
    "SHUFFLE_CLIENT": "client-b",
})

import auth  # noqa: E402
import main  # noqa: E402
import mockapi  # noqa: E402
import settings  # noqa: E402
from db import ApprovedAgent, SessionLocal, User, UserClient  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

PASSWORD = "test-password-" + secrets.token_hex(6)
USERS = {
    "admin": ("admin", []),
    "analyst": ("analyst", ["client-b"]),
    "analyst-a": ("analyst", ["client-a"]),
    "clientb": ("client", ["client-b"]),
    "clienta": ("client", ["client-a"]),
}


def _seed():
    with SessionLocal() as db:
        for name, (role, clients) in USERS.items():
            u = User(username=name, password_hash=auth.hash_password(PASSWORD), role=role)
            db.add(u)
            db.flush()
            for c in clients:
                db.add(UserClient(user_id=u.id, client_name=c))
        for agent_id, client in (("001", "client-b"), ("002", "client-b"), ("005", "client-b"),
                                 ("003", "client-a")):
            db.add(ApprovedAgent(agent_id=agent_id, client=client, approved_by="test", ts=time.time()))
        db.commit()


_seed()


@pytest.fixture(scope="session")
def client():
    return TestClient(main.app)


@pytest.fixture(scope="session")
def tokens(client):
    out = {}
    for name in USERS:
        r = client.post("/login", data={"username": name, "password": PASSWORD})
        assert r.status_code == 200, r.text
        out[name] = r.json()["access_token"]
    return out


@pytest.fixture
def as_user(client, tokens):
    """as_user('admin').get('/path') -> response"""
    class _As:
        def __init__(self, name):
            self.h = {"Authorization": "Bearer " + tokens[name]}

        def get(self, path, **kw):
            return client.get(path, headers=self.h, **kw)

        def delete(self, path, **kw):
            return client.delete(path, headers=self.h, **kw)

        def post(self, path, **kw):
            return client.post(path, headers=self.h, **kw)

    return _As


@pytest.fixture(autouse=True)
def _reset(monkeypatch):
    """Each test starts with a full blocklist, no throttling, no simulated outage."""
    mockapi.reset_state()
    main._unblock_calls.clear()
    main._recent_calls.clear()
    monkeypatch.setattr(settings, "MOCK_FAIL", set())
    yield
    mockapi.reset_state()
