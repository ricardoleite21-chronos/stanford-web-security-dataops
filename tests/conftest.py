import os
from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from gateway.app import create_app
from gateway.bootstrap import make_accounts
from gateway.config import Settings
from gateway.db import meta
import pyotp


@pytest.fixture
def lab(tmp_path):
    pg = os.environ.get("GATEWAY_TEST_DB_URL")
    if pg and ("gateway_test" not in pg or os.getenv("GATEWAY_TEST_POSTGRES") != "1"):
        pytest.fail("Use somente banco descartável gateway_test com GATEWAY_TEST_POSTGRES=1.")
    settings = Settings(
        db_url=pg or f"sqlite:///{tmp_path / 'lab.sqlite'}",
        key_file=Path(tmp_path / "key"),
        allowed_hosts=("testserver", "localhost", "127.0.0.1"),
    )
    app = create_app(settings)
    db = app.state.db
    if pg:
        meta.drop_all(db.engine)
        meta.create_all(db.engine)
    accounts, credentials = make_accounts(settings)
    db.seed(accounts)
    client = TestClient(app)
    yield client, db, {c["username"]: c for c in credentials}, settings
    if pg:
        meta.drop_all(db.engine)
    db.engine.dispose()


def sign_in(client, credentials, user="operador", password=None, code=None, follow=True):
    c = credentials[user]
    client.get("/login", follow_redirects=False)
    nonce = client.cookies.get("login_nonce")
    if code is None:
        code = pyotp.TOTP(c["totp"]).now() if c["totp"] else ""
    return client.post(
        "/login",
        data={"username": user, "password": password or c["password"], "mfa": code, "nonce": nonce},
        follow_redirects=follow,
    )
