"""Regression checks for security and configuration, using only disposable local fixtures."""
import runpy
import sys
from pathlib import Path
from types import SimpleNamespace

import pyotp
import pytest
from cryptography.fernet import Fernet

from conftest import sign_in
from gateway import config
from gateway.app import NONCE, COOKIE
from gateway.config import Settings
from gateway.db import DB
from gateway.security import token, totp_step


def test_authenticated_form_does_not_switch_session(lab):
    client, db, credentials, _ = lab
    assert sign_in(client, credentials, follow=False).status_code == 303
    original = client.cookies.get(COOKIE)
    # A stale, valid form nonce from a concurrent local browser request.
    nonce = token()
    client.cookies.set(NONCE, nonce, domain="testserver.local", path="/")
    response = client.post(
        "/login", data={"username": "consulta", "nonce": nonce},
        follow_redirects=False,
    )
    assert response.status_code == 303 and response.headers["location"] == "/"
    assert client.cookies.get(COOKIE) == original
    assert db.session(original)["username"] == "operador"


def test_cipher_initialization_race_preserves_first_key(tmp_path, monkeypatch):
    path = tmp_path / "key"
    settings = Settings(key_file=path)
    first_key = Fernet.generate_key()
    real_open = config.os.open

    def competing_creator(file, flags, mode=0o777, *args, **kwargs):
        if Path(file) == path and not path.exists():
            fd = real_open(file, flags, mode)
            with config.os.fdopen(fd, "wb") as handle:
                handle.write(first_key)
            raise FileExistsError(path)
        return real_open(file, flags, mode, *args, **kwargs)

    monkeypatch.setattr(config.os, "open", competing_creator)
    cipher = settings.cipher(create=True)
    assert path.read_bytes() == first_key
    assert Fernet(first_key).decrypt(cipher.encrypt(b"local fixture")) == b"local fixture"


def test_unsupported_backend_is_rejected_before_any_connection(monkeypatch):
    # Simulate a SQLAlchemy dialect without contacting any database.
    fake_engine = SimpleNamespace(dialect=SimpleNamespace(name="unsupported"))
    monkeypatch.setattr("gateway.db.create_engine", lambda *a, **k: fake_engine)
    with pytest.raises(ValueError, match="Somente SQLite ou PostgreSQL"):
        DB(Settings(db_url="unsupported://"))


def test_valid_format_but_incorrect_totp_is_rejected():
    at = 1_800_000_000
    secret = pyotp.random_base32()
    totp = pyotp.TOTP(secret, interval=30)
    valid = {totp.at(at + delta) for delta in (-30, 0, 30)}
    wrong = next(f"{n:06d}" for n in range(4) if f"{n:06d}" not in valid)
    assert totp_step(secret, wrong, at=at) is None
    assert totp_step(secret, totp.at(at), at=at) == at // 30


def test_bootstrap_module_entrypoint(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("GATEWAY_DB_URL", f"sqlite:///{tmp_path / 'cli.db'}")
    monkeypatch.setenv("GATEWAY_KEY_FILE", str(tmp_path / "cli.key"))
    monkeypatch.setattr(sys, "argv", ["gateway.bootstrap", "demo"])
    monkeypatch.delitem(sys.modules, "gateway.bootstrap", raising=False)
    runpy.run_module("gateway.bootstrap", run_name="__main__")
    captured = capsys.readouterr().out
    assert "Credenciais locais geradas uma única vez" in captured
    assert "Usuário: admin" in captured
    assert (tmp_path / "cli.key").is_file()
    db = DB(Settings.from_env())
    try:
        assert len(db.list_jobs({"role": "admin"})) == 9
    finally:
        db.engine.dispose()
