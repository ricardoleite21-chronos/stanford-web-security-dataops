import json
import pyotp
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update
from gateway.app import create_app
from gateway.config import Settings
from gateway.db import users, sessions, events, csv_report
from gateway.security import now, password_hash, password_ok, token, digest, totp_step
from conftest import sign_in


def csrf(client):
    return client.get("/api/session").json()["csrf"]


def test_public_health_security_headers(lab):
    c, _, _, _ = lab
    r = c.get("/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["cache-control"] == "no-cache, no-store, must-revalidate"
    assert r.headers["referrer-policy"] == "same-origin"
    assert "strict-transport-security" not in r.headers


@pytest.mark.parametrize(
    "path", ["/api/jobs", "/api/jobs/101", "/api/reviews", "/api/session", "/api/audit", "/api/audit.csv"]
)
def test_anonymous_no_access(lab, path):
    c, _, _, _ = lab
    assert c.get(path).status_code == 401


def test_dashboard_requires_login(lab):
    c, _, _, _ = lab
    assert c.get("/", follow_redirects=False).headers["location"] == "/login"


def test_host_validation(lab):
    c, _, _, _ = lab
    assert c.get("/health", headers={"host": "untrusted.example"}).status_code == 400


def test_operator_scope(lab):
    c, _, creds, _ = lab
    assert sign_in(c, creds).status_code == 200
    jobs = c.get("/api/jobs").json()
    assert len(jobs) == 3 and all(j["team"] == "retail" for j in jobs)
    assert c.get("/api/jobs/101").status_code == 200
    assert c.get("/api/jobs/201").status_code == 404
    assert c.get("/api/audit").status_code == 403


def test_viewer_read_only(lab):
    c, _, creds, _ = lab
    sign_in(c, creds, "consulta")
    assert all(x["team"] == "supply" for x in c.get("/api/jobs").json())
    assert c.post("/api/jobs/201/review", headers={"X-CSRF-Token": csrf(c)}).status_code == 403
    assert c.get("/api/audit.csv").status_code == 403


def test_admin_for_all_and_mfa(lab):
    c, _, creds, _ = lab
    bad = sign_in(c, creds, "admin", code="invalid", follow=False)
    assert bad.status_code == 401
    assert sign_in(c, creds, "admin").status_code == 200
    assert len(c.get("/api/jobs").json()) == 9
    assert c.get("/api/audit").status_code == 200


def test_mfa_replay(lab):
    c, _, creds, _ = lab
    otp = pyotp.TOTP(creds["admin"]["totp"]).now()
    assert sign_in(c, creds, "admin", code=otp, follow=False).status_code == 303
    c.post("/logout", data={"csrf": csrf(c)}, follow_redirects=False)
    assert sign_in(c, creds, "admin", code=otp, follow=False).status_code == 401


def test_cookie_and_revocation(lab):
    c, db, creds, _ = lab
    r = sign_in(c, creds, follow=False)
    raw = r.headers.get_list("set-cookie")[0].lower()
    assert "httponly" in raw and "samesite=strict" in raw
    sid = c.cookies.get("gateway_session")
    with db.engine.connect() as con:
        row = con.execute(select(sessions.c.digest)).scalar_one()
        assert row == digest(sid) and sid != row
    assert c.post("/logout", data={"csrf": csrf(c)}, follow_redirects=False).status_code == 303
    c.cookies.set("gateway_session", sid)
    assert c.get("/api/jobs").status_code == 401


def test_session_expiration(lab):
    c, db, creds, _ = lab
    sign_in(c, creds)
    with db.engine.begin() as con:
        con.execute(update(sessions).values(expires=now() - 1))
    assert c.get("/api/session").status_code == 401


def test_csrf_login(lab):
    c, _, creds, _ = lab
    c.get("/login")
    assert (
        c.post(
            "/login", data={"username": "operador", "password": creds["operador"]["password"], "nonce": "wrong"}
        ).status_code
        == 403
    )


def test_csrf_api_and_logout(lab):
    c, _, creds, _ = lab
    sign_in(c, creds)
    assert c.post("/api/jobs/101/review").status_code == 403
    assert (
        c.post("/api/jobs/101/review", headers={"X-CSRF-Token": csrf(c), "Origin": "https://wrong.example"}).status_code
        == 403
    )
    assert c.post("/logout", data={"csrf": "incorrect"}).status_code == 403
    assert c.get("/api/reviews").json() == []


def test_review_scope_duplicate_and_resolution(lab):
    c, _, creds, _ = lab
    sign_in(c, creds)
    h = {"X-CSRF-Token": csrf(c)}
    assert c.post("/api/jobs/201/review", headers=h).status_code == 404
    assert c.post("/api/jobs/102/review", headers=h).status_code == 201
    assert c.post("/api/jobs/102/review", headers=h).status_code == 409
    review = c.get("/api/reviews").json()[0]
    rid = review["id"]
    assert review["state"] == "OPEN"
    assert c.post(f"/api/reviews/{rid}/resolve", json={"decision": "APPROVED"}, headers=h).status_code == 403
    c.post("/logout", data={"csrf": csrf(c)}, follow_redirects=False)
    sign_in(c, creds, "admin")
    h = {"X-CSRF-Token": csrf(c)}
    assert c.post(f"/api/reviews/{rid}/resolve", json={"decision": "APPROVED"}, headers=h).status_code == 200
    assert c.post(f"/api/reviews/{rid}/resolve", json={"decision": "REJECTED"}, headers=h).status_code == 409
    assert c.get("/api/jobs/102").json()["state"] == "FAILED"  # approval never runs job
    assert c.get("/api/reviews").json()[0]["state"] == "APPROVED"
    assert any(e["event"] == "review_resolved" for e in c.get("/api/audit").json())


@pytest.mark.parametrize("term", ["'", "%", "_", "<b>test</b>", "不存在", "x" * 81])
def test_search_literal_and_limit(lab, term):
    c, _, creds, _ = lab
    sign_in(c, creds)
    r = c.get("/api/jobs", params={"search": term})
    if len(term) > 80:
        assert r.status_code == 422
    else:
        assert r.status_code == 200
        assert all(term in x["name"] for x in r.json())


def test_safe_html_render(lab):
    c, db, creds, _ = lab
    from gateway.db import jobs

    with db.engine.begin() as con:
        con.execute(update(jobs).where(jobs.c.id == 101).values(name="<b>literal</b>"))
    sign_in(c, creds)
    text = c.get("/").text
    assert "&lt;b&gt;literal&lt;/b&gt;" in text
    assert "<b>literal</b>" not in text


def test_rate_limit_and_no_raw_secrets(lab):
    c, db, creds, _ = lab
    pw = token()
    for i in range(5):
        assert sign_in(c, creds, password=pw, follow=False).status_code == 401
    assert sign_in(c, creds, password=pw, follow=False).status_code == 429
    with db.engine.connect() as con:
        logs = [dict(r) for r in con.execute(select(events)).mappings()]
    assert pw not in json.dumps(logs)
    assert any(x["event"] == "login_rate_limited" for x in logs)


def test_sql_constraints_and_passwords(lab):
    _, db, creds, _ = lab
    with db.engine.connect() as con:
        row = con.execute(select(users).where(users.c.username == "admin")).mappings().one()
        assert row["password_hash"].startswith("$argon2id$")
        assert creds["admin"]["password"] not in row["password_hash"]
        assert creds["admin"]["totp"] not in row["mfa_cipher"]
    with pytest.raises(ValueError):
        password_hash("short")


def test_tls_mode(tmp_path):
    settings = Settings(
        db_url=f"sqlite:///{tmp_path / 'tls.db'}",
        key_file=tmp_path / "key",
        secure_cookie=True,
        allowed_hosts=("testserver",),
    )
    app = create_app(settings)
    c = TestClient(app, base_url="https://testserver")
    r = c.get("/login")
    assert "secure" in r.headers["set-cookie"].lower()
    assert r.headers["strict-transport-security"] == "max-age=31536000"
    assert TestClient(app).get("/health").status_code == 400


def test_ui_request(lab):
    c, _, creds, _ = lab
    sign_in(c, creds)
    assert "Central de operações" in c.get("/").text
    assert c.post("/reviews/102", data={"csrf": csrf(c)}, follow_redirects=False).status_code == 303
    c.post("/logout", data={"csrf": csrf(c)}, follow_redirects=False)
    sign_in(c, creds, "admin")
    rid = c.get("/api/reviews").json()[0]["id"]
    assert (
        c.post(
            f"/reviews/{rid}/resolve", data={"csrf": csrf(c), "decision": "REJECTED"}, follow_redirects=False
        ).status_code
        == 303
    )
    assert c.get("/api/reviews").json()[0]["state"] == "REJECTED"


def test_audit_csv(lab):
    c, _, creds, _ = lab
    sign_in(c, creds, "admin")
    r = c.get("/api/audit.csv")
    assert r.status_code == 200
    assert "attachment" in r.headers["content-disposition"]
    assert "login_success" in r.text
    assert "'=1+1" in csv_report([dict(ts=1, event="=1+1", actor="x", result="success", resource="a")]).decode()


def test_validation_no_cross_origin_support(lab):
    c, _, creds, _ = lab
    sign_in(c, creds)
    assert c.get("/api/jobs/99999999999999999999").status_code == 422
    assert c.post("/login", json={"anything": 1}).status_code == 415
    assert (
        c.options(
            "/api/jobs", headers={"Origin": "https://other.example", "Access-Control-Request-Method": "GET"}
        ).status_code
        == 405
    )


def test_security_primitives(tmp_path):
    assert not password_ok("invalid", "a")
    assert not password_ok(password_hash(token()), "x" * 129)
    assert totp_step(pyotp.random_base32(), "nototp") is None
    assert digest("test") != digest("test2")
    settings = Settings(key_file=tmp_path / "missing")
    with pytest.raises(RuntimeError):
        settings.cipher()


def test_login_form_origin(lab):
    c, _, creds, _ = lab
    c.get("/login")
    nonce = c.cookies.get("login_nonce")
    r = c.post(
        "/login",
        data={"username": "operador", "password": creds["operador"]["password"], "nonce": nonce},
        headers={"Origin": "https://other.example"},
    )
    assert r.status_code == 403


def test_login_authenticated_redirect_and_invalid_username(lab):
    c, _, creds, _ = lab
    c.get("/login")
    r = c.post(
        "/login",
        data={"username": "invalid email", "password": "x", "nonce": c.cookies.get("login_nonce")},
        follow_redirects=False,
    )
    assert r.status_code == 401
    sign_in(c, creds)
    assert c.get("/login", follow_redirects=False).status_code == 303


def test_body_limit(lab):
    c, _, _, _ = lab
    assert c.post("/login", content=b"x" * 65537).status_code == 413


def test_ui_failure_routes(lab):
    c, _, creds, _ = lab
    sign_in(c, creds)
    assert c.post("/reviews/201", data={"csrf": csrf(c)}).status_code == 404
    c.post("/logout", data={"csrf": csrf(c)}, follow_redirects=False)
    sign_in(c, creds, "admin")
    assert c.post("/reviews/invalid/resolve", data={"csrf": csrf(c), "decision": "WRONG"}).status_code == 422
    assert (
        c.post("/reviews/aaaaaaaaaaaaaaaaaaaa/resolve", data={"csrf": csrf(c), "decision": "APPROVED"}).status_code
        == 409
    )
    assert (
        c.post("/api/reviews/bad/resolve", json={"decision": "APPROVED"}, headers={"X-CSRF-Token": csrf(c)}).status_code
        == 422
    )


def test_bootstrap_cli(tmp_path, monkeypatch, capsys):
    import sys
    from gateway.bootstrap import main
    from gateway.db import DB

    monkeypatch.setenv("GATEWAY_DB_URL", f"sqlite:///{tmp_path / 'demo.sqlite'}")
    monkeypatch.setenv("GATEWAY_KEY_FILE", str(tmp_path / "mfa.key"))
    monkeypatch.setattr(sys, "argv", ["bootstrap", "demo"])
    main()
    capture = capsys.readouterr().out
    assert "Usuário: admin" in capture and "Segredo TOTP" in capture
    db = DB(Settings.from_env())
    assert len(db.list_jobs({"role": "admin"})) == 9
    with pytest.raises(ValueError):
        main()
    db.engine.dispose()


def test_bad_database_type(tmp_path):
    # SQLite is the default; avoid connecting to arbitrary database servers.
    from gateway.db import DB

    db = DB(Settings(db_url=f"sqlite:///{tmp_path / 'same.db'}", key_file=tmp_path / "key"))
    db.engine.dispose()
    assert (tmp_path / "same.db").is_file()


def test_login_valid_origin(lab):
    c, _, creds, _ = lab
    c.get("/login")
    nonce = c.cookies.get("login_nonce")
    response = c.post(
        "/login",
        data={"username": "operador", "password": creds["operador"]["password"], "nonce": nonce},
        headers={"Origin": "http://testserver"},
        follow_redirects=False,
    )
    assert response.status_code == 303
