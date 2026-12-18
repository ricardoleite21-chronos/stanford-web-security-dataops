"""Passive ZAP scan of the disposable local demo. No active attacks, no external target."""

from __future__ import annotations

import argparse
import collections
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

import httpx
import pyotp

from gateway.bootstrap import make_accounts
from gateway.config import Settings
from gateway.db import DB


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for(check, timeout=120):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            result = check()
            if result:
                return result
        except (httpx.HTTPError, ValueError):
            pass
        time.sleep(1)
    raise RuntimeError("Timeout waiting for local process")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zap", required=True, type=Path, help="Path to official zap.sh")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    zap_path = args.zap.resolve(strict=True)
    root = Path(__file__).resolve().parents[1]
    output = args.output.resolve()
    app_port, zap_port = free_port(), free_port()
    target = f"https://127.0.0.1:{app_port}"
    proxy = f"http://127.0.0.1:{zap_port}"
    api_key = secrets.token_hex(32)
    processes = []
    with tempfile.TemporaryDirectory(prefix="gateway-zap-") as temp:
        work = Path(temp)
        settings = Settings(
            db_url=f"sqlite:///{work / 'demo.sqlite'}",
            key_file=work / "mfa.key",
            secure_cookie=True,
        )
        accounts, credentials = make_accounts(settings)
        DB(settings).seed(accounts)
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-keyout",
                str(work / "test.key"),
                "-out",
                str(work / "test.pem"),
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost,IP:127.0.0.1",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
        )
        env = dict(os.environ, GATEWAY_DB_URL=settings.db_url, GATEWAY_KEY_FILE=str(settings.key_file), GATEWAY_TLS="1")
        # The scanner's raw traffic and database stay in the disposable directory.
        with (work / "app.log").open("w") as app_log, (work / "zap.log").open("w") as zap_log:
            try:
                processes.append(
                    subprocess.Popen(
                        [
                            sys.executable,
                            "-m",
                            "uvicorn",
                            "gateway.app:create_app",
                            "--factory",
                            "--host",
                            "127.0.0.1",
                            "--port",
                            str(app_port),
                            "--no-proxy-headers",
                            "--ssl-keyfile",
                            str(work / "test.key"),
                            "--ssl-certfile",
                            str(work / "test.pem"),
                        ],
                        cwd=root,
                        env=env,
                        stdout=app_log,
                        stderr=subprocess.STDOUT,
                    )
                )
                with httpx.Client(verify=str(work / "test.pem"), trust_env=False, timeout=5) as direct:
                    wait_for(lambda: direct.get(target + "/health").status_code == 200)
                processes.append(
                    subprocess.Popen(
                        [
                            "bash",
                            str(zap_path),
                            "-daemon",
                            "-silent",
                            "-host",
                            "127.0.0.1",
                            "-port",
                            str(zap_port),
                            "-dir",
                            str(work / "zap-home"),
                            "-config",
                            f"api.key={api_key}",
                        ],
                        cwd=root,
                        stdout=zap_log,
                        stderr=subprocess.STDOUT,
                    )
                )
                with httpx.Client(trust_env=False, timeout=8, headers={"X-ZAP-API-Key": api_key}) as api:

                    def call(component, kind, name, **params):
                        response = api.get(f"{proxy}/JSON/{component}/{kind}/{name}/", params=params)
                        response.raise_for_status()
                        return response.json()

                    version = wait_for(lambda: call("core", "view", "version").get("version"))
                    print(f"ZAP {version} ready; scanning loopback HTTPS only", flush=True)
                    # Register actual anti-CSRF field names (not an alert suppression).
                    for name in ("nonce", "csrf"):
                        try:
                            call("acsrf", "action", "addOptionToken", String=name)
                        except httpx.HTTPError:
                            pass
                    visited = []

                    def visit(client, method, path, expected, **kwargs):
                        res = client.request(method, target + path, **kwargs)
                        assert res.status_code == expected, (method, path, res.status_code, expected)
                        visited.append({"method": method, "path": path, "status": expected})
                        return res

                    # Verification is disabled only for the ephemeral interception CA.
                    # Direct server certificate verification was already performed above.
                    for cred in [None, *credentials]:
                        with httpx.Client(
                            proxy=proxy, verify=False, trust_env=False, timeout=30, follow_redirects=False
                        ) as client:
                            page = visit(client, "GET", "/login", 200)
                            visit(client, "GET", "/health", 200)
                            visit(client, "GET", "/static/style.css", 200)
                            if cred is None:
                                visit(client, "GET", "/api/jobs", 401)
                                visit(client, "GET", "/", 303)
                                continue
                            match = re.search(r'name="nonce"\s+value="([^"]+)"', page.text)
                            assert match, "Missing login nonce"
                            data = {
                                "nonce": match.group(1),
                                "username": cred["username"],
                                "password": cred["password"],
                                "mfa": pyotp.TOTP(cred["totp"]).now() if cred["totp"] else "",
                            }
                            visit(client, "POST", "/login", 303, data=data, headers={"Origin": target})
                            visit(client, "GET", "/", 200)
                            session = visit(client, "GET", "/api/session", 200).json()
                            visit(client, "GET", "/api/jobs", 200)
                            visit(client, "GET", "/api/reviews", 200)
                            if cred["username"] == "admin":
                                visit(client, "GET", "/api/audit", 200)
                                visit(client, "GET", "/api/audit.csv", 200)
                            else:
                                visit(client, "GET", "/api/audit", 403)
                            visit(
                                client,
                                "POST",
                                "/logout",
                                303,
                                data={"csrf": session["csrf"]},
                                headers={"Origin": target},
                            )
                    # Wait until no queued messages remain for multiple consecutive polls.
                    zero_count = 0
                    deadline = time.monotonic() + 120
                    while zero_count < 3 and time.monotonic() < deadline:
                        pending = int(call("pscan", "view", "recordsToScan")["recordsToScan"])
                        zero_count = zero_count + 1 if pending == 0 else 0
                        time.sleep(1)
                    assert zero_count == 3, "Passive scan did not finish"
                    alerts = call("alert", "view", "alerts", baseurl=target, start=0, count=500)["alerts"]
                    # Never store requests, responses, cookie/token evidence or user credentials.
                    grouped = {}
                    for alert in alerts:
                        aid = str(alert["pluginId"])
                        key = (aid, alert["risk"], alert["name"])
                        item = grouped.setdefault(
                            key,
                            {
                                "rule_id": aid,
                                "name": alert["name"],
                                "risk": alert["risk"],
                                "confidence": alert["confidence"],
                                "instances": 0,
                                "paths": set(),
                            },
                        )
                        item["instances"] += 1
                        item["paths"].add(urlsplit(alert["url"]).path)
                    findings = [dict(item, paths=sorted(item["paths"])) for item in grouped.values()]
                    findings.sort(key=lambda f: (f["risk"], f["rule_id"]))
                    totals = collections.Counter()
                    for finding in findings:
                        totals[finding["risk"]] += finding["instances"]
                    report = {
                        "zap_version": version,
                        "mode": "passive, explicit normal requests only",
                        "target": "local disposable HTTPS demo, loopback",
                        "scope": "anonymous, operator, viewer, admin MFA; authenticated GETs, login and logout",
                        "request_count": len(visited),
                        "requests": visited,
                        "pending_records": 0,
                        "alerts_by_risk": dict(totals),
                        "distinct_findings": len(findings),
                        "findings": findings,
                    }
                    output.parent.mkdir(parents=True, exist_ok=True)
                    output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
                    print(
                        json.dumps(
                            {
                                k: report[k]
                                for k in [
                                    "zap_version",
                                    "request_count",
                                    "pending_records",
                                    "alerts_by_risk",
                                    "distinct_findings",
                                ]
                            },
                            ensure_ascii=False,
                        ),
                        flush=True,
                    )
            finally:
                for proc in reversed(processes):
                    proc.terminate()
                    try:
                        proc.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
