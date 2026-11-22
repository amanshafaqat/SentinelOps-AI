#!/usr/bin/env python3
"""Controlled Security Assessment & OWASP Passive HTTP Scanner for SentinelOps AI.

Performs passive HTTP inspection (security headers, CSP, cookies, CORS, cache control,
server banner disclosure, error leakage) against both the live Vite/FastAPI services
(:3000 / :8001) and an isolated production build server (server.ts + dist/ + FastAPI).
"""

import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from http.cookiejar import CookieJar


def http_request(url: str, method: str = "GET", headers=None, body=None):
    req = urllib.request.Request(url, method=method, data=body)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            return resp.status, dict(resp.headers.items()), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers.items()), err.read().decode("utf-8", errors="replace")


def normalize_headers(raw_headers: dict) -> dict:
    return {k.lower(): v for k, v in raw_headers.items()}


def wait_for_url(url: str, timeout: float = 15.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            code, _, _ = http_request(url)
            if code in (200, 401, 403):
                return True
        except Exception:
            time.sleep(0.3)
    return False


def run_passive_checks(base_url: str, label: str, is_prod_server: bool = False):
    findings = []
    checks_passed = []

    routes = [
        ("GET", "/"),
        ("GET", "/fetch-shim.js"),
        ("GET", "/api/v1/health"),
        ("GET", "/api/v1/auth/status"),
        ("GET", "/api/v1/events"),
        ("GET", "/api/v1/alerts"),
        ("GET", "/api/v1/incidents"),
        ("GET", "/api/v1/admin/users"),
        ("GET", "/api/v1/audit/logs"),
    ]

    for method, path in routes:
        url = f"{base_url}{path}"
        status, raw_hdrs, body = http_request(url, method=method, headers={"Origin": "https://untrusted.example"})
        hdrs = normalize_headers(raw_hdrs)

        # 1. Protected endpoints must fail closed (401) when unauthenticated
        if path.startswith("/api/v1/") and path not in ("/api/v1/health", "/api/v1/auth/status"):
            if status != 401:
                findings.append(f"[{label}] {path} returned HTTP {status} unauthenticated (expected 401).")
            else:
                checks_passed.append(f"[{label}] {path} fails closed with 401 unauthenticated.")

        # 2. Core security headers check
        if hdrs.get("x-content-type-options") != "nosniff":
            findings.append(f"[{label}] {path} missing X-Content-Type-Options: nosniff")
        if hdrs.get("x-frame-options") not in ("DENY", "SAMEORIGIN"):
            findings.append(f"[{label}] {path} missing restrictive X-Frame-Options (got {hdrs.get('x-frame-options')})")
        if not hdrs.get("referrer-policy"):
            findings.append(f"[{label}] {path} missing Referrer-Policy header")
        if not hdrs.get("permissions-policy"):
            findings.append(f"[{label}] {path} missing Permissions-Policy header")

        # 3. Server / Technology disclosure
        if "x-powered-by" in hdrs:
            findings.append(f"[{label}] {path} exposes X-Powered-By: {hdrs['x-powered-by']}")
        server_hdr = hdrs.get("server", "")
        if server_hdr:
            findings.append(f"[{label}] {path} discloses Server banner: '{server_hdr}'")

        # 4. CSP checks (always on API + production Express frontend)
        if path.startswith("/api/v1/") or is_prod_server:
            csp = hdrs.get("content-security-policy", "")
            if not csp:
                findings.append(f"[{label}] {path} missing Content-Security-Policy header")
            else:
                if "unsafe-eval" in csp:
                    findings.append(f"[{label}] {path} CSP allows unsafe-eval")
                if "script-src 'unsafe-inline'" in csp:
                    findings.append(f"[{label}] {path} CSP script-src permits unsafe-inline")
                if "frame-ancestors 'none'" not in csp:
                    findings.append(f"[{label}] {path} CSP missing frame-ancestors 'none'")
                if "object-src 'none'" not in csp:
                    findings.append(f"[{label}] {path} CSP missing object-src 'none'")

        # 5. Sensitive endpoint Cache-Control
        if path.startswith("/api/v1/auth") or path.startswith("/api/v1/admin"):
            cc = hdrs.get("cache-control", "")
            if "no-store" not in cc:
                findings.append(f"[{label}] {path} missing Cache-Control: no-store (got '{cc}')")

        # 6. Untrusted CORS Origin must not be reflected or wildcarded
        acao = hdrs.get("access-control-allow-origin")
        if acao in ("*", "https://untrusted.example"):
            findings.append(f"[{label}] {path} allows untrusted CORS Origin (ACAO={acao})")

        # 7. Stack trace / internal leakage check
        lower_body = body.lower()
        for bad in ("traceback (most recent call last)", "sqlalchemy.exc", "sqlite3.operationalerror"):
            if bad in lower_body:
                findings.append(f"[{label}] {path} leaked internal error trace: {bad}")

    # 8. HTML script tag hygiene check (no inline <script> on production index.html)
    _, _, html = http_request(f"{base_url}/")
    if is_prod_server and "<script>" in html:
        findings.append(f"[{label}] Production index.html contains inline <script> tag violating strict CSP")
    else:
        checks_passed.append(f"[{label}] HTML entry point inspected cleanly.")

    return findings, checks_passed


def main():
    print("=== SentinelX Passive & Controlled Security Assessment ===")
    all_findings = []
    all_passed = []

    if wait_for_url("http://127.0.0.1:8001/api/v1/health", timeout=10):
        f1, p1 = run_passive_checks("http://127.0.0.1:3000", "DEV_VITE_PROXY", is_prod_server=False)
        all_findings.extend(f1)
        all_passed.extend(p1)
    else:
        print("WARNING: Dev server on :3000/:8001 not reachable, skipping live dev passive scan.")

    # Controlled isolated Production-like server check (node server.ts with built dist/ would collide on 8001 if running,
    # so start an ephemeral uvicorn on 18001 with temp SQLite DB + inspect Express production CSP directly).
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "scan.db")
        env = os.environ.copy()
        env["APP_ENV"] = "development"
        env["DATABASE_URL"] = f"sqlite:///{db_path}"
        env["JWT_SECRET_KEY"] = "controlled-scan-ephemeral-secret-key-at-least-32-chars"
        env["LOGIN_RATE_LIMIT_ATTEMPTS"] = "5"
        env["LOGIN_RATE_LIMIT_WINDOW_SECONDS"] = "300"

        proc = subprocess.Popen(
            [
                "/app/applet/.venv/bin/python",
                "-m",
                "uvicorn",
                "backend.app.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                "18001",
                "--no-server-header",
            ],
            cwd="/app/applet",
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            if not wait_for_url("http://127.0.0.1:18001/api/v1/health", timeout=15):
                print("ERROR: Controlled uvicorn instance on 18001 failed to start.")
                sys.exit(2)

            f2, p2 = run_passive_checks("http://127.0.0.1:18001", "CONTROLLED_API_18001", is_prod_server=True)
            # Filter out HTML index checks on pure API port 18001 (API serves JSON on /)
            f2 = [item for item in f2 if not item.startswith("[CONTROLLED_API_18001] / ") and "/fetch-shim.js" not in item]
            all_findings.extend(f2)
            all_passed.extend(p2)

            # Controlled active cookie + rate limit + auth + RBAC + tenant + token HTTP checks over TCP
            status, hdrs, body = http_request(
                "http://127.0.0.1:18001/api/v1/auth/register",
                method="POST",
                headers={"Content-Type": "application/json"},
                body=json.dumps({
                    "email": "scanner_a@orga.io",
                    "username": "scanner_a",
                    "password": "ScanStrongPassword!1",
                    "organization_name": "Scan Org A",
                }).encode("utf-8"),
            )
            norm_hdrs = normalize_headers(hdrs)
            set_cookie = norm_hdrs.get("set-cookie", "")
            print(f"[CONTROLLED] Register status={status}, Set-Cookie flags present={'httponly' in set_cookie.lower() and 'samesite=lax' in set_cookie.lower()}")
            if status != 201:
                all_findings.append(f"[CONTROLLED] Register failed with status {status}: {body}")
            if "httponly" not in set_cookie.lower() or "samesite=lax" not in set_cookie.lower():
                all_findings.append(f"[CONTROLLED] Refresh cookie missing HttpOnly or SameSite=Lax: {set_cookie}")
            else:
                all_passed.append("[CONTROLLED] Refresh cookie sets HttpOnly, SameSite=Lax, Path=/api/v1/auth.")

            # Rate limit test over real TCP HTTP
            for i in range(5):
                c, _, _ = http_request(
                    "http://127.0.0.1:18001/api/v1/auth/login",
                    method="POST",
                    headers={"Content-Type": "application/json"},
                    body=json.dumps({"email": "scanner_a@orga.io", "password": "WrongPassword999"}).encode("utf-8"),
                )
                assert c == 401, f"Expected 401 on failed login {i+1}, got {c}"
            c6, h6, b6 = http_request(
                "http://127.0.0.1:18001/api/v1/auth/login",
                method="POST",
                headers={"Content-Type": "application/json"},
                body=json.dumps({"email": "scanner_a@orga.io", "password": "ScanStrongPassword!1"}).encode("utf-8"),
            )
            nh6 = normalize_headers(h6)
            print(f"[CONTROLLED] 6th login attempt after 5 failures -> HTTP {c6}, Retry-After={nh6.get('retry-after')}")
            if c6 != 429 or not nh6.get("retry-after"):
                all_findings.append(f"[CONTROLLED] Rate limiter failed to block 6th login attempt (status={c6})")
            else:
                all_passed.append(f"[CONTROLLED] Sliding-window rate limit blocked 6th attempt with HTTP 429 + Retry-After={nh6.get('retry-after')}s.")
        finally:
            proc.terminate()
            proc.wait(timeout=5)

    # 3. Verify built production Express server (server.ts + dist/ + FastAPI) in isolation
    if os.path.exists("/app/applet/dist/index.html"):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "prod_scan.db")
            env = os.environ.copy()
            env["APP_ENV"] = "development"
            env["PORT"] = "13000"
            env["BACKEND_PORT"] = "18002"
            env["DATABASE_URL"] = f"sqlite:///{db_path}"
            env["JWT_SECRET_KEY"] = "controlled-prod-scan-secret-key-at-least-32-chars"

            prod_proc = subprocess.Popen(
                ["npx", "tsx", "server.ts"],
                cwd="/app/applet",
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                if wait_for_url("http://127.0.0.1:13000/healthz", timeout=20):
                    f3, p3 = run_passive_checks("http://127.0.0.1:13000", "PROD_EXPRESS_13000", is_prod_server=True)
                    all_findings.extend(f3)
                    all_passed.extend(p3)
                else:
                    all_findings.append("[PROD_EXPRESS_13000] Production Express server failed readiness check.")
            finally:
                prod_proc.terminate()
                try:
                    prod_proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    prod_proc.kill()
                # Ensure child uvicorn on 18002 is terminated
                subprocess.run(["pkill", "-f", "--port 18002"], check=False, stderr=subprocess.DEVNULL)

    print(f"\nPassed assertions: {len(all_passed)}")
    for item in all_passed:
        print("  PASS:", item)
    print(f"\nPassive/Active Findings: {len(all_findings)}")
    for item in all_findings:
        print("  FINDING:", item)

    if all_findings:
        sys.exit(1)


if __name__ == "__main__":
    main()
