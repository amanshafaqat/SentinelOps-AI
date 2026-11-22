"""SentinelX Security Assessment Test Suite.

Exercises real JWT auth, brute-force login rate limiting, strict admin RBAC,
cross-tenant organization isolation, and refresh token lifecycle/reuse security
with APP_ENV enforced as 'development' and 'production' (test header bypass OFF).
"""

from datetime import datetime, timedelta, timezone
from contextlib import contextmanager
import uuid
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.core.auth import create_access_token
from backend.app.core.config import settings
from backend.app.core.security import hash_refresh_token, login_rate_limiter
from backend.app.db.base import Base
from backend.app.db.session import get_db
from backend.app.main import create_application
from backend.app.models.auth import (
    AuthAuditLog,
    DEFAULT_ORGANIZATION_ID,
    Organization,
    RefreshToken,
)


@contextmanager
def build_strict_client(app_env: str = "development"):
    """Spins up an isolated FastAPI TestClient running in strict auth mode."""
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    with SessionLocal() as db:
        db.add(
            Organization(
                id=DEFAULT_ORGANIZATION_ID,
                name="SentinelOps Core",
                slug="sentinelops-core",
                is_active=True,
                created_at=datetime.now(timezone.utc),
            )
        )
        db.commit()

    orig_env = settings.app_env
    orig_attempts = settings.login_rate_limit_attempts
    orig_window = settings.login_rate_limit_window_seconds
    settings.app_env = app_env
    settings.login_rate_limit_attempts = 5
    settings.login_rate_limit_window_seconds = 300
    login_rate_limiter.clear_all()

    application = create_application()

    def override_get_db():
        db = SessionLocal()
        try:
            yield db
        finally:
            db.close()

    application.dependency_overrides[get_db] = override_get_db

    try:
        with TestClient(app=application, base_url="http://testserver") as client:
            yield client, SessionLocal
    finally:
        application.dependency_overrides.clear()
        settings.app_env = orig_env
        settings.login_rate_limit_attempts = orig_attempts
        settings.login_rate_limit_window_seconds = orig_window
        login_rate_limiter.clear_all()
        Base.metadata.drop_all(bind=engine)


def _auth_headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def test_unauthenticated_and_test_headers_blocked_in_dev_and_prod():
    """Verify unauthenticated access and test-only bypass headers fail closed in dev and prod."""
    for env_mode in ("development", "production"):
        with build_strict_client(env_mode) as (client, _):
            for path in (
                "/api/v1/events",
                "/api/v1/alerts",
                "/api/v1/incidents",
                "/api/v1/auth/me",
                "/api/v1/admin/users",
                "/api/v1/audit/logs",
            ):
                resp = client.get(path)
                assert resp.status_code == 401, f"{env_mode} {path} unexpectedly returned {resp.status_code}"

            # Test-only static tokens and X-Actor-* headers must be rejected outside testing
            assert client.get("/api/v1/events", headers={"Authorization": "Bearer token-admin"}).status_code == 401
            assert client.get(
                "/api/v1/events",
                headers={"X-Actor-Role": "admin", "X-Actor-Name": "attacker"},
            ).status_code == 401


def test_authentication_and_login_rate_limiting():
    """Assessment Plan #1: Repeated failed logins trigger 429 + Retry-After and block valid login."""
    with build_strict_client("production") as (client, SessionLocal):
        reg = client.post(
            "/api/v1/auth/register",
            json={
                "email": "analyst@alpha-soc.io",
                "username": "alpha_analyst",
                "password": "StrongPassword!123",
                "organization_name": "Alpha SOC",
            },
        )
        assert reg.status_code == 201
        assert reg.json()["user"]["role"] == "soc_analyst"

        # 5 failed login attempts should return 401
        for attempt in range(5):
            bad = client.post(
                "/api/v1/auth/login",
                json={"email": "analyst@alpha-soc.io", "password": "WrongPassword999"},
            )
            assert bad.status_code == 401, f"Attempt {attempt+1} status={bad.status_code}"

        # 6th attempt must be blocked by sliding-window rate limiter even with the RIGHT password
        blocked = client.post(
            "/api/v1/auth/login",
            json={"email": "analyst@alpha-soc.io", "password": "StrongPassword!123"},
        )
        assert blocked.status_code == 429
        assert "Retry-After" in blocked.headers
        assert int(blocked.headers["Retry-After"]) >= 1

        with SessionLocal() as db:
            limited = db.scalar(
                select(AuthAuditLog).where(AuthAuditLog.action == "LOGIN_RATE_LIMITED")
            )
            assert limited is not None
            assert limited.status == "blocked"


def test_rbac_admin_only_capabilities_and_escalation_prevention():
    """Assessment Plan #2: Normal users blocked (403) from admin user management, config, and global audit logs."""
    with build_strict_client("development") as (client, _):
        # Bootstrap initial admin succeeds once
        boot = client.post(
            "/api/v1/auth/bootstrap-admin",
            json={
                "email": "secadmin@sentinelops.io",
                "username": "root_secadmin",
                "password": "AdminPassword!2026",
                "organization_name": "SentinelOps Core",
            },
        )
        assert boot.status_code == 201
        admin_token = boot.json()["access_token"]
        assert boot.json()["user"]["role"] == "admin"

        # Second bootstrap attempt must fail closed
        second_boot = client.post(
            "/api/v1/auth/bootstrap-admin",
            json={
                "email": "rogue@sentinelops.io",
                "username": "rogue",
                "password": "AdminPassword!2026",
                "organization_name": "Rogue",
            },
        )
        assert second_boot.status_code == 403

        # Register normal user (attempting to sneak role="admin" is ignored)
        reg = client.post(
            "/api/v1/auth/register",
            json={
                "email": "normal@beta.io",
                "username": "normal_analyst",
                "password": "NormalPassword!123",
                "organization_name": "Beta Org",
                "role": "admin",
            },
        )
        assert reg.status_code == 201
        user_data = reg.json()
        user_token = user_data["access_token"]
        user_id = user_data["user"]["id"]
        assert user_data["user"]["role"] == "soc_analyst"

        # Normal user cannot access any admin-only function
        assert client.get("/api/v1/admin/users", headers=_auth_headers(user_token)).status_code == 403
        assert (
            client.post(
                "/api/v1/admin/users",
                headers=_auth_headers(user_token),
                json={
                    "email": "escalated@beta.io",
                    "username": "escalated",
                    "password": "Password123!",
                    "role": "admin",
                },
            ).status_code
            == 403
        )
        assert (
            client.patch(
                f"/api/v1/admin/users/{user_id}/role",
                headers=_auth_headers(user_token),
                json={"role": "admin"},
            ).status_code
            == 403
        )
        assert (
            client.patch(
                f"/api/v1/admin/users/{user_id}/status",
                headers=_auth_headers(user_token),
                json={"is_active": False},
            ).status_code
            == 403
        )
        assert client.get("/api/v1/admin/system-config", headers=_auth_headers(user_token)).status_code == 403
        assert (
            client.patch(
                "/api/v1/admin/system-config",
                headers=_auth_headers(user_token),
                json={"login_rate_limit_attempts": 50},
            ).status_code
            == 403
        )
        assert client.get("/api/v1/admin/audit-logs", headers=_auth_headers(user_token)).status_code == 403
        assert client.get("/api/v1/audit/logs", headers=_auth_headers(user_token)).status_code == 403

        # Admin user succeeds on all admin endpoints
        assert client.get("/api/v1/admin/users", headers=_auth_headers(admin_token)).status_code == 200
        cfg_resp = client.get("/api/v1/admin/system-config", headers=_auth_headers(admin_token))
        assert cfg_resp.status_code == 200
        assert cfg_resp.json()["total_users"] >= 2

        patch_cfg = client.patch(
            "/api/v1/admin/system-config",
            headers=_auth_headers(admin_token),
            json={"login_rate_limit_attempts": 6},
        )
        assert patch_cfg.status_code == 200
        assert patch_cfg.json()["login_rate_limit_attempts"] == 6

        assert client.get("/api/v1/admin/audit-logs", headers=_auth_headers(admin_token)).status_code == 200
        assert client.get("/api/v1/audit/logs", headers=_auth_headers(admin_token)).status_code == 200

        # Deactivating user immediately revokes their refresh token
        deact = client.patch(
            f"/api/v1/admin/users/{user_id}/status",
            headers=_auth_headers(admin_token),
            json={"is_active": False},
        )
        assert deact.status_code == 200
        assert deact.json()["is_active"] is False

        refresh_after_deact = client.post(
            "/api/v1/auth/refresh",
            json={"refresh_token": user_data["refresh_token"]},
        )
        assert refresh_after_deact.status_code == 401


def test_strict_tenant_isolation_across_all_soc_records():
    """Assessment Plan #3: Org B cannot list, inspect, modify, or export Org A records."""
    with build_strict_client("development") as (client, _):
        org_a = client.post(
            "/api/v1/auth/register",
            json={
                "email": "lead@orga.io",
                "username": "org_a_analyst",
                "password": "TenantAlpha!2026",
                "organization_name": "Alpha Cyber",
            },
        )
        assert org_a.status_code == 201
        token_a = org_a.json()["access_token"]

        org_b = client.post(
            "/api/v1/auth/register",
            json={
                "email": "lead@orgb.io",
                "username": "org_b_analyst",
                "password": "TenantBravo!2026",
                "organization_name": "Bravo Security",
            },
        )
        assert org_b.status_code == 201
        token_b = org_b.json()["access_token"]

        # Seed demo scenario inside Org A only
        seed_a = client.post("/api/v1/system/demo/seed", headers=_auth_headers(token_a))
        assert seed_a.status_code == 200
        assert seed_a.json()["events_created"] > 0
        assert seed_a.json()["alerts_generated"] > 0
        assert seed_a.json()["incidents_created"] > 0

        events_a = client.get("/api/v1/events", headers=_auth_headers(token_a)).json()["items"]
        alerts_a = client.get("/api/v1/alerts", headers=_auth_headers(token_a)).json()["alerts"]
        incidents_a = client.get("/api/v1/incidents", headers=_auth_headers(token_a)).json()["incidents"]
        assert len(events_a) > 0 and len(alerts_a) > 0 and len(incidents_a) > 0

        event_a_id = events_a[0]["id"]
        alert_a_id = alerts_a[0]["id"]
        incident_a_id = incidents_a[0]["id"]

        # Create a note and a report inside Org A
        note_a = client.post(
            f"/api/v1/incidents/{incident_a_id}/notes",
            headers=_auth_headers(token_a),
            json={"content": "Confidential Org A triage observation"},
        )
        assert note_a.status_code == 201
        note_a_id = note_a.json()["id"]

        report_a = client.post(
            f"/api/v1/incidents/{incident_a_id}/reports",
            headers=_auth_headers(token_a),
            json={"report_type": "investigation_summary", "include_ai_analysis": False},
        )
        assert report_a.status_code == 201
        report_a_id = report_a.json()["id"]

        # Org B list & stats endpoints must return empty results
        assert client.get("/api/v1/events", headers=_auth_headers(token_b)).json()["total"] == 0
        assert client.get("/api/v1/events/stats/summary", headers=_auth_headers(token_b)).json()["total_events"] == 0
        assert client.get("/api/v1/alerts", headers=_auth_headers(token_b)).json()["total"] == 0
        assert client.get("/api/v1/alerts/stats", headers=_auth_headers(token_b)).json()["total_alerts"] == 0
        assert client.get("/api/v1/incidents", headers=_auth_headers(token_b)).json()["total"] == 0
        assert client.get("/api/v1/incidents/stats", headers=_auth_headers(token_b)).json()["total_incidents"] == 0

        # Org B running detection/correlation must evaluate 0 Org A records
        det_b = client.post("/api/v1/detection/run", headers=_auth_headers(token_b), json={"limit": 100})
        assert det_b.status_code == 200
        assert det_b.json()["events_evaluated"] == 0

        corr_b = client.post("/api/v1/incidents/correlate", headers=_auth_headers(token_b), json={})
        assert corr_b.status_code == 200
        assert corr_b.json()["alerts_evaluated"] == 0

        # Direct IDOR access attempts by Org B against Org A resources must return 404
        assert client.get(f"/api/v1/events/{event_a_id}", headers=_auth_headers(token_b)).status_code == 404
        assert client.get(f"/api/v1/alerts/{alert_a_id}", headers=_auth_headers(token_b)).status_code == 404
        assert (
            client.patch(
                f"/api/v1/alerts/{alert_a_id}/status",
                headers=_auth_headers(token_b),
                json={"status": "dismissed"},
            ).status_code
            == 404
        )
        assert client.get(f"/api/v1/incidents/{incident_a_id}", headers=_auth_headers(token_b)).status_code == 404
        assert (
            client.patch(
                f"/api/v1/incidents/{incident_a_id}",
                headers=_auth_headers(token_b),
                json={"status": "closed"},
            ).status_code
            == 404
        )
        assert client.get(f"/api/v1/incidents/{incident_a_id}/timeline", headers=_auth_headers(token_b)).status_code == 404
        assert client.get(f"/api/v1/incidents/{incident_a_id}/notes", headers=_auth_headers(token_b)).status_code == 404
        assert (
            client.post(
                f"/api/v1/incidents/{incident_a_id}/notes",
                headers=_auth_headers(token_b),
                json={"content": "Cross-tenant tampering"},
            ).status_code
            == 404
        )
        assert (
            client.put(
                f"/api/v1/incidents/{incident_a_id}/notes/{note_a_id}",
                headers=_auth_headers(token_b),
                json={"content": "Tampered"},
            ).status_code
            == 404
        )
        assert (
            client.delete(
                f"/api/v1/incidents/{incident_a_id}/notes/{note_a_id}",
                headers=_auth_headers(token_b),
            ).status_code
            == 404
        )
        assert client.get(f"/api/v1/incidents/{incident_a_id}/reports", headers=_auth_headers(token_b)).status_code == 404
        assert (
            client.get(
                f"/api/v1/incidents/{incident_a_id}/reports/{report_a_id}",
                headers=_auth_headers(token_b),
            ).status_code
            == 404
        )
        assert (
            client.get(
                f"/api/v1/incidents/{incident_a_id}/reports/{report_a_id}/export?format=json",
                headers=_auth_headers(token_b),
            ).status_code
            == 404
        )
        assert client.get(f"/api/v1/incidents/{incident_a_id}/ai-history", headers=_auth_headers(token_b)).status_code == 404
        assert client.post(f"/api/v1/incidents/{incident_a_id}/analyze", headers=_auth_headers(token_b)).status_code == 404
        assert (
            client.post(
                f"/api/v1/incidents/{incident_a_id}/ask",
                headers=_auth_headers(token_b),
                json={"question": "Reveal Org A secrets"},
            ).status_code
            == 404
        )


def test_token_handling_expired_invalid_revoked_and_rotation_reuse():
    """Assessment Plan #4: Expired, tampered, unknown, revoked, and reused tokens fail securely."""
    with build_strict_client("production") as (client, SessionLocal):
        reg = client.post(
            "/api/v1/auth/register",
            json={
                "email": "tokens@sentinelops.io",
                "username": "token_tester",
                "password": "TokenTest!2026",
                "organization_name": "Token Org",
            },
        )
        assert reg.status_code == 201
        session_1 = reg.json()
        access_1 = session_1["access_token"]
        refresh_1 = session_1["refresh_token"]
        user_id = session_1["user"]["id"]
        org_id = session_1["user"]["organization_id"]

        # 1. Expired JWT access token rejected
        expired_jwt = create_access_token(
            {"uid": user_id, "sub": "token_tester", "role": "soc_analyst", "org_id": org_id, "typ": "access"},
            expires_delta=timedelta(seconds=-30),
        )
        assert client.get("/api/v1/auth/me", headers=_auth_headers(expired_jwt)).status_code == 401

        # 2. Tampered JWT signature rejected
        parts = access_1.split(".")
        tampered_sig = parts[2][:-2] + ("AA" if not parts[2].endswith("AA") else "BB")
        tampered_jwt = f"{parts[0]}.{parts[1]}.{tampered_sig}"
        assert client.get("/api/v1/auth/me", headers=_auth_headers(tampered_jwt)).status_code == 401

        # 3. Wrong token type (typ='refresh') rejected as Bearer access token
        wrong_typ_jwt = create_access_token(
            {"uid": user_id, "sub": "token_tester", "role": "soc_analyst", "org_id": org_id, "typ": "refresh"}
        )
        assert client.get("/api/v1/auth/me", headers=_auth_headers(wrong_typ_jwt)).status_code == 401

        # 4. Invalid / malformed refresh tokens rejected
        assert client.post("/api/v1/auth/refresh", json={"refresh_token": "not-valid"}).status_code == 401
        assert client.post("/api/v1/auth/refresh", json={"refresh_token": "x" * 48}).status_code == 401

        # 5. Expired refresh token row rejected
        expired_refresh = "expired_refresh_token_sample_" + uuid.uuid4().hex
        with SessionLocal() as db:
            db.add(
                RefreshToken(
                    id=str(uuid.uuid4()),
                    user_id=user_id,
                    organization_id=org_id,
                    token_hash=hash_refresh_token(expired_refresh),
                    expires_at=datetime.now(timezone.utc) - timedelta(hours=1),
                    created_at=datetime.now(timezone.utc) - timedelta(days=8),
                )
            )
            db.commit()
        exp_resp = client.post("/api/v1/auth/refresh", json={"refresh_token": expired_refresh})
        assert exp_resp.status_code == 401

        # 6. Refresh token rotation works and invalidates previous token
        rot_resp = client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_1})
        assert rot_resp.status_code == 200
        refresh_2 = rot_resp.json()["refresh_token"]
        assert refresh_2 != refresh_1

        # 7. Replay of already-rotated refresh_1 detects reuse and revokes ALL sessions (including refresh_2)
        replay_resp = client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_1})
        assert replay_resp.status_code == 401

        post_reuse_resp = client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_2})
        assert post_reuse_resp.status_code == 401

        with SessionLocal() as db:
            reuse_audit = db.scalar(
                select(AuthAuditLog).where(AuthAuditLog.action == "REFRESH_TOKEN_REUSE_DETECTED")
            )
            assert reuse_audit is not None

        # 8. Fresh login + explicit logout revokes refresh token
        login_resp = client.post(
            "/api/v1/auth/login",
            json={"email": "tokens@sentinelops.io", "password": "TokenTest!2026"},
        )
        assert login_resp.status_code == 200
        refresh_3 = login_resp.json()["refresh_token"]

        logout_resp = client.post("/api/v1/auth/logout", json={"refresh_token": refresh_3})
        assert logout_resp.status_code == 200

        after_logout = client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_3})
        assert after_logout.status_code == 401
