"""Authentication and Role-Based Authorization Framework for SentinelOps AI.

Enforces an explicit server-side authorization matrix across API resources:
Resource             Read                  Modify
Events               Org Analyst/Viewer    Org Analyst/Admin
Alerts               Org Analyst/Viewer    Org Analyst/Admin
Incidents            Org Analyst/Viewer    Org Analyst/Admin
Notes                Org Analyst/Viewer    Org Analyst/Admin
Reports              Org Analyst/Viewer    Org Analyst/Admin
AI Investigation     Org Analyst           Org Analyst/Admin
Incident Audit       Org Analyst           System / Audit Trail
Global Audit Logs    Admin ONLY            Immutable
Users / System Cfg   Admin ONLY            Admin ONLY

Supports:
- Signed HS256 JWT access tokens with org_id tenant binding and typ verification
- Automated test-mode headers (APP_ENV=testing only; rejected in development & production)
"""

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import uuid
from typing import Any, Callable, Dict, Optional, Set
from fastapi import Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, Field

from backend.app.core.config import settings
from backend.app.core.logging import logger
from backend.app.models.auth import DEFAULT_ORGANIZATION_ID

# Role Definition & Permissions
ROLE_PERMISSIONS: Dict[str, Set[str]] = {
    "admin": {
        "events:read",
        "events:write",
        "alerts:read",
        "alerts:modify",
        "incidents:read",
        "incidents:write",
        "notes:read",
        "notes:write",
        "notes:delete",
        "reports:read",
        "reports:write",
        "ai:investigate",
        "audit:read",
        "audit:read_global",
        "users:manage",
        "system:configure",
        "admin:manage",
        "*",
    },
    "lead_analyst": {
        "events:read",
        "events:write",
        "alerts:read",
        "alerts:modify",
        "incidents:read",
        "incidents:write",
        "notes:read",
        "notes:write",
        "notes:delete",
        "reports:read",
        "reports:write",
        "ai:investigate",
        "audit:read",
    },
    "soc_analyst": {
        "events:read",
        "events:write",
        "alerts:read",
        "alerts:modify",
        "incidents:read",
        "incidents:write",
        "notes:read",
        "notes:write",
        "notes:delete",
        "reports:read",
        "reports:write",
        "ai:investigate",
        "audit:read",
    },
    "analyst": {
        "events:read",
        "events:write",
        "alerts:read",
        "alerts:modify",
        "incidents:read",
        "incidents:write",
        "notes:read",
        "notes:write",
        "notes:delete",
        "reports:read",
        "reports:write",
        "ai:investigate",
        "audit:read",
    },
    "system": {
        "events:read",
        "alerts:read",
        "alerts:modify",
        "incidents:write",
        "audit:read",
    },
    "viewer": {
        "events:read",
        "alerts:read",
        "incidents:read",
        "notes:read",
        "reports:read",
    },
}


class AuthUser(BaseModel):
    """Authenticated user context containing identity, role, organization tenant, and scopes."""

    user_id: Optional[str] = None
    username: str
    role: str = "soc_analyst"
    email: Optional[str] = None
    organization_id: str = DEFAULT_ORGANIZATION_ID
    permissions: Set[str] = Field(default_factory=set)

    def has_permission(self, permission: str) -> bool:
        """Evaluates whether the user holds the requested permission or superuser scope."""
        if "*" in self.permissions or self.role.lower() == "admin":
            return True
        return permission in self.permissions


def _b64_url_encode(data: bytes) -> str:
    """Encodes bytes to URL-safe base64 without padding."""
    return base64.urlsafe_b64encode(data).decode("utf-8").rstrip("=")


def _b64_url_decode(s: str) -> bytes:
    """Decodes URL-safe base64 string with padding restoration."""
    padding = "=" * (4 - (len(s) % 4)) if len(s) % 4 != 0 else ""
    return base64.urlsafe_b64decode(s + padding)


def create_access_token(
    payload: Dict[str, Any],
    expires_delta: Optional[timedelta] = None,
) -> str:
    """Creates a signed HS256 JWT access token without third-party dependencies."""
    now = datetime.now(timezone.utc)
    expire = now + (expires_delta or timedelta(minutes=settings.access_token_expire_minutes))

    header = {"alg": "HS256", "typ": "JWT"}
    body = {
        **payload,
        "typ": payload.get("typ", "access"),
        "jti": payload.get("jti", str(uuid.uuid4())),
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
    }

    encoded_header = _b64_url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    encoded_body = _b64_url_encode(json.dumps(body, separators=(",", ":")).encode("utf-8"))

    signing_input = f"{encoded_header}.{encoded_body}".encode("utf-8")
    signature = hmac.new(
        settings.jwt_secret_key.encode("utf-8"),
        signing_input,
        hashlib.sha256,
    ).digest()

    encoded_sig = _b64_url_encode(signature)
    return f"{encoded_header}.{encoded_body}.{encoded_sig}"


def decode_access_token(token: str) -> Dict[str, Any]:
    """Validates signature, type, and expiration claims of an HS256 JWT."""
    parts = token.split(".")
    if len(parts) != 3:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed authentication token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    encoded_header, encoded_body, encoded_sig = parts
    signing_input = f"{encoded_header}.{encoded_body}".encode("utf-8")

    try:
        header = json.loads(_b64_url_decode(encoded_header).decode("utf-8"))
        if header.get("alg") != "HS256":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Unsupported token signing algorithm.",
                headers={"WWW-Authenticate": "Bearer"},
            )
    except HTTPException:
        raise
    except Exception as err:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed token header.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from err

    expected_sig = hmac.new(
        settings.jwt_secret_key.encode("utf-8"),
        signing_input,
        hashlib.sha256,
    ).digest()

    try:
        provided_sig = _b64_url_decode(encoded_sig)
    except Exception as err:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token signature.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from err

    if not hmac.compare_digest(expected_sig, provided_sig):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token signature.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        body = json.loads(_b64_url_decode(encoded_body).decode("utf-8"))
    except Exception as err:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unparseable token payload.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from err

    if body.get("typ") not in (None, "access"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token type for Bearer authentication.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    exp = body.get("exp")
    if exp is not None and datetime.now(timezone.utc).timestamp() > float(exp):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token has expired.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return body


def get_current_user(
    request: Request,
    authorization: Optional[str] = Header(None),
    x_actor_role: Optional[str] = Header(None),
    x_actor_name: Optional[str] = Header(None),
    x_org_id: Optional[str] = Header(None),
) -> AuthUser:
    """Extracts and authenticates the requesting actor.

    - Requires a valid signed HS256 JWT Bearer token in development and production.
    - Static development tokens ('token-*'), arbitrary X-Actor-* headers, and unauthenticated
      defaults are strictly rejected in development and production, and enabled only inside
      isolated automated unit tests (APP_ENV=testing).
    """
    # 1. Bearer Token Check
    if authorization:
        parts = authorization.strip().split()
        if len(parts) != 2 or parts[0].lower() != "bearer":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid Authorization header format. Expected 'Bearer <token>'.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        token = parts[1].strip()

        if token.startswith("token-"):
            if not settings.allow_test_header_auth:
                msg = (
                    "Static development tokens are not permitted in production."
                    if settings.is_production
                    else "Static development tokens are not permitted."
                )
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail=msg,
                    headers={"WWW-Authenticate": "Bearer"},
                )
            role_hint = token.replace("token-", "").lower()
            role = role_hint if role_hint in ROLE_PERMISSIONS else "viewer"
            username = f"{role}_user"
            perms = ROLE_PERMISSIONS.get(role, set())
            return AuthUser(
                username=username,
                role=role,
                organization_id=(x_org_id or DEFAULT_ORGANIZATION_ID).strip(),
                permissions=perms,
            )

        # Standard signed JWT token verification
        claims = decode_access_token(token)
        username = claims.get("sub") or claims.get("username") or "authenticated_user"
        role = str(claims.get("role", "soc_analyst")).lower()
        if role not in ROLE_PERMISSIONS:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication token contains an unrecognized role.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        org_id = str(claims.get("org_id") or DEFAULT_ORGANIZATION_ID).strip()
        perms = ROLE_PERMISSIONS.get(role, set())
        return AuthUser(
            user_id=claims.get("uid"),
            username=username,
            role=role,
            email=claims.get("email"),
            organization_id=org_id,
            permissions=perms,
        )

    # 2. Explicit Role / Actor Header (Isolated automated testing only)
    if x_actor_role or x_actor_name:
        if not settings.allow_test_header_auth:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required. Identity headers are not permitted without a valid Bearer token.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        role = (x_actor_role or "soc_analyst").lower()
        if role not in ROLE_PERMISSIONS:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden: Unknown actor role '{x_actor_role}'.",
            )
        username = (x_actor_name or f"{role}_user").strip()
        perms = ROLE_PERMISSIONS.get(role, set())
        return AuthUser(
            username=username,
            role=role,
            organization_id=(x_org_id or DEFAULT_ORGANIZATION_ID).strip(),
            permissions=perms,
        )

    # 3. Require explicit authentication in both development and production
    if not settings.allow_test_header_auth:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Please sign in and provide a valid Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # 4. Isolated automated test suite default actor (APP_ENV=testing only)
    default_role = "soc_analyst"
    return AuthUser(
        username="soc_analyst",
        role=default_role,
        organization_id=DEFAULT_ORGANIZATION_ID,
        permissions=ROLE_PERMISSIONS.get(default_role, set()),
    )


def require_permission(permission: str) -> Callable[..., AuthUser]:
    """Factory creating a FastAPI dependency that enforces a specific permission."""

    def dependency(
        current_user: AuthUser = Depends(get_current_user),
        request: Request = None,  # type: ignore[assignment]
    ) -> AuthUser:
        if not current_user.has_permission(permission):
            path = request.url.path if request else "unknown"
            method = request.method if request else "UNKNOWN"
            logger.warning(
                "Access denied for user '%s' [role: %s] requesting permission '%s' on %s %s",
                current_user.username,
                current_user.role,
                permission,
                method,
                path,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access forbidden: User '{current_user.username}' with role '{current_user.role}' lacks required permission '{permission}'.",
            )
        return current_user

    return dependency
