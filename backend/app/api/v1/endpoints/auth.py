"""Authentication Endpoints: Registration, Login with Rate Limiting, Refresh Token Rotation, Logout & Profile."""

from datetime import datetime, timedelta, timezone
import re
import uuid
from typing import Optional
from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from backend.app.core.auth import (
    AuthUser,
    ROLE_PERMISSIONS,
    create_access_token,
    get_current_user,
)
from backend.app.core.config import settings
from backend.app.core.logging import logger
from backend.app.core.security import (
    generate_refresh_token,
    hash_password,
    hash_refresh_token,
    login_rate_limiter,
    slugify_org_name,
    validate_password_strength,
    verify_password,
)
from backend.app.db.session import get_db
from backend.app.models.auth import (
    AuthAuditLog,
    Organization,
    RefreshToken,
    User,
)
from backend.app.schemas.auth import (
    AuthConfigStatusResponse,
    AuthSessionResponse,
    BootstrapAdminRequest,
    LoginRequest,
    LogoutRequest,
    RefreshRequest,
    RegisterRequest,
    UserProfileResponse,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])

REFRESH_COOKIE_NAME = "sentinelops_refresh_token"
EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _normalize_email(email: str) -> str:
    cleaned = email.strip().lower()
    if not EMAIL_REGEX.match(cleaned):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Please provide a valid email address.",
        )
    return cleaned


def _get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _set_refresh_cookie(response: Response, raw_refresh: str, max_age_seconds: int) -> None:
    response.set_cookie(
        key=REFRESH_COOKIE_NAME,
        value=raw_refresh,
        httponly=True,
        secure=settings.auth_cookie_secure or settings.is_production,
        samesite="lax",
        path="/api/v1/auth",
        max_age=max_age_seconds,
    )


def _clear_refresh_cookie(response: Response) -> None:
    response.delete_cookie(
        key=REFRESH_COOKIE_NAME,
        path="/api/v1/auth",
        httponly=True,
        samesite="lax",
    )


def _record_auth_audit(
    db: Session,
    action: str,
    status_val: str,
    actor_email: Optional[str] = None,
    user_id: Optional[str] = None,
    organization_id: Optional[str] = None,
    client_ip: Optional[str] = None,
    details: Optional[str] = None,
) -> None:
    entry = AuthAuditLog(
        id=str(uuid.uuid4()),
        organization_id=organization_id,
        user_id=user_id,
        actor_email=actor_email,
        action=action,
        status=status_val,
        client_ip=client_ip,
        details=details,
        created_at=datetime.now(timezone.utc),
    )
    db.add(entry)
    db.commit()


def _create_unique_org(db: Session, org_name: str) -> Organization:
    base_slug = slugify_org_name(org_name)
    slug = base_slug
    suffix = 1
    while db.scalar(select(Organization).where(Organization.slug == slug)):
        suffix += 1
        slug = f"{base_slug}-{suffix}"
    org = Organization(
        id=str(uuid.uuid4()),
        name=org_name.strip(),
        slug=slug,
        is_active=True,
        created_at=datetime.now(timezone.utc),
    )
    db.add(org)
    db.flush()
    return org


def _issue_session(
    db: Session,
    user: User,
    org_name: str,
    request: Request,
    response: Response,
) -> AuthSessionResponse:
    now = datetime.now(timezone.utc)
    access_ttl_seconds = settings.access_token_expire_minutes * 60
    refresh_ttl_seconds = settings.refresh_token_expire_days * 86400

    access_token = create_access_token(
        {
            "uid": user.id,
            "sub": user.username,
            "email": user.email,
            "role": user.role,
            "org_id": user.organization_id,
            "typ": "access",
        },
        expires_delta=timedelta(seconds=access_ttl_seconds),
    )

    raw_refresh = generate_refresh_token()
    refresh_row = RefreshToken(
        id=str(uuid.uuid4()),
        user_id=user.id,
        organization_id=user.organization_id,
        token_hash=hash_refresh_token(raw_refresh),
        expires_at=now + timedelta(seconds=refresh_ttl_seconds),
        revoked_at=None,
        client_ip=_get_client_ip(request),
        user_agent=(request.headers.get("user-agent") or "")[:250],
        created_at=now,
    )
    db.add(refresh_row)
    db.commit()

    _set_refresh_cookie(response, raw_refresh, refresh_ttl_seconds)

    perms = sorted(list(ROLE_PERMISSIONS.get(user.role, set())))
    return AuthSessionResponse(
        access_token=access_token,
        refresh_token=raw_refresh,
        token_type="bearer",
        expires_in_seconds=access_ttl_seconds,
        user=UserProfileResponse(
            id=user.id,
            email=user.email,
            username=user.username,
            role=user.role,
            organization_id=user.organization_id,
            organization_name=org_name,
            is_active=user.is_active,
            permissions=perms,
            created_at=user.created_at.isoformat() if user.created_at else None,
        ),
    )


@router.get(
    "/status",
    response_model=AuthConfigStatusResponse,
    summary="Authentication Bootstrap Status",
)
def get_auth_status(db: Session = Depends(get_db)) -> AuthConfigStatusResponse:
    admin_count = db.scalar(select(func.count(User.id)).where(User.role == "admin")) or 0
    return AuthConfigStatusResponse(
        admin_setup_required=(admin_count == 0),
        password_min_length=10,
        login_rate_limit_attempts=settings.login_rate_limit_attempts,
        login_rate_limit_window_seconds=settings.login_rate_limit_window_seconds,
    )


@router.post(
    "/bootstrap-admin",
    response_model=AuthSessionResponse,
    status_code=status.HTTP_201_CREATED,
    summary="One-Time Initial Administrator Setup",
    description="Permits creating the first administrator only when no admin exists in the database.",
)
def bootstrap_admin(
    payload: BootstrapAdminRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> AuthSessionResponse:
    admin_count = db.scalar(select(func.count(User.id)).where(User.role == "admin")) or 0
    if admin_count > 0:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator account already initialized. Use standard login or ask an admin.",
        )

    email = _normalize_email(payload.email)
    pwd_err = validate_password_strength(payload.password)
    if pwd_err:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=pwd_err)

    existing = db.scalar(select(User).where(User.email == email))
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with that email already exists.",
        )

    org = _create_unique_org(db, payload.organization_name)
    user = User(
        id=str(uuid.uuid4()),
        email=email,
        username=payload.username.strip(),
        password_hash=hash_password(payload.password),
        role="admin",
        organization_id=org.id,
        is_active=True,
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    _record_auth_audit(
        db,
        action="ADMIN_BOOTSTRAP",
        status_val="success",
        actor_email=user.email,
        user_id=user.id,
        organization_id=org.id,
        client_ip=_get_client_ip(request),
        details=f"Initial administrator initialized for organization '{org.name}'.",
    )

    return _issue_session(db, user, org.name, request, response)


@router.post(
    "/register",
    response_model=AuthSessionResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register Organization Account",
    description="Creates a new tenant organization and standard SOC analyst user account.",
)
def register(
    payload: RegisterRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> AuthSessionResponse:
    email = _normalize_email(payload.email)
    pwd_err = validate_password_strength(payload.password)
    if pwd_err:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=pwd_err)

    existing = db.scalar(select(User).where(User.email == email))
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email address is already registered.",
        )

    org = _create_unique_org(db, payload.organization_name)
    # Public self-registration strictly grants standard workspace role (never admin)
    user = User(
        id=str(uuid.uuid4()),
        email=email,
        username=payload.username.strip(),
        password_hash=hash_password(payload.password),
        role="soc_analyst",
        organization_id=org.id,
        is_active=True,
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    _record_auth_audit(
        db,
        action="USER_REGISTERED",
        status_val="success",
        actor_email=user.email,
        user_id=user.id,
        organization_id=org.id,
        client_ip=_get_client_ip(request),
        details=f"Registered standard analyst account in organization '{org.name}'.",
    )

    return _issue_session(db, user, org.name, request, response)


@router.post(
    "/login",
    response_model=AuthSessionResponse,
    status_code=status.HTTP_200_OK,
    summary="Authenticate User",
    description="Authenticates email and password with sliding-window brute-force rate limiting.",
)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> AuthSessionResponse:
    client_ip = _get_client_ip(request)
    normalized_email = payload.email.strip().lower()
    rate_keys = [f"email:{normalized_email}", f"ip:{client_ip}:email:{normalized_email}"]

    blocked, retry_after = login_rate_limiter.check_blocked(
        rate_keys,
        max_attempts=settings.login_rate_limit_attempts,
        window_seconds=settings.login_rate_limit_window_seconds,
    )
    if blocked:
        _record_auth_audit(
            db,
            action="LOGIN_RATE_LIMITED",
            status_val="blocked",
            actor_email=normalized_email,
            client_ip=client_ip,
            details=f"Exceeded {settings.login_rate_limit_attempts} failed attempts within {settings.login_rate_limit_window_seconds}s.",
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many failed login attempts. Try again in {retry_after} seconds.",
            headers={"Retry-After": str(retry_after)},
        )

    user = db.scalar(
        select(User)
        .options(joinedload(User.organization))
        .where(User.email == normalized_email)
    )

    if not user or not verify_password(payload.password, user.password_hash):
        login_rate_limiter.record_failure(rate_keys)
        _record_auth_audit(
            db,
            action="LOGIN_FAILED",
            status_val="failure",
            actor_email=normalized_email,
            user_id=user.id if user else None,
            organization_id=user.organization_id if user else None,
            client_ip=client_ip,
            details="Invalid email or password supplied.",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user.is_active:
        _record_auth_audit(
            db,
            action="LOGIN_DISABLED_ACCOUNT",
            status_val="blocked",
            actor_email=user.email,
            user_id=user.id,
            organization_id=user.organization_id,
            client_ip=client_ip,
            details="Attempted login to deactivated account.",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is deactivated. Contact an administrator.",
        )

    login_rate_limiter.reset(rate_keys)
    org_name = user.organization.name if user.organization else "Workspace"

    _record_auth_audit(
        db,
        action="LOGIN_SUCCESS",
        status_val="success",
        actor_email=user.email,
        user_id=user.id,
        organization_id=user.organization_id,
        client_ip=client_ip,
        details=f"Authenticated session issued for role '{user.role}'.",
    )

    return _issue_session(db, user, org_name, request, response)


@router.post(
    "/refresh",
    response_model=AuthSessionResponse,
    status_code=status.HTTP_200_OK,
    summary="Rotate Refresh Token & Issue Access Token",
    description="Validates refresh token expiration/revocation, enforces rotation, and detects replay reuse.",
)
def refresh_session(
    request: Request,
    response: Response,
    payload: Optional[RefreshRequest] = None,
    sentinelops_refresh_token: Optional[str] = Cookie(default=None),
    db: Session = Depends(get_db),
) -> AuthSessionResponse:
    raw_token = (payload.refresh_token if payload and payload.refresh_token else None) or sentinelops_refresh_token
    if not raw_token or len(raw_token.strip()) < 16:
        _clear_refresh_cookie(response)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token missing or invalid.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token_digest = hash_refresh_token(raw_token.strip())
    token_row = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == token_digest))

    if not token_row:
        _clear_refresh_cookie(response)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    now = datetime.now(timezone.utc)
    if token_row.revoked_at is not None:
        # Replay / reuse of a revoked refresh token: revoke all active sessions for this user
        active_tokens = db.scalars(
            select(RefreshToken).where(
                RefreshToken.user_id == token_row.user_id,
                RefreshToken.revoked_at.is_(None),
            )
        ).all()
        for active in active_tokens:
            active.revoked_at = now
        db.commit()
        _clear_refresh_cookie(response)
        _record_auth_audit(
            db,
            action="REFRESH_TOKEN_REUSE_DETECTED",
            status_val="blocked",
            user_id=token_row.user_id,
            organization_id=token_row.organization_id,
            client_ip=_get_client_ip(request),
            details="Revoked refresh token re-submitted; revoked all active user sessions.",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token has been revoked.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    expires_at = token_row.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at <= now:
        token_row.revoked_at = now
        db.commit()
        _clear_refresh_cookie(response)
        _record_auth_audit(
            db,
            action="REFRESH_TOKEN_EXPIRED",
            status_val="failure",
            user_id=token_row.user_id,
            organization_id=token_row.organization_id,
            client_ip=_get_client_ip(request),
            details="Rejected expired refresh token.",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token has expired.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user = db.scalar(
        select(User).options(joinedload(User.organization)).where(User.id == token_row.user_id)
    )
    if not user or not user.is_active:
        token_row.revoked_at = now
        db.commit()
        _clear_refresh_cookie(response)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is inactive or unavailable.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Rotate current refresh token
    org_name = user.organization.name if user.organization else "Workspace"
    session = _issue_session(db, user, org_name, request, response)

    new_digest = hash_refresh_token(session.refresh_token)
    new_row = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == new_digest))
    token_row.revoked_at = now
    token_row.replaced_by_id = new_row.id if new_row else None
    db.commit()

    return session


@router.post(
    "/logout",
    status_code=status.HTTP_200_OK,
    summary="Sign Out & Revoke Refresh Token",
)
def logout(
    request: Request,
    response: Response,
    payload: Optional[LogoutRequest] = None,
    sentinelops_refresh_token: Optional[str] = Cookie(default=None),
    db: Session = Depends(get_db),
):
    raw_token = (payload.refresh_token if payload and payload.refresh_token else None) or sentinelops_refresh_token
    if raw_token:
        digest = hash_refresh_token(raw_token.strip())
        token_row = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == digest))
        if token_row and token_row.revoked_at is None:
            token_row.revoked_at = datetime.now(timezone.utc)
            db.commit()
            _record_auth_audit(
                db,
                action="LOGOUT_REVOKED",
                status_val="success",
                user_id=token_row.user_id,
                organization_id=token_row.organization_id,
                client_ip=_get_client_ip(request),
                details="Refresh token revoked on sign out.",
            )

    _clear_refresh_cookie(response)
    return {"status": "logged_out"}


@router.get(
    "/me",
    response_model=UserProfileResponse,
    summary="Get Authenticated User Profile",
)
def get_me(
    current_user: AuthUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> UserProfileResponse:
    org = db.scalar(select(Organization).where(Organization.id == current_user.organization_id))
    user_row = db.scalar(select(User).where(User.id == current_user.user_id)) if current_user.user_id else None
    perms = sorted(list(current_user.permissions or ROLE_PERMISSIONS.get(current_user.role, set())))
    return UserProfileResponse(
        id=current_user.user_id or current_user.username,
        email=current_user.email or (user_row.email if user_row else f"{current_user.username}@local"),
        username=current_user.username,
        role=current_user.role,
        organization_id=current_user.organization_id,
        organization_name=org.name if org else "SentinelOps Core",
        is_active=user_row.is_active if user_row else True,
        permissions=perms,
        created_at=user_row.created_at.isoformat() if user_row and user_row.created_at else None,
    )
