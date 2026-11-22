"""Administrator-Only RBAC Endpoints: User Management, System Configuration & Global Audit Logs."""

from datetime import datetime, timezone
import re
import uuid
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from backend.app.core.auth import AuthUser, ROLE_PERMISSIONS, require_permission
from backend.app.core.config import settings
from backend.app.core.security import hash_password, slugify_org_name, validate_password_strength
from backend.app.db.session import get_db
from backend.app.models.auth import AuthAuditLog, Organization, RefreshToken, User
from backend.app.schemas.auth import (
    AdminCreateUserRequest,
    AdminSystemConfigResponse,
    AdminSystemConfigUpdate,
    AdminUpdateUserRoleRequest,
    AdminUpdateUserStatusRequest,
    AdminUserItem,
    AdminUsersListResponse,
    AuthAuditListResponse,
    AuthAuditLogItem,
)

router = APIRouter(prefix="/admin", tags=["Administrator Console"])

ALLOWED_ASSIGNABLE_ROLES = {"admin", "lead_analyst", "soc_analyst", "analyst", "viewer"}
EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


@router.get(
    "/users",
    response_model=AdminUsersListResponse,
    summary="List Users (Admin Only)",
)
def list_users(
    organization_id: Optional[str] = Query(default=None),
    current_user: AuthUser = Depends(require_permission("users:manage")),
    db: Session = Depends(get_db),
) -> AdminUsersListResponse:
    stmt = select(User).options(joinedload(User.organization)).order_by(User.created_at.desc())
    if organization_id:
        stmt = stmt.where(User.organization_id == organization_id.strip())
    users = list(db.scalars(stmt).all())
    return AdminUsersListResponse(
        total=len(users),
        users=[
            AdminUserItem(
                id=u.id,
                email=u.email,
                username=u.username,
                role=u.role,
                organization_id=u.organization_id,
                organization_name=u.organization.name if u.organization else None,
                is_active=u.is_active,
                created_at=u.created_at.isoformat() if u.created_at else None,
            )
            for u in users
        ],
    )


@router.post(
    "/users",
    response_model=AdminUserItem,
    status_code=status.HTTP_201_CREATED,
    summary="Create User Account (Admin Only)",
)
def create_user(
    payload: AdminCreateUserRequest,
    current_user: AuthUser = Depends(require_permission("users:manage")),
    db: Session = Depends(get_db),
) -> AdminUserItem:
    email = payload.email.strip().lower()
    if not EMAIL_REGEX.match(email):
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Invalid email format.")

    pwd_err = validate_password_strength(payload.password)
    if pwd_err:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=pwd_err)

    role = payload.role.strip().lower()
    if role not in ALLOWED_ASSIGNABLE_ROLES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid role '{payload.role}'. Allowed: {sorted(ALLOWED_ASSIGNABLE_ROLES)}",
        )

    if db.scalar(select(User).where(User.email == email)):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email already registered.")

    org_id = payload.organization_id or current_user.organization_id
    org: Optional[Organization] = None
    if payload.organization_name:
        base_slug = slugify_org_name(payload.organization_name)
        slug = base_slug
        suffix = 1
        while db.scalar(select(Organization).where(Organization.slug == slug)):
            suffix += 1
            slug = f"{base_slug}-{suffix}"
        org = Organization(
            id=str(uuid.uuid4()),
            name=payload.organization_name.strip(),
            slug=slug,
            is_active=True,
            created_at=datetime.now(timezone.utc),
        )
        db.add(org)
        db.flush()
        org_id = org.id
    else:
        org = db.scalar(select(Organization).where(Organization.id == org_id))
        if not org:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target organization not found.")

    user = User(
        id=str(uuid.uuid4()),
        email=email,
        username=payload.username.strip(),
        password_hash=hash_password(payload.password),
        role=role,
        organization_id=org.id,
        is_active=True,
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )
    db.add(user)
    db.add(
        AuthAuditLog(
            id=str(uuid.uuid4()),
            organization_id=org.id,
            user_id=user.id,
            actor_email=current_user.email or current_user.username,
            action="ADMIN_USER_CREATED",
            status="success",
            details=f"Admin '{current_user.username}' created user '{user.email}' with role '{role}' in org '{org.name}'.",
            created_at=datetime.now(timezone.utc),
        )
    )
    db.commit()
    db.refresh(user)

    return AdminUserItem(
        id=user.id,
        email=user.email,
        username=user.username,
        role=user.role,
        organization_id=user.organization_id,
        organization_name=org.name,
        is_active=user.is_active,
        created_at=user.created_at.isoformat() if user.created_at else None,
    )


@router.patch(
    "/users/{user_id}/role",
    response_model=AdminUserItem,
    summary="Update User Role (Admin Only)",
)
def update_user_role(
    user_id: str,
    payload: AdminUpdateUserRoleRequest,
    current_user: AuthUser = Depends(require_permission("users:manage")),
    db: Session = Depends(get_db),
) -> AdminUserItem:
    new_role = payload.role.strip().lower()
    if new_role not in ALLOWED_ASSIGNABLE_ROLES or new_role not in ROLE_PERMISSIONS:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid role '{payload.role}'.",
        )

    user = db.scalar(select(User).options(joinedload(User.organization)).where(User.id == user_id))
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    old_role = user.role
    user.role = new_role
    user.updated_at = datetime.now(timezone.utc)
    db.add(
        AuthAuditLog(
            id=str(uuid.uuid4()),
            organization_id=user.organization_id,
            user_id=user.id,
            actor_email=current_user.email or current_user.username,
            action="ADMIN_ROLE_UPDATED",
            status="success",
            details=f"Role changed for '{user.email}': {old_role} -> {new_role}.",
            created_at=datetime.now(timezone.utc),
        )
    )
    db.commit()
    db.refresh(user)

    return AdminUserItem(
        id=user.id,
        email=user.email,
        username=user.username,
        role=user.role,
        organization_id=user.organization_id,
        organization_name=user.organization.name if user.organization else None,
        is_active=user.is_active,
        created_at=user.created_at.isoformat() if user.created_at else None,
    )


@router.patch(
    "/users/{user_id}/status",
    response_model=AdminUserItem,
    summary="Activate or Deactivate User (Admin Only)",
)
def update_user_status(
    user_id: str,
    payload: AdminUpdateUserStatusRequest,
    current_user: AuthUser = Depends(require_permission("users:manage")),
    db: Session = Depends(get_db),
) -> AdminUserItem:
    user = db.scalar(select(User).options(joinedload(User.organization)).where(User.id == user_id))
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
    if user.id == current_user.user_id and not payload.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Administrators cannot deactivate their own active session.",
        )

    user.is_active = payload.is_active
    user.updated_at = datetime.now(timezone.utc)
    if not payload.is_active:
        # Revoke all active refresh tokens immediately
        now = datetime.now(timezone.utc)
        tokens = db.scalars(
            select(RefreshToken).where(RefreshToken.user_id == user.id, RefreshToken.revoked_at.is_(None))
        ).all()
        for t in tokens:
            t.revoked_at = now

    db.add(
        AuthAuditLog(
            id=str(uuid.uuid4()),
            organization_id=user.organization_id,
            user_id=user.id,
            actor_email=current_user.email or current_user.username,
            action="ADMIN_USER_STATUS_UPDATED",
            status="success",
            details=f"Account '{user.email}' set is_active={payload.is_active}.",
            created_at=datetime.now(timezone.utc),
        )
    )
    db.commit()
    db.refresh(user)

    return AdminUserItem(
        id=user.id,
        email=user.email,
        username=user.username,
        role=user.role,
        organization_id=user.organization_id,
        organization_name=user.organization.name if user.organization else None,
        is_active=user.is_active,
        created_at=user.created_at.isoformat() if user.created_at else None,
    )


@router.get(
    "/system-config",
    response_model=AdminSystemConfigResponse,
    summary="Read System Security Configuration (Admin Only)",
)
def get_system_config(
    current_user: AuthUser = Depends(require_permission("system:configure")),
    db: Session = Depends(get_db),
) -> AdminSystemConfigResponse:
    total_orgs = db.scalar(select(func.count(Organization.id))) or 0
    total_users = db.scalar(select(func.count(User.id))) or 0
    now = datetime.now(timezone.utc)
    active_tokens = db.scalar(
        select(func.count(RefreshToken.id)).where(
            RefreshToken.revoked_at.is_(None),
            RefreshToken.expires_at > now,
        )
    ) or 0

    return AdminSystemConfigResponse(
        app_name=settings.app_name,
        app_env=settings.app_env,
        app_version=settings.app_version,
        access_token_expire_minutes=settings.access_token_expire_minutes,
        refresh_token_expire_days=settings.refresh_token_expire_days,
        login_rate_limit_attempts=settings.login_rate_limit_attempts,
        login_rate_limit_window_seconds=settings.login_rate_limit_window_seconds,
        gemini_rate_limit_per_minute=settings.gemini_rate_limit_per_minute,
        total_organizations=total_orgs,
        total_users=total_users,
        active_refresh_tokens=active_tokens,
    )


@router.patch(
    "/system-config",
    response_model=AdminSystemConfigResponse,
    summary="Update System Security Policy (Admin Only)",
)
def update_system_config(
    payload: AdminSystemConfigUpdate,
    current_user: AuthUser = Depends(require_permission("system:configure")),
    db: Session = Depends(get_db),
) -> AdminSystemConfigResponse:
    if payload.login_rate_limit_attempts is not None:
        settings.login_rate_limit_attempts = payload.login_rate_limit_attempts
    if payload.login_rate_limit_window_seconds is not None:
        settings.login_rate_limit_window_seconds = payload.login_rate_limit_window_seconds
    if payload.access_token_expire_minutes is not None:
        settings.access_token_expire_minutes = payload.access_token_expire_minutes

    db.add(
        AuthAuditLog(
            id=str(uuid.uuid4()),
            organization_id=current_user.organization_id,
            user_id=current_user.user_id,
            actor_email=current_user.email or current_user.username,
            action="ADMIN_SYSTEM_CONFIG_UPDATED",
            status="success",
            details=(
                f"Updated security thresholds: attempts={settings.login_rate_limit_attempts}, "
                f"window={settings.login_rate_limit_window_seconds}s, "
                f"access_ttl={settings.access_token_expire_minutes}m"
            ),
            created_at=datetime.now(timezone.utc),
        )
    )
    db.commit()
    return get_system_config(current_user=current_user, db=db)


@router.get(
    "/audit-logs",
    response_model=AuthAuditListResponse,
    summary="Global Authentication & Admin Audit Logs (Admin Only)",
)
def get_admin_auth_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    current_user: AuthUser = Depends(require_permission("audit:read_global")),
    db: Session = Depends(get_db),
) -> AuthAuditListResponse:
    total = db.scalar(select(func.count(AuthAuditLog.id))) or 0
    rows = db.scalars(
        select(AuthAuditLog).order_by(AuthAuditLog.created_at.desc()).limit(limit)
    ).all()
    return AuthAuditListResponse(
        total=total,
        logs=[
            AuthAuditLogItem(
                id=r.id,
                organization_id=r.organization_id,
                user_id=r.user_id,
                actor_email=r.actor_email,
                action=r.action,
                status=r.status,
                client_ip=r.client_ip,
                details=r.details,
                created_at=r.created_at.isoformat() if r.created_at else None,
            )
            for r in rows
        ],
    )
