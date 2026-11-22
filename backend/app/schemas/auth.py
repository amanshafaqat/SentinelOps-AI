"""Pydantic Schemas for Authentication, Organization Tenancy, and Admin Management."""

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class RegisterRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=255, description="User login email address")
    username: str = Field(..., min_length=2, max_length=64, description="Display username")
    password: str = Field(..., min_length=10, max_length=128, description="Strong account password")
    organization_name: str = Field(..., min_length=2, max_length=128, description="Organization workspace name")


class BootstrapAdminRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=255)
    username: str = Field(..., min_length=2, max_length=64)
    password: str = Field(..., min_length=10, max_length=128)
    organization_name: str = Field(default="SentinelOps Core", min_length=2, max_length=128)


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=1, max_length=128)


class RefreshRequest(BaseModel):
    refresh_token: Optional[str] = Field(default=None, description="Opaque refresh token (optional when sent via HttpOnly cookie)")


class LogoutRequest(BaseModel):
    refresh_token: Optional[str] = Field(default=None, description="Refresh token to revoke (optional when sent via HttpOnly cookie)")


class UserProfileResponse(BaseModel):
    id: str
    email: str
    username: str
    role: str
    organization_id: str
    organization_name: str
    is_active: bool
    permissions: List[str]
    created_at: Optional[str] = None


class AuthSessionResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in_seconds: int
    user: UserProfileResponse


class AuthConfigStatusResponse(BaseModel):
    admin_setup_required: bool
    password_min_length: int
    login_rate_limit_attempts: int
    login_rate_limit_window_seconds: int


class AdminCreateUserRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=255)
    username: str = Field(..., min_length=2, max_length=64)
    password: str = Field(..., min_length=10, max_length=128)
    role: str = Field(default="soc_analyst")
    organization_id: Optional[str] = Field(default=None, description="Target organization ID (defaults to admin's organization)")
    organization_name: Optional[str] = Field(default=None, description="Optional new organization name if creating an isolated tenant")


class AdminUpdateUserRoleRequest(BaseModel):
    role: str = Field(..., description="New role: admin, lead_analyst, soc_analyst, viewer")


class AdminUpdateUserStatusRequest(BaseModel):
    is_active: bool


class AdminUserItem(BaseModel):
    id: str
    email: str
    username: str
    role: str
    organization_id: str
    organization_name: Optional[str] = None
    is_active: bool
    created_at: Optional[str] = None


class AdminUsersListResponse(BaseModel):
    total: int
    users: List[AdminUserItem]


class AdminSystemConfigResponse(BaseModel):
    app_name: str
    app_env: str
    app_version: str
    access_token_expire_minutes: int
    refresh_token_expire_days: int
    login_rate_limit_attempts: int
    login_rate_limit_window_seconds: int
    gemini_rate_limit_per_minute: int
    total_organizations: int
    total_users: int
    active_refresh_tokens: int


class AdminSystemConfigUpdate(BaseModel):
    login_rate_limit_attempts: Optional[int] = Field(default=None, ge=3, le=50)
    login_rate_limit_window_seconds: Optional[int] = Field(default=None, ge=30, le=3600)
    access_token_expire_minutes: Optional[int] = Field(default=None, ge=5, le=1440)


class AuthAuditLogItem(BaseModel):
    id: str
    organization_id: Optional[str] = None
    user_id: Optional[str] = None
    actor_email: Optional[str] = None
    action: str
    status: str
    client_ip: Optional[str] = None
    details: Optional[str] = None
    created_at: Optional[str] = None


class AuthAuditListResponse(BaseModel):
    total: int
    logs: List[AuthAuditLogItem]
