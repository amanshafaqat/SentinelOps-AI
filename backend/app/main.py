"""SentinelOps AI - FastAPI Application Entry Point.

Modular Monolith Architecture for AI SOC Analyst & Incident Response Copilot.
Configured with strict CORS, structured logging, safe exception handling,
security headers, and multi-tenant schema initialization.
"""

from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import AsyncGenerator
import uuid
from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.exceptions import RequestValidationError
from sqlalchemy import inspect, text
from starlette.exceptions import HTTPException as StarletteHTTPException

from backend.app.core.config import settings
from backend.app.core.logging import setup_logging, logger
from backend.app.core.errors import (
    SentinelOpsException,
    sentinelops_exception_handler,
    validation_exception_handler,
    http_exception_handler,
    unhandled_exception_handler,
)
from backend.app.core.security import hash_password, slugify_org_name
from backend.app.api.v1.router import api_v1_router


def _ensure_tenant_schema_and_defaults(engine, SessionLocal) -> None:
    """Ensure multi-tenant columns exist on pre-existing DBs and default organization is provisioned."""
    from backend.app.models.auth import DEFAULT_ORGANIZATION_ID, Organization, User

    inspector = inspect(engine)
    existing_tables = set(inspector.get_table_names())
    tenant_tables = [
        "security_events",
        "alerts",
        "incidents",
        "incident_audit_logs",
        "incident_ai_analyses",
        "case_notes",
        "investigation_reports",
    ]
    with engine.begin() as conn:
        for tbl in tenant_tables:
            if tbl in existing_tables:
                cols = {col["name"] for col in inspector.get_columns(tbl)}
                if "organization_id" not in cols:
                    conn.execute(
                        text(f"ALTER TABLE {tbl} ADD COLUMN organization_id VARCHAR(36) DEFAULT '{DEFAULT_ORGANIZATION_ID}'")
                    )
                    conn.execute(
                        text(f"UPDATE {tbl} SET organization_id = '{DEFAULT_ORGANIZATION_ID}' WHERE organization_id IS NULL")
                    )

    with SessionLocal() as db:
        default_org = db.query(Organization).filter(Organization.id == DEFAULT_ORGANIZATION_ID).first()
        if not default_org:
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

        # Optional environment-configured initial administrator bootstrap (never hardcoded)
        if settings.initial_admin_email and settings.initial_admin_password:
            admin_count = db.query(User).filter(User.role == "admin").count()
            if admin_count == 0:
                org_name = settings.initial_admin_org or "SentinelOps Core"
                slug = slugify_org_name(org_name)
                org = db.query(Organization).filter(Organization.slug == slug).first()
                if not org:
                    org = Organization(
                        id=str(uuid.uuid4()),
                        name=org_name,
                        slug=slug,
                        is_active=True,
                        created_at=datetime.now(timezone.utc),
                    )
                    db.add(org)
                    db.flush()
                db.add(
                    User(
                        id=str(uuid.uuid4()),
                        email=settings.initial_admin_email.strip().lower(),
                        username=settings.initial_admin_email.split("@")[0],
                        password_hash=hash_password(settings.initial_admin_password),
                        role="admin",
                        organization_id=org.id,
                        is_active=True,
                        created_at=datetime.now(timezone.utc),
                        updated_at=datetime.now(timezone.utc),
                    )
                )
                db.commit()
                logger.info("Provisioned initial administrator account from environment configuration.")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Application lifespan manager for startup and shutdown procedures."""
    setup_logging()
    logger.info(
        f"Starting {settings.app_name} v{settings.app_version} [env={settings.app_env}]"
    )
    logger.info(f"API v1 mounted at: {settings.api_v1_prefix}")

    try:
        from backend.app.db.base import Base
        from backend.app.db.session import engine, SessionLocal
        import backend.app.models  # Ensures all models registered

        Base.metadata.create_all(bind=engine)
        _ensure_tenant_schema_and_defaults(engine, SessionLocal)
        logger.info("Database schema verified and initialized.")

        # Seed initial demo pipeline only in non-production if no events exist
        if not settings.is_production and not settings.is_testing:
            with SessionLocal() as db:
                from backend.app.models.event import SecurityEvent
                from backend.app.services.demo_seeder import seed_demo_pipeline

                count = db.query(SecurityEvent).count()
                if count == 0:
                    logger.info("Empty development database detected. Seeding initial demo scenarios...")
                    seed_demo_pipeline(db=db, force_reset=False)
                    logger.info("Initial demo dataset successfully provisioned.")
    except Exception as exc:
        logger.warning(f"Database schema auto-creation encountered notice: {exc}")

    yield

    logger.info(f"Shutting down {settings.app_name} gracefully.")


def create_application() -> FastAPI:
    """Application factory for SentinelOps AI."""
    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description="SentinelOps AI - AI SOC Analyst & Incident Response Copilot",
        docs_url="/docs" if not settings.is_production else None,
        redoc_url="/redoc" if not settings.is_production else None,
        openapi_url="/openapi.json" if not settings.is_production else None,
        lifespan=lifespan,
    )

    # Security Headers Middleware
    @app.middleware("http")
    async def add_security_headers(request: Request, call_next) -> Response:
        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'"
        if request.url.path.startswith(f"{settings.api_v1_prefix}/auth") or request.url.path.startswith(f"{settings.api_v1_prefix}/admin"):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
            response.headers["Pragma"] = "no-cache"
        return response

    # Safe CORS Middleware Configuration
    origins = settings.cors_origins
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "Accept", "Origin"],
    )

    # Register Global Exception Handlers
    app.add_exception_handler(SentinelOpsException, sentinelops_exception_handler)
    app.add_exception_handler(RequestValidationError, validation_exception_handler)
    app.add_exception_handler(StarletteHTTPException, http_exception_handler)
    app.add_exception_handler(Exception, unhandled_exception_handler)

    # Mount API Routers
    app.include_router(api_v1_router, prefix=settings.api_v1_prefix)

    @app.get("/", tags=["Root"])
    async def root():
        return {
            "name": settings.app_name,
            "version": settings.app_version,
            "status": "operational",
            "docs": "/docs" if not settings.is_production else "Disabled in production",
            "health": f"{settings.api_v1_prefix}/health",
        }

    return app


app = create_application()

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "backend.app.main:app",
        host=settings.api_host,
        port=settings.api_port,
        reload=settings.debug,
    )
