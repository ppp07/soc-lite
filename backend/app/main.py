"""Application factory."""

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

import structlog
from fastapi import APIRouter, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pymongo import AsyncMongoClient

from app import __version__
from app.common.ratelimit import RateLimiter
from app.core.body_limit import BodySizeLimitMiddleware
from app.core.config import Settings, get_settings
from app.core.errors import register_exception_handlers
from app.core.logging import configure_logging
from app.core.request_id import REQUEST_ID_HEADER, RequestContextMiddleware
from app.db.client import Document, create_client, ping
from app.db.indexes import ensure_indexes
from app.modules.activity.repository import ActivityRepository
from app.modules.activity.service import ActivityService
from app.modules.api_keys.router import router as api_keys_router
from app.modules.audit.repository import AuditRepository
from app.modules.audit.router import router as audit_router
from app.modules.audit.service import AuditService
from app.modules.auth.router import router as auth_router
from app.modules.dashboard.router import router as dashboard_router
from app.modules.detection.router import alerts_router, rules_router, run_router
from app.modules.detection.runner import build_detection_service, run_periodically
from app.modules.detection.workflow_router import router as alert_workflow_router
from app.modules.events.router import router as events_router
from app.modules.health.router import system_router, v1_router
from app.modules.health.service import ReadinessCheck
from app.modules.incidents.auto_grouping import (
    build_correlation_service,
    make_after_detection_hook,
)
from app.modules.incidents.router import router as incidents_router
from app.modules.ingestion.router import router as ingestion_router
from app.modules.ml.deps import build_scoring_service
from app.modules.ml.router import router as ml_router
from app.modules.ml.runner import run_periodically as run_ml_periodically
from app.modules.ml.service_status import MlRuntimeState
from app.modules.realtime.hub import RealtimeHub, Topic
from app.modules.realtime.middleware import PublishOnWriteMiddleware
from app.modules.realtime.router import router as realtime_router
from app.modules.response.deps import build_standalone_response_service
from app.modules.response.router import router as response_router
from app.modules.sources.router import router as sources_router
from app.modules.users.router import router as users_router

# Non-ingest request bodies (login, user/key management) are tiny; cap them tightly.
DEFAULT_MAX_BODY_BYTES = 65_536
APIKEY_FAILURES_PER_MINUTE = 20

CORS_ALLOWED_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
CORS_ALLOWED_HEADERS = [
    "Authorization",
    "Content-Type",
    "X-Requested-With",
    REQUEST_ID_HEADER,
]


def _correlation_hook(
    app: FastAPI, settings: Settings, client: AsyncMongoClient[Document]
) -> Callable[[], Awaitable[None]] | None:
    """Incident grouping after each scheduled detection run, only when enabled (ADR-0018)."""
    if not settings.incident_correlation_enabled:
        return None
    database = client[settings.mongodb_db]
    return make_after_detection_hook(
        build_correlation_service(
            settings,
            database,
            ActivityService(ActivityRepository(database)),
            AuditService(AuditRepository(database)),
        ),
        app.state.correlation_lock,
        on_change=lambda: app.state.realtime.publish(
            Topic.INCIDENTS, Topic.ALERTS, Topic.DASHBOARD
        ),
    )


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build the FastAPI app. Pass ``settings`` explicitly in tests."""
    settings = settings or get_settings()
    configure_logging(settings.log_level, json_logs=settings.log_json)
    logger = structlog.get_logger(__name__)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        logger.info(
            "app.startup",
            app=settings.app_name,
            version=__version__,
            environment=settings.environment.value,
        )
        client = None
        if settings.mongodb_uri is not None:
            client = create_client(settings)
            database = client[settings.mongodb_db]
            app.state.db = database
            indexes_ready = False

            async def mongodb_ready() -> bool:
                # Also (re)creates indexes the first time the database is reachable, so a
                # database that came up after the API still gets its unique indexes.
                nonlocal indexes_ready
                ok = await ping(database)
                if ok and not indexes_ready:
                    await ensure_indexes(database, settings)
                    indexes_ready = True
                return ok

            readiness_checks["mongodb"] = mongodb_ready
            try:
                await mongodb_ready()
            except Exception:
                # Never log the URI; the exception text from the driver may contain hosts only.
                logger.error("db.startup_failed", exc_info=True)
                if settings.is_production:
                    await client.close()
                    raise
        else:
            logger.warning("db.not_configured", detail="SOC_MONGODB_URI is unset")
        if client is not None:
            try:  # close out simulated runs a previous process left half-way (ADR-0019)
                recovered = await build_standalone_response_service(
                    settings, client[settings.mongodb_db]
                ).recover_stale()
                if recovered:
                    logger.warning("response.recovered_stale", count=recovered)
            except Exception:
                logger.error("response.recovery_failed", exc_info=True)
        detection_task: asyncio.Task[None] | None = None
        if client is not None and settings.detection_interval_seconds > 0:
            detection_task = asyncio.create_task(
                run_periodically(
                    build_detection_service(settings, client[settings.mongodb_db]),
                    settings.detection_interval_seconds,
                    app.state.detection_lock,
                    on_alerts=lambda: app.state.realtime.publish(Topic.ALERTS, Topic.DASHBOARD),
                    after_run=_correlation_hook(app, settings, client),
                )
            )
            logger.info("detection.scheduler_started", interval=settings.detection_interval_seconds)
        ml_task: asyncio.Task[None] | None = None
        ml_state: MlRuntimeState = app.state.ml_state
        ml_state.on_alerts = lambda: app.state.realtime.publish(Topic.ALERTS, Topic.DASHBOARD)
        if client is not None and settings.ml_enabled and settings.ml_interval_seconds > 0:
            scorer = build_scoring_service(settings, client[settings.mongodb_db])
            app.state.ml_scorer = scorer
            ml_task = asyncio.create_task(
                run_ml_periodically(scorer, settings.ml_interval_seconds, ml_state)
            )
            logger.info("ml.scheduler_started", interval=settings.ml_interval_seconds)
        try:
            yield
        finally:
            for task in (detection_task, ml_task, *ml_state.tasks):
                if task is not None:
                    task.cancel()
            await asyncio.gather(
                *(t for t in (detection_task, ml_task, *ml_state.tasks) if t is not None),
                return_exceptions=True,
            )
            if client is not None:
                await client.close()
                app.state.db = None
            logger.info("app.shutdown")

    app = FastAPI(
        title=settings.app_name,
        version=__version__,
        debug=settings.debug,
        lifespan=lifespan,
        # Interactive docs are a development convenience only.
        docs_url=None if settings.is_production else "/docs",
        redoc_url=None,
        openapi_url=None if settings.is_production else "/openapi.json",
    )
    app.state.settings = settings
    # name -> async check; later milestones (DB layer) register here.
    readiness_checks: dict[str, ReadinessCheck] = {}
    app.state.readiness_checks = readiness_checks
    app.state.db = None
    app.state.admin_lock = asyncio.Lock()
    app.state.realtime = RealtimeHub(settings.sse_max_subscribers, settings.sse_max_per_user)
    app.state.detection_lock = asyncio.Lock()  # one evaluation run at a time per process
    app.state.correlation_lock = asyncio.Lock()  # one grouping run at a time per process
    app.state.ml_state = MlRuntimeState()  # separate from detection: ML can never block rules
    app.state.login_limiter = RateLimiter(settings.login_rate_limit_per_minute)
    app.state.refresh_limiter = RateLimiter(settings.refresh_rate_limit_per_minute)
    app.state.apikey_failure_limiter = RateLimiter(APIKEY_FAILURES_PER_MINUTE)
    app.state.ingest_limiter = RateLimiter(settings.ingest_rate_limit_per_minute)

    register_exception_handlers(app)

    # Middleware order: the last added is outermost. CORS must be outermost so that
    # preflight and error responses carry CORS headers; request context wraps the rest.
    app.add_middleware(
        BodySizeLimitMiddleware,
        default_limit=DEFAULT_MAX_BODY_BYTES,
        path_limits={f"{settings.api_v1_prefix}/ingest": settings.ingest_max_body_bytes},
    )
    app.add_middleware(
        PublishOnWriteMiddleware, hub=app.state.realtime, prefix=settings.api_v1_prefix
    )
    app.add_middleware(RequestContextMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_allowed_origins,
        allow_credentials=True,  # safe: origins are an explicit allow-list, never "*"
        allow_methods=CORS_ALLOWED_METHODS,
        allow_headers=CORS_ALLOWED_HEADERS,
        expose_headers=[REQUEST_ID_HEADER],
        max_age=settings.cors_max_age_seconds,
    )

    app.include_router(system_router)
    api_v1 = APIRouter(prefix=settings.api_v1_prefix)
    api_v1.include_router(v1_router)
    api_v1.include_router(auth_router)
    api_v1.include_router(users_router)
    api_v1.include_router(api_keys_router)
    api_v1.include_router(sources_router)
    api_v1.include_router(ingestion_router)
    api_v1.include_router(events_router)
    api_v1.include_router(audit_router)
    api_v1.include_router(rules_router)
    api_v1.include_router(alerts_router)
    api_v1.include_router(alert_workflow_router)
    api_v1.include_router(run_router)
    api_v1.include_router(ml_router)
    api_v1.include_router(incidents_router)
    api_v1.include_router(response_router)
    api_v1.include_router(dashboard_router)
    api_v1.include_router(realtime_router)
    app.include_router(api_v1)

    return app


def app_factory() -> FastAPI:
    """Zero-arg factory for ``uvicorn app.main:app_factory --factory``."""
    return create_app()
