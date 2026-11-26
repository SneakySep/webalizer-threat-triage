"""FastAPI application entrypoint."""

from __future__ import annotations

import hashlib
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from uuid import UUID

from fastapi import Depends, FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from redis.asyncio import Redis as AsyncRedis

from app.api.deps import require_api_key
from app.api.v1.router import api_router
from app.config import get_settings
from app.database import check_database, close_database
from app.errors import register_exception_handlers
from app.metrics import CONTENT_TYPE_LATEST, generate_latest
from app.middleware import (
    BodySizeLimitMiddleware,
    RequestContextMiddleware,
    SecurityHeadersMiddleware,
)
from app.services.cache import AsyncCache

logger = logging.getLogger(__name__)
settings = get_settings()
STATIC_DIR = Path(__file__).resolve().parent / "static"


def _asset_version() -> str:
    """Short fingerprint of the static assets, so a deploy busts caches."""

    digest = hashlib.sha1()
    for name in ("styles.css", "app.js"):
        path = STATIC_DIR / name
        try:
            digest.update(path.read_bytes())
        except OSError:
            digest.update(name.encode())
    return digest.hexdigest()[:10]


def _index_html() -> str:
    """Serve the UI shell with content-hashed asset URLs.

    The asset URLs change whenever the CSS or JS changes, so a browser holding
    a stale copy of this page still asks for a URL it has never seen and picks
    up the new files without a manual hard refresh.
    """

    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    version = _asset_version()
    return (
        html.replace("/static/styles.css", f"/static/styles.css?v={version}")
        .replace("/static/app.js", f"/static/app.js?v={version}")
        .replace("__ASSET_VERSION__", version)
    )


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    logging.basicConfig(
        level=getattr(logging, settings.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    redis_client = AsyncRedis.from_url(
        settings.redis_url,
        decode_responses=True,
        socket_timeout=settings.redis_socket_timeout_seconds,
        socket_connect_timeout=settings.redis_socket_connect_timeout_seconds,
    )
    app.state.cache = AsyncCache(redis_client)
    logger.info("Threat triage API started")
    try:
        yield
    finally:
        await app.state.cache.close()
        await close_database()
        logger.info("Threat triage API stopped")


def create_app() -> FastAPI:
    application = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "Asynchronous URL and domain threat triage backed by VirusTotal, "
            "Celery, Redis, and PostgreSQL."
        ),
        docs_url="/docs" if settings.docs_enabled else None,
        redoc_url="/redoc" if settings.docs_enabled else None,
        openapi_url="/openapi.json" if settings.docs_enabled else None,
        lifespan=lifespan,
    )

    if settings.cors_origins:
        application.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origins,
            allow_credentials=False,
            allow_methods=["GET", "POST", "DELETE"],
            allow_headers=["Content-Type", "X-API-Key"],
            expose_headers=["X-Request-ID"],
        )

    application.add_middleware(
        SecurityHeadersMiddleware,
        environment=settings.environment,
    )
    application.add_middleware(RequestContextMiddleware)
    # Added last so it runs first: an oversized body is rejected before any
    # other middleware or endpoint does work on it.
    application.add_middleware(
        BodySizeLimitMiddleware,
        max_bytes=settings.max_request_body_bytes,
    )

    register_exception_handlers(application)
    application.include_router(api_router, prefix=settings.api_v1_prefix)
    application.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @application.get("/health/live", include_in_schema=False)
    async def liveness() -> dict[str, str]:
        return {"status": "ok"}

    @application.get("/health/ready", include_in_schema=False)
    async def readiness(request: Request, response: Response) -> dict[str, Any]:
        checks: dict[str, str] = {}
        try:
            await check_database()
            checks["database"] = "ok"
        except Exception:
            logger.exception("Readiness database check failed")
            checks["database"] = "error"

        cache: AsyncCache | None = getattr(request.app.state, "cache", None)
        try:
            if cache is None or not await cache.ping():
                raise RuntimeError("cache unavailable")
            checks["redis"] = "ok"
        except Exception:
            logger.exception("Readiness Redis check failed")
            checks["redis"] = "error"

        ready = all(value == "ok" for value in checks.values())
        if not ready:
            response.status_code = 503
        return {"status": "ok" if ready else "degraded", "checks": checks}

    @application.get(
        "/metrics",
        include_in_schema=False,
        dependencies=[Depends(require_api_key)],
    )
    async def metrics() -> Response:
        if not settings.metrics_enabled:
            return Response(status_code=404)
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    @application.get("/r/{report_id}", include_in_schema=False)
    async def report_permalink(report_id: UUID) -> HTMLResponse:
        return HTMLResponse(_index_html())

    @application.get("/", include_in_schema=False)
    async def index() -> HTMLResponse:
        return HTMLResponse(_index_html())

    @application.get("/favicon.ico", include_in_schema=False)
    async def favicon() -> FileResponse:
        return FileResponse(STATIC_DIR / "favicon.svg", media_type="image/svg+xml")

    return application


app = create_app()
