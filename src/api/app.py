"""
FastAPI application factory for Purger (127.0.0.1 loopback, CSRF token bootstrap, RFC 7807 errors).
"""

from __future__ import annotations

import json
import secrets
import uuid
from collections.abc import Awaitable, Callable
from pathlib import Path

import structlog
from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse

from src.api.routes import router
from src.config import Settings
from src.core.discovery import DiscoveryBackend, get_discovery_backend
from src.core.guards import PathGuard
from src.db.repository import PurgerRepository
from src.exceptions import PurgerError


def create_app(
    *,
    settings: Settings | None = None,
    guard: PathGuard | None = None,
    repo: PurgerRepository | None = None,
    discovery: DiscoveryBackend | None = None,
    session_token: str | None = None,
    project_root: Path | None = None,
) -> FastAPI:
    resolved_settings = settings or Settings()
    resolved_guard = guard or PathGuard()
    resolved_discovery = discovery or get_discovery_backend(resolved_guard.platform_id)
    resolved_repo = repo or PurgerRepository(resolved_settings.resolved_db_path, resolved_guard)
    cached_protections = resolved_repo.list_discovered_protections()
    if cached_protections and not resolved_guard.list_discovered_protections():
        resolved_guard.set_discovered_protections(cached_protections)

    resolved_root = (project_root or Path(__file__).resolve().parents[2]).resolve()
    ui_dir = resolved_root / "ui"

    app = FastAPI(title=resolved_settings.APP_NAME, version="0.1.0")
    app.state.settings = resolved_settings
    app.state.guard = resolved_guard
    app.state.discovery = resolved_discovery
    app.state.repo = resolved_repo
    app.state.session_token = session_token or secrets.token_urlsafe(32)
    app.state.project_root = resolved_root

    @app.middleware("http")
    async def attach_security_headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        req_id = request.headers.get("X-Request-ID") or f"req_{uuid.uuid4().hex[:16]}"
        request.state.request_id = req_id
        response = await call_next(request)
        response.headers["X-Request-ID"] = req_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        return response

    @app.exception_handler(PurgerError)
    async def handle_purger_error(request: Request, exc: PurgerError) -> JSONResponse:
        req_id = getattr(request.state, "request_id", "unknown")
        return JSONResponse(
            status_code=exc.status_code,
            content=exc.to_problem_details(instance=str(request.url.path), request_id=req_id),
            media_type="application/problem+json",
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        req_id = getattr(request.state, "request_id", "unknown")
        return JSONResponse(
            status_code=422,
            content={
                "type": "https://purger.local/errors/validation-error",
                "title": "Unprocessable Entity",
                "status": 422,
                "detail": "Request payload failed schema validation.",
                "instance": str(request.url.path),
                "request_id": req_id,
                "errors": exc.errors(),
            },
            media_type="application/problem+json",
        )

    @app.exception_handler(Exception)
    async def handle_unhandled_error(request: Request, exc: Exception) -> JSONResponse:
        req_id = getattr(request.state, "request_id", "unknown")
        structlog.get_logger(__name__).exception(
            "unhandled_api_error",
            path=str(request.url.path),
            request_id=req_id,
            error_type=type(exc).__name__,
        )
        return JSONResponse(
            status_code=500,
            content={
                "type": "https://purger.local/errors/internal-error",
                "title": "Internal Server Error",
                "status": 500,
                "detail": f"Unexpected server error ({type(exc).__name__}).",
                "instance": str(request.url.path),
                "request_id": req_id,
                "error_code": "UNHANDLED_INTERNAL_ERROR",
            },
            media_type="application/problem+json",
        )

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    async def serve_index(request: Request) -> HTMLResponse:
        html_text = (ui_dir / "index.html").read_text(encoding="utf-8")
        token_json = json.dumps(str(request.app.state.session_token))
        bootstrap = f"<script>window.__PURGER_TOKEN__ = {token_json};</script>"
        rendered = html_text.replace("</head>", f"  {bootstrap}\n</head>", 1)
        return HTMLResponse(
            content=rendered,
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/static/styles.css", include_in_schema=False)
    async def serve_css() -> FileResponse:
        return FileResponse(
            ui_dir / "styles.css",
            media_type="text/css",
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/static/app.js", include_in_schema=False)
    async def serve_js() -> FileResponse:
        return FileResponse(
            ui_dir / "app.js",
            media_type="application/javascript",
            headers={"Cache-Control": "no-store"},
        )

    app.include_router(router)
    return app
