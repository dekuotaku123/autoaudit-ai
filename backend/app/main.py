"""FastAPI application entrypoint."""
from __future__ import annotations

import logging
import uuid

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app import __version__
from app.api.deps import limiter
from app.api.routes import audits, auth, github, org, repositories, system
from app.core.config import get_settings
from app.core.logging import configure_logging

settings = get_settings()
configure_logging(settings.log_level)
log = logging.getLogger("app")

app = FastAPI(
    title="AutoAudit.AI API", version=__version__,
    description="AI-assisted repository compliance auditing (SOC 2, HIPAA, ISO 27001). Compliance assistance only — not certification.",
    docs_url="/api/docs", redoc_url=None, openapi_url="/api/openapi.json",
)

app.add_middleware(
    CORSMiddleware, allow_origins=settings.cors_origin_list, allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE"], allow_headers=["Authorization", "Content-Type", "Idempotency-Key", "X-AutoAudit-CSRF"],
    max_age=600,
)


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    # request size limit (uploads are also capped while streaming)
    cl = request.headers.get("content-length")
    if cl and cl.isdigit() and int(cl) > settings.max_request_body_mb * 1024 * 1024:
        return JSONResponse({"detail": "request body too large"}, status_code=413)
    # coarse global API rate limit per client IP
    if request.url.path.startswith("/api/") and request.url.path != "/api/health":
        ip = request.client.host if request.client else "unknown"
        ok, _ = limiter.hit(f"api:{ip}", settings.rate_limit_api_per_minute, 60)
        if not ok:
            return JSONResponse({"detail": "rate limit exceeded"}, status_code=429, headers={"Retry-After": "60"})
    request_id = request.headers.get("x-request-id") or uuid.uuid4().hex
    response = await call_next(request)
    response.headers["X-Request-ID"] = request_id[:64]
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Cache-Control", "no-store")
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    if not request.url.path.startswith("/api/docs"):
        response.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
    if settings.app_env == "production":
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


@app.exception_handler(RequestValidationError)
async def validation_handler(request: Request, exc: RequestValidationError):
    # do not echo submitted values (could contain passwords)
    errors = [{"loc": e.get("loc"), "msg": e.get("msg"), "type": e.get("type")} for e in exc.errors()]
    return JSONResponse({"detail": errors}, status_code=422)


@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception):
    log.exception("unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse({"detail": "internal server error"}, status_code=500)


for r in (auth.router, repositories.router, audits.router, system.router, github.router, org.router):
    app.include_router(r)
