"""Security middleware: strict CSP headers, request ID, body size cap, and global rate limit."""

from __future__ import annotations

import uuid

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

from backend.config import get_settings
from backend.rate_limit import rate_limiter
from backend.security import get_client_ip

STRICT_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'; "
    "form-action 'self'"
)


class SecurityMiddleware(BaseHTTPMiddleware):
    """Apply enterprise HTTP security defenses across every request/response."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        settings = get_settings()
        request_id = request.headers.get("x-request-id", "")[:64] or uuid.uuid4().hex
        request.state.request_id = request_id
        client_ip = get_client_ip(
            request.headers,
            request.client.host if request.client else None,
            settings.trust_proxy_headers,
        )
        request.state.client_ip = client_ip

        # 1. Request body size enforcement (before parsing JSON)
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > settings.max_request_body_bytes:
                    return JSONResponse(
                        status_code=413,
                        content={"detail": "Request payload too large."},
                        headers={"X-Request-ID": request_id},
                    )
            except ValueError:
                return JSONResponse(
                    status_code=400,
                    content={"detail": "Invalid Content-Length header."},
                    headers={"X-Request-ID": request_id},
                )

        # 2. Global API rate limit per IP
        if request.url.path.startswith("/api/"):
            rl = rate_limiter.check(
                f"api:{client_ip}",
                limit=settings.api_rate_limit_max,
                window_seconds=settings.api_rate_limit_window_seconds,
            )
            if not rl.allowed:
                return JSONResponse(
                    status_code=429,
                    content={"detail": "Too many requests. Please slow down."},
                    headers={
                        "Retry-After": str(rl.retry_after_seconds),
                        "X-Request-ID": request_id,
                    },
                )

        response = await call_next(request)

        # 3. Strict security headers
        response.headers["X-Request-ID"] = request_id
        response.headers["Content-Security-Policy"] = STRICT_CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
        )
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["X-Permitted-Cross-Domain-Policies"] = "none"

        if settings.effective_cookie_secure:
            response.headers["Strict-Transport-Security"] = (
                "max-age=63072000; includeSubDomains; preload"
            )

        # Prevent caching of authenticated / sensitive API responses
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
            response.headers["Pragma"] = "no-cache"

        return response
