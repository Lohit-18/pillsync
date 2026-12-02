"""Request-scoped context (request id, client IP, UA) + security headers + CSRF header guard."""
from __future__ import annotations

import re
import uuid
from contextvars import ContextVar
from dataclasses import dataclass

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9-]{8,64}$")


@dataclass(frozen=True)
class RequestMeta:
    request_id: str
    ip_address: str | None
    user_agent: str | None


_request_meta: ContextVar[RequestMeta | None] = ContextVar("request_meta", default=None)


def current_request_meta() -> RequestMeta:
    meta = _request_meta.get()
    return meta or RequestMeta(request_id=str(uuid.uuid4()), ip_address=None, user_agent=None)


class RequestContextMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        incoming = request.headers.get("x-request-id", "")
        request_id = incoming if _REQUEST_ID_RE.match(incoming) else str(uuid.uuid4())
        ip = request.client.host if request.client else None
        ua = (request.headers.get("user-agent") or "")[:512] or None
        token = _request_meta.set(RequestMeta(request_id, ip, ua))
        try:
            response = await call_next(request)
        finally:
            _request_meta.reset(token)
        response.headers["X-Request-ID"] = request_id
        return response


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        response = await call_next(request)
        response.headers.setdefault("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        response.headers.setdefault("Cache-Control", "no-store")
        return response


_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


class CSRFHeaderMiddleware(BaseHTTPMiddleware):
    """Cookie-authenticated state changes must carry a custom header (forces a CORS preflight).

    Combined with SameSite=Strict cookies this blocks cross-site request forgery.
    Bearer-token clients (no cookies) are exempt.
    """

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        if (
            request.method not in _SAFE_METHODS
            and request.url.path.startswith("/api/")
            and ("ps_at" in request.cookies or "ps_rt" in request.cookies)
            and request.headers.get("x-requested-with") != "PillSync"
        ):
            return JSONResponse({"detail": "missing CSRF header"}, status_code=403)
        return await call_next(request)
