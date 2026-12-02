"""PillSync v3.0 ASGI application."""
from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import APIRouter, Depends, FastAPI, HTTPException, WebSocket, WebSocketDisconnect, status
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from app.api.dependencies import ACCESS_COOKIE, Principal, get_principal, principal_from_token
from app.api.v1 import (
    admin_router,
    auth_router,
    consent_router,
    emergency_router,
    medication_router,
    patient_router,
    rag_router,
)
from app.core.config import get_settings
from app.core.database import app_engine, dispose_engines
from app.core.redis_client import close_redis, get_redis
from app.core.security import get_jwt_keys
from app.middleware.request_context import (
    CSRFHeaderMiddleware,
    RequestContextMiddleware,
    SecurityHeadersMiddleware,
)
from app.services.notification_service import pump_user_channel, read_inbox

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("pillsync")


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    s = get_settings()
    get_jwt_keys()  # fail fast if keys are missing
    async with app_engine().connect() as conn:
        version = (await conn.execute(text("SELECT extversion FROM pg_extension WHERE extname='vector'"))).scalar_one()
        from app.db.bootstrap import _version_tuple

        if _version_tuple(version) < _version_tuple(s.min_pgvector_version):
            raise RuntimeError(f"pgvector {version} < required {s.min_pgvector_version}")
        bypass = (await conn.execute(text("SELECT rolbypassrls FROM pg_roles WHERE rolname = current_user"))).scalar_one()
        if bypass:
            raise RuntimeError("API database role must not have BYPASSRLS")
    await get_redis().ping()
    log.info("PillSync API ready (env=%s, pgvector=%s)", s.env, version)
    yield
    await close_redis()
    await dispose_engines()


app = FastAPI(
    title="PillSync API",
    version="3.0.0",
    lifespan=lifespan,
    docs_url=None if get_settings().env == "prod" else "/docs",
    redoc_url=None,
    openapi_url=None if get_settings().env == "prod" else "/openapi.json",
)
app.add_middleware(CSRFHeaderMiddleware)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=get_settings().cors_origin_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    allow_headers=["Content-Type", "X-Requested-With", "X-Request-ID", "X-MFA-Token"],
    expose_headers=["X-Request-ID", "X-Access-Token-Expires", "Retry-After"],
)
app.add_middleware(RequestContextMiddleware)

api = APIRouter(prefix="/api/v1")
for module in (auth_router, patient_router, consent_router, medication_router, emergency_router, rag_router, admin_router):
    api.include_router(module.router)


@api.get("/notifications")
async def notifications(principal: Principal = Depends(get_principal)) -> list[dict]:
    return await read_inbox(principal.user_id)


@api.get("/health", include_in_schema=False)
async def health() -> dict:
    return {"status": "ok"}


app.include_router(api)


@app.websocket("/api/v1/ws/notifications")
async def ws_notifications(websocket: WebSocket) -> None:
    origin = websocket.headers.get("origin")
    if origin not in get_settings().cors_origin_list:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return
    token = websocket.cookies.get(ACCESS_COOKIE)
    if not token:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return
    try:
        principal = await principal_from_token(token)
    except HTTPException:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return
    await websocket.accept()
    try:
        await pump_user_channel(websocket, principal.user_id)
    except WebSocketDisconnect:
        return
