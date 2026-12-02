"""Typed, validated runtime configuration (Pydantic v2 settings)."""
from __future__ import annotations

import base64
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

ROLES_REQUIRING_TOTP: frozenset[str] = frozenset(
    {"caregiver", "clinician", "pharmacist", "super_admin", "compliance_auditor"}
)
ALL_ROLES: tuple[str, ...] = (
    "patient",
    "caregiver",
    "clinician",
    "pharmacist",
    "super_admin",
    "compliance_auditor",
)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", case_sensitive=False)

    env: Literal["prod", "staging", "wsl_dev", "test"] = "prod"
    app_base_url: str = "http://localhost:5173"
    cors_origins: str = "http://localhost:5173"
    cookie_secure: bool = True

    database_url: str
    maint_database_url: str
    owner_database_url: str | None = None
    min_pgvector_version: str = "0.8.7"
    db_pool_size: int = 10
    db_max_overflow: int = 10

    redis_url: str

    master_kek_b64: str
    master_kek_version: int = 1
    server_hmac_key_b64: str
    jwt_private_key_path: Path
    jwt_public_key_path: Path
    jwt_issuer: str = "https://pillsync.local"
    jwt_audience: str = "pillsync-api"
    access_token_ttl_seconds: int = 15 * 60
    refresh_token_ttl_seconds: int = 7 * 24 * 3600
    mfa_pending_ttl_seconds: int = 5 * 60

    anthropic_api_key: str | None = None
    llm_backend: Literal["anthropic", "extractive"] = "anthropic"
    llm_model: str = "claude-opus-5-5"
    llm_max_tokens: int = Field(default=4096, ge=256, le=8192)
    llm_daily_token_quota: int = 200_000
    rag_rate_limit_per_min: int = 15
    embedding_backend: Literal["bge", "hashing"] = "bge"
    reranker_backend: Literal["bge", "passthrough"] = "bge"
    embedding_model: str = "BAAI/bge-small-en-v1.5"
    reranker_model: str = "BAAI/bge-reranker-base"

    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_username: str | None = None
    smtp_password: str | None = None
    smtp_from: str = "alerts@pillsync.example"

    @field_validator("master_kek_b64", "server_hmac_key_b64")
    @classmethod
    def _must_be_32_bytes(cls, v: str) -> str:
        raw = base64.b64decode(v, validate=True)
        if len(raw) != 32:
            raise ValueError("key material must decode to exactly 32 bytes")
        return v

    @property
    def master_kek(self) -> bytes:
        return base64.b64decode(self.master_kek_b64)

    @property
    def server_hmac_key(self) -> bytes:
        return base64.b64decode(self.server_hmac_key_b64)

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
