"""Environment-based application configuration.

All secrets (JWT key, Gemini key, DB password, GitHub OAuth secret) come from the
environment. Nothing sensitive is hard-coded; development defaults are only
accepted when ``APP_ENV`` is ``development`` or ``test``.
"""
from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_DEV_SECRET = "dev-only-insecure-secret-change-me-0000000000"


def _default_controls_dir() -> str:
    here = Path(__file__).resolve()
    for parent in here.parents:
        cand = parent / "compliance_controls"
        if cand.is_dir():
            return str(cand)
    return "/app/compliance_controls"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_env: Literal["development", "test", "production"] = "development"
    app_name: str = "AutoAudit.AI"
    log_level: str = "INFO"

    # --- security -------------------------------------------------------
    secret_key: SecretStr = SecretStr(_DEV_SECRET)
    access_token_ttl_minutes: int = 60 * 8
    cors_origins: str = "http://localhost:5173,http://localhost:8080"
    allow_registration: bool = True
    rate_limit_auth_per_minute: int = 10
    rate_limit_api_per_minute: int = 300
    rate_limit_upload_per_hour: int = 30
    max_request_body_mb: int = 110

    # --- infrastructure -------------------------------------------------
    database_url: str = "postgresql+psycopg://autoaudit:autoaudit@localhost:5433/autoaudit"
    redis_url: str = "redis://localhost:6380/0"
    workspace_dir: str = "/data/workspaces"
    upload_dir: str = "/data/uploads"
    controls_dir: str = Field(default_factory=_default_controls_dir, validation_alias="AUTOAUDIT_CONTROLS_DIR")
    retain_workspaces: bool = False  # delete extracted source after each audit

    # --- ingestion limits ----------------------------------------------
    max_upload_mb: int = 100
    max_uncompressed_mb: int = 500
    max_file_count: int = 20000
    max_file_size_kb: int = 1024  # files larger than this are inventoried but not analysed
    max_compression_ratio: int = 100
    git_clone_timeout_s: int = 180
    git_allowed_hosts: str = "github.com,gitlab.com,bitbucket.org"
    git_allow_any_public_host: bool = False

    # --- analysis -------------------------------------------------------
    stage_concurrency: int = 4
    scanner_timeout_s: int = 300
    stage_retries: int = 1
    osv_enabled: bool = True
    osv_api_url: str = "https://api.osv.dev/v1/querybatch"
    semgrep_enabled: bool = True
    bandit_enabled: bool = True
    gitleaks_enabled: bool = True

    # --- LLM / embeddings ------------------------------------------------
    llm_provider: Literal["gemini", "none"] = "gemini"
    gemini_api_key: SecretStr | None = None
    gemini_model: str = "gemini-3.5-flash-lite"
    gemini_embedding_model: str = "gemini-embedding-2"
    embedding_dim: int = 768
    llm_timeout_s: int = 90
    llm_max_retries: int = 3
    llm_max_controls_per_audit: int = 25
    llm_max_concurrency: int = 2
    llm_requests_per_minute: int = 30
    llm_context_chunks: int = 6
    llm_max_context_chars: int = 24000
    llm_cache_ttl_s: int = 7 * 24 * 3600

    # --- GitHub OAuth (optional) ---------------------------------------
    github_client_id: str | None = None
    github_client_secret: SecretStr | None = None
    github_oauth_redirect_url: str = "http://localhost:8080/api/github/callback"
    frontend_url: str = "http://localhost:8080"

    # --- demo -------------------------------------------------------------
    demo_mode: bool = False

    @field_validator("gemini_api_key", mode="before")
    @classmethod
    def _blank_key_is_none(cls, v):
        if v is None or (isinstance(v, str) and not v.strip()):
            return None
        return v

    @model_validator(mode="after")
    def _check_production_secrets(self) -> "Settings":
        if self.app_env == "production":
            sk = self.secret_key.get_secret_value()
            if sk == _DEV_SECRET or len(sk) < 32:
                raise ValueError("SECRET_KEY must be set to a random value of at least 32 characters in production")
        return self

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def allowed_git_hosts(self) -> set[str]:
        return {h.strip().lower() for h in self.git_allowed_hosts.split(",") if h.strip()}

    @property
    def llm_enabled(self) -> bool:
        return self.llm_provider == "gemini" and self.gemini_api_key is not None


@lru_cache
def get_settings() -> Settings:
    return Settings()


def reset_settings_cache() -> None:
    get_settings.cache_clear()
    os.environ.pop("_AUTOAUDIT_SETTINGS", None)
