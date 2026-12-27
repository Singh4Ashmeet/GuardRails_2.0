"""
GuardAxis runtime configuration.

Reconstructed in Phase 0.1 from verified codebase references and deployment docs.
This is a newly reconstructed module, not a recovered historical file.
"""
from __future__ import annotations

import os
import re
import secrets
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _default_sqlite_url() -> str:
    db_path = Path(tempfile.gettempdir()) / "GuardAxis" / "guardaxis.sqlite3"
    return f"sqlite+aiosqlite:///{db_path.as_posix()}"


def _parse_csv(raw: str) -> list[str]:
    return [item.strip() for item in raw.split(",") if item.strip()]


class Settings(BaseSettings):
    """Application settings loaded from environment variables or .env."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        validate_assignment=True,
    )

    # Core / Runtime
    APP_VERSION: str = "0.3.0"
    # Render exposes RENDER_GIT_COMMIT for Git-backed deployments. Keep an
    # explicit override for other build systems, without exposing secrets.
    BUILD_COMMIT_SHA: str = ""
    ENVIRONMENT: str = "development"
    LOG_LEVEL: str = "INFO"
    REQUEST_ID_HEADER: str = "x-request-id"
    ALLOWED_CORS_ORIGINS: str = "http://localhost:5173"

    # Database & Redis
    DATABASE_URL: str = Field(default_factory=_default_sqlite_url)
    MIGRATION_DATABASE_URL: str = ""
    REDIS_DSN: str = "redis://localhost:6379/0"
    HEALTH_CHECK_TIMEOUT_SECONDS: float = Field(default=2.0, gt=0, le=10)
    HEALTH_CACHE_MAX_AGE_SECONDS: float = Field(default=5.0, gt=0, le=60)
    HEALTH_REFRESH_INTERVAL_SECONDS: float = Field(default=1.0, gt=0, le=60)
    # Comma-separated key_id=urlsafe-base64-public-key entries. Private keys
    # are never accepted by runtime configuration.
    FAILURE_POLICY_TRUSTED_KEYS: str = ""
    FAILURE_POLICY_REVOKED_KEYS: str = ""

    # Security / Auth / Sessions (fail-closed defaults)
    API_KEYS: str = ""
    DEV_API_KEY: str = ""
    ALLOW_LOCAL_TEST_BYPASS: bool = False
    AUTO_BOOTSTRAP_ANALYSTS: bool = False
    DEFAULT_BOOTSTRAP_ADMIN_EMAIL: str = ""
    SESSION_TTL_SECONDS: int = Field(default=3600, gt=0)
    SESSION_REFRESH_SECONDS: int = Field(default=1800, gt=0)
    RBAC_RULES_PATH: str = "config/rbac_rules.yaml"

    # Encryption (no static fallback keys; non-local secrets must be >= 32 chars of CSPRNG entropy,
    # e.g. generated via: python -c "import secrets; print(secrets.token_urlsafe(32))")
    ENCRYPTION_SECRET: str = ""
    ENABLE_RESPONSE_ENCRYPTION: bool = False
    ENCRYPTION_HEADER_NAME: str = "x-guardaxis-encrypt"
    EXPORT_ENCRYPTION_SECRET: str = ""
    SIEM_OUTBOX_ENCRYPTION_SECRET: str = ""

    # OpenBao Runtime Transit Custody (Q2.1.3.5)
    OPENBAO_ENABLED: bool = False
    OPENBAO_BASE_URL: str = ""
    OPENBAO_ENVIRONMENT: str = ""
    OPENBAO_CA_CERT_PATH: str | None = None
    OPENBAO_APPROLE_SECRET_FILE: str | None = None
    # Control-plane provisioning identity. This is deliberately separate from
    # the runtime AppRole Secret ID file and is never persisted by GuardAxis.
    OPENBAO_PROVISIONING_TOKEN: str = ""
    OPENBAO_PROVISIONING_AUTH_MOUNT: str = "approle"
    OPENBAO_PROVISIONING_TRANSIT_MOUNT: str = "transit"
    OPENBAO_RUNTIME_POLICY: str = "tenant-runtime-minimal"
    OPENBAO_ENTITY_POLICY: str = "tenant-transit-self"

    # Rate Limiting / Cache / Streaming
    RATE_LIMIT_MAX_REQUESTS: int = Field(default=30, gt=0)
    RATE_LIMIT_WINDOW_SECONDS: int = Field(default=60, gt=0)
    RATE_LIMIT_MAX_TRACKED_KEYS: int = Field(default=10000, gt=0)
    ANALYST_WRITE_RATE_LIMIT_PER_MINUTE: int = Field(default=60, gt=0)
    ANALYST_READ_RATE_LIMIT_PER_MINUTE: int = Field(default=120, gt=0)
    ANALYSIS_CACHE_TTL_SECONDS: int = Field(default=300, gt=0)
    ANALYSIS_CACHE_MAX_ENTRIES: int = Field(default=1000, gt=0)
    ALERT_STREAM_HEARTBEAT_SECONDS: float = Field(default=15.0, gt=0)
    ALERT_QUEUE_MAX_SIZE: int = Field(default=10000, gt=0)

    # LLM & Circuit Breaker
    LLM_PROVIDER: str = "ollama"
    OLLAMA_BASE_URL: str = "http://localhost:11434"
    OLLAMA_MODEL: str = "llama3.1:8b"
    LLM_TIMEOUT_SECONDS: float = Field(default=15.0, gt=0)
    LLM_RETRY_ATTEMPTS: int = Field(default=1, ge=0)
    LLM_RETRY_BACKOFF_SECONDS: float = Field(default=0.5, ge=0)
    CIRCUIT_BREAKER_ENABLED: bool = True
    CIRCUIT_BREAKER_FAILURE_THRESHOLD: int = Field(default=3, gt=0)
    CIRCUIT_BREAKER_RECOVERY_SECONDS: float = Field(default=30.0, gt=0)
    CIRCUIT_BREAKER_LATENCY_THRESHOLD_MS: int = Field(default=5000, gt=0)

    # Pipeline / Scoring / History / Assignment
    DOMAIN_PACK: str = "banking"
    GUARDRAIL_POLICY_VERSION: str = "v2"
    SIGNAL_PACK_VERSION: str = "v2"
    RISK_TAXONOMY_VERSION: str = "v1"
    PASS_THRESHOLD: int = Field(default=30, ge=0, le=100)
    ESCALATE_THRESHOLD: int = Field(default=50, ge=0, le=100)
    BLOCK_THRESHOLD: int = Field(default=75, ge=0, le=100)
    CONVERSATION_ESCALATE_THRESHOLD: int = Field(default=55, ge=0, le=100)
    CONVERSATION_BLOCK_THRESHOLD: int = Field(default=80, ge=0, le=100)
    LLM_WEIGHT: float = Field(default=0.4, ge=0.0, le=1.0)
    SIGNAL_WEIGHT: float = Field(default=0.35, ge=0.0, le=1.0)
    RULE_WEIGHT: float = Field(default=0.25, ge=0.0, le=1.0)
    FEEDBACK_LOOP_ENABLED: bool = True
    MAX_MESSAGE_LENGTH: int = Field(default=4000, gt=0)
    MAX_HISTORY_TURNS: int = Field(default=10, gt=0)
    MAX_HISTORY_MESSAGE_LENGTH: int = Field(default=2000, gt=0)
    MAX_HISTORY_CONTEXT_CHARS: int = Field(default=8000, gt=0)
    DB_HISTORY_LOOKBACK_TURNS: int = Field(default=20, gt=0)
    CONVERSATION_STATE_MAX_CONVERSATIONS: int = Field(default=1000, gt=0)
    ASSIGNMENT_METHOD: str = "least_loaded"
    ASSIGNMENT_PRIORITY_BLOCK_BONUS: int = Field(default=20, ge=0)

    # SIEM
    SIEM_ENABLED: bool = False
    SIEM_SPLUNK_HEC_URL: str | None = None
    SIEM_SPLUNK_HEC_TOKEN: str | None = None
    SIEM_SYSLOG_HOST: str | None = None
    SIEM_SYSLOG_PORT: int = Field(default=514, ge=1, le=65535)
    SIEM_BATCH_SIZE: int = Field(default=50, gt=0)
    SIEM_POLL_INTERVAL_SECONDS: float = Field(default=2.0, gt=0.0)
    SIEM_LEASE_SECONDS: int = Field(default=30, gt=0)
    SIEM_MAX_ATTEMPTS: int = Field(default=5, ge=1)
    SIEM_MAX_BUFFER: int = Field(default=10000, gt=0)
    SIEM_MAX_REPLAYS: int = Field(default=3, ge=0)
    SIEM_BACKOFF_BASE_SECONDS: float = Field(default=2.0, ge=0.0)
    SIEM_BACKOFF_MAX_SECONDS: float = Field(default=60.0, ge=0.0)
    WAL_CAPACITY_WARN_PERCENT: int = Field(default=80, gt=0, lt=100)
    WAL_CAPACITY_CRITICAL_PERCENT: int = Field(default=95, gt=0, lt=100)

    @property
    def is_local_env(self) -> bool:
        return self.ENVIRONMENT.strip().lower() in {"development", "local", "test"}

    @property
    def cors_origins(self) -> list[str]:
        return _parse_csv(self.ALLOWED_CORS_ORIGINS)

    @property
    def build_commit(self) -> str:
        """Return the non-secret source revision associated with this process."""
        return self.BUILD_COMMIT_SHA.strip() or os.environ.get("RENDER_GIT_COMMIT", "").strip() or "unknown"

    @property
    def effective_api_keys(self) -> set[str]:
        """Legacy env API keys are restricted to local/development/test environments only."""
        if not self.is_local_env:
            return set()
        keys = set(_parse_csv(self.API_KEYS))
        if self.DEV_API_KEY.strip():
            keys.add(self.DEV_API_KEY.strip())
        return keys

    @property
    def auth_bypass_enabled(self) -> bool:
        return bool(self.ALLOW_LOCAL_TEST_BYPASS and self.is_local_env)

    @model_validator(mode="after")
    def _validate_security_and_thresholds(self) -> "Settings":
        env = self.ENVIRONMENT.strip().lower()
        is_test_context = env == "test" or bool(os.environ.get("PYTEST_CURRENT_TEST"))

        if not self.is_local_env:
            if self.ALLOW_LOCAL_TEST_BYPASS:
                raise ValueError("ALLOW_LOCAL_TEST_BYPASS cannot be enabled outside local environments.")
            if self.AUTO_BOOTSTRAP_ANALYSTS:
                raise ValueError("AUTO_BOOTSTRAP_ANALYSTS cannot be enabled outside local environments.")
            if not self.EXPORT_ENCRYPTION_SECRET.strip():
                raise ValueError("EXPORT_ENCRYPTION_SECRET must be set in non-local environments.")
            if len(self.EXPORT_ENCRYPTION_SECRET.strip()) < 32:
                raise ValueError(
                    "EXPORT_ENCRYPTION_SECRET must be a high-entropy secret (>= 32 characters) in non-local environments."
                )
            if len(self.SIEM_OUTBOX_ENCRYPTION_SECRET.strip()) < 32:
                raise ValueError(
                    "SIEM_OUTBOX_ENCRYPTION_SECRET must be a high-entropy secret (>= 32 characters) in non-local environments."
                )
            if self.ENABLE_RESPONSE_ENCRYPTION and not self.ENCRYPTION_SECRET.strip():
                raise ValueError("ENCRYPTION_SECRET must be set when response encryption is enabled.")
            if self.ENABLE_RESPONSE_ENCRYPTION and len(self.ENCRYPTION_SECRET.strip()) < 32:
                raise ValueError(
                    "ENCRYPTION_SECRET must be a high-entropy secret (>= 32 characters) when response encryption is enabled."
                )
            if not self.REDIS_DSN.strip():
                raise ValueError("REDIS_DSN must be configured in non-local environments.")
            parsed_redis = urlsplit(self.REDIS_DSN.strip())
            if parsed_redis.scheme not in {"redis", "rediss"} or not parsed_redis.hostname:
                raise ValueError("REDIS_DSN must be a valid redis:// or rediss:// URL in non-local environments.")
            if not parsed_redis.password:
                raise ValueError("REDIS_DSN must include authentication credentials in non-local environments.")
        elif is_test_context:
            # Ephemeral per-process test secrets; never static and never used in production.
            if not self.ENCRYPTION_SECRET.strip():
                object.__setattr__(self, "ENCRYPTION_SECRET", secrets.token_urlsafe(32))
            if not self.EXPORT_ENCRYPTION_SECRET.strip():
                object.__setattr__(self, "EXPORT_ENCRYPTION_SECRET", secrets.token_urlsafe(32))
            if not self.SIEM_OUTBOX_ENCRYPTION_SECRET.strip():
                object.__setattr__(self, "SIEM_OUTBOX_ENCRYPTION_SECRET", secrets.token_urlsafe(32))
        else:
            if self.ENABLE_RESPONSE_ENCRYPTION and not self.ENCRYPTION_SECRET.strip():
                raise ValueError("ENCRYPTION_SECRET must be set when response encryption is enabled.")

        if self.PASS_THRESHOLD > self.ESCALATE_THRESHOLD:
            raise ValueError("PASS_THRESHOLD cannot exceed ESCALATE_THRESHOLD.")
        if self.ESCALATE_THRESHOLD > self.BLOCK_THRESHOLD:
            raise ValueError("ESCALATE_THRESHOLD cannot exceed BLOCK_THRESHOLD.")
        if self.WAL_CAPACITY_WARN_PERCENT >= self.WAL_CAPACITY_CRITICAL_PERCENT:
            raise ValueError("WAL_CAPACITY_WARN_PERCENT must be below WAL_CAPACITY_CRITICAL_PERCENT.")

        if self.OPENBAO_ENABLED:
            base_url = self.OPENBAO_BASE_URL.strip()
            if not base_url or not base_url.lower().startswith("https://"):
                raise ValueError("OPENBAO_BASE_URL must be a non-empty https:// URL when OPENBAO_ENABLED is true.")
            bao_env = self.OPENBAO_ENVIRONMENT.strip()
            if not re.fullmatch(r"[a-z0-9_-]{1,32}", bao_env):
                raise ValueError("OPENBAO_ENVIRONMENT must match ^[a-z0-9_-]{1,32}$ when OPENBAO_ENABLED is true.")
            if self.OPENBAO_CA_CERT_PATH is not None and self.OPENBAO_CA_CERT_PATH.strip():
                if not Path(self.OPENBAO_CA_CERT_PATH.strip()).is_file():
                    raise ValueError("OPENBAO_CA_CERT_PATH must point to an existing CA certificate file.")
            secret_file = (self.OPENBAO_APPROLE_SECRET_FILE or "").strip()
            if not secret_file:
                raise ValueError("OPENBAO_APPROLE_SECRET_FILE must be set when OPENBAO_ENABLED is true.")

        return self


settings = Settings()
