"""Configuration shared by every sandbox service.

Twelve-factor: everything comes from environment variables, secrets included
(they are injected by docker compose from the git-ignored ``.env`` file).
Each service subclasses :class:`BaseServiceSettings` to add its own knobs.
"""

from __future__ import annotations

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from .redaction import redact


class BaseServiceSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=None, extra="ignore", case_sensitive=False)

    # --- Identity ------------------------------------------------------------
    service_name: str = Field(default="unknown-service")
    service_version: str = Field(default="0.0.0-dev")
    environment: str = Field(default="local")

    # --- HTTP server -----------------------------------------------------------
    http_host: str = "0.0.0.0"
    http_port: int = 8000
    shutdown_grace_seconds: int = 10  # uvicorn timeout_graceful_shutdown
    readiness_probe_interval_s: int = 15  # background dependency checks feeding service_ready

    # --- Logging ----------------------------------------------------------------
    log_level: str = "INFO"
    log_format: str = "json"  # json | console (console is for local debugging only)

    # --- Database (asyncpg pool) --------------------------------------------------
    db_host: str = "postgres"
    db_port: int = 5432
    db_name: str = "ecommerce"
    db_user: str = "postgres"
    db_password: str = "postgres"
    db_schema: str = "public"
    db_pool_min: int = 2
    db_pool_max: int = 10
    db_pool_acquire_timeout_s: float = 5.0
    db_statement_timeout_ms: int = 15000
    db_connect_max_retries: int = 30  # start-up wait for Postgres

    # --- Redis / events -----------------------------------------------------------
    redis_url: str = "redis://redis:6379/0"
    events_stream: str = "orders.events"
    events_dlq_stream: str = "orders.events.dlq"
    events_max_delivery_attempts: int = 5

    # --- Tracing (OpenTelemetry) ------------------------------------------------
    otel_enabled: bool = True
    otel_exporter_otlp_endpoint: str = "http://otel-collector:4317"
    otel_traces_sampler_ratio: float = 1.0

    # --- Outbound HTTP ----------------------------------------------------------------
    http_client_timeout_s: float = 5.0
    http_client_max_retries: int = 2

    # --- Internal admin surface (fault-injection hooks; off by default) ----------
    internal_admin_enabled: bool = False
    internal_admin_token: str = ""

    @property
    def db_dsn(self) -> str:
        return (
            f"postgresql://{self.db_user}:{self.db_password}"
            f"@{self.db_host}:{self.db_port}/{self.db_name}"
        )

    def safe_dict(self) -> dict:
        """Configuration as logged at start-up (secrets redacted).

        Secret-named settings become ``"***"`` (``""`` when unset) and credentials embedded in any string
        setting are removed: ``redis_url``, every ``*_url`` / ``*_dsn`` (``redis://:pw@redis:6379/0`` ->
        ``redis://***@redis:6379/0``).  Until 2026-11-28 only the key names were checked, so the Redis password
        carried by ``REDIS_URL`` was logged in clear (docs/cloud-security.md).
        """
        return redact(self.model_dump())
