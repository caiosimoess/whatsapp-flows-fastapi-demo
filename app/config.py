"""Environment-driven application configuration and feature flags."""

from __future__ import annotations

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Stateless runtime settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "whatsapp-flows-fastapi-demo"
    app_env: str = "development"
    allow_plaintext_debug: bool = True

    flow_private_key: str = ""
    flow_private_key_passphrase: str = ""
    cors_allow_origins: list[str] = ["*"]

    # Dynamic menu feature flags (toggle without republishing flow.json)
    enable_priority_support: bool = True
    enable_billing_option: bool = True
    enable_cancellation_option: bool = True

    # Generic decoupled async HTTP client settings
    postal_code_api_base_url: str = "https://postal-lookup.example.test"
    http_timeout_seconds: float = 10.0


@lru_cache
def get_settings() -> Settings:
    """Return a cached Settings instance."""
    return Settings()
