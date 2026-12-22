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
    allow_plaintext_debug: bool = False

    flow_private_key: str = ""
    flow_private_key_passphrase: str = ""
    meta_app_secret: str = ""
    cors_allow_origins: list[str] = []

    # Stateless authentication guardrail
    max_password_attempts: int = 2

    # Dynamic menu feature flags (toggle without republishing flow.json)
    enable_priority_support: bool = True
    enable_billing_option: bool = True
    enable_cancellation_option: bool = True

    # Generic decoupled async HTTP client settings
    postal_code_api_base_url: str = "https://postal-lookup.example.test"
    http_timeout_seconds: float = 10.0

    # Optional Google Drive OAuth2 upload settings (falls back to in-memory store when unset)
    google_client_id: str = ""
    google_client_secret: str = ""
    google_refresh_token: str = ""
    google_drive_folder_id: str = ""

    @property
    def google_drive_enabled(self) -> bool:
        """Return True when all required Google Drive OAuth2 credentials are configured."""
        return bool(
            self.google_client_id.strip()
            and self.google_client_secret.strip()
            and self.google_refresh_token.strip()
        )


@lru_cache
def get_settings() -> Settings:
    """Return a cached Settings instance."""
    return Settings()
