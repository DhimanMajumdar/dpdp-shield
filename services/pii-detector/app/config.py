from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Environment configuration for the PII detector service."""

    pii_service_host: str = "0.0.0.0"
    pii_service_port: int = 8000

    model_config = SettingsConfigDict(
        env_file="../../.env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


def get_settings() -> Settings:
    """Return loaded service settings."""
    return Settings()
