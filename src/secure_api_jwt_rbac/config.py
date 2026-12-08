"""Configuração por ambiente do laboratório de segurança."""

from __future__ import annotations

from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Settings carregadas de ``LOJA01_SEC_*``."""

    model_config = SettingsConfigDict(
        env_prefix="LOJA01_SEC_", env_file=".env", extra="ignore", case_sensitive=False
    )

    environment: Literal["development", "test", "production"] = "development"
    app_name: str = "loja_01 Secure API"
    debug: bool = False

    jwt_secret: SecretStr = SecretStr("dev-only-change-me-0000000000000000000000000000")
    jwt_issuer: str = "https://auth.loja01.example"
    jwt_audience: str = "loja01-api"
    jwt_ttl_seconds: int = Field(default=900, ge=60, le=3600)

    allowed_proxy_hosts: list[str] = Field(default_factory=lambda: ["api.loja01.example"])
    auth_rate_limit_capacity: int = Field(default=5, ge=1, le=1000)
    auth_rate_limit_window_seconds: int = Field(default=60, ge=1, le=3600)

    @field_validator("jwt_secret")
    @classmethod
    def _secret_length(cls, value: SecretStr) -> SecretStr:
        if len(value.get_secret_value()) < 32:
            raise ValueError("JWT secret precisa ter ao menos 32 caracteres")
        return value

    @model_validator(mode="after")
    def _production_guard(self) -> Settings:
        if self.environment == "production":
            if self.debug:
                raise ValueError("debug não pode ser True em produção")
            if (
                self.jwt_secret.get_secret_value()
                .lower()
                .startswith(("change-me", "dev-only", "example"))
            ):
                raise ValueError("segredo de exemplo não pode ser usado em produção")
        return self

    @property
    def is_production(self) -> bool:
        return self.environment == "production"
