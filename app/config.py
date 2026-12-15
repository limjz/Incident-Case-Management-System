"""Settings from environment variables (and a local .env file). Junzhao only.

The app refuses to start if a secret is missing. The owner account is not here:
only scripts/init_db.py and scripts/seed.py read DB_OWNER_USER / DB_OWNER_PASS.
"""
from functools import lru_cache
from typing import Literal

from pydantic import SecretStr, ValidationError, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

ROLES = ("l1_analyst", "ir_lead", "manager", "admin")

# App role -> PostgreSQL login. The login-lookup account is separate.
ROLE_DB_ACCOUNT = {
    "l1_analyst": "app_l1_analyst",
    "ir_lead": "app_ir_lead",
    "manager": "app_manager",
    "admin": "app_admin",
}
LOGIN_DB_ACCOUNT = "app_login"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    APP_ENV: Literal["local", "production"]
    SECRET_KEY: SecretStr
    DB_HOST: str
    DB_PORT: int
    DB_NAME: str
    DB_PASS_LOGIN: SecretStr
    DB_PASS_L1: SecretStr
    DB_PASS_IR: SecretStr
    DB_PASS_MANAGER: SecretStr
    DB_PASS_ADMIN: SecretStr

    @model_validator(mode="after")
    def _check_secrets(self):
        for name in ("SECRET_KEY", "DB_PASS_LOGIN", "DB_PASS_L1", "DB_PASS_IR",
                     "DB_PASS_MANAGER", "DB_PASS_ADMIN"):
            if not getattr(self, name).get_secret_value():
                raise ValueError(f"{name} is empty")
        if self.is_production and len(self.SECRET_KEY.get_secret_value()) < 32:
            raise ValueError("SECRET_KEY must be at least 32 characters in production")
        return self

    @property
    def is_production(self) -> bool:
        return self.APP_ENV == "production"

    def db_password(self, account: str) -> str:
        """Password for one of the five app database accounts."""
        field = {
            "app_login": self.DB_PASS_LOGIN,
            "app_l1_analyst": self.DB_PASS_L1,
            "app_ir_lead": self.DB_PASS_IR,
            "app_manager": self.DB_PASS_MANAGER,
            "app_admin": self.DB_PASS_ADMIN,
        }[account]
        return field.get_secret_value()


class ConfigError(RuntimeError):
    pass


@lru_cache
def get_settings() -> Settings:
    try:
        return Settings()
    except ValidationError as e:
        # Pydantic's default message echoes the input values, which include secrets.
        problems = "; ".join(
            f"{'.'.join(map(str, err['loc'])) or 'settings'}: {err['msg']}"
            for err in e.errors(include_input=False, include_url=False)
        )
        raise ConfigError(f"Invalid configuration: {problems}") from None
