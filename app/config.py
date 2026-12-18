from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "OpsDesk"
    app_env: str = "dev"
    db_host: str = "127.0.0.1"
    db_port: int = 3306
    db_name: str = "opsdesk"
    db_user: str = "root"
    db_password: str = ""
    jwt_secret: str = "change_me_in_env"
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 120

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    return Settings()
