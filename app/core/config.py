from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    MONGO_URI: str = "mongodb://dummy:dummy@localhost:27017"
    MONGO_DB: str = "threat_actor_validator"
    AUTH_SECRET: str = "dev-auth-secret"
    DEEPSEEK_API_KEY: str | None = None
    model_config = SettingsConfigDict(extra="allow")


_env_path = Path(__file__).resolve().parents[2] / ".env"
settings = Settings(_env_file=_env_path, _env_file_encoding="utf-8")
