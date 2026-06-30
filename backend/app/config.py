from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "SecTool API"
    database_url: str = "postgresql+psycopg://sectool:sectool@192.168.136.172:5432/sectool"
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    secret_key: str = "dev-secret-change-before-production"
    encryption_key: str = ""
    audit_script_path: str = "../../cis-auditor/scripts/cis_audit_linux.sh"

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
