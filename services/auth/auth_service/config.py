from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Configuration du service auth, lue depuis les variables d'environnement (ou .env en local)."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    jwt_secret: str = Field(min_length=32)
    access_token_minutes: int = 15
    session_days: int = 7
    max_failed_logins: int = 5
    lockout_minutes: int = 15
    cookie_secure: bool = False  # à passer à true derrière HTTPS


settings = Settings()  # type: ignore[call-arg]
