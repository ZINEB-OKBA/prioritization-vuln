"""Configuration commune, lue depuis les variables d'environnement."""

from functools import lru_cache

from pydantic_settings import BaseSettings


class CommonSettings(BaseSettings):
    database_url: str
    auth_verify_url: str = "http://auth:8000/auth/verify"


@lru_cache
def common_settings() -> CommonSettings:
    return CommonSettings()  # type: ignore[call-arg]
