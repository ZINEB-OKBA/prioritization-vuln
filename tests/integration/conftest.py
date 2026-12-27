"""Base PostgreSQL + pgvector jetable, migrée par Alembic, et services appelés sans réseau."""

import os

import pytest
from sqlalchemy import create_engine, text


@pytest.fixture(scope="session", autouse=True)
def base():
    from alembic import command
    from alembic.config import Config
    from testcontainers.postgres import PostgresContainer
    from vpp_common import db, settings

    with PostgresContainer("pgvector/pgvector:pg16", driver="psycopg") as pg:
        os.environ["DATABASE_URL"] = pg.get_connection_url()
        for cache in (settings.common_settings, db.engine, db.readonly_engine):
            cache.cache_clear()
        cfg = Config("alembic.ini")
        # État d'avant la v2, avec un compte créé par l'ancien script
        command.upgrade(cfg, "71a21c41e2c6")
        ancien = create_engine(pg.get_connection_url())
        with ancien.begin() as c:
            c.execute(
                text("""CREATE TABLE api_user (username TEXT PRIMARY KEY, password_hash TEXT NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT now())""")
            )
            c.execute(text("INSERT INTO api_user VALUES ('ancien', :h)"), {"h": EMPREINTE_PBKDF2})
        ancien.dispose()
        command.upgrade(cfg, "head")
        yield
        db.engine().dispose()
        db.readonly_engine().dispose()


def _pbkdf2(mdp: str) -> str:
    import hashlib

    sel = b"0123456789abcdef"
    return f"pbkdf2$600000${sel.hex()}${hashlib.pbkdf2_hmac('sha256', mdp.encode(), sel, 600_000).hex()}"


MDP = "mot-de-passe-de-test"
EMPREINTE_PBKDF2 = _pbkdf2(MDP)


@pytest.fixture
def jetons(monkeypatch):
    """Un compte par rôle ; les services vérifient les jetons directement auprès de l'application auth."""
    from auth_service.main import app, limiter
    from auth_service.passwords import hash_password
    from fastapi.testclient import TestClient
    from vpp_common import security
    from vpp_common.db import engine

    limiter.enabled = False
    with engine().begin() as c:
        for role in ("admin", "analyste", "lecteur"):
            c.execute(
                text("""INSERT INTO api_user (username, password_hash, role) VALUES (:u, :h, :r)
                ON CONFLICT (username) DO UPDATE SET role = EXCLUDED.role, is_active = true"""),
                {"u": role, "h": hash_password(MDP), "r": role},
            )
    auth = TestClient(app)
    monkeypatch.setattr(
        security,
        "call_auth_verify",
        lambda _url, jeton: auth.get("/auth/verify", headers={"Authorization": jeton}),
    )
    monkeypatch.setattr(security, "CACHE_S", 0)
    return {
        role: {
            "Authorization": "Bearer "
            + TestClient(app)
            .post("/auth/login", data={"username": role, "password": MDP})
            .json()["access_token"]
        }
        for role in ("admin", "analyste", "lecteur")
    }
