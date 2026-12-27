"""Accès PostgreSQL partagé : moteur en écriture, moteur en lecture seule, journal d'audit."""

from collections.abc import Iterator
from functools import lru_cache
from typing import Any

from sqlalchemy import Engine, create_engine, event, insert, text

from vpp_common.models import AuditLog
from vpp_common.settings import common_settings

READONLY_ROLE = "vpp_lecture"


@lru_cache
def engine() -> Engine:
    return create_engine(common_settings().database_url, pool_pre_ping=True, pool_size=5, max_overflow=5)


@lru_cache
def readonly_engine() -> Engine:
    """Moteur des agents IA : PostgreSQL refuse lui-même toute écriture (rôle SELECT + transaction read-only)."""
    eng = create_engine(common_settings().database_url, pool_pre_ping=True, pool_size=3, max_overflow=3)

    @event.listens_for(eng, "connect")
    def _lecture_seule(dbapi_connection: Any, _record: Any) -> None:
        with dbapi_connection.cursor() as cur:
            cur.execute(f"SET ROLE {READONLY_ROLE}")
            cur.execute("SET default_transaction_read_only = on")
            cur.execute("SET statement_timeout = '10s'")
        dbapi_connection.commit()

    return eng


def fetch(sql: str, eng: Engine | None = None, **params: Any) -> list[dict[str, Any]]:
    with (eng or engine()).connect() as conn:
        return [dict(r) for r in conn.execute(text(sql), params).mappings()]


def audit(service: str, username: str | None, action: str, target: str | None = None, **detail: Any) -> None:
    with engine().begin() as conn:
        conn.execute(
            insert(AuditLog).values(
                service=service, username=username, action=action, target=target, detail=detail or None
            )
        )


def chunks(items: list[Any], size: int) -> Iterator[list[Any]]:
    for i in range(0, len(items), size):
        yield items[i : i + size]
