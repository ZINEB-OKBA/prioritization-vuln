"""Historique des échanges avec l'assistant, propre à chaque utilisateur."""

import json
import uuid
from typing import Any

from sqlalchemy import text
from vpp_common.db import engine, fetch


def lister(username: str) -> list[dict]:
    return fetch(
        """SELECT id, title, updated_at FROM conversation WHERE username = :u
        ORDER BY updated_at DESC LIMIT 50""",
        u=username,
    )


def appartient(conversation_id: str, username: str) -> bool:
    return bool(
        fetch("SELECT 1 FROM conversation WHERE id = :i AND username = :u", i=conversation_id, u=username)
    )


def messages(conversation_id: str) -> list[dict]:
    return fetch(
        """SELECT id, role, content, meta, created_at FROM chat_message
        WHERE conversation_id = :c ORDER BY id""",
        c=conversation_id,
    )


def contexte(conversation_id: str) -> dict[str, Any]:
    rows = fetch(
        """SELECT meta->'contexte' AS c FROM chat_message WHERE conversation_id = :c AND role = 'assistant'
        ORDER BY id DESC LIMIT 1""",
        c=conversation_id,
    )
    return (rows[0]["c"] or {}) if rows else {}


def creer(username: str, question: str) -> str:
    cid = uuid.uuid4().hex
    with engine().begin() as conn:
        conn.execute(
            text("INSERT INTO conversation (id, username, title) VALUES (:i, :u, :t)"),
            {"i": cid, "u": username, "t": question[:80]},
        )
    return cid


def ajouter(conversation_id: str, role: str, contenu: str, meta: dict | None = None) -> int:
    with engine().begin() as conn:
        conn.execute(text("UPDATE conversation SET updated_at = now() WHERE id = :c"), {"c": conversation_id})
        return conn.execute(
            text("""INSERT INTO chat_message (conversation_id, role, content, meta)
            VALUES (:c, :r, :t, CAST(:m AS jsonb)) RETURNING id"""),
            {"c": conversation_id, "r": role, "t": contenu, "m": json.dumps(meta) if meta else None},
        ).scalar_one()


def completer(message_id: int, meta: dict) -> None:
    with engine().begin() as conn:
        conn.execute(
            text("UPDATE chat_message SET meta = meta || CAST(:m AS jsonb) WHERE id = :i"),
            {"m": json.dumps(meta), "i": message_id},
        )


def supprimer(conversation_id: str, username: str) -> bool:
    with engine().begin() as conn:
        return bool(
            conn.execute(
                text("DELETE FROM conversation WHERE id = :i AND username = :u"),
                {"i": conversation_id, "u": username},
            ).rowcount
        )
