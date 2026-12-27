"""Sessions : jeton d'accès court, jeton de renouvellement à usage unique, révocation."""

import hashlib
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from sqlalchemy import Connection, text

from auth_service.config import settings


class SessionInvalide(Exception):
    pass


def _empreinte(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def access_token(username: str, role: str, session_id: str) -> str:
    now = datetime.now(UTC)
    return jwt.encode(
        {
            "sub": username,
            "role": role,
            "sid": session_id,
            "iat": now,
            "exp": now + timedelta(minutes=settings.access_token_minutes),
        },
        settings.jwt_secret,
        algorithm="HS256",
    )


def decode(token: str) -> dict[str, Any]:
    return jwt.decode(
        token, settings.jwt_secret, algorithms=["HS256"], options={"require": ["exp", "sub", "sid"]}
    )


def _nouveau_refresh(conn: Connection, session_id: str) -> str:
    token = secrets.token_urlsafe(48)
    conn.execute(
        text("INSERT INTO refresh_token (token_hash, session_id) VALUES (:h, :s)"),
        {"h": _empreinte(token), "s": session_id},
    )
    return token


def ouvrir(conn: Connection, username: str) -> tuple[str, str]:
    """Crée une session ; renvoie (identifiant, jeton de renouvellement)."""
    session_id = uuid.uuid4().hex
    conn.execute(text("DELETE FROM auth_session WHERE expires_at < now()"))
    conn.execute(
        text("INSERT INTO auth_session (id, username, expires_at) VALUES (:i, :u, :e)"),
        {"i": session_id, "u": username, "e": datetime.now(UTC) + timedelta(days=settings.session_days)},
    )
    return session_id, _nouveau_refresh(conn, session_id)


def renouveler(conn: Connection, token: str) -> tuple[str, str, str, str]:
    """Échange le jeton ; un jeton déjà utilisé révoque la session (vol probable)."""
    row = conn.execute(
        text("""
        SELECT r.session_id, r.used_at, s.username, u.role,
               (s.revoked_at IS NULL AND s.expires_at > now() AND u.is_active) AS valide
        FROM refresh_token r JOIN auth_session s ON s.id = r.session_id
        JOIN api_user u ON u.username = s.username
        WHERE r.token_hash = :h FOR UPDATE OF r"""),
        {"h": _empreinte(token)},
    ).first()
    if row is None or not row.valide:
        raise SessionInvalide
    if row.used_at is not None:
        # Deux onglets peuvent renouveler en même temps : tolérance de quelques secondes
        if datetime.now(UTC) - row.used_at > timedelta(seconds=10):
            conn.execute(
                text("UPDATE auth_session SET revoked_at = now() WHERE id = :s"), {"s": row.session_id}
            )
            conn.commit()
            raise SessionInvalide
    else:
        conn.execute(
            text("UPDATE refresh_token SET used_at = now() WHERE token_hash = :h"), {"h": _empreinte(token)}
        )
    return row.username, row.role, row.session_id, _nouveau_refresh(conn, row.session_id)


def verifier(conn: Connection, payload: dict[str, Any]) -> tuple[str, str]:
    """Le rôle vient de la base : un changement de droits s'applique sans reconnexion."""
    row = conn.execute(
        text("""
        SELECT u.username, u.role FROM auth_session s JOIN api_user u ON u.username = s.username
        WHERE s.id = :s AND s.username = :u AND s.revoked_at IS NULL AND s.expires_at > now() AND u.is_active"""),
        {"s": payload["sid"], "u": payload["sub"]},
    ).first()
    if row is None:
        raise SessionInvalide
    return row.username, row.role


def revoquer(conn: Connection, *, session_id: str | None = None, username: str | None = None) -> None:
    conn.execute(
        text("""UPDATE auth_session SET revoked_at = now()
        WHERE revoked_at IS NULL AND (id = :s OR username = :u)"""),
        {"s": session_id, "u": username},
    )
