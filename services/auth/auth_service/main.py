import re
from typing import Annotated, Literal, cast

import jwt
from fastapi import Cookie, Depends, HTTPException, Query, Request, Response, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel, Field, field_validator
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from sqlalchemy import text
from vpp_common.db import audit, engine, fetch
from vpp_common.security import User
from vpp_common.web import create_app

from auth_service import sessions
from auth_service.config import settings
from auth_service.passwords import DUMMY_HASH, hash_password, needs_rehash, verify_password

app = create_app("auth")
limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)  # type: ignore[arg-type]
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="auth/login")

COOKIE = "vpp_refresh"
UNAUTHORIZED = HTTPException(
    status.HTTP_401_UNAUTHORIZED, "Identifiants ou jeton invalides", headers={"WWW-Authenticate": "Bearer"}
)
Role = Literal["admin", "analyste", "lecteur"]


def mot_de_passe_valide(v: str) -> str:
    if len(v) < 12:
        raise ValueError("12 caractères minimum")
    if len(v) > 200:
        raise ValueError("200 caractères maximum")
    return v


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"  # noqa: S105
    expires_in: int
    user: str
    role: Role


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=50)
    password: str
    role: Role = "lecteur"
    _mdp = field_validator("password")(mot_de_passe_valide)

    @field_validator("username")
    @classmethod
    def _nom(cls, v: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9._-]+", v):
            raise ValueError("Lettres, chiffres, point, tiret et souligné uniquement")
        return v


class UserUpdate(BaseModel):
    role: Role | None = None
    is_active: bool | None = None
    password: str | None = None

    @field_validator("password")
    @classmethod
    def _mdp(cls, v: str | None) -> str | None:
        return mot_de_passe_valide(v) if v is not None else None


class PasswordChange(BaseModel):
    current_password: str
    new_password: str
    _mdp = field_validator("new_password")(mot_de_passe_valide)


def _reponse(response: Response, username: str, role: str, sid: str, refresh: str) -> TokenOut:
    response.set_cookie(
        COOKIE,
        refresh,
        httponly=True,
        samesite="strict",
        secure=settings.cookie_secure,
        path="/auth",
        max_age=settings.session_days * 86400,
    )
    return TokenOut(
        access_token=sessions.access_token(username, role, sid),
        expires_in=settings.access_token_minutes * 60,
        user=username,
        role=cast(Role, role),
    )


def session_payload(token: str = Depends(oauth2_scheme)) -> dict:
    try:
        return sessions.decode(token)
    except jwt.PyJWTError as exc:
        raise UNAUTHORIZED from exc


def moi(payload: dict = Depends(session_payload)) -> User:
    try:
        with engine().connect() as conn:
            return User(*sessions.verifier(conn, payload))
    except sessions.SessionInvalide as exc:
        raise UNAUTHORIZED from exc


def administrateur(user: User = Depends(moi)) -> User:
    if user.role != "admin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Rôle « admin » requis")
    return user


@app.post("/auth/login")
@limiter.limit("30/minute")
def login(
    request: Request, response: Response, form: Annotated[OAuth2PasswordRequestForm, Depends()]
) -> TokenOut:
    echecs = fetch(
        """SELECT count(*) AS n FROM audit_log WHERE action = 'login_echec' AND username = :u
        AND at > now() - make_interval(mins => :m)
        AND at > coalesce((SELECT max(at) FROM audit_log WHERE action = 'login' AND username = :u), '-infinity')""",
        u=form.username,
        m=settings.lockout_minutes,
    )[0]["n"]
    if echecs >= settings.max_failed_logins:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            f"Trop d'essais : réessaie dans {settings.lockout_minutes} minutes",
        )
    rows = fetch("SELECT password_hash, role, is_active FROM api_user WHERE username = :u", u=form.username)
    valide = verify_password(form.password, rows[0]["password_hash"] if rows else DUMMY_HASH)
    if not rows or not valide or not rows[0]["is_active"]:
        audit("auth", form.username[:50], "login_echec")
        raise UNAUTHORIZED
    with engine().begin() as conn:
        if needs_rehash(rows[0]["password_hash"]):
            conn.execute(
                text("UPDATE api_user SET password_hash = :h WHERE username = :u"),
                {"h": hash_password(form.password), "u": form.username},
            )
        conn.execute(
            text("UPDATE api_user SET last_login_at = now() WHERE username = :u"), {"u": form.username}
        )
        sid, refresh = sessions.ouvrir(conn, form.username)
    audit("auth", form.username, "login")
    return _reponse(response, form.username, rows[0]["role"], sid, refresh)


@app.post("/auth/refresh")
@limiter.limit("60/minute")
def refresh_route(
    request: Request, response: Response, vpp_refresh: str | None = Cookie(default=None)
) -> TokenOut:
    """Échange le cookie de renouvellement contre un nouveau jeton d'accès."""
    if not vpp_refresh:
        raise UNAUTHORIZED
    try:
        with engine().begin() as conn:
            username, role, sid, nouveau = sessions.renouveler(conn, vpp_refresh)
    except sessions.SessionInvalide as exc:
        raise UNAUTHORIZED from exc
    return _reponse(response, username, role, sid, nouveau)


@app.post("/auth/logout", status_code=204)
def logout(response: Response, payload: dict = Depends(session_payload)) -> None:
    with engine().begin() as conn:
        sessions.revoquer(conn, session_id=payload["sid"])
    response.delete_cookie(COOKIE, path="/auth")
    audit("auth", payload["sub"], "logout")


@app.get("/auth/verify")
def verify(user: User = Depends(moi)) -> dict:
    """Vérification d'un jeton par les autres services."""
    return {"user": user.username, "role": user.role}


@app.post("/auth/password", status_code=204)
def changer_mot_de_passe(body: PasswordChange, user: User = Depends(moi)) -> None:
    """Change son propre mot de passe et ferme toutes les sessions ouvertes."""
    stored = fetch("SELECT password_hash FROM api_user WHERE username = :u", u=user.username)[0][
        "password_hash"
    ]
    if not verify_password(body.current_password, stored):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Mot de passe actuel incorrect")
    with engine().begin() as conn:
        conn.execute(
            text("UPDATE api_user SET password_hash = :h WHERE username = :u"),
            {"h": hash_password(body.new_password), "u": user.username},
        )
        sessions.revoquer(conn, username=user.username)
    audit("auth", user.username, "mot_de_passe_change", user.username)


@app.get("/auth/users")
def lister(_: User = Depends(administrateur)) -> list[dict]:
    return fetch(
        "SELECT username, role, is_active, created_at, last_login_at FROM api_user ORDER BY username"
    )


@app.post("/auth/users", status_code=201)
def creer(body: UserCreate, user: User = Depends(administrateur)) -> dict:
    with engine().begin() as conn:
        cree = conn.execute(
            text("""INSERT INTO api_user (username, password_hash, role) VALUES (:u, :h, :r)
            ON CONFLICT DO NOTHING RETURNING username"""),
            {"u": body.username, "h": hash_password(body.password), "r": body.role},
        ).first()
    if cree is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "Ce nom d'utilisateur existe déjà")
    audit("auth", user.username, "utilisateur_cree", body.username, role=body.role)
    return {"username": body.username, "role": body.role}


@app.patch("/auth/users/{username}")
def modifier(username: str, body: UserUpdate, user: User = Depends(administrateur)) -> dict:
    with engine().begin() as conn:
        # Verrou sur les comptes : deux retraits simultanés ne peuvent pas supprimer le dernier administrateur
        comptes = {
            r.username: r
            for r in conn.execute(text("SELECT username, role, is_active FROM api_user FOR UPDATE"))
        }
        if username not in comptes:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Utilisateur introuvable")
        cible = comptes[username]
        role = body.role or cible.role
        actif = cible.is_active if body.is_active is None else body.is_active
        admins = {n for n, r in comptes.items() if r.role == "admin" and r.is_active}
        if admins == {username} and not (role == "admin" and actif):
            raise HTTPException(status.HTTP_409_CONFLICT, "Il doit rester au moins un administrateur actif")
        conn.execute(
            text("UPDATE api_user SET role = :r, is_active = :a WHERE username = :u"),
            {"r": role, "a": actif, "u": username},
        )
        if body.password:
            conn.execute(
                text("UPDATE api_user SET password_hash = :h WHERE username = :u"),
                {"h": hash_password(body.password), "u": username},
            )
        if body.password or not actif:
            sessions.revoquer(conn, username=username)
    audit(
        "auth",
        user.username,
        "utilisateur_modifie",
        username,
        role=role,
        actif=actif,
        mot_de_passe_reinitialise=bool(body.password),
    )
    return {"username": username, "role": role, "is_active": actif}


@app.get("/auth/audit")
def journal(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    action: str | None = None,
    username: str | None = None,
    _: User = Depends(administrateur),
) -> dict:
    filtre = (
        """WHERE (CAST(:a AS TEXT) IS NULL OR action = :a) AND (CAST(:u AS TEXT) IS NULL OR username = :u)"""
    )
    return {
        "total": fetch(f"SELECT count(*) AS n FROM audit_log {filtre}", a=action, u=username)[0]["n"],
        "items": fetch(
            f"""SELECT id, at, username, service, action, target, detail FROM audit_log {filtre}
            ORDER BY id DESC LIMIT :l OFFSET :o""",
            a=action,
            u=username,
            l=limit,
            o=offset,
        ),
        "actions": [r["action"] for r in fetch("SELECT DISTINCT action FROM audit_log ORDER BY 1")],
    }
