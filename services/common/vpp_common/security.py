"""Contrôle d'accès par rôle, commun à tous les services métier."""

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

import httpx
from aiobreaker import CircuitBreakerError
from fastapi import Depends, Header, HTTPException, status

from vpp_common.resilience import ServiceUnavailable, call_auth_verify
from vpp_common.settings import common_settings

ROLES = {"lecteur": 1, "analyste": 2, "admin": 3}
CACHE_S = 5.0  # une révocation prend donc effet en 5 secondes au plus


@dataclass(frozen=True)
class User:
    username: str
    role: str


_cache: dict[str, tuple[float, User]] = {}
_lock = threading.Lock()


def current_user(authorization: str = Header(default="")) -> User:
    now = time.monotonic()
    with _lock:
        hit = _cache.get(authorization)
    if hit and hit[0] > now:
        return hit[1]
    try:
        r = call_auth_verify(common_settings().auth_verify_url, authorization)
    except CircuitBreakerError as exc:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE, "Service auth indisponible (circuit ouvert)"
        ) from exc
    except (httpx.HTTPError, ServiceUnavailable) as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Service auth indisponible") from exc
    if r.status_code != 200:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED, "Jeton invalide", headers={"WWW-Authenticate": "Bearer"}
        )
    data = r.json()
    user = User(data["user"], data["role"])
    with _lock:
        if len(_cache) > 500:
            _cache.clear()
        _cache[authorization] = (now + CACHE_S, user)
    return user


def require(role: str) -> Callable[..., User]:
    """Dépendance FastAPI : exige au moins ce rôle."""
    minimum = ROLES[role]

    def check(user: User = Depends(current_user)) -> User:
        if ROLES.get(user.role, 0) < minimum:
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Rôle « {role} » requis")
        return user

    return check


lecteur = require("lecteur")
analyste = require("analyste")
admin = require("admin")
