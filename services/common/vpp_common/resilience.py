"""Appels HTTP entre services, protégés par des circuit breakers."""

from datetime import timedelta
from typing import Any

import httpx
from aiobreaker import CircuitBreaker


class ServiceUnavailable(Exception):
    """Un service répond par une erreur serveur (5xx) : il compte comme un échec du circuit."""


# Après 3 échecs, le circuit s'ouvre pendant 30 s (auth) ou 60 s (scoring).
auth_breaker = CircuitBreaker(fail_max=3, timeout_duration=timedelta(seconds=30))
scoring_breaker = CircuitBreaker(fail_max=3, timeout_duration=timedelta(seconds=60))

_client = httpx.Client(limits=httpx.Limits(max_connections=20))


def _request(method: str, url: str, authorization: str, timeout: float) -> httpx.Response:
    r = _client.request(method, url, headers={"Authorization": authorization}, timeout=timeout)
    if r.status_code >= 500:
        raise ServiceUnavailable(f"{url} a répondu {r.status_code}")
    return r


def call_auth_verify(url: str, authorization: str) -> httpx.Response:
    result: Any = auth_breaker.call(_request, "GET", url, authorization, 3)
    return result


def call_scoring_run(url: str, authorization: str) -> httpx.Response:
    result: Any = scoring_breaker.call(_request, "POST", url, authorization, 600)
    return result
