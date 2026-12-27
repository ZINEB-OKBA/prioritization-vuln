"""Fabrique des applications FastAPI : documentation, santé et mesure des temps de réponse."""

import logging
import time
from collections import defaultdict, deque
from collections.abc import Awaitable, Callable
from typing import Any

from fastapi import FastAPI, Request, Response
from sqlalchemy import text

from vpp_common.db import engine

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")


def create_app(name: str, **kwargs: Any) -> FastAPI:
    app = FastAPI(
        title=f"Service {name}",
        version="2.0.0",
        docs_url=f"/{name}/docs",
        openapi_url=f"/{name}/openapi.json",
        redoc_url=None,
        **kwargs,
    )
    durees: dict[str, deque[float]] = defaultdict(lambda: deque(maxlen=200))

    @app.middleware("http")
    async def mesurer(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        debut = time.perf_counter()
        response = await call_next(request)
        ms = (time.perf_counter() - debut) * 1000
        route = getattr(request.scope.get("route"), "path", None)
        if route and not route.endswith("/health"):
            durees[f"{request.method} {route}"].append(ms)
        response.headers["Server-Timing"] = f"app;dur={ms:.1f}"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.get(f"/{name}/health", tags=["santé"])
    def health() -> dict[str, Any]:
        """État du service, de sa connexion à la base et temps de réponse récents."""
        with engine().connect() as conn:
            conn.execute(text("SELECT 1"))
        return {
            "status": "ok",
            "temps_reponse_ms": {
                r: {"mediane": round(sorted(d)[len(d) // 2], 1), "max": round(max(d), 1), "n": len(d)}
                for r, d in sorted(durees.items())
            },
        }

    return app
