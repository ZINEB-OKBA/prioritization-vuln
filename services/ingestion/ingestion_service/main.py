import logging
import os
import threading
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Any, Literal

from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Query, status
from vpp_common.db import audit, fetch
from vpp_common.security import User, analyste, lecteur
from vpp_common.web import create_app

from ingestion_service.pipeline import build, close_interrupted, logged, sync

AUTO_SYNC_HOURS = float(os.environ.get("AUTO_SYNC_HOURS", "0"))  # 0 : pas de collecte automatique
log = logging.getLogger("ingestion")
BUSY = threading.Lock()  # une seule ingestion à la fois
STOP = threading.Event()


def run_locked(fn: Callable[..., Any], *args: Any) -> None:
    """Exécute la tâche puis libère le verrou, déjà pris par l'appelant."""
    try:
        fn(*args)
    except Exception:
        log.exception("Ingestion en échec")  # l'échec est aussi journalisé dans ingestion_run
    finally:
        BUSY.release()


def scheduler() -> None:
    while not STOP.wait(60):
        rows = fetch(
            """SELECT coalesce(max(started_at) < now() - make_interval(secs => :s), true) AS du
            FROM ingestion_run WHERE source LIKE 'sync%' OR source = 'collect'""",
            s=AUTO_SYNC_HOURS * 3600,
        )
        if rows[0]["du"] and BUSY.acquire(blocking=False):
            run_locked(sync, "auto")


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    close_interrupted()
    if AUTO_SYNC_HOURS > 0:
        threading.Thread(target=scheduler, daemon=True).start()
    yield
    STOP.set()


app = create_app("ingestion", lifespan=lifespan)


def schedule(background: BackgroundTasks, fn: Callable[..., Any], *args: Any) -> dict:
    if not BUSY.acquire(blocking=False):
        raise HTTPException(status.HTTP_409_CONFLICT, "Une ingestion est déjà en cours")
    background.add_task(run_locked, fn, *args)
    return {"status": "accepted"}


@app.post("/ingestion/sync", status_code=202)
def sync_route(
    background: BackgroundTasks,
    mode: Literal["auto", "incremental", "complete"] = "auto",
    user: User = Depends(analyste),
) -> dict:
    """Collecte les sources et met la base à jour, en tâche de fond."""
    r = schedule(background, sync, mode)
    audit("ingestion", user.username, "ingestion_lancee", mode)
    return r


@app.post("/ingestion/build", status_code=202)
def build_route(background: BackgroundTasks, user: User = Depends(analyste)) -> dict:
    """Recharge la base depuis les fichiers déjà téléchargés, sans accès à Internet."""
    r = schedule(background, logged, "build", lambda: build(False))
    audit("ingestion", user.username, "ingestion_lancee", "build")
    return r


@app.get("/ingestion/runs")
def runs_route(limit: int = Query(20, ge=1, le=100), _: User = Depends(lecteur)) -> dict:
    return {
        "en_cours": BUSY.locked(),
        "items": fetch(
            """
        SELECT id, source, status, started_at, finished_at, rows_written, message
        FROM ingestion_run ORDER BY id DESC LIMIT :l""",
            l=limit,
        ),
    }
