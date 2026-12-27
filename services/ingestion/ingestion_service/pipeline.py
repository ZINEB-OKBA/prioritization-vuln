"""Enchaînement collecte, nettoyage, enrichissement et chargement, avec journalisation."""

import os
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import insert, text, update
from vpp_common.db import engine, fetch
from vpp_common.models import IngestionRun

from ingestion_service.clean import clean_dataset
from ingestion_service.collect import FIRST_YEAR, RAW_DIR, collect
from ingestion_service.enrich import enrich_dataset
from ingestion_service.flatten import flatten_files
from ingestion_service.load import load_dataset

DATA_DIR = Path(os.environ.get("DATA_DIR", "/app/data"))
REPORTS_DIR = Path(os.environ.get("REPORTS_DIR", "/app/reports"))


def logged(source: str, fn: Callable[[], dict]) -> dict:
    """Exécute une étape et journalise son résultat dans ingestion_run (succès ou échec)."""
    with engine().begin() as conn:
        run_id = conn.execute(
            insert(IngestionRun).values(source=source, rows_in=0).returning(IngestionRun.id)
        ).scalar_one()
    debut, status, msg, result = time.time(), "success", "", {}
    try:
        result = fn()
        msg = f"{result.get('summary', '')} duree={time.time() - debut:.0f}s"[:2000]
        return {"run_id": run_id, **result}
    except Exception as exc:
        status, msg = "failed", f"{type(exc).__name__}: {exc}"[:2000]
        raise
    finally:
        with engine().begin() as conn:
            conn.execute(
                update(IngestionRun)
                .where(IngestionRun.id == run_id)
                .values(
                    status=status,
                    message=msg,
                    rows_written=result.get("rows_written"),
                    finished_at=datetime.now(UTC),
                )
            )


def close_interrupted() -> None:
    """Au démarrage, une ingestion encore « running » a été coupée par l'arrêt du service."""
    with engine().begin() as conn:
        conn.execute(
            text("""UPDATE ingestion_run SET status = 'failed', finished_at = now(),
            message = 'Interrompu par un arrêt du service'
            WHERE status = 'running' AND (source LIKE 'sync%' OR source IN ('collect', 'build'))""")
        )


def latest_nvd_files(raw_dir: Path, incremental: bool) -> list[Path]:
    """Fichier le plus récent de chaque flux (nvdcve-2.0-2023_<date>.json.gz...)."""
    latest: dict[str, Path] = {}
    for f in sorted(raw_dir.glob("nvdcve-2.0-*_*.json.gz")):
        latest[f.name.split("_")[0]] = f
    return sorted(f for flux, f in latest.items() if flux.endswith("modified") == incremental)


def build(incremental: bool) -> dict:
    suffixe = "_inc" if incremental else ""
    staging = DATA_DIR / "staging" / f"cve_flat{suffixe}.parquet"
    clean_dir = DATA_DIR / f"clean{suffixe}"
    n_flat = flatten_files(latest_nvd_files(RAW_DIR, incremental), staging, FIRST_YEAR)
    clean_dataset(staging, clean_dir, REPORTS_DIR / f"nettoyage{suffixe}.md")
    enrich_dataset(clean_dir / "cve_clean.parquet", RAW_DIR, clean_dir)
    charge = load_dataset(clean_dir, RAW_DIR)
    return {**charge, "summary": f"lues={n_flat} {charge['summary']}"}


def incremental_possible() -> bool:
    """Le flux « modified » du NVD ne remonte qu'à 8 jours : au-delà, il faut une collecte complète."""
    rows = fetch("""SELECT max(started_at) > now() - interval '7 days' AS recent FROM ingestion_run
        WHERE status = 'success' AND (source LIKE 'sync%' OR source = 'collect')""")
    return bool(rows[0]["recent"]) and any(RAW_DIR.glob("cwec_latest_*.xml.zip"))


def sync(mode: str = "auto") -> dict:
    incremental = mode == "incremental" or (mode == "auto" and incremental_possible())

    def job() -> dict:
        collect(incremental)
        return build(incremental)

    return logged("sync:incrementale" if incremental else "sync:complete", job)
