"""Application du modèle T1 aux CVE de la base."""

import threading
from functools import lru_cache
from typing import Any

import joblib
from sqlalchemy import text
from vpp_common.db import chunks, engine, fetch

from ia_service import t1
from ia_service.config import settings

LOT = 10_000


@lru_cache(maxsize=1)
def _charger(mtime: float) -> dict[str, Any]:
    return joblib.load(settings.t1_bundle)


def bundle() -> dict[str, Any]:
    """Modèle courant, rechargé si un nouvel entraînement a remplacé le fichier."""
    if not settings.t1_bundle.exists():
        raise FileNotFoundError("Modèle T1 absent : lancer services/ia/scripts/train_t1.py")
    return _charger(settings.t1_bundle.stat().st_mtime)


def classer_nouvelles(stop: threading.Event | None = None) -> int:
    """Classe les CVE sans prédiction, modifiées depuis, ou prédites par une ancienne version."""
    b = bundle()
    version = f"t1-v{b['resume']['version']}"
    ids = [
        r["cve_id"]
        for r in fetch(
            """
        SELECT c.cve_id FROM cve c LEFT JOIN cve_classification k ON k.cve_id = c.cve_id
        WHERE k.cve_id IS NULL OR k.model_version <> :v OR k.computed_at < c.last_modified""",
            v=version,
        )
    ]
    annee_max = max(b["resume"]["decoupage"]["validation"])
    for lot in chunks(ids, LOT):
        if stop and stop.is_set():
            break
        rows = fetch(
            """SELECT cve_id, description_en, cwe_main,
                (published_year <= :a AND cvss3_severity = ANY(:s)) IS TRUE AS vue
            FROM cve WHERE cve_id = ANY(:ids)""",
            a=annee_max,
            s=list(t1.CORRESPONDANCE),
            ids=lot,
        )
        classes, confiances = t1.predire(b, [t1.nettoyer(r["description_en"], r["cwe_main"]) for r in rows])
        with engine().begin() as conn:
            conn.execute(
                text("""CREATE TEMP TABLE t_classes (cve_id text, classe text, confiance float8, vue bool)
                ON COMMIT DROP""")
            )
            cur = conn.connection.cursor()
            with cur.copy("COPY t_classes FROM STDIN") as copie:  # type: ignore[attr-defined]
                for r, classe, confiance in zip(rows, classes, confiances, strict=True):
                    copie.write_row((r["cve_id"], classe, round(confiance, 4), r["vue"]))
            conn.execute(
                text("""
                INSERT INTO cve_classification (cve_id, classe, confiance, vue_entrainement, model_version)
                SELECT cve_id, classe, confiance, vue, :v FROM t_classes
                ON CONFLICT (cve_id) DO UPDATE SET classe = EXCLUDED.classe, confiance = EXCLUDED.confiance,
                    vue_entrainement = EXCLUDED.vue_entrainement, model_version = EXCLUDED.model_version,
                    computed_at = now()"""),
                {"v": version},
            )
    return len(ids)
