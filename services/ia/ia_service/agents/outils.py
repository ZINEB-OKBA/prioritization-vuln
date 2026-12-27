"""Outils de consultation des agents. Tous passent par le moteur PostgreSQL en lecture seule."""

import time
from collections.abc import Callable
from typing import Any

from vpp_common.db import fetch, readonly_engine

from ia_service import rag

OUVERTES = "f.status NOT IN ('fixed', 'false_positive')"


def _lire(sql: str, **params: Any) -> list[dict[str, Any]]:
    return fetch(sql, readonly_engine(), **params)


def lister_actifs() -> dict[str, str]:
    return {r["asset_id"]: r["name"] for r in _lire("SELECT asset_id, name FROM asset")}


def lire_cves(ids: list[str]) -> list[dict]:
    rows = _lire(
        """SELECT c.cve_id, c.published, c.vuln_status, c.description_en, c.cvss3_score, c.cvss3_severity,
            c.cvss3_source, c.cvss4_score, c.epss_score, c.epss_percentile, c.epss_date, c.is_kev, c.kev_date_added,
            c.kev_ransomware, c.ssvc_exploitation, c.ref_has_exploit, c.cwe_main, w.name AS cwe_name,
            k.classe, k.confiance, k.vue_entrainement, k.model_version
        FROM cve c LEFT JOIN cwe_catalog w ON w.cwe_id = c.cwe_main
        LEFT JOIN cve_classification k ON k.cve_id = c.cve_id WHERE c.cve_id = ANY(:ids)""",
        ids=ids,
    )
    return sorted(rows, key=lambda r: ids.index(r["cve_id"]))


def lire_failles(
    cves: list[str] | None = None, actifs: list[str] | None = None, limite: int = 5
) -> list[dict]:
    return _lire(
        f"""SELECT f.vuln_key, f.asset_id, a.name AS actif, a.criticality, a.exposure, c.name AS composant,
            c.version, f.fixed_version, f.status, fs.decision, fs.decision_label, fs.decision_rank, fs.rule_id,
            fs.score, fs.factors, fs.reasons, fs.missing_data, fs.config_version, fs.computed_at,
            coalesce(v.is_kev, false) AS is_kev
        FROM finding f JOIN finding_score fs ON fs.finding_id = f.id JOIN asset a ON a.asset_id = f.asset_id
        JOIN asset_component c ON c.id = f.component_id LEFT JOIN cve v ON v.cve_id = f.cve_id
        WHERE {OUVERTES} AND (CAST(:cves AS text[]) IS NULL OR f.vuln_key = ANY(:cves))
          AND (CAST(:actifs AS text[]) IS NULL OR f.asset_id = ANY(:actifs))
        ORDER BY fs.decision_rank, fs.score DESC, f.id LIMIT :n""",
        cves=cves or None,
        actifs=actifs or None,
        n=limite,
    )


def resumer_actifs(actifs: list[str] | None = None) -> list[dict]:
    return _lire(
        f"""SELECT a.asset_id, a.name, a.criticality, a.exposure, a.environment,
            (SELECT count(*) FROM asset_component c WHERE c.asset_id = a.asset_id) AS composants,
            count(fs.finding_id) AS failles, count(*) FILTER (WHERE fs.decision = 'act') AS agir,
            count(*) FILTER (WHERE fs.decision = 'attend') AS surveiller,
            count(*) FILTER (WHERE v.is_kev) AS kev, max(fs.score) AS score_max
        FROM asset a LEFT JOIN finding f ON f.asset_id = a.asset_id AND {OUVERTES}
        LEFT JOIN finding_score fs ON fs.finding_id = f.id LEFT JOIN cve v ON v.cve_id = f.cve_id
        WHERE CAST(:a AS text[]) IS NULL OR a.asset_id = ANY(:a)
        GROUP BY a.asset_id ORDER BY agir DESC, surveiller DESC, score_max DESC NULLS LAST""",
        a=actifs or None,
    )


def menaces_inventaire(actifs: list[str] | None = None, limite: int = 5) -> list[dict]:
    """CVE de l'inventaire les plus menaçantes : KEV d'abord, puis EPSS décroissant."""
    return _lire(
        f"""SELECT v.cve_id, v.epss_score, v.epss_percentile, v.is_kev, v.kev_date_added, v.kev_ransomware,
            string_agg(DISTINCT a.name, ', ') AS actifs
        FROM finding f JOIN cve v ON v.cve_id = f.cve_id JOIN asset a ON a.asset_id = f.asset_id
        WHERE {OUVERTES} AND (CAST(:a AS text[]) IS NULL OR f.asset_id = ANY(:a))
        GROUP BY v.cve_id ORDER BY v.is_kev DESC, v.epss_score DESC NULLS LAST LIMIT :n""",
        a=actifs or None,
        n=limite,
    )


def repartition_severite() -> list[dict]:
    return _lire(f"""SELECT coalesce(v.cvss3_severity, 'INCONNUE') AS severite, count(DISTINCT v.cve_id) AS total
        FROM finding f JOIN cve v ON v.cve_id = f.cve_id WHERE {OUVERTES} GROUP BY 1 ORDER BY 2 DESC""")


def chercher_documents(question: str, refs: list[str] | None = None, k: int = 4) -> list[dict]:
    return rag.rechercher(question, k=k, source="cwe", refs=refs, eng=readonly_engine())


class Trace:
    """Note chaque outil appelé et sa durée, pour l'affichage et l'audit."""

    def __init__(self) -> None:
        self.appels: list[dict[str, Any]] = []

    def __call__(self, outil: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        debut = time.perf_counter()
        try:
            return outil(*args, **kwargs)
        finally:
            self.appels.append({"outil": outil.__name__, "ms": round((time.perf_counter() - debut) * 1000)})
