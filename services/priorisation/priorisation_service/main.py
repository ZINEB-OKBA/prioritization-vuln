import csv
import io
import os
import re
from typing import Any, Literal

import httpx
from aiobreaker import CircuitBreakerError
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Response, status
from pydantic import BaseModel
from sqlalchemy import text
from vpp_common.db import audit, engine, fetch
from vpp_common.resilience import ServiceUnavailable, auth_breaker, call_scoring_run, scoring_breaker
from vpp_common.security import User, analyste, lecteur
from vpp_common.web import create_app

from priorisation_service.remediation import plan

SCORING_RUN_URL = os.environ.get("SCORING_RUN_URL", "http://scoring:8000/scoring/run")

app = create_app("priorisation")
router = APIRouter(prefix="/priorisation", dependencies=[Depends(lecteur)])

Decision = Literal["act", "attend", "track_star", "track"]
Severite = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "INCONNUE"]

FINDINGS = """
    FROM finding f
    JOIN finding_score fs ON fs.finding_id = f.id
    JOIN asset a ON a.asset_id = f.asset_id
    JOIN asset_component c ON c.id = f.component_id
    LEFT JOIN cve v ON v.cve_id = f.cve_id
    WHERE f.status NOT IN ('fixed', 'false_positive')
"""
FINDING_COLS = """f.id, f.asset_id, a.name AS asset, a.criticality, a.exposure, c.name AS component, c.version,
    c.ecosystem, f.vuln_key, f.cve_id, f.source_id, f.fixed_version, f.status, f.evidence, f.first_seen,
    fs.decision, fs.decision_label, fs.decision_rank, fs.rule_id, fs.score, fs.factors, fs.reasons,
    fs.missing_data, fs.config_version, fs.computed_at,
    v.cvss3_score, v.cvss3_severity, v.epss_score, v.epss_percentile, coalesce(v.is_kev, false) AS is_kev"""


@app.get("/priorisation/circuits")
def circuits(_: User = Depends(lecteur)) -> dict:
    """État des circuits : closed (normal), open (service mis à l'écart), half-open (essai en cours)."""
    return {
        "auth": auth_breaker.current_state.name.lower(),
        "scoring": scoring_breaker.current_state.name.lower(),
    }


@router.get("/dashboard")
def dashboard() -> dict:
    """Toutes les données du tableau de bord en un seul appel."""
    totaux = fetch("""SELECT
        (SELECT reltuples::bigint FROM pg_class WHERE oid = 'cve'::regclass) AS cve_estimation,
        (SELECT count(*) FROM cve WHERE is_kev) AS kev,
        (SELECT max(updated_at) FROM cve) AS maj,
        (SELECT count(*) FROM asset) AS actifs,
        (SELECT count(*) FROM asset_component) AS composants""")[0]
    severites = fetch("""SELECT coalesce(cvss3_severity, 'INCONNUE') AS severite, count(*) AS total
        FROM cve GROUP BY 1""")
    totaux["cve"] = sum(s["total"] for s in severites)
    del totaux["cve_estimation"]
    decisions = fetch(f"""SELECT fs.decision, fs.decision_label, fs.decision_rank, count(*) AS total,
        count(*) FILTER (WHERE v.is_kev) AS kev {FINDINGS} GROUP BY 1, 2, 3 ORDER BY 3""")
    actifs = fetch("""SELECT a.asset_id, a.name, a.criticality, a.exposure, count(fs.finding_id) AS total,
        count(*) FILTER (WHERE fs.decision = 'act') AS act, count(*) FILTER (WHERE fs.decision = 'attend') AS attend,
        count(*) FILTER (WHERE fs.decision = 'track_star') AS track_star,
        count(*) FILTER (WHERE fs.decision = 'track') AS track, coalesce(max(fs.score), 0) AS score_max
        FROM asset a LEFT JOIN finding f ON f.asset_id = a.asset_id AND f.status NOT IN ('fixed', 'false_positive')
        LEFT JOIN finding_score fs ON fs.finding_id = f.id
        GROUP BY a.asset_id ORDER BY act DESC, attend DESC, score_max DESC""")
    return {
        "totaux": totaux,
        "severites": severites,
        "decisions": decisions,
        "actifs": actifs,
        "historique": fetch("""SELECT * FROM (SELECT run_id, max(computed_at) AS date,
            sum(total) FILTER (WHERE decision = 'act') AS act, sum(total) FILTER (WHERE decision = 'attend') AS attend,
            sum(total) FILTER (WHERE decision = 'track_star') AS track_star,
            sum(total) FILTER (WHERE decision = 'track') AS track
            FROM score_snapshot GROUP BY run_id ORDER BY run_id DESC LIMIT 30) t ORDER BY run_id"""),
        "publications": fetch("""SELECT to_char(date_trunc('month', published), 'YYYY-MM') AS mois, count(*) AS total,
            count(*) FILTER (WHERE cvss3_severity = 'CRITICAL') AS critiques FROM cve
            WHERE published >= date_trunc('month', now()) - interval '11 months' GROUP BY 1 ORDER BY 1"""),
        "a_traiter": fetch(
            f"SELECT {FINDING_COLS} {FINDINGS} ORDER BY fs.decision_rank, fs.score DESC, f.id LIMIT 5"
        ),
    }


def _filtre_findings(**p: Any) -> str:
    sql = ""
    if p.get("decision"):
        sql += " AND fs.decision = :decision"
    if p.get("asset"):
        sql += " AND f.asset_id = :asset"
    if p.get("kev"):
        sql += " AND v.is_kev"
    if p.get("fixable"):
        sql += " AND f.fixed_version IS NOT NULL"
    if p.get("q"):
        sql += " AND (f.vuln_key ILIKE :motif OR c.name ILIKE :motif)"
    return sql


def _motif(q: str | None) -> str:
    return "%" + re.sub(r"([\\%_])", r"\\\1", (q or "").strip()) + "%"


@router.get("/findings")
def findings(
    decision: Decision | None = None,
    asset: str | None = None,
    kev: bool = False,
    fixable: bool = False,
    q: str | None = Query(None, max_length=100, description="CVE ou composant"),
    limit: int = Query(25, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> dict:
    """Failles classées de la plus à la moins urgente."""
    params: dict[str, Any] = {"decision": decision, "asset": asset, "kev": kev, "fixable": fixable, "q": q}
    filtre = _filtre_findings(**params)
    params["motif"] = _motif(q)
    return {
        "total": fetch(f"SELECT count(*) AS n {FINDINGS} {filtre}", **params)[0]["n"],
        "items": fetch(
            f"""SELECT {FINDING_COLS} {FINDINGS} {filtre}
            ORDER BY fs.decision_rank, fs.score DESC, f.id LIMIT :limit OFFSET :offset""",
            **params,
            limit=limit,
            offset=offset,
        ),
    }


def _cellule(v: Any) -> Any:
    """Neutralise les formules : un tableur exécuterait une cellule qui commence par = + - ou @."""
    return "'" + v if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


@router.get("/export.csv")
def export(decision: Decision | None = None, asset: str | None = None) -> Response:
    lignes = fetch(
        f"""SELECT {FINDING_COLS} {FINDINGS} {_filtre_findings(decision=decision, asset=asset)}
        ORDER BY fs.decision_rank, fs.score DESC, f.id""",
        decision=decision,
        asset=asset,
    )
    colonnes = [
        "decision_label",
        "score",
        "asset",
        "component",
        "version",
        "vuln_key",
        "cvss3_score",
        "epss_score",
        "is_kev",
        "fixed_version",
        "status",
        "rule_id",
        "config_version",
        "computed_at",
    ]
    tampon = io.StringIO()
    w = csv.writer(tampon, delimiter=";")
    w.writerow(colonnes)
    w.writerows([_cellule(r[c]) for c in colonnes] for r in lignes)
    return Response(
        "\ufeff" + tampon.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="priorisation.csv"'},
    )


@router.get("/remediation")
def remediation(asset: str | None = None) -> list[dict]:
    """Mises à jour à faire, par composant, dans l'ordre de traitement conseillé."""
    return plan(fetch(f"SELECT {FINDING_COLS} {FINDINGS} {_filtre_findings(asset=asset)}", asset=asset))


class StatutIn(BaseModel):
    status: Literal["open", "in_progress", "fixed", "accepted", "false_positive"]


@router.patch("/findings/{finding_id}")
def changer_statut(finding_id: int, body: StatutIn, user: User = Depends(analyste)) -> dict:
    with engine().begin() as conn:
        row = conn.execute(
            text("""UPDATE finding f SET status = :s FROM (SELECT id, status FROM finding
            WHERE id = :i FOR UPDATE) avant WHERE f.id = avant.id RETURNING f.vuln_key, f.asset_id,
            avant.status AS avant"""),
            {"s": body.status, "i": finding_id},
        ).first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Faille introuvable")
    audit(
        "priorisation",
        user.username,
        "faille_statut",
        f"{row.vuln_key} / {row.asset_id}",
        finding_id=finding_id,
        avant=row.avant,
        apres=body.status,
    )
    return {"id": finding_id, "status": body.status}


TRIS = {
    "publication": "v.published DESC, v.cve_id",
    "cvss": "v.cvss3_score DESC NULLS LAST, v.cve_id",
    "epss": "v.epss_score DESC NULLS LAST, v.cve_id",
}


@router.get("/cves")
def cves(
    q: str | None = Query(None, max_length=100, description="Identifiant ou mots de la description"),
    severite: Severite | None = None,
    kev: bool = False,
    inventaire: bool = False,
    cvss_min: float | None = Query(None, ge=0, le=10),
    epss_min: float | None = Query(None, ge=0, le=1),
    cwe: str | None = Query(None, pattern=r"^CWE-\d+$"),
    tri: Literal["publication", "cvss", "epss"] = "publication",
    limit: int = Query(25, ge=1, le=100),
    offset: int = Query(0, ge=0, le=10_000),
) -> dict:
    """Recherche dans toutes les CVE. Le total est plafonné à 10 000 pour rester rapide."""
    conditions = ["true"]
    q = (q or "").strip()
    if q:
        colonne = "v.cve_id" if re.match(r"(?i)^(cve-)?\d{4}-\d*$|^cve", q) else "v.description_en"
        conditions.append(f"{colonne} ILIKE :motif")
    if severite == "INCONNUE":
        conditions.append("v.cvss3_severity IS NULL")
    elif severite:
        conditions.append("v.cvss3_severity = :severite")
    if kev:
        conditions.append("v.is_kev")
    if inventaire:
        conditions.append("v.cve_id IN (SELECT cve_id FROM finding)")
    if cvss_min is not None:
        conditions.append("v.cvss3_score >= :cvss_min")
    if epss_min is not None:
        conditions.append("v.epss_score >= :epss_min")
    if cwe:
        conditions.append("v.cve_id IN (SELECT cve_id FROM cve_cwe WHERE cwe_id = :cwe)")
    ou = " AND ".join(conditions)
    p: dict[str, Any] = {
        "motif": _motif(q),
        "severite": severite,
        "cvss_min": cvss_min,
        "epss_min": epss_min,
        "cwe": cwe,
    }
    # MATERIALIZED : filtrer d'abord par l'index trigramme, puis trier (sinon parcours complet pour un mot rare)
    items = fetch(
        f"""WITH r AS {"MATERIALIZED" if q or cwe or inventaire else "NOT MATERIALIZED"} (
            SELECT v.cve_id, v.published, v.cvss3_score, v.epss_score FROM cve v WHERE {ou}),
        page AS (SELECT v.cve_id FROM r v ORDER BY {TRIS[tri]} LIMIT :limit OFFSET :offset)
        SELECT v.cve_id, v.published, left(v.description_en, 220) AS description, v.cvss3_score, v.cvss3_severity,
            v.cvss4_score, v.epss_score, v.epss_percentile, v.is_kev, v.cwe_main, w.name AS cwe_name,
            k.classe AS classe_t1, (SELECT count(*) FROM finding f WHERE f.cve_id = v.cve_id) AS actifs
        FROM page JOIN cve v USING (cve_id) LEFT JOIN cwe_catalog w ON w.cwe_id = v.cwe_main
        LEFT JOIN cve_classification k ON k.cve_id = v.cve_id ORDER BY {TRIS[tri]}""",
        **p,
        limit=limit,
        offset=offset,
    )
    total = fetch(f"SELECT count(*) AS n FROM (SELECT 1 FROM cve v WHERE {ou} LIMIT 10001) t", **p)[0]["n"]
    return {"total": min(total, 10_000), "plafonne": total > 10_000, "items": items}


@router.get("/cves/{cve_id}")
def cve_detail(cve_id: str) -> dict:
    cve_id = cve_id.upper()
    rows = fetch(
        """SELECT v.*, w.name AS cwe_name, w.description AS cwe_description, k.classe AS classe_t1,
            k.confiance AS confiance_t1, k.vue_entrainement, k.model_version
        FROM cve v LEFT JOIN cwe_catalog w ON w.cwe_id = v.cwe_main
        LEFT JOIN cve_classification k ON k.cve_id = v.cve_id WHERE v.cve_id = :id""",
        id=cve_id,
    )
    failles = fetch(
        f"SELECT {FINDING_COLS} {FINDINGS} AND f.vuln_key = :id ORDER BY fs.score DESC", id=cve_id
    )
    if not rows and not failles:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"{cve_id} introuvable")
    return {
        "cve": rows[0] if rows else None,
        "produits": fetch(
            "SELECT vendor, product FROM cve_product WHERE cve_id = :id ORDER BY 1, 2 LIMIT 50", id=cve_id
        ),
        "failles": failles,
    }


@router.post("/refresh")
def refresh(authorization: str = Header(default=""), _: User = Depends(analyste)) -> dict:
    """Demande au service scoring de recalculer, protégé par un circuit breaker."""
    try:
        r = call_scoring_run(SCORING_RUN_URL, authorization)
    except CircuitBreakerError as exc:
        raise HTTPException(503, "Service scoring indisponible (circuit ouvert)") from exc
    except (httpx.HTTPError, ServiceUnavailable) as exc:
        raise HTTPException(503, "Service scoring indisponible") from exc
    if r.status_code != 200:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, r.json().get("detail", "Le calcul a échoué"))
    return r.json()


app.include_router(router)
