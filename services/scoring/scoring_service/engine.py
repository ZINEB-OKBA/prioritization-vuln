"""
Moteur de priorisation déterministe et explicable.

Fonctions pures (aucun accès base de données) : faciles à tester et réutilisables
par le script batch, l'API FastAPI et l'agent "Priorisation".

Entrée : un dictionnaire "contexte" (données de la CVE + données de l'actif).
Sortie : décision SSVC, score 0-100 et explication facteur par facteur.
"""

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import yaml


@dataclass
class ScoreResult:
    decision: str  # act | attend | track_star | track
    decision_label: str  # Agir, Surveiller de près...
    decision_rank: int  # 1 = plus urgent
    rule_id: str  # règle de l'arbre qui a décidé
    score: float  # 0-100
    exploitation: str  # active | poc | none
    exposure_level: str  # open | controlled | small
    technical_impact: str  # total | partial
    business_impact: str  # high | medium | low
    factors: list[dict] = field(default_factory=list)  # contribution chiffrée de chaque facteur
    reasons: list[str] = field(default_factory=list)  # phrases d'explication
    missing_data: list[str] = field(default_factory=list)  # données absentes au moment du calcul
    config_version: int = 0

    def to_dict(self):
        return asdict(self)


def load_config(path: str | Path) -> dict:
    return check_config(yaml.safe_load(Path(path).read_text(encoding="utf-8")))


def check_config(cfg: dict) -> dict:
    """Refuse une configuration incohérente avant qu'elle ne serve à un calcul."""
    weights = cfg["score"]["weights"]
    if set(weights) != {"cvss", "epss", "kev", "criticality", "exposure"} or min(weights.values()) < 0:
        raise ValueError("Les cinq poids doivent être présents et positifs")
    total = round(sum(weights.values()), 6)
    if total != 1.0:
        raise ValueError(f"Les poids du score doivent faire 1.0 (actuellement {total})")
    if not 0 <= cfg["exploitation"]["poc_epss_percentile"] <= 1:
        raise ValueError("Le seuil EPSS doit être compris entre 0 et 1")
    if not 0 <= cfg["technical_impact"]["total_if_cvss_at_least"] <= 10:
        raise ValueError("Le seuil CVSS doit être compris entre 0 et 10")
    if cfg["decisions"]["rules"][-1]["when"]:
        raise ValueError("La dernière règle doit s'appliquer à tous les cas")
    return cfg


# Les règles utilisent les termes SSVC ; les justifications affichées sont en français
FR = {
    "active": "active",
    "poc": "probable",
    "none": "non constatée",
    "open": "ouverte (Internet)",
    "controlled": "contrôlée (réseau interne)",
    "small": "réduite (isolé)",
    "total": "total",
    "partial": "partiel",
    "low": "faible",
    "medium": "moyen",
    "high": "élevé",
    "critical": "critique",
}
CRITICITE = {"low": "faible", "medium": "moyenne", "high": "élevée", "critical": "critique"}
EXPOSITION = {"internet": "à Internet", "internal": "en interne", "isolated": "isolé"}


def _nombre(v: Any) -> float:
    return 0.0 if _is_missing(v) else float(v)


def _is_missing(v: Any) -> bool:
    return v is None or (isinstance(v, float) and v != v)  # None ou NaN


# --------------------------------------------------------------------------
# 1. Critères SSVC
# --------------------------------------------------------------------------
def exploitation_level(ctx: dict, cfg: dict) -> tuple[str, str]:
    c = cfg["exploitation"]
    if ctx.get("is_kev"):
        return "active", "présente dans le catalogue CISA KEV (exploitation réelle confirmée)"
    if ctx.get("ssvc_exploitation") == "active":
        return "active", "SSVC de la CISA : exploitation active"
    if ctx.get("ssvc_exploitation") == "poc":
        return "poc", "SSVC de la CISA : preuve de concept publique"
    pct = ctx.get("epss_percentile")
    if not _is_missing(pct) and pct >= c["poc_epss_percentile"]:
        return "poc", f"EPSS dans le top {100 - c['poc_epss_percentile'] * 100:.0f} % (percentile {pct:.2f})"
    if c.get("poc_if_exploit_reference") and ctx.get("ref_has_exploit"):
        return "poc", "une référence NVD pointe vers un exploit public"
    return "none", "aucun signal d'exploitation connu"


def technical_impact_level(ctx: dict, cfg: dict) -> tuple[str, str]:
    ti = ctx.get("ssvc_technical_impact")
    if ti in ("total", "partial"):
        return ti, f"SSVC de la CISA : impact technique {FR[ti]}"
    cvss = ctx.get("cvss3_score")
    if not _is_missing(cvss):
        if cvss >= cfg["technical_impact"]["total_if_cvss_at_least"]:
            return "total", f"impact technique déduit du CVSS {cvss}"
        return "partial", f"impact technique déduit du CVSS {cvss}"
    return "partial", "impact technique inconnu, supposé partiel"


def _matches(when: dict, values: dict) -> bool:
    for key, expected in when.items():
        if expected == "any":
            continue
        if key == "epss_min":  # seuil numérique sur le percentile EPSS
            if values["epss_percentile"] < expected:
                return False
            continue
        allowed = expected if isinstance(expected, list) else [expected]
        if values[key] not in allowed:
            return False
    return True


# --------------------------------------------------------------------------
# 2. Évaluation complète
# --------------------------------------------------------------------------
def score_finding(ctx: dict, cfg: dict) -> ScoreResult:
    exploitation, why_expl = exploitation_level(ctx, cfg)
    tech, why_tech = technical_impact_level(ctx, cfg)
    exposure_level = cfg["exposure"][ctx["exposure"]]
    business = cfg["business_impact"][ctx["criticality"]]
    epss_pct = _nombre(ctx.get("epss_percentile"))
    values = {
        "exploitation": exploitation,
        "exposure": exposure_level,
        "technical_impact": tech,
        "business_impact": business,
        "epss_percentile": epss_pct,
    }
    rule = next(r for r in cfg["decisions"]["rules"] if _matches(r["when"], values))
    decision = rule["decision"]

    # Score 0-100
    missing = []
    s = cfg["score"]
    w = s["weights"]
    cvss = ctx.get("cvss3_score")
    cvss_note = ""
    if _is_missing(cvss):
        missing.append("CVSS v3")
        cvss = ctx.get("cvss4_score")
        cvss_note = " (CVSS v4, pas de v3)" if not _is_missing(cvss) else ""
    if _is_missing(cvss):
        missing.append("CVSS v4")
        cvss = s["cvss_if_missing"]
        cvss_note = " (aucun CVSS : valeur neutre)"
    if _is_missing(ctx.get("epss_percentile")):
        missing.append("EPSS")
    if not ctx.get("fixed_version"):
        missing.append("version corrigée")

    factors = [
        {
            "factor": "cvss",
            "value": cvss,
            "points": round(100 * w["cvss"] * cvss / 10, 1),
            "max": round(100 * w["cvss"], 1),
            "label": f"gravité CVSS {cvss}{cvss_note}",
        },
        {
            "factor": "epss",
            "value": epss_pct,
            "points": round(100 * w["epss"] * epss_pct, 1),
            "max": round(100 * w["epss"], 1),
            "label": f"percentile EPSS {epss_pct:.2f}",
        },
        {
            "factor": "kev",
            "value": bool(ctx.get("is_kev")),
            "points": round(100 * w["kev"] * bool(ctx.get("is_kev")), 1),
            "max": round(100 * w["kev"], 1),
            "label": "dans CISA KEV" if ctx.get("is_kev") else "absente de KEV",
        },
        {
            "factor": "criticality",
            "value": ctx["criticality"],
            "points": round(100 * w["criticality"] * s["criticality_values"][ctx["criticality"]], 1),
            "max": round(100 * w["criticality"], 1),
            "label": f"actif de criticité {CRITICITE.get(ctx['criticality'], ctx['criticality'])}",
        },
        {
            "factor": "exposure",
            "value": ctx["exposure"],
            "points": round(100 * w["exposure"] * s["exposure_values"][ctx["exposure"]], 1),
            "max": round(100 * w["exposure"], 1),
            "label": f"exposition {EXPOSITION.get(ctx['exposure'], ctx['exposure'])}",
        },
    ]
    score = round(sum(f["points"] for f in factors), 1)

    labels = cfg["decisions"]["labels"]
    reasons = [
        f"Décision « {labels[decision]} » (règle {rule['id']}) : exploitation {FR.get(exploitation, exploitation)}, "
        f"exposition {FR.get(exposure_level, exposure_level)}, impact technique {FR.get(tech, tech)}, "
        f"impact métier {FR.get(business, business)}.",
        f"Exploitation : {why_expl}.",
        f"Impact technique : {why_tech}.",
        f"Score {score}/100 : " + ", ".join(f"{f['label']} +{f['points']}" for f in factors) + ".",
    ]
    if ctx.get("fixed_version"):
        reasons.append(f"Correctif disponible : mettre à jour vers la version {ctx['fixed_version']}.")
    if ctx.get("ransomware"):
        reasons.append("Utilisée dans des campagnes de ransomware (CISA KEV).")
    if missing:
        reasons.append("Données manquantes au moment du calcul : " + ", ".join(missing) + ".")

    return ScoreResult(
        decision=decision,
        decision_label=labels[decision],
        decision_rank=cfg["decisions"]["rank"][decision],
        rule_id=rule["id"],
        score=score,
        exploitation=exploitation,
        exposure_level=exposure_level,
        technical_impact=tech,
        business_impact=business,
        factors=factors,
        reasons=reasons,
        missing_data=missing,
        config_version=cfg["version"],
    )
