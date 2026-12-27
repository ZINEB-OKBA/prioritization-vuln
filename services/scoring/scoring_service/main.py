import copy
import os
from pathlib import Path

from fastapi import Depends, HTTPException, status
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import insert, text
from vpp_common.db import audit, engine, fetch
from vpp_common.models import ScoringConfig
from vpp_common.security import User, admin, analyste, lecteur
from vpp_common.web import create_app

from scoring_service.engine import check_config
from scoring_service.pipeline import active_config, run_scoring

CONFIG_PATH = Path(os.environ.get("CONFIG_DIR", "/app/config")) / "scoring.yaml"
REPORT_PATH = Path(os.environ.get("REPORTS_DIR", "/app/reports")) / "priorisation.md"

app = create_app("scoring")


class Poids(BaseModel):
    cvss: float = Field(ge=0, le=1)
    epss: float = Field(ge=0, le=1)
    kev: float = Field(ge=0, le=1)
    criticality: float = Field(ge=0, le=1)
    exposure: float = Field(ge=0, le=1)

    @model_validator(mode="after")
    def _somme(self) -> "Poids":
        if abs(sum(self.model_dump().values()) - 1) > 1e-6:
            raise ValueError("La somme des poids doit faire 100 %")
        return self


class Reglages(BaseModel):
    weights: Poids
    poc_epss_percentile: float = Field(
        ge=0, le=1, description="EPSS à partir duquel une exploitation est probable"
    )
    attend_epss_percentile: float = Field(ge=0, le=1, description="EPSS qui place en « Surveiller de près »")
    total_if_cvss_at_least: float = Field(ge=0, le=10, description="CVSS à partir duquel l'impact est total")


def reglages(cfg: dict) -> dict:
    r3b = next(r for r in cfg["decisions"]["rules"] if "epss_min" in r["when"])
    return {
        "weights": cfg["score"]["weights"],
        "poc_epss_percentile": cfg["exploitation"]["poc_epss_percentile"],
        "attend_epss_percentile": r3b["when"]["epss_min"],
        "total_if_cvss_at_least": cfg["technical_impact"]["total_if_cvss_at_least"],
    }


@app.post("/scoring/run")
def run(user: User = Depends(analyste)) -> dict:
    """Recalcule les décisions de toutes les failles ouvertes."""
    try:
        resultat = run_scoring(CONFIG_PATH, REPORT_PATH)
    except ValueError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    audit("scoring", user.username, "scoring_calcul", f"run {resultat['run_id']}", scored=resultat["scored"])
    return resultat


@app.get("/scoring/config")
def lire_config(_: User = Depends(lecteur)) -> dict:
    cfg = active_config(CONFIG_PATH)
    return {
        "version": cfg["version"],
        "reglages": reglages(cfg),
        "labels": cfg["decisions"]["labels"],
        "rules": cfg["decisions"]["rules"],
        "historique": fetch(
            "SELECT version, author, created_at FROM scoring_config ORDER BY version DESC LIMIT 20"
        ),
    }


@app.put("/scoring/config")
def ecrire_config(body: Reglages, user: User = Depends(admin)) -> dict:
    """Enregistre une nouvelle version. Les scores changent au prochain calcul."""
    actuelle = active_config(CONFIG_PATH)
    cfg = copy.deepcopy(actuelle)
    cfg["score"]["weights"] = body.weights.model_dump()
    cfg["exploitation"]["poc_epss_percentile"] = body.poc_epss_percentile
    cfg["technical_impact"]["total_if_cvss_at_least"] = body.total_if_cvss_at_least
    next(r for r in cfg["decisions"]["rules"] if "epss_min" in r["when"])["when"]["epss_min"] = (
        body.attend_epss_percentile
    )
    with engine().begin() as conn:
        conn.execute(text("LOCK TABLE scoring_config IN EXCLUSIVE MODE"))
        derniere = conn.execute(text("SELECT coalesce(max(version), 0) FROM scoring_config")).scalar_one()
        cfg["version"] = max(derniere, actuelle["version"]) + 1
        conn.execute(
            insert(ScoringConfig).values(
                version=cfg["version"], config=check_config(cfg), author=user.username
            )
        )
    audit(
        "scoring",
        user.username,
        "scoring_config",
        f"version {cfg['version']}",
        avant=reglages(actuelle),
        apres=reglages(cfg),
    )
    return {"version": cfg["version"], "reglages": reglages(cfg)}
