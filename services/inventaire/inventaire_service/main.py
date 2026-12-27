import os
import re
import unicodedata
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import httpx
from fastapi import Depends, HTTPException, UploadFile, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import delete, insert, update
from sqlalchemy.exc import IntegrityError
from vpp_common.db import audit, engine, fetch
from vpp_common.models import Asset, AssetComponent
from vpp_common.security import User, analyste, lecteur
from vpp_common.web import create_app

from inventaire_service.inventory import APP_ECOSYSTEMS, import_inventory, read_cyclonedx, replace_components
from inventaire_service.matching import match_findings
from inventaire_service.versions import make_purl

INVENTORY_PATH = Path(os.environ.get("INVENTORY_PATH", "/app/demo_assets/assets.yaml"))
CACHE_DIR = Path(os.environ.get("CACHE_DIR", "/app/data/cache/osv"))
SBOM_MAX = 20 * 2**20

app = create_app("inventaire")

Criticite = Literal["low", "medium", "high", "critical"]
Exposition = Literal["internet", "internal", "isolated"]
Environnement = Literal["production", "staging", "development"]


class AssetIn(BaseModel):
    name: str = Field(min_length=2, max_length=255)
    asset_type: str | None = Field(None, max_length=255)
    environment: Environnement = "production"
    exposure: Exposition
    criticality: Criticite
    owner: str | None = Field(None, max_length=255)


class AssetPatch(BaseModel):
    name: str | None = Field(None, min_length=2, max_length=255)
    asset_type: str | None = Field(None, max_length=255)
    environment: Environnement | None = None
    exposure: Exposition | None = None
    criticality: Criticite | None = None
    owner: str | None = Field(None, max_length=255)


class ComponentIn(BaseModel):
    ecosystem: str
    name: str = Field(min_length=1, max_length=300, pattern=r"^[^\s?#]+$")
    version: str = Field(min_length=1, max_length=128, pattern=r"^[^\s?#/@]+$")

    @field_validator("ecosystem")
    @classmethod
    def _eco(cls, v: str) -> str:
        if v not in APP_ECOSYSTEMS:
            raise ValueError(f"Écosystème inconnu, attendu : {', '.join(sorted(APP_ECOSYSTEMS))}")
        return v


def _actif(asset_id: str) -> dict:
    rows = fetch("SELECT * FROM asset WHERE asset_id = :a", a=asset_id)
    if not rows:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Actif introuvable")
    return rows[0]


@app.get("/inventaire/assets")
def lister(_: User = Depends(lecteur)) -> list[dict]:
    return fetch("""
        SELECT a.*, (SELECT count(*) FROM asset_component c WHERE c.asset_id = a.asset_id) AS composants,
            count(f.id) AS failles, count(*) FILTER (WHERE fs.decision = 'act') AS act,
            count(*) FILTER (WHERE fs.decision = 'attend') AS attend, max(fs.score) AS score_max
        FROM asset a
        LEFT JOIN finding f ON f.asset_id = a.asset_id AND f.status NOT IN ('fixed', 'false_positive')
        LEFT JOIN finding_score fs ON fs.finding_id = f.id
        GROUP BY a.asset_id ORDER BY a.name""")


@app.post("/inventaire/assets", status_code=201)
def creer(body: AssetIn, user: User = Depends(analyste)) -> dict:
    ascii_ = unicodedata.normalize("NFKD", body.name).encode("ascii", "ignore").decode().lower()
    asset_id = re.sub(r"[^a-z0-9]+", "-", ascii_).strip("-")[:60] or "actif"
    try:
        with engine().begin() as conn:
            conn.execute(insert(Asset).values(asset_id=asset_id, **body.model_dump()))
    except IntegrityError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, "Un actif porte déjà ce nom") from exc
    audit("inventaire", user.username, "actif_cree", asset_id, **body.model_dump())
    return _actif(asset_id)


@app.get("/inventaire/assets/{asset_id}")
def detail(asset_id: str, _: User = Depends(lecteur)) -> dict:
    return {
        **_actif(asset_id),
        "components": fetch(
            """
        SELECT c.id, c.ecosystem, c.name, c.version, c.purl, count(f.id) AS failles,
            count(*) FILTER (WHERE v.is_kev) AS kev, max(fs.score) AS score_max
        FROM asset_component c
        LEFT JOIN finding f ON f.component_id = c.id AND f.status NOT IN ('fixed', 'false_positive')
        LEFT JOIN finding_score fs ON fs.finding_id = f.id LEFT JOIN cve v ON v.cve_id = f.cve_id
        WHERE c.asset_id = :a GROUP BY c.id ORDER BY max(fs.score) DESC NULLS LAST, c.name""",
            a=asset_id,
        ),
    }


@app.patch("/inventaire/assets/{asset_id}")
def modifier(asset_id: str, body: AssetPatch, user: User = Depends(analyste)) -> dict:
    _actif(asset_id)
    champs = {
        k: v
        for k, v in body.model_dump(exclude_unset=True).items()
        if v is not None or k in ("owner", "asset_type")
    }
    if champs:
        with engine().begin() as conn:
            conn.execute(update(Asset).where(Asset.asset_id == asset_id).values(**champs))
        audit("inventaire", user.username, "actif_modifie", asset_id, **champs)
    return _actif(asset_id)


@app.delete("/inventaire/assets/{asset_id}", status_code=204)
def supprimer(asset_id: str, user: User = Depends(analyste)) -> None:
    """Supprime l'actif, ses composants et ses failles."""
    actif = _actif(asset_id)
    with engine().begin() as conn:
        conn.execute(delete(Asset).where(Asset.asset_id == asset_id))
    audit("inventaire", user.username, "actif_supprime", asset_id, name=actif["name"])


@app.post("/inventaire/assets/{asset_id}/components", status_code=201)
def ajouter_composant(asset_id: str, body: ComponentIn, user: User = Depends(analyste)) -> dict:
    _actif(asset_id)
    if body.ecosystem == "maven" and ":" not in body.name:
        raise HTTPException(422, "Un composant Maven s'écrit groupe:artefact")
    purl = make_purl(body.ecosystem, body.name, body.version)
    try:
        with engine().begin() as conn:
            cid = conn.execute(
                insert(AssetComponent)
                .values(asset_id=asset_id, purl=purl, **body.model_dump())
                .returning(AssetComponent.id)
            ).scalar_one()
    except IntegrityError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, "Ce composant existe déjà pour cet actif") from exc
    audit("inventaire", user.username, "composant_ajoute", f"{asset_id} / {purl}")
    return {"id": cid, "purl": purl}


@app.delete("/inventaire/components/{component_id}", status_code=204)
def retirer_composant(component_id: int, user: User = Depends(analyste)) -> None:
    with engine().begin() as conn:
        row = conn.execute(
            delete(AssetComponent)
            .where(AssetComponent.id == component_id)
            .returning(AssetComponent.asset_id, AssetComponent.name, AssetComponent.version)
        ).first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Composant introuvable")
    audit("inventaire", user.username, "composant_retire", f"{row.asset_id} / {row.name}@{row.version}")


@app.post("/inventaire/assets/{asset_id}/sbom")
def importer_sbom(asset_id: str, fichier: UploadFile, user: User = Depends(analyste)) -> dict:
    """Remplace les composants de l'actif par ceux d'un SBOM CycloneDX JSON (produit par Syft, Trivy...)."""
    _actif(asset_id)
    contenu = fichier.file.read(SBOM_MAX + 1)
    if len(contenu) > SBOM_MAX:
        raise HTTPException(413, "SBOM trop volumineux (20 Mo maximum)")
    try:
        components, stats = read_cyclonedx(contenu)
    except (ValueError, KeyError, AttributeError, TypeError) as exc:
        raise HTTPException(422, f"SBOM illisible : {exc}") from exc
    if not components:
        raise HTTPException(422, "Aucun composant applicatif avec une version dans ce SBOM")
    with engine().begin() as conn:
        retires = replace_components(conn, asset_id, components)
        conn.execute(
            update(Asset)
            .where(Asset.asset_id == asset_id)
            .values(sbom_file=(fichier.filename or "sbom.json")[:255], sbom_imported_at=datetime.now(UTC))
        )
    audit("inventaire", user.username, "sbom_importe", asset_id, composants=len(components), retires=retires)
    return {"composants": len(components), "retires": retires, **stats}


@app.post("/inventaire/import")
def importer_demo(include_os: bool = False, user: User = Depends(analyste)) -> dict:
    """Recharge les actifs de démonstration décrits dans demo_assets/assets.yaml."""
    r = import_inventory(INVENTORY_PATH, include_os)
    audit("inventaire", user.username, "inventaire_importe", INVENTORY_PATH.name, assets=r["assets"])
    return r


@app.post("/inventaire/match")
def correspondances(asset: str | None = None, user: User = Depends(analyste)) -> dict:
    """Recherche les vulnérabilités des composants auprès d'OSV.dev."""
    if asset:
        _actif(asset)
    try:
        r = match_findings(CACHE_DIR, asset)
    except httpx.HTTPError as exc:
        raise HTTPException(503, "OSV.dev est injoignable : les résultats précédents sont conservés") from exc
    audit("inventaire", user.username, "correspondance_osv", asset, findings=r["findings"])
    return r
