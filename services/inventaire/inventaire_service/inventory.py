import json
from datetime import UTC, datetime
from pathlib import Path

import yaml
from sqlalchemy import Connection, delete, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from vpp_common.db import engine as get_engine
from vpp_common.models import Asset, AssetComponent, IngestionRun

APP_ECOSYSTEMS = {"pypi", "npm", "maven", "golang", "gem", "nuget", "composer", "cargo", "hex", "pub"}
OS_ECOSYSTEMS = {"deb", "apk", "rpm", "alpm"}


def ecosystem_of(purl: str | None) -> str | None:
    """'pkg:pypi/django@4.2.0' -> 'pypi'."""
    if not purl or not purl.startswith("pkg:"):
        return None
    return purl[4:].split("/", 1)[0].lower()


def read_cyclonedx(contenu: str | bytes, include_os: bool = False) -> tuple[list[dict], dict]:
    try:
        bom = json.loads(contenu)
    except ValueError as exc:
        raise ValueError("Le fichier n'est pas un JSON valide") from exc
    if not isinstance(bom, dict) or bom.get("bomFormat") != "CycloneDX":
        raise ValueError("Le fichier n'est pas un SBOM CycloneDX JSON")

    allowed = APP_ECOSYSTEMS | (OS_ECOSYSTEMS if include_os else set())
    stats = {"total": 0, "kept": 0, "skipped_ecosystem": 0, "skipped_no_version": 0}
    seen: set[tuple] = set()
    components: list[dict] = []
    for c in bom.get("components", []):
        stats["total"] += 1
        purl = c.get("purl")
        eco = ecosystem_of(purl)
        if eco not in allowed:
            stats["skipped_ecosystem"] += 1
            continue
        version = c.get("version")
        if not version:
            stats["skipped_no_version"] += 1
            continue
        key = (eco, c["name"], version)
        if key in seen:
            continue
        seen.add(key)
        cpe = c.get("cpe") or next(
            (p["value"] for p in c.get("properties", []) if p.get("name", "").startswith("syft:cpe23")), None
        )
        components.append({"ecosystem": eco, "name": c["name"], "version": version, "purl": purl, "cpe": cpe})
    stats["kept"] = len(components)
    return components, stats


def replace_components(conn: Connection, asset_id: str, components: list[dict]) -> int:
    """Aligne les composants de l'actif sur le SBOM ; renvoie le nombre de composants retirés."""
    if components:
        stmt = pg_insert(AssetComponent)
        conn.execute(
            stmt.on_conflict_do_update(
                constraint="uq_component", set_={"purl": stmt.excluded.purl, "cpe": stmt.excluded.cpe}
            ),
            [{"asset_id": asset_id, **c} for c in components],
        )
    current = {(c["ecosystem"], c["name"], c["version"]) for c in components}
    existing = conn.execute(
        select(
            AssetComponent.id, AssetComponent.ecosystem, AssetComponent.name, AssetComponent.version
        ).where(AssetComponent.asset_id == asset_id)
    ).all()
    stale = [r.id for r in existing if (r.ecosystem, r.name, r.version) not in current]
    if stale:
        conn.execute(delete(AssetComponent).where(AssetComponent.id.in_(stale)))
    return len(stale)


def import_inventory(inventory_path: Path, include_os: bool = False) -> dict:
    inventory = yaml.safe_load(inventory_path.read_text(encoding="utf-8"))
    engine = get_engine()

    with engine.begin() as conn:
        run_id = conn.execute(
            pg_insert(IngestionRun)
            .values(source=f"assets:{inventory_path.name}", rows_in=len(inventory["assets"]))
            .returning(IngestionRun.id)
        ).scalar_one()

    total_components = 0
    details: list[dict] = []
    status, msg = "success", ""
    try:
        with engine.begin() as conn:
            for a in inventory["assets"]:
                sbom_path = Path(a["sbom"])
                if not sbom_path.exists():
                    raise FileNotFoundError(f"SBOM introuvable pour {a['id']} : {sbom_path}")
                components, stats = read_cyclonedx(sbom_path.read_bytes(), include_os)

                asset_row = {
                    "asset_id": a["id"],
                    "name": a["name"],
                    "asset_type": a.get("type"),
                    "environment": a["environment"],
                    "exposure": a["exposure"],
                    "criticality": a["criticality"],
                    "owner": a.get("owner"),
                    "sbom_file": str(sbom_path),
                    "sbom_imported_at": datetime.now(UTC),
                }
                stmt = pg_insert(Asset).values(asset_row)
                conn.execute(
                    stmt.on_conflict_do_update(
                        index_elements=["asset_id"],
                        set_={k: stmt.excluded[k] for k in asset_row if k != "asset_id"},
                    )
                )

                removed = replace_components(conn, a["id"], components)
                total_components += len(components)
                details.append(
                    {"asset": a["id"], "kept": stats["kept"], "in_sbom": stats["total"], "removed": removed}
                )
        msg = f"assets={len(inventory['assets'])} components={total_components}"
    except Exception as exc:
        status, msg = "failed", f"{type(exc).__name__}: {exc}"[:2000]
        raise
    finally:
        with engine.begin() as conn:
            conn.execute(
                update(IngestionRun)
                .where(IngestionRun.id == run_id)
                .values(
                    status=status, rows_written=total_components, message=msg, finished_at=datetime.now(UTC)
                )
            )

    return {
        "run_id": run_id,
        "assets": len(inventory["assets"]),
        "components": total_components,
        "details": details,
    }
