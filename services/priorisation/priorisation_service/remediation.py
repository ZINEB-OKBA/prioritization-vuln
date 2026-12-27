"""Plan de remédiation : une ligne par composant, avec la version qui corrige le plus de failles."""

import re
from typing import Any


def version_key(v: str) -> tuple[int, ...]:
    """Compare les versions numériquement : 9.0.81 < 9.0.99 < 9.0.121."""
    return tuple(int(p) for p in re.findall(r"\d+", v))


def major(v: str) -> int:
    return version_key(v)[0] if version_key(v) else 0


def plan(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groupes: dict[tuple, list[dict]] = {}
    for r in rows:
        groupes.setdefault((r["asset_id"], r["asset"], r["component"], r["version"]), []).append(r)
    resultat = []
    for (asset_id, asset, component, version), failles in groupes.items():
        corrigeables = [f for f in failles if f["fixed_version"]]
        kev = [f for f in failles if f["is_kev"]]
        cible = max((f["fixed_version"] for f in corrigeables), key=version_key, default=None)
        cible_kev = max(
            (f["fixed_version"] for f in kev if f["fixed_version"]), key=version_key, default=None
        )
        urgente = min(failles, key=lambda f: (f["decision_rank"], -f["score"]))
        resultat.append(
            {
                "asset_id": asset_id,
                "asset": asset,
                "component": component,
                "version": version,
                "version_cible": cible,
                "saut_majeur": bool(cible) and major(cible or "") > major(version),
                "version_kev": cible_kev,
                "failles": len(failles),
                "corrigees": len(corrigeables),
                "kev": len(kev),
                "decision": urgente["decision"],
                "decision_label": urgente["decision_label"],
                "decision_rank": urgente["decision_rank"],
                "score_max": max(f["score"] for f in failles),
            }
        )
    return sorted(resultat, key=lambda p: (p["decision_rank"], -p["kev"], -p["score_max"], -p["failles"]))
