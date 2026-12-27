"""Comparaison de versions et lecture des plages affectées des avis OSV."""

import re
from typing import Any
from urllib.parse import quote, unquote

from packaging.version import InvalidVersion, Version

_PRE = {
    "dev": -4,
    "snapshot": -4,
    "alpha": -3,
    "a": -3,
    "beta": -2,
    "b": -2,
    "milestone": -2,
    "m": -2,
    "rc": -1,
    "cr": -1,
    "pre": -1,
    "final": 0,
    "ga": 0,
    "release": 0,
}


def version_key(version: str, ecosystem: str = "") -> tuple:
    """Clé de tri : 9.0.81 < 9.0.99, et 5.0.0-rc1 < 5.0.0."""
    if ecosystem == "pypi":
        try:
            v = Version(version)
            pre = (
                (-4, v.dev)
                if v.dev is not None and v.pre is None
                else (_PRE.get(v.pre[0], -1), v.pre[1])
                if v.pre
                else (1, v.post)
                if v.post is not None
                else (0, 0)
            )
            return (v.epoch, *_nombres(v.release), *pre)
        except InvalidVersion:
            pass
    base = version.strip().lstrip("vV").split("+")[0]
    m = re.match(r"\d+(?:\.\d+)*", base)
    release = tuple(int(x) for x in m.group().split(".")) if m else ()
    reste = base[m.end() :].lower() if m else base.lower()
    q = re.search(r"[a-z]+", reste)
    rang = _PRE.get(q.group(), 0) if q else 0
    n = re.search(r"\d+", reste)
    # Pseudo-version Go (v0.0.0-2023...) : antérieure à la version qu'elle précède
    if ecosystem == "golang" and reste.startswith("-") and not q:
        rang = -1
    return (0, *_nombres(release), rang, int(n.group()) if n else 0)


def _nombres(release: tuple[int, ...]) -> tuple[int, ...]:
    return (*release, *([0] * (6 - len(release))))[:6]


def purl_base(purl: str) -> str:
    return (
        unquote(purl.split("#")[0].split("?")[0]).rsplit("@", 1)[0].lower()
        if "@" in purl[5:]
        else unquote(purl.split("#")[0].split("?")[0]).lower()
    )


def make_purl(ecosystem: str, name: str, version: str) -> str:
    if ecosystem == "maven":
        chemin = "/".join(quote(p, safe=".") for p in name.split(":", 1))
    elif ecosystem == "pypi":
        chemin = re.sub(r"[-_.]+", "-", name).lower()
    else:
        chemin = "/".join(quote(p, safe=".") for p in name.split("/"))
    return f"pkg:{ecosystem}/{chemin}@{quote(version, safe='.+-')}"


def matching_range(vuln: dict[str, Any], purl: str, version: str, ecosystem: str) -> dict[str, Any]:
    """Plage de l'avis qui contient la version installée, et version qui la corrige.

    `verifiee` vaut False quand la plage n'a pas pu être confirmée localement : la correspondance
    repose alors sur la seule réponse d'OSV.
    """
    base = purl_base(purl)
    affected = [
        a
        for a in vuln.get("affected", [])
        if purl_base((a.get("package") or {}).get("purl") or "pkg:") == base
    ]
    v = version_key(version, ecosystem)
    trouvees = []
    for a in affected:
        for r in a.get("ranges", []):
            if r.get("type") == "GIT":
                continue
            introduced: str | None = None
            for ev in r.get("events", []):
                if "introduced" in ev:
                    introduced = ev["introduced"]
                    continue
                fin = ev.get("fixed") or ev.get("last_affected")
                if introduced is None or fin is None:
                    continue
                apres_debut = introduced == "0" or version_key(introduced, ecosystem) <= v
                k = version_key(fin, ecosystem)
                if apres_debut and (v < k if "fixed" in ev else v <= k):
                    trouvees.append(
                        {
                            "introduite": introduced,
                            "corrigee": ev.get("fixed"),
                            "derniere_affectee": ev.get("last_affected"),
                            "verifiee": True,
                        }
                    )
                introduced = None
            if introduced is not None and (introduced == "0" or version_key(introduced, ecosystem) <= v):
                trouvees.append(
                    {"introduite": introduced, "corrigee": None, "derniere_affectee": None, "verifiee": True}
                )
    if trouvees:
        # La plus petite version corrigée suffit ; sans correctif connu, la plage reste une justification
        return min(
            trouvees,
            key=lambda t: (
                t["corrigee"] is None,
                version_key(t["corrigee"], ecosystem) if t["corrigee"] else (),
            ),
        )
    enumeree = any(version in a.get("versions", []) for a in affected)
    return {"introduite": None, "corrigee": None, "derniere_affectee": None, "verifiee": enumeree}
