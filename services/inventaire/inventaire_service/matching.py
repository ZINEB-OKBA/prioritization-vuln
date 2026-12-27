"""Correspondance entre composants installés et vulnérabilités, via OSV.dev."""

import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import case, func, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from vpp_common.db import engine as get_engine
from vpp_common.models import AssetComponent, Cve, Finding, IngestionRun

from inventaire_service.versions import matching_range

OSV_API = "https://api.osv.dev/v1"
BATCH = 500


class OsvClient:
    def __init__(self, cache_dir: Path):
        self.cache_dir = cache_dir
        cache_dir.mkdir(parents=True, exist_ok=True)
        self.http = httpx.Client(timeout=60, transport=httpx.HTTPTransport(retries=2))

    def _request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        for attempt in range(5):  # la résolution DNS de Docker Desktop échoue parfois quelques secondes
            try:
                r = self.http.request(method, url, **kwargs)
                r.raise_for_status()
                return r
            except httpx.HTTPError as exc:
                definitif = (
                    isinstance(exc, httpx.HTTPStatusError)
                    and exc.response.status_code < 500
                    and exc.response.status_code != 429
                )
                if attempt == 4 or definitif:
                    raise
                time.sleep(2**attempt)
        raise AssertionError("inatteignable")

    def query_batch(self, purls: list[str]) -> list[dict[str, str]]:
        """Pour chaque purl : {identifiant de l'avis: date de modification}."""
        out: list[dict[str, str]] = [{} for _ in purls]
        attente = [(i, p, None) for i, p in enumerate(purls)]
        while attente:
            lot, attente = attente[:BATCH], attente[BATCH:]
            queries = [{"package": {"purl": p}} | ({"page_token": t} if t else {}) for _, p, t in lot]
            data = self._request("POST", f"{OSV_API}/querybatch", json={"queries": queries}).json()
            for (i, p, _), res in zip(lot, data["results"], strict=True):
                out[i].update({v["id"]: v.get("modified", "") for v in res.get("vulns", [])})
                if res.get("next_page_token"):
                    attente.append((i, p, res["next_page_token"]))
        return out

    def get_vuln(self, vuln_id: str, modified: str) -> dict:
        """Avis complet ; le cache n'est réutilisé que si l'avis n'a pas changé."""
        if not re.fullmatch(r"[A-Za-z0-9._:-]+", vuln_id):
            raise ValueError(f"Identifiant OSV inattendu : {vuln_id!r}")
        path = self.cache_dir / f"{vuln_id.replace(':', '_')}.json"
        if path.exists():
            cached = json.loads(path.read_text(encoding="utf-8"))
            if not modified or cached.get("modified", "")[:19] >= modified[:19]:
                return cached
        r = self._request("GET", f"{OSV_API}/vulns/{vuln_id}")
        path.write_text(r.text, encoding="utf-8")
        return r.json()


def build_findings(components: list[Any], ids: list[dict[str, str]], vulns: dict[str, dict]) -> list[dict]:
    findings: dict[tuple, dict] = {}
    for comp, vuln_ids in zip(components, ids, strict=True):
        for vid in sorted(vuln_ids):
            vuln = vulns[vid]
            if vuln.get("withdrawn"):
                continue
            aliases = [vuln["id"], *vuln.get("aliases", [])]
            cves = sorted({i for i in aliases if i.startswith("CVE-")})
            plage = matching_range(vuln, comp.purl, comp.version, comp.ecosystem)
            for key in cves or [vuln["id"]]:
                nouveau = {
                    "component_id": comp.id,
                    "asset_id": comp.asset_id,
                    "vuln_key": key,
                    "cve_id": key if key.startswith("CVE-") else None,
                    "source_id": vuln["id"],
                    "fixed_version": plage["corrigee"],
                    "match_method": "osv_purl",
                    "evidence": {
                        "source": "OSV.dev",
                        "avis": vuln["id"],
                        "url": f"https://osv.dev/vulnerability/{vuln['id']}",
                        "resume": (vuln.get("summary") or "")[:300],
                        "modifie": vuln.get("modified"),
                        "version_installee": comp.version,
                        **plage,
                    },
                }
                ancien = findings.get((comp.id, key))
                # Plusieurs avis pour une même CVE : on garde celui qui apporte une version corrigée
                if ancien is None or (not ancien["fixed_version"] and nouveau["fixed_version"]):
                    findings[(comp.id, key)] = nouveau
    return list(findings.values())


def match_findings(cache_dir: Path, asset_id: str | None = None) -> dict:
    engine = get_engine()
    cible = select(AssetComponent).where(AssetComponent.purl.is_not(None))
    if asset_id:
        cible = cible.where(AssetComponent.asset_id == asset_id)
    with engine.begin() as conn:
        components = list(conn.execute(cible).all())
        run_id = conn.execute(
            pg_insert(IngestionRun)
            .values(source=f"osv_matching{':' + asset_id if asset_id else ''}"[:64], rows_in=len(components))
            .returning(IngestionRun.id)
        ).scalar_one()

    status, msg, n_written = "success", "", 0
    try:
        osv = OsvClient(cache_dir)
        ids = osv.query_batch([c.purl.split("#")[0].split("?")[0] for c in components]) if components else []
        a_lire = {vid: mod for d in ids for vid, mod in d.items()}
        with ThreadPoolExecutor(8) as pool:
            vulns = dict(zip(a_lire, pool.map(lambda x: osv.get_vuln(*x), a_lire.items()), strict=True))
        rows = build_findings(components, ids, vulns)

        with engine.begin() as conn:
            cve_ids = [r["cve_id"] for r in rows if r["cve_id"]]
            known = set(conn.execute(select(Cve.cve_id).where(Cve.cve_id.in_(cve_ids))).scalars())
            for r in rows:
                r["in_cve_table"] = r["cve_id"] in known
            if rows:
                stmt = pg_insert(Finding)
                maj: dict[str, Any] = {
                    c: stmt.excluded[c] for c in ("fixed_version", "in_cve_table", "source_id", "evidence")
                }
                maj["last_seen"] = func.now()
                # Le statut appartient à l'analyste ; seule une fermeture automatique peut être annulée
                maj["status"] = case((Finding.evidence.has_key("retiree_le"), "open"), else_=Finding.status)
                conn.execute(stmt.on_conflict_do_update(constraint="uq_finding", set_=maj), rows)
            # Avis retirés ou plages corrigées depuis : la faille ne s'applique plus
            retirees = conn.execute(
                text("""
                UPDATE finding SET status = 'false_positive',
                    evidence = coalesce(evidence, '{}') || jsonb_build_object('retiree_le', now())
                WHERE component_id = ANY(:c) AND status = 'open' AND last_seen < now()"""),
                {"c": [c.id for c in components]},
            ).rowcount
            n_written = len(rows)

        hors_base = sum(1 for r in rows if r["cve_id"] and not r["in_cve_table"])
        sans_cve = sum(1 for r in rows if not r["cve_id"])
        msg = (
            f"components={len(components)} findings={n_written} cve_hors_base={hors_base} "
            f"sans_cve={sans_cve} retirees={retirees}"
        )
        return {
            "run_id": run_id,
            "components": len(components),
            "findings": n_written,
            "cve_hors_base": hors_base,
            "sans_cve": sans_cve,
            "retirees": retirees,
        }
    except Exception as exc:
        status, msg = "failed", f"{type(exc).__name__}: {exc}"[:2000]
        raise
    finally:
        with engine.begin() as conn:
            conn.execute(
                update(IngestionRun)
                .where(IngestionRun.id == run_id)
                .values(status=status, rows_written=n_written, message=msg, finished_at=datetime.now(UTC))
            )
