"""Parcours complet : inventaire, correspondance, calcul, consultation, agents en lecture seule."""

import io
import json
from datetime import UTC, datetime
from pathlib import Path

import pandas as pd
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import exc, insert, text
from vpp_common.db import engine, fetch, readonly_engine
from vpp_common.models import Cve

pytestmark = pytest.mark.integration


def cve(cve_id, **kw):
    return {
        "cve_id": cve_id,
        "published": datetime(2024, 1, 1, tzinfo=UTC),
        "published_year": 2024,
        "last_modified": datetime(2024, 1, 2, tzinfo=UTC),
        "vuln_status": "Analyzed",
        "description_en": "SQL injection in Django allows attackers",
        "desc_group": cve_id[-4:],
        "cvss3_score": 9.8,
        "cvss3_severity": "CRITICAL",
        "cvss3_missing": False,
        "has_nvd_analysis": True,
        "epss_score": 0.4,
        "epss_percentile": 0.97,
        "is_kev": False,
    } | kw


AVIS = {
    "GHSA-aaaa-bbbb-cccc": {
        "id": "GHSA-aaaa-bbbb-cccc",
        "aliases": ["CVE-2024-0001"],
        "modified": "2024-01-01T00:00:00Z",
        "summary": "SQLi",
        "affected": [
            {
                "package": {"purl": "pkg:pypi/django"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "4.2.11"}]}],
            }
        ],
    }
}


@pytest.fixture
def services(jetons, monkeypatch, tmp_path):
    from inventaire_service import main as inventaire
    from inventaire_service import matching
    from priorisation_service import main as priorisation
    from scoring_service import main as scoring

    monkeypatch.setattr(inventaire, "CACHE_DIR", tmp_path)
    monkeypatch.setattr(scoring, "CONFIG_PATH", Path("config/scoring.yaml"))
    monkeypatch.setattr(scoring, "REPORT_PATH", tmp_path / "r.md")
    monkeypatch.setattr(
        matching.OsvClient,
        "query_batch",
        lambda self, purls: [dict.fromkeys(AVIS, "2024") if "django" in p else {} for p in purls],
    )
    monkeypatch.setattr(matching.OsvClient, "get_vuln", lambda self, i, m: AVIS[i])
    with engine().begin() as c:
        c.execute(text("TRUNCATE cve, asset, scoring_config, ingestion_run RESTART IDENTITY CASCADE"))
        c.execute(insert(Cve), [cve("CVE-2024-0001"), cve("CVE-2024-0002", is_kev=True, cvss3_score=5.0)])
    return TestClient(inventaire.app), TestClient(scoring.app), TestClient(priorisation.app)


ACTIF = {"name": "Été & Boutique", "exposure": "internet", "criticality": "high"}


def preparer(services, h):
    inv, sco, _ = services
    aid = inv.post("/inventaire/assets", json=ACTIF, headers=h).json()["asset_id"]
    inv.post(
        f"/inventaire/assets/{aid}/components",
        headers=h,
        json={"ecosystem": "pypi", "name": "django", "version": "4.2.0"},
    )
    assert inv.post("/inventaire/match", headers=h).json()["findings"] == 1
    assert sco.post("/scoring/run", headers=h).json()["scored"] == 1
    return aid


def test_actif_vers_resultat(services, jetons):
    h = jetons["analyste"]
    aid = preparer(services, h)
    assert aid == "ete-boutique"
    pri = services[2]
    page = pri.get("/priorisation/findings", headers=jetons["lecteur"]).json()
    f = page["items"][0]
    assert (page["total"], f["cve_id"], f["fixed_version"], f["decision"]) == (
        1,
        "CVE-2024-0001",
        "4.2.11",
        "attend",
    )
    assert f["evidence"]["verifiee"] is True and f["evidence"]["avis"].startswith("GHSA")
    assert pri.get("/priorisation/dashboard", headers=h).json()["a_traiter"][0]["id"] == f["id"]
    assert pri.get("/priorisation/remediation", headers=h).json()[0]["version_cible"] == "4.2.11"
    assert "CVE-2024-0001" in pri.get("/priorisation/export.csv", headers=h).text


def test_statut_conserve_apres_une_nouvelle_correspondance(services, jetons):
    h = jetons["analyste"]
    preparer(services, h)
    inv, _, pri = services
    fid = pri.get("/priorisation/findings", headers=h).json()["items"][0]["id"]
    assert (
        pri.patch(f"/priorisation/findings/{fid}", json={"status": "accepted"}, headers=h).status_code == 200
    )
    inv.post("/inventaire/match", headers=h)
    assert fetch("SELECT status FROM finding")[0]["status"] == "accepted"


def test_avis_retire_ferme_la_faille_puis_la_rouvre(services, jetons, monkeypatch):
    h = jetons["analyste"]
    preparer(services, h)
    monkeypatch.setitem(AVIS, "GHSA-aaaa-bbbb-cccc", AVIS["GHSA-aaaa-bbbb-cccc"] | {"withdrawn": "2024"})
    assert services[0].post("/inventaire/match", headers=h).json()["retirees"] == 1
    monkeypatch.undo()


def test_droits_par_role(services, jetons):
    inv, sco, pri = services
    lecteur = jetons["lecteur"]
    assert inv.get("/inventaire/assets").status_code == 401
    assert inv.post("/inventaire/assets", json=ACTIF, headers=lecteur).status_code == 403
    assert sco.post("/scoring/run", headers=lecteur).status_code == 403
    assert pri.patch("/priorisation/findings/1", json={"status": "fixed"}, headers=lecteur).status_code == 403
    reglages = sco.get("/scoring/config", headers=lecteur).json()["reglages"]
    assert sco.put("/scoring/config", json=reglages, headers=jetons["analyste"]).status_code == 403


def test_configuration_versionnee(services, jetons):
    sco = services[1]
    h = jetons["admin"]
    avant = sco.get("/scoring/config", headers=h).json()
    r = avant["reglages"]
    assert (
        sco.put("/scoring/config", json=r | {"weights": r["weights"] | {"cvss": 0.9}}, headers=h).status_code
        == 422
    )
    r["weights"] |= {"cvss": 0.5, "epss": 0.05}
    assert sco.put("/scoring/config", json=r, headers=h).json()["version"] == avant["version"] + 1
    assert sco.get("/scoring/config", headers=h).json()["reglages"]["weights"]["cvss"] == 0.5


def test_sbom(services, jetons):
    inv, h = services[0], jetons["analyste"]
    aid = inv.post("/inventaire/assets", json=ACTIF, headers=h).json()["asset_id"]
    url = f"/inventaire/assets/{aid}/sbom"
    sbom = {
        "bomFormat": "CycloneDX",
        "components": [
            {"name": "flask", "version": "2.0", "purl": "pkg:pypi/flask@2.0"},
            {"name": "sans-version"},
        ],
    }
    assert inv.post(url, files={"fichier": ("s.json", json.dumps(sbom))}, headers=h).json()["composants"] == 1
    for mauvais in ("pas du json", "{}", "[]", '{"bomFormat": "CycloneDX"}'):
        assert (
            inv.post(url, files={"fichier": ("s.json", io.BytesIO(mauvais.encode()))}, headers=h).status_code
            == 422
        )
    assert len(inv.get(f"/inventaire/assets/{aid}", headers=h).json()["components"]) == 1


def test_recherche_de_cve(services, jetons):
    pri, h = services[2], jetons["lecteur"]

    def ids(**p):
        return [c["cve_id"] for c in pri.get("/priorisation/cves", params=p, headers=h).json()["items"]]

    assert ids(q="2024-0001") == ["CVE-2024-0001"]
    assert ids(kev=True) == ["CVE-2024-0002"]
    assert ids(cvss_min=9) == ["CVE-2024-0001"]
    assert len(ids(q="sql injection")) == 2 and ids(q="100%_") == []
    assert ids(q="'; DROP TABLE cve; --") == []
    assert pri.get("/priorisation/cves/CVE-1999-9999", headers=h).status_code == 404


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE cve SET cvss3_score = 0",
        "DELETE FROM finding",
        "INSERT INTO scoring_config VALUES (99, '{}', 'ia', now())",
        "SELECT password_hash FROM api_user",
        "SELECT content FROM chat_message",
        "CREATE TABLE x (i int)",
    ],
)
def test_agents_en_lecture_seule(sql):
    """PostgreSQL refuse l'opération lui-même, même si le code d'un agent était fautif."""
    with readonly_engine().connect() as c, pytest.raises(exc.DBAPIError, match="read-only|permission denied"):
        c.execute(text(sql))


def test_agents_repondent_depuis_la_base(services, jetons):
    from ia_service.agents.graphe import graphe

    preparer(services, jetons["analyste"])

    def demander(q):
        return graphe().invoke({"question": q, "contexte": {}, "avec_synthese": False})["reponse"]

    assert "4.2.11" in demander("Que corriger en premier ?")
    assert "CISA KEV" in demander("CVE-2024-0002 est-elle exploitée ?")
    assert "n'est pas dans la base" in demander("Donne-moi CVE-2020-9999")
    assert "Été & Boutique" in demander("Quels sont les risques de été boutique ?")


def test_chargement_incremental(services, tmp_path, monkeypatch):
    from ingestion_service import load

    monkeypatch.setattr(
        load,
        "load_epss",
        lambda _: pd.DataFrame({"cve_id": ["CVE-2024-0001"], "s": [0.9], "p": [0.99], "j": ["2026-12-25"]}),
    )
    monkeypatch.setattr(
        load,
        "load_kev",
        lambda _: pd.DataFrame(
            {"cve_id": ["CVE-2024-0001"], "kev_date_added": ["2026-12-24"], "kev_ransomware": [True]}
        ),
    )
    base = {
        **cve("CVE-2024-0001"),
        "cwe_ids": "CWE-89",
        "products": "django:django",
        "is_disputed": False,
        "flag_dates_incoherentes": False,
        "cwe_count": 1,
        "n_cpe_match": 0,
        "n_references": 0,
        "ref_has_exploit": False,
        "ref_has_patch": False,
        "ref_has_vendor_advisory": False,
        "kev_ransomware": False,
        "cvss3_vector": None,
        "cvss4_score": None,
        "kev_date_added": None,
        "epss_date": None,
    }
    nouvelle = base | {"cve_id": "CVE-2024-0003", "last_modified": datetime(2024, 5, 1, tzinfo=UTC)}
    pd.DataFrame([base, nouvelle]).to_parquet(tmp_path / "cve_enriched.parquet")
    pd.DataFrame({"cve_id": ["CVE-2024-0002"], "vuln_status": ["Rejected"]}).to_parquet(
        tmp_path / "cve_rejected.parquet"
    )
    pd.DataFrame({"cwe_main": ["CWE-89"], "cwe_name": ["SQLi"], "cwe_description": ["d"]}).to_parquet(
        tmp_path / "cwe_catalog.parquet"
    )
    assert load.load_dataset(tmp_path, tmp_path)["rows_written"] == 1  # l'autre n'a pas changé
    assert load.load_dataset(tmp_path, tmp_path)["rows_written"] == 0  # relancer n'écrit rien
    lignes = {r["cve_id"]: r for r in fetch("SELECT * FROM cve")}
    assert len(lignes) == 3
    assert lignes["CVE-2024-0001"]["epss_score"] == 0.9 and lignes["CVE-2024-0001"]["is_kev"]
    assert lignes["CVE-2024-0002"]["vuln_status"] == "Rejected" and not lignes["CVE-2024-0002"]["is_kev"]
