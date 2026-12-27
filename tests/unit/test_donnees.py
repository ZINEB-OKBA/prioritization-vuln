"""Nettoyage, validation, T1, RAG et mots de passe."""

import hashlib
from datetime import UTC, datetime

import pandas as pd
import pytest
from auth_service.passwords import hash_password, needs_rehash, verify_password
from ia_service import t1
from ia_service.glossaire import en_anglais
from ia_service.rag import decouper as decouper_texte
from ingestion_service.clean import clean_dataset
from ingestion_service.flatten import flatten
from ingestion_service.validation import split_valid
from priorisation_service.remediation import plan


def test_argon2id():
    h = hash_password("un mot de passe long")
    assert h.startswith("$argon2id$") and not needs_rehash(h)
    assert verify_password("un mot de passe long", h) and not verify_password("autre", h)


def test_ancienne_empreinte_pbkdf2_lue_puis_a_migrer():
    d = hashlib.pbkdf2_hmac("sha256", b"ancien", b"0" * 16, 1000).hex()
    ancien = f"pbkdf2$1000${(b'0' * 16).hex()}${d}"
    assert verify_password("ancien", ancien) and not verify_password("faux", ancien) and needs_rehash(ancien)


@pytest.mark.parametrize("illisible", ["", "pbkdf2$x", "pbkdf2$a$b$c", "n'importe quoi"])
def test_empreinte_illisible_refusee(illisible):
    assert verify_password("x", illisible) is False


def test_nettoyage_t1():
    texte = t1.nettoyer("SQL injection in Foo v1.2.3, see https://x.y/z and CVE-2024-1234", "CWE-89")
    assert texte == "sql injection in foo versionnum see and cwe_89"
    assert t1.nettoyer(None, None).strip() == "cwe_inconnue"


def test_decoupage_temporel_sans_fuite():
    df = pd.DataFrame(
        {
            "published_year": [2023, 2024, 2025, 2025, 2026, 2026, 2026],
            "desc_group": ["a", "b", "a", "c", "b", "c", "d"],
        }
    )
    train, val, test = t1.decouper(df)
    assert set(train.published_year) == {2023, 2024}
    assert (list(val.desc_group), list(test.desc_group)) == (["c"], ["d"])


def test_metriques_t1():
    m = t1.evaluer(["Faible", "Critique"], ["Faible", "Élevée"])
    assert m["accuracy"] == 0.5 and m["f1_macro"] == pytest.approx(0.25)
    assert m["matrice_confusion"][3] == [0, 0, 1, 0]


def test_glossaire():
    assert en_anglais("Comment se protéger d’une injection SQL ?").endswith("(SQL injection)")
    assert "buffer overflow" in en_anglais("Dépassement de tampon")
    assert en_anglais("Quel temps fait-il ?") == "Quel temps fait-il ?"


def test_decoupage_documentaire():
    morceaux = decouper_texte("Une phrase. " * 200, 300)
    assert all(len(m) <= 300 for m in morceaux) and "".join(morceaux).count("phrase") == 200
    assert all(len(m) <= 50 for m in decouper_texte("mot " * 100, 50))
    assert decouper_texte("") == []


def _cve(identifiant="CVE-2024-0001", statut="Analyzed", modifie="2024-02-01T00:00:00.000", score=9.8):
    return {
        "id": identifiant,
        "published": "2024-01-01T00:00:00.000",
        "lastModified": modifie,
        "vulnStatus": statut,
        "descriptions": [{"lang": "en", "value": "A  buffer overflow\n allows remote code execution."}],
        "references": [{"url": "x", "tags": ["Exploit"]}],
        "weaknesses": [{"type": "Primary", "description": [{"lang": "en", "value": "CWE-787"}]}],
        "metrics": {
            "cvssMetricV31": [
                {
                    "type": "Primary",
                    "cvssData": {
                        "baseScore": score,
                        "baseSeverity": "CRITICAL",
                        "vectorString": "CVSS:3.1/AV:N",
                    },
                }
            ]
        },
    }


def test_nettoyage_cve(tmp_path):
    lignes = [
        flatten(c, "f.json")
        for c in (
            _cve(),
            _cve(modifie="2024-03-01T00:00:00.000"),
            _cve("CVE-2024-0002", "Rejected"),
            _cve("CVE-2024-0003", score=11),
        )
    ]
    pd.DataFrame(lignes).to_parquet(tmp_path / "s.parquet")
    clean_dataset(tmp_path / "s.parquet", tmp_path, tmp_path / "r.md")
    df = pd.read_parquet(tmp_path / "cve_clean.parquet").set_index("cve_id")
    assert list(df.index) == ["CVE-2024-0001", "CVE-2024-0003"]  # doublon et rejet écartés
    assert df.loc["CVE-2024-0001", "last_modified"].month == 3  # version la plus récente gardée
    assert df.loc["CVE-2024-0001", "description_en"] == "A buffer overflow allows remote code execution."
    assert df.loc["CVE-2024-0001", "cwe_main"] == "CWE-787" and df.loc["CVE-2024-0001", "ref_has_exploit"]
    assert pd.isna(df.loc["CVE-2024-0003", "cvss3_score"])  # score hors bornes vidé
    assert len(pd.read_parquet(tmp_path / "cve_rejected.parquet")) == 2


def test_validation_pydantic():
    maintenant = datetime.now(UTC)
    bon = {
        "cve_id": "CVE-2024-0001",
        "published": maintenant,
        "last_modified": maintenant,
        "published_year": 2024,
        "vuln_status": "Analyzed",
        "description_en": "x" * 30,
        "cvss3_score": 9.8,
        "cvss3_severity": "CRITICAL",
        "cvss3_vector": None,
        "cvss4_score": None,
        "epss_score": 0.5,
        "epss_percentile": 0.9,
        "epss_date": None,
        "kev_date_added": None,
    }
    valides, rejets = split_valid([bon, bon | {"epss_score": 1.5}, bon | {"cve_id": "CVE-X"}])
    assert valides == [bon] and len(rejets) == 2


def test_plan_de_remediation():
    base = {
        "asset_id": "a",
        "asset": "A",
        "component": "tomcat",
        "version": "9.0.70",
        "decision": "act",
        "decision_label": "Agir",
        "decision_rank": 1,
        "score": 90.0,
    }
    p = plan(
        [
            base | {"fixed_version": "9.0.99", "is_kev": True},
            base | {"fixed_version": "9.0.121", "is_kev": False},
            base | {"fixed_version": None, "is_kev": False},
        ]
    )[0]
    assert (p["version_cible"], p["version_kev"], p["corrigees"], p["failles"], p["saut_majeur"]) == (
        "9.0.121",
        "9.0.99",
        2,
        3,
        False,
    )
