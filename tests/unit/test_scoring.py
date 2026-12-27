from pathlib import Path

import pytest
from scoring_service.engine import check_config, load_config, score_finding

CFG = load_config(Path("config/scoring.yaml"))
BASE = {
    "cvss3_score": 9.8,
    "cvss4_score": None,
    "epss_percentile": 0.5,
    "is_kev": False,
    "criticality": "high",
    "exposure": "internet",
    "ssvc_exploitation": None,
    "ssvc_technical_impact": None,
    "ref_has_exploit": False,
    "fixed_version": "2.0",
    "ransomware": False,
}


def score(**kw):
    return score_finding(BASE | kw, CFG)


def test_formule_du_cahier_des_charges():
    r = score(is_kev=True)
    attendu = 100 * (0.30 * 0.98 + 0.25 * 0.5 + 0.20 * 1 + 0.15 * 0.75 + 0.10 * 1)
    assert r.score == pytest.approx(attendu, abs=0.15)  # chaque critère est arrondi au dixième
    assert r.score == pytest.approx(sum(f["points"] for f in r.factors))


def test_bornes():
    assert score(cvss3_score=10, epss_percentile=1, is_kev=True, criticality="critical").score == 100
    assert score(
        cvss3_score=0, epss_percentile=0, criticality="low", exposure="isolated"
    ).score == pytest.approx(4.8, abs=0.1)


@pytest.mark.parametrize(
    ("ctx", "decision", "regle"),
    [
        ({"is_kev": True}, "act", "R1"),
        ({"is_kev": True, "exposure": "internal", "criticality": "medium"}, "act", "R2"),
        ({"is_kev": True, "exposure": "isolated"}, "attend", "R3"),
        ({"epss_percentile": 0.99}, "attend", "R3b"),
        ({"epss_percentile": 0.9899, "criticality": "low"}, "track_star", "R5"),
        ({"epss_percentile": 0.90}, "attend", "R4"),
        ({"epss_percentile": 0.90, "exposure": "internal"}, "track_star", "R6"),
        ({}, "track_star", "R7"),
        ({"cvss3_score": 5.0}, "track", "R8"),
    ],
)
def test_arbre_de_decision(ctx, decision, regle):
    r = score(**ctx)
    assert (r.decision, r.rule_id) == (decision, regle)


def test_libelles_du_cahier_des_charges():
    labels = CFG["decisions"]["labels"]
    assert [labels[d] for d in ("act", "attend", "track_star", "track")] == [
        "Agir",
        "Surveiller de près",
        "Planifier",
        "Suivre",
    ]


def test_donnees_manquantes_signalees():
    r = score(cvss3_score=None, epss_percentile=float("nan"), fixed_version=None)
    assert r.missing_data == ["CVSS v3", "CVSS v4", "EPSS", "version corrigée"]
    assert "Données manquantes" in r.reasons[-1]


def test_reproductible():
    assert score().to_dict() == score().to_dict()


def test_configuration_incoherente_refusee():
    mauvaise = {**CFG, "score": {**CFG["score"], "weights": {**CFG["score"]["weights"], "cvss": 0.5}}}
    with pytest.raises(ValueError, match="1.0"):
        check_config(mauvaise)
