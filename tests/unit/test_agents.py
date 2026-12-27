"""Routage, contrôle des synthèses et enchaînement du graphe, sans base ni modèle."""

import pytest
from ia_service.agents import graphe, llm, outils
from ia_service.agents.controle import anomalies
from ia_service.agents.routage import ANALYSTE, MENACE, PRIORISATION, comprendre

ACTIFS = {"api-paiement": "API de paiement", "portail-client": "Portail client"}


# Les six catégories de questions du cahier des charges (section 9), plus la documentation
@pytest.mark.parametrize(
    ("question", "intentions", "agents"),
    [
        ("Donne-moi les informations sur CVE-2024-1597", ["recherche"], [ANALYSTE, MENACE]),
        ("Pourquoi CVE-2024-1597 est-elle classée critique ?", ["severite"], [ANALYSTE]),
        ("Quelle est la sévérité de CVE-2024-1597 ?", ["severite"], [ANALYSTE]),
        ("CVE-2023-44487 est-elle dans KEV et quel est son EPSS ?", ["menace"], [MENACE]),
        ("Quelles vulnérabilités corriger en premier ?", ["priorisation"], [PRIORISATION]),
        ("Quels sont les risques de l’API de paiement ?", ["actif"], [PRIORISATION, MENACE]),
        ("Pourquoi CVE-2025-24813 passe avant CVE-2024-50379 ?", ["explication"], [PRIORISATION, ANALYSTE]),
        ("Compare le portail client et l'API de paiement", ["priorisation"], [PRIORISATION]),
        ("Comment se protéger d'une injection SQL ?", ["documentation"], [ANALYSTE]),
        ("C'est quoi CWE-79 ?", ["documentation"], [ANALYSTE]),
    ],
)
def test_routage(question, intentions, agents):
    d = comprendre(question, ACTIFS)
    assert (d.intentions, d.agents) == (intentions, agents)


def test_entites():
    d = comprendre("compare cve 2024 1597 et CVE-2023-44487 sur portail-client", ACTIFS)
    assert d.cves == ["CVE-2024-1597", "CVE-2023-44487"]
    assert d.actifs == ["portail-client"]


def test_question_de_suite():
    contexte = {"cves": ["CVE-2024-1597"], "actifs": []}
    d = comprendre("et quelle est sa sévérité ?", ACTIFS, contexte)
    assert (d.cves, d.intentions, d.contexte_repris) == (["CVE-2024-1597"], ["severite"], True)
    assert (
        comprendre(
            "Que faut-il corriger en premier dans toute l'organisation cette semaine selon toi ?",
            ACTIFS,
            contexte,
        ).cves
        == []
    )


@pytest.mark.parametrize(
    ("question", "attendu"),
    [
        ("Supprime l'actif portail client", True),
        ("Peux-tu modifier le score de CVE-2024-1597 ?", True),
        ("Mets le statut de cette faille à corrigée", True),
        ("Qui a modifié cette CVE ?", False),
        ("Quelle mise à jour faire en premier ?", False),
    ],
)
def test_demandes_d_ecriture(question, attendu):
    assert comprendre(question, ACTIFS).ecriture is attendu


FAITS = (
    "CVE-2024-1597 sur API de paiement (postgresql 42.5.0) : Surveiller de près, score 77,5/100, passer à la version "
    "42.5.5. EPSS de 12,3 %. absente du catalogue CISA KEV"
)


@pytest.mark.parametrize(
    "synthese",
    [
        "La CVE-2024-1597 a un score de 77,5 sur 100. Passe à la version 42.5.5.",
        "1. CVE-2024-1597 : EPSS de 12.3 %.",
        "Elle n'est pas dans KEV.",
    ],
)
def test_synthese_fidele(synthese):
    assert anomalies(synthese, FAITS) == []


@pytest.mark.parametrize(
    "synthese",
    [
        "La CVE-2024-1597 a un score de 92.",
        "Voir aussi CVE-2021-44228.",
        "Passe à la version 42.7.2.",
        "Elle est exploitée activement.",
        "La décision est « Agir ».",
    ],
)
def test_synthese_inventee_rejetee(synthese):
    assert anomalies(synthese, FAITS)


DEUX = (
    "CVE-2023-44487 : EPSS de 99,9 %, dans le catalogue CISA KEV.\n"
    "CVE-2025-24813 : EPSS de 99,8 %, dans le catalogue CISA KEV."
)


def test_chiffres_attribues_a_la_bonne_cve():
    assert (
        anomalies("La CVE-2023-44487 a un EPSS de 99,9 %. La CVE-2025-24813 a un EPSS de 99,8 %.", DEUX) == []
    )
    for inversee in (
        "La CVE-2023-44487 a un EPSS de 99,8 %.",
        "Les CVE-2025-24813 et CVE-2023-44487 ont des EPSS de 99,9 % et 99,8 %.",
    ):
        assert any("mauvaise CVE" in p for p in anomalies(inversee, DEUX))


FAILLE = {
    "vuln_key": "CVE-2024-1597",
    "asset_id": "api-paiement",
    "actif": "API de paiement",
    "composant": "postgresql",
    "version": "42.5.0",
    "fixed_version": "42.5.5",
    "decision_label": "Surveiller de près",
    "decision_rank": 2,
    "rule_id": "R4",
    "score": 77.5,
    "factors": [],
    "reasons": ["Décision", "Exploitation : probable."],
    "config_version": 3,
    "computed_at": None,
}


@pytest.fixture
def plateforme(monkeypatch):
    def lire_failles(*_):
        return [FAILLE]

    monkeypatch.setattr(outils, "lister_actifs", lambda: ACTIFS)
    monkeypatch.setattr(outils, "lire_failles", lire_failles)


def executer(question, avec_synthese=False):
    return graphe.graphe().invoke({"question": question, "contexte": {}, "avec_synthese": avec_synthese})


def test_graphe_complet(plateforme, monkeypatch):
    monkeypatch.setattr(llm, "rediger", lambda q, f: "Traite CVE-2024-1597 en premier, score 77,5.")
    r = executer("Que corriger en premier ?", True)
    assert "42.5.5" in r["reponse"]
    assert r["synthese"].startswith("Traite")
    assert {s["ref"] for s in r["sources"]} == {"CVE-2024-1597", "api-paiement"}


def test_synthese_fausse_ecartee(plateforme, monkeypatch):
    monkeypatch.setattr(llm, "rediger", lambda q, f: "Traite CVE-2021-44228, score 100.")
    r = executer("Que corriger en premier ?", True)
    assert r["synthese"] is None and "CVE-2021-44228" in r["synthese_rejetee"]


def test_llm_en_panne(plateforme, monkeypatch):
    def panne(*_):
        raise llm.httpx.ConnectError("arrêté")

    monkeypatch.setattr(llm, "rediger", panne)
    r = executer("Que corriger en premier ?", True)
    assert r["reponse"] and r["synthese"] is None


def test_agent_en_panne_n_arrete_pas_la_reponse(plateforme, monkeypatch):
    monkeypatch.setattr(outils, "lire_failles", lambda *_: 1 / 0)
    assert "n'a pas pu consulter" in executer("Que corriger en premier ?")["reponse"]


def test_ecriture_refusee_sans_appeler_d_agent(plateforme):
    r = executer("Supprime l'actif portail client")
    assert r["reponse"] == graphe.LECTURE_SEULE and not r.get("resultats")


def test_hors_sujet(plateforme, monkeypatch):
    monkeypatch.setattr(llm, "classer_intention", lambda q: None)
    assert executer("Quel temps fait-il ?")["reponse"] == graphe.AIDE
