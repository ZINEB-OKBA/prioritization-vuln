"""Orchestrateur LangGraph.

    comprendre -> (analyste | threat_intelligence | priorisation, en parallèle) -> assembler -> synthese

La réponse vérifiée est complète dès « assembler ». La synthèse du LLM vient ensuite et n'est gardée
que si le contrôle ne trouve rien qui soit absent des faits.
"""

import logging
import operator
from collections.abc import Callable
from functools import lru_cache
from typing import Annotated, Any, TypedDict

import httpx
from langgraph.graph import END, START, StateGraph
from langgraph.types import Send

from ia_service.agents import llm, outils
from ia_service.agents.controle import anomalies
from ia_service.agents.routage import Demande, choisir_agents, comprendre
from ia_service.agents.specialistes import AGENTS

log = logging.getLogger("agents")

AIDE = (
    "Je peux t'aider sur les vulnérabilités de la plateforme. Par exemple : « Que faut-il corriger en premier ? », "
    "« Quels sont les risques de l'API de paiement ? », « La CVE-2023-44487 est-elle exploitée ? » "
    "ou « Comment se protéger d'une injection SQL ? »."
)
LECTURE_SEULE = (
    "Je consulte les données mais je ne peux rien modifier. Les actifs se gèrent dans la page Actifs, "
    "le statut d'une faille dans la page Priorisation et les comptes dans Administration."
)


class Etat(TypedDict, total=False):
    question: str
    contexte: dict[str, Any]
    avec_synthese: bool
    demande: Demande
    resultats: Annotated[list[dict[str, Any]], operator.add]
    reponse: str
    faits: list[str]
    sources: list[dict[str, Any]]
    synthese: str | None
    synthese_rejetee: list[str]


def noeud_comprendre(etat: Etat) -> Etat:
    d = comprendre(etat["question"], outils.lister_actifs(), etat.get("contexte"))
    if not d.agents and not d.ecriture:
        intention = llm.classer_intention(etat["question"])
        if intention:
            # Sans entité citée, une recherche ou une explication porte forcément sur la documentation
            d.intentions = ["documentation" if intention in ("recherche", "explication") else intention]
            choisir_agents(d)
    return {"demande": d}


def router(etat: Etat) -> list[Send] | str:
    d = etat["demande"]
    if d.ecriture or not d.agents:
        return "assembler"
    return [Send(a, {"demande": d}) for a in d.agents]


def noeud_agent(nom: str) -> Callable[[Etat], Etat]:
    def executer(etat: Etat) -> Etat:
        try:
            return {"resultats": [AGENTS[nom](etat["demande"])]}
        except Exception:
            log.exception("Agent %s en échec", nom)
            return {
                "resultats": [
                    {
                        "agent": nom,
                        "faits": [],
                        "sources": [],
                        "outils": [],
                        "erreur": True,
                        "texte": "Cet agent n'a pas pu consulter les données. Réessaie dans un instant.",
                    }
                ]
            }

    return executer


def noeud_assembler(etat: Etat) -> Etat:
    d = etat["demande"]
    if d.ecriture:
        return {"reponse": LECTURE_SEULE, "faits": [], "sources": []}
    resultats = sorted(etat.get("resultats", []), key=lambda r: d.agents.index(r["agent"]))
    if not resultats:
        return {"reponse": AIDE, "faits": [], "sources": []}
    sources = {(s["type"], s["ref"], s["titre"]): s for r in resultats for s in r["sources"]}
    return {
        "reponse": "\n\n".join(r["texte"] for r in resultats if r["texte"]),
        "faits": list(dict.fromkeys(f for r in resultats for f in r["faits"])),
        "sources": list(sources.values()),
    }


def apres_assemblage(etat: Etat) -> str:
    return "synthese" if etat.get("avec_synthese") and etat["faits"] else END


def noeud_synthese(etat: Etat) -> Etat:
    try:
        texte = llm.rediger(etat["question"], etat["faits"])
    except (httpx.HTTPError, KeyError, ValueError) as exc:
        log.warning("Synthèse indisponible : %s", exc)
        return {"synthese": None, "synthese_rejetee": ["modèle de langage indisponible"]}
    problemes = anomalies(texte, "\n".join(etat["faits"]) + "\n" + etat["reponse"])
    return {"synthese": None if problemes else texte.strip(), "synthese_rejetee": problemes}


@lru_cache(maxsize=1)
def graphe() -> Any:
    g = StateGraph(Etat)
    g.add_node("comprendre", noeud_comprendre)  # type: ignore[call-overload]  # limite du typage de LangGraph
    for nom in AGENTS:
        g.add_node(nom, noeud_agent(nom))  # type: ignore[call-overload]
        g.add_edge(nom, "assembler")
    g.add_node("assembler", noeud_assembler)  # type: ignore[call-overload]  # limite du typage de LangGraph
    g.add_node("synthese", noeud_synthese)  # type: ignore[call-overload]  # limite du typage de LangGraph
    g.add_edge(START, "comprendre")
    g.add_conditional_edges("comprendre", router, [*AGENTS, "assembler"])
    g.add_conditional_edges("assembler", apres_assemblage, ["synthese", END])
    g.add_edge("synthese", END)
    return g.compile()
