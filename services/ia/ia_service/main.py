import json
import logging
import threading
import time
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any

from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Query, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from vpp_common.db import audit, fetch
from vpp_common.security import User, analyste, lecteur
from vpp_common.web import create_app

from ia_service import classify, conversations, rag
from ia_service.agents import llm
from ia_service.agents.graphe import graphe
from ia_service.config import settings

log = logging.getLogger("ia")
STOP = threading.Event()


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    yield
    STOP.set()


app = create_app("ia", lifespan=lifespan)


class Tache:
    """Traitement long lancé en arrière-plan, un seul à la fois."""

    def __init__(self) -> None:
        self.verrou = threading.Lock()
        self.etat: dict[str, Any] = {"nom": None, "statut": "inactif"}

    def lancer(self, background: BackgroundTasks, nom: str, fn: Callable[[], Any]) -> dict:
        if not self.verrou.acquire(blocking=False):
            raise HTTPException(status.HTTP_409_CONFLICT, f"Traitement déjà en cours : {self.etat['nom']}")
        self.etat = {"nom": nom, "statut": "en_cours", "debut": datetime.now(UTC).isoformat()}
        background.add_task(self._executer, fn)
        return self.etat

    def _executer(self, fn: Callable[[], Any]) -> None:
        debut = time.time()
        try:
            self.etat |= {"resultat": fn(), "statut": "termine"}
        except Exception as exc:
            log.exception("Traitement %s en échec", self.etat["nom"])
            self.etat |= {"statut": "echec", "erreur": f"{type(exc).__name__}: {exc}"[:300]}
        finally:
            self.etat["duree_s"] = round(time.time() - debut, 1)
            self.verrou.release()


tache = Tache()


# --- État et modèles -------------------------------------------------------


@app.get("/ia/status")
def etat(_: User = Depends(lecteur)) -> dict:
    """Disponibilité du modèle de langage, du classificateur et de l'index documentaire."""
    docs = fetch("SELECT source, count(*) AS n FROM document GROUP BY 1")
    return {
        "llm": {"modele": settings.llm_model, "disponible": llm.disponible()},
        "t1": {
            "disponible": settings.t1_bundle.exists(),
            "classees": fetch("SELECT count(*) AS n FROM cve_classification")[0]["n"],
        },
        "rag": {"modele": settings.embedding_model, "documents": {d["source"]: d["n"] for d in docs}},
        "tache": tache.etat,
    }


@app.get("/ia/t1")
def modele_t1(_: User = Depends(lecteur)) -> dict:
    """Protocole, comparaison des modèles et métriques du classificateur retenu."""
    try:
        resume = classify.bundle()["resume"]
    except FileNotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
    return {
        **resume,
        "sans_score_officiel": fetch("""
        SELECT k.classe, count(*) AS total FROM cve_classification k JOIN cve c USING (cve_id)
        WHERE c.cvss3_severity IS NULL GROUP BY 1"""),
    }


@app.post("/ia/classify", status_code=202)
def classer(background: BackgroundTasks, user: User = Depends(analyste)) -> dict:
    """Classe les CVE nouvelles ou modifiées avec le modèle T1."""
    r = tache.lancer(background, "classification", lambda: {"classees": classify.classer_nouvelles(STOP)})
    audit("ia", user.username, "classification_lancee")
    return r


@app.post("/ia/index", status_code=202)
def indexer(background: BackgroundTasks, user: User = Depends(analyste)) -> dict:
    """Met à jour l'index documentaire (CWE et CVE de l'inventaire)."""
    r = tache.lancer(background, "indexation", lambda: rag.indexer(STOP))
    audit("ia", user.username, "indexation_lancee")
    return r


@app.get("/ia/search")
def rechercher(
    q: str = Query(min_length=3, max_length=300), k: int = Query(5, ge=1, le=20), _: User = Depends(lecteur)
) -> list[dict]:
    return rag.rechercher(q, k)


@app.get("/ia/regression/predictions")
def regression(limit: int = Query(50, ge=1, le=500), _: User = Depends(lecteur)) -> dict:
    """Expérimentation historique : score CVSS v3 estimé par régression. Ne sert ni à T1 ni au scoring."""
    from ia_service.regression_cvss.predict import read_predictions

    try:
        return {
            "avertissement": "Estimations expérimentales, non officielles",
            "items": read_predictions(settings.regression_predictions, limit),
        }
    except FileNotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Aucune prédiction enregistrée") from exc


# --- Assistant -------------------------------------------------------------


class Question(BaseModel):
    question: str = Field(min_length=2, max_length=1000)
    conversation_id: str | None = Field(None, pattern=r"^[0-9a-f]{32}$")
    synthese: bool = True


def _sse(evenement: str, donnees: Any) -> str:
    return f"event: {evenement}\ndata: {json.dumps(donnees, ensure_ascii=False)}\n\n"


def _derouler(body: Question, cid: str, contexte: dict) -> Iterator[str]:
    yield _sse("debut", {"conversation_id": cid})
    debut = time.perf_counter()
    agents: list[dict] = []
    message_id = None
    try:
        entree = {"question": body.question, "contexte": contexte, "avec_synthese": body.synthese}
        for maj in graphe().stream(entree, stream_mode="updates"):
            for noeud, valeurs in maj.items():
                if noeud == "comprendre":
                    demande = valeurs["demande"]
                    yield _sse("agents", {"agents": demande.agents, "intentions": demande.intentions})
                elif noeud == "assembler":
                    # Enregistrée avant la synthèse : fermer la page ne fait pas perdre la réponse
                    meta = {
                        "agents": agents,
                        "sources": valeurs["sources"],
                        "intentions": demande.intentions,
                        "contexte_repris": demande.contexte_repris,
                        "duree_ms": round((time.perf_counter() - debut) * 1000),
                        "contexte": {"cves": demande.cves, "actifs": demande.actifs},
                    }
                    message_id = conversations.ajouter(cid, "assistant", valeurs["reponse"], meta)
                    yield _sse(
                        "reponse",
                        {
                            "content": valeurs["reponse"],
                            "meta": meta,
                            "synthese_en_cours": body.synthese and bool(valeurs["faits"]),
                        },
                    )
                elif noeud == "synthese":
                    fin = {
                        "synthese": valeurs["synthese"],
                        "synthese_rejetee": valeurs["synthese_rejetee"],
                        "synthese_ms": round((time.perf_counter() - debut) * 1000),
                    }
                    if message_id:
                        conversations.completer(message_id, fin)
                    yield _sse("synthese", fin)
                else:
                    for r in valeurs["resultats"]:
                        agents.append(
                            {"nom": r["agent"], "outils": r["outils"], "erreur": r.get("erreur", False)}
                        )
    except Exception:
        log.exception("Échec de l'assistant")
        yield _sse("erreur", {"message": "L'assistant a rencontré une erreur. Réessaie dans un instant."})
    yield _sse("fin", {})


@app.post("/ia/chat")
def chat(body: Question, user: User = Depends(lecteur)) -> StreamingResponse:
    """Pose une question. Réponse en flux : agents choisis, réponse vérifiée, puis synthèse du LLM."""
    cid = body.conversation_id
    if cid and not conversations.appartient(cid, user.username):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Conversation introuvable")
    contexte = conversations.contexte(cid) if cid else {}
    cid = cid or conversations.creer(user.username, body.question)
    conversations.ajouter(cid, "user", body.question)
    return StreamingResponse(
        _derouler(body, cid, contexte),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.get("/ia/conversations")
def lister(user: User = Depends(lecteur)) -> list[dict]:
    return conversations.lister(user.username)


@app.get("/ia/conversations/{cid}")
def lire(cid: str, user: User = Depends(lecteur)) -> list[dict]:
    if not conversations.appartient(cid, user.username):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Conversation introuvable")
    return conversations.messages(cid)


@app.delete("/ia/conversations/{cid}", status_code=204)
def supprimer(cid: str, user: User = Depends(lecteur)) -> None:
    if not conversations.supprimer(cid, user.username):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Conversation introuvable")
