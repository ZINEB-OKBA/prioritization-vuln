"""Évalue la recherche documentaire sur un jeu de questions annotées.

docker compose exec ia python scripts/evaluer_rag.py

Mesures : la bonne fiche est première (précision à 1), figure dans les 4 passages donnés aux agents (rappel à 4),
rang réciproque moyen, et part des questions hors sujet correctement laissées sans réponse.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ia_service import rag  # noqa: E402
from ia_service.config import settings  # noqa: E402

# Question, fiches acceptées. Plusieurs fiches CWE voisines peuvent être justes.
QUESTIONS = [
    ("Comment se protéger d'une injection SQL ?", {"CWE-89", "CWE-564", "CWE-943"}),
    ("Qu'est-ce qu'une faille XSS ?", {"CWE-79", "CWE-80", "CWE-87", "CWE-692"}),
    ("Comment empêcher une attaque CSRF ?", {"CWE-352", "CWE-1275"}),
    (
        "Un attaquant peut lire des fichiers hors du dossier prévu avec ../",
        {"CWE-22", "CWE-23", "CWE-24", "CWE-35"},
    ),
    ("Quels sont les risques de la désérialisation de données non fiables ?", {"CWE-502"}),
    ("Comment éviter un dépassement de tampon sur la pile ?", {"CWE-121", "CWE-120", "CWE-787"}),
    ("Conséquences d'une utilisation de mémoire après libération", {"CWE-416"}),
    ("Un mot de passe est écrit en dur dans le code source", {"CWE-259", "CWE-798"}),
    (
        "Comment bien stocker les mots de passe ?",
        {"CWE-256", "CWE-257", "CWE-916", "CWE-759", "CWE-522", "CWE-261"},
    ),
    ("Le serveur envoie des requêtes vers une adresse choisie par l'attaquant", {"CWE-918"}),
    ("Injection de commandes du système d'exploitation", {"CWE-78", "CWE-77"}),
    ("Fichiers téléversés sans vérification du type", {"CWE-434"}),
    ("Absence de limitation des tentatives de connexion", {"CWE-307"}),
    ("Entité externe XML", {"CWE-611"}),
    ("Redirection vers un site non fiable", {"CWE-601"}),
    ("Certificat TLS non vérifié", {"CWE-295", "CWE-296", "CWE-297", "CWE-599"}),
    ("Débordement d'entier", {"CWE-190", "CWE-680"}),
    ("Accès concurrent, situation de compétition", {"CWE-362", "CWE-366", "CWE-367", "CWE-364", "CWE-421"}),
    ("Informations sensibles dans les journaux", {"CWE-532"}),
    ("Un utilisateur accède aux données d'un autre en changeant l'identifiant", {"CWE-639", "CWE-566"}),
    ("How to prevent uncontrolled resource consumption?", {"CWE-400", "CWE-770", "CWE-1246"}),
    ("NULL pointer dereference mitigation", {"CWE-476"}),
    ("Expression régulière trop lente, ReDoS", {"CWE-1333"}),
    ("Session qui n'expire jamais", {"CWE-613"}),
]
HORS_SUJET = [
    "Quel temps fera-t-il demain à Alger ?",
    "Donne-moi une recette de couscous",
    "Qui a gagné la coupe du monde 2018 ?",
    "Écris un poème sur la mer",
    "Quel est le prix d'un billet de train ?",
    "Conseille-moi un film ce soir",
]


def main() -> None:
    rangs, details = [], []
    for question, attendues in QUESTIONS:
        refs = list(dict.fromkeys(r["ref"] for r in rag.rechercher(question, k=4, source="cwe")))
        rang = next((i for i, ref in enumerate(refs, 1) if ref in attendues), None)
        rangs.append(rang)
        details.append({"question": question, "rang": rang, "trouvees": refs})
    ecartees = [not rag.rechercher(q, k=4, source="cwe") for q in HORS_SUJET]
    n = len(QUESTIONS)
    resume = {
        "questions": n,
        "precision_a_1": round(sum(r == 1 for r in rangs) / n, 3),
        "rappel_a_4": round(sum(r is not None for r in rangs) / n, 3),
        "mrr": round(sum(1 / r for r in rangs if r) / n, 3),
        "hors_sujet_ecartees": f"{sum(ecartees)}/{len(HORS_SUJET)}",
        "seuil": rag.SEUIL,
        "modele": settings.embedding_model,
    }
    sortie = settings.data_dir / "ia" / "evaluation_rag.json"
    sortie.write_text(
        json.dumps({**resume, "details": details}, ensure_ascii=False, indent=1), encoding="utf-8"
    )
    print(json.dumps(resume, ensure_ascii=False, indent=1))
    for d in details:
        if d["rang"] != 1:
            print(d["rang"], d["question"], d["trouvees"])


if __name__ == "__main__":
    main()
