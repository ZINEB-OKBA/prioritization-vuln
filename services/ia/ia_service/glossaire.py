"""Termes de sécurité français et leur équivalent anglais.

Le catalogue CWE et les descriptions NVD sont en anglais. Ajouter le terme anglais à la question aide le modèle
d'embeddings à trouver la bonne fiche, sans appel au modèle de langage.
"""

import re
import unicodedata

# Motif sur la question sans accents et en minuscules, terme anglais ajouté
TERMES = (
    (r"injections? sql", "SQL injection"),
    (r"injections? de commandes?", "OS command injection"),
    (r"injections? de code", "code injection"),
    (r"\bxss\b|script intersite", "cross-site scripting"),
    (r"\bcsrf\b|requetes? intersite", "cross-site request forgery"),
    (r"\bssrf\b|adresse choisie par l.attaquant|cote serveur", "server-side request forgery"),
    (r"(traversee|parcours) de (repertoire|chemin)|hors du (dossier|repertoire)|\.\./", "path traversal"),
    (r"deserialis", "deserialization of untrusted data"),
    (r"(depassement|debordement) de (tampon|pile)", "buffer overflow"),
    (r"(depassement|debordement) d.entiers?", "integer overflow"),
    (r"apres (sa )?liberation", "use after free"),
    (r"pointeur nul", "NULL pointer dereference"),
    (r"en dur", "hard-coded password credentials"),
    (r"mots? de passe", "password"),
    (r"stock\w* (des |les )?mots? de passe", "password storage hashing"),
    (r"televers|envoi de fichiers?|\bupload", "unrestricted upload of file with dangerous type"),
    (r"force brute|tentatives? de connexion", "excessive authentication attempts brute force"),
    (r"entites? externes?|\bxxe\b", "XML external entity reference"),
    (r"redirection", "open redirect to untrusted site"),
    (r"certificats?", "certificate validation"),
    (r"concurren|competition", "race condition concurrent execution"),
    (r"journaux|\blogs?\b", "sensitive information in log files"),
    (
        r"changeant l.identifiant|donnees d.un autre|\bidor\b",
        "authorization bypass through user-controlled key",
    ),
    (r"deni de service|epuisement", "denial of service resource consumption"),
    (r"expressions? regulieres?|\bredos\b", "inefficient regular expression complexity"),
    (r"session\w*.*expir", "insufficient session expiration"),
    (r"authentification", "authentication"),
    (r"controle d.acces|autorisation", "access control authorization"),
    (r"chiffr", "encryption of sensitive data"),
    (r"elevation de privileges?", "privilege escalation"),
    (r"execution de code a distance", "remote code execution"),
    (r"fuite d.informations?|divulgation", "exposure of sensitive information"),
    (r"validation des entrees", "input validation"),
)


def en_anglais(question: str) -> str:
    """Question suivie des termes anglais reconnus ; inchangée si aucun ne l'est."""
    q = unicodedata.normalize("NFD", question.lower().replace("’", "'"))
    q = "".join(c for c in q if unicodedata.category(c) != "Mn")
    termes = [anglais for motif, anglais in TERMES if re.search(motif, q)]
    return f"{question} ({', '.join(termes)})" if termes else question
