"""Classificateur de sévérité T1 : données, découpage temporel, modèles et inférence.

Entrée du modèle : description anglaise + type de faiblesse (CWE), connus dès la publication.
EPSS, KEV et CVSS v4 sont volontairement exclus : ils sont calculés après coup ou décrivent
déjà la gravité, et feraient fuiter la réponse dans l'entrée.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

CLASSES = ["Faible", "Moyenne", "Élevée", "Critique"]
CORRESPONDANCE = {"LOW": "Faible", "MEDIUM": "Moyenne", "HIGH": "Élevée", "CRITICAL": "Critique"}
TRAIN_YEARS = [2023, 2024]
VAL_YEARS = [2025]
TEST_YEARS = [2026]

_URL = re.compile(r"https?://\S+")
_CVE = re.compile(r"\bcve-\d{4}-\d+\b")
_VERSION = re.compile(r"\bv?\d+(?:\.\d+)+\S*")
_ESPACES = re.compile(r"\s+")


def nettoyer(description: str | None, cwe: str | None = None) -> str:
    """Texte normalisé : sans URL, sans identifiant, versions remplacées par un jeton, CWE ajoutée."""
    texte = (description or "").lower()
    texte = _URL.sub(" ", texte)
    texte = _CVE.sub(" ", texte)
    texte = _VERSION.sub(" versionnum ", texte)
    jeton = f" {cwe.lower().replace('-', '_')}" if isinstance(cwe, str) and cwe else " cwe_inconnue"
    return _ESPACES.sub(" ", texte).strip() + jeton


def charger(parquet: Path) -> pd.DataFrame:
    """CVE avec une sévérité officielle exploitable."""
    colonnes = ["cve_id", "published_year", "description_en", "cwe_main", "desc_group", "cvss3_severity"]
    df = pd.read_parquet(parquet, columns=colonnes)
    df = df[df["cvss3_severity"].isin(CORRESPONDANCE)]
    df = df[df["description_en"].fillna("").str.strip() != ""]
    df = df.assign(
        classe=df["cvss3_severity"].map(CORRESPONDANCE),
        texte=[nettoyer(d, c) for d, c in zip(df["description_en"], df["cwe_main"], strict=True)],
    )
    return df.reset_index(drop=True)


def decouper(df: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Découpage strictement temporel, sans description commune entre les jeux."""
    train = df[df["published_year"].isin(TRAIN_YEARS)]
    val = df[df["published_year"].isin(VAL_YEARS)]
    test = df[df["published_year"].isin(TEST_YEARS)]
    val = val[~val["desc_group"].isin(train["desc_group"])]
    vus = set(train["desc_group"]) | set(val["desc_group"])
    test = test[~test["desc_group"].isin(vus)]
    return train, val, test


def evaluer(vrai: Any, predit: Any) -> dict[str, Any]:
    from sklearn.metrics import (
        accuracy_score,
        confusion_matrix,
        f1_score,
        precision_recall_fscore_support,
    )

    p, r, f, n = precision_recall_fscore_support(vrai, predit, labels=CLASSES, zero_division=0)
    return {
        "accuracy": float(accuracy_score(vrai, predit)),
        "precision_macro": float(np.mean(p)),
        "recall_macro": float(np.mean(r)),
        "f1_macro": float(f1_score(vrai, predit, labels=CLASSES, average="macro", zero_division=0)),
        "par_classe": {
            c: {"precision": float(p[i]), "recall": float(r[i]), "f1": float(f[i]), "n": int(n[i])}
            for i, c in enumerate(CLASSES)
        },
        "matrice_confusion": confusion_matrix(vrai, predit, labels=CLASSES).tolist(),
    }


def predire(bundle: dict[str, Any], textes: list[str]) -> tuple[list[str], list[float]]:
    """Classe prédite et confiance (probabilité de la classe retenue)."""
    proba = bundle["modele"].predict_proba(textes)
    indices = proba.argmax(axis=1)
    classes = [str(c) for c in bundle["modele"].classes_]
    return [classes[i] for i in indices], [float(proba[j, i]) for j, i in enumerate(indices)]
