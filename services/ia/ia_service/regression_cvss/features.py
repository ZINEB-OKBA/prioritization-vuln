import os
from pathlib import Path

import pandas as pd

DATA_DIR = Path(os.environ.get("DATA_DIR", "/app/data"))
CVE_PATH = DATA_DIR / "clean" / "cve_enriched.parquet"

# Variables d'entrée du modèle : tout vient du jeu de données enrichi (sans fuite de la cible)
FEATURES = [
    "epss_score",
    "epss_percentile",
    "is_kev",
    "ref_has_exploit",
    "ref_has_patch",
    "ref_has_vendor_advisory",
    "n_references",
    "n_cpe_match",
    "cwe_count",
    "published_year",
    "desc_len",
    "cvss4_score",
]
TARGET = "cvss3_score"


def load_cves() -> pd.DataFrame:
    df = pd.read_parquet(CVE_PATH)
    df["desc_len"] = df["description_en"].fillna("").str.len()
    for col in ["is_kev", "ref_has_exploit", "ref_has_patch", "ref_has_vendor_advisory"]:
        df[col] = df[col].astype(float)
    return df
