import math
from pathlib import Path

import pandas as pd

from ia_service.regression_cvss.features import FEATURES, load_cves
from ia_service.regression_cvss.train import load_bundle


def severity(score: float) -> str:
    """Échelle officielle CVSS v3."""
    if score >= 9:
        return "CRITICAL"
    if score >= 7:
        return "HIGH"
    if score >= 4:
        return "MEDIUM"
    return "LOW"


def _predict(bundle: dict, df: pd.DataFrame) -> pd.DataFrame:
    X = df[FEATURES].astype(float)
    pred = bundle["model"].predict(X).clip(0, 10).round(1)
    out = pd.DataFrame(
        {
            "cve_id": df["cve_id"].values,
            "cvss3_predicted": pred,
            "predicted_severity": [severity(p) for p in pred],
            # Nombre de variables réellement renseignées : une prédiction avec peu de données est moins fiable
            "features_disponibles": X.notna().sum(axis=1).astype(int).values,
            "epss_score": df["epss_score"].values,
            "is_kev": df["is_kev"].values,
        }
    )
    return out


def _clean(records: list[dict]) -> list[dict]:
    """Convertit les types numpy et les NaN en valeurs compatibles JSON."""
    cleaned = []
    for r in records:
        row = {}
        for k, v in r.items():
            if hasattr(v, "item"):
                v = v.item()
            if isinstance(v, float) and math.isnan(v):
                v = None
            row[k] = v
        cleaned.append(row)
    return cleaned


def predict_missing(model_path: Path, out_path: Path) -> dict:
    bundle = load_bundle(model_path)
    df = load_cves()
    missing = df[df["cvss3_score"].isna()].reset_index(drop=True)
    if missing.empty:
        return {"n": 0, "summary": "aucune CVE sans score v3"}
    out = _predict(bundle, missing)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out.to_parquet(out_path, index=False)
    return {
        "n": len(out),
        "fichier": str(out_path),
        "repartition": out["predicted_severity"].value_counts().to_dict(),
    }


def read_predictions(out_path: Path, limit: int) -> list[dict]:
    if not out_path.exists():
        raise FileNotFoundError("Prédictions absentes : lance POST /ia/predict-missing")
    df = pd.read_parquet(out_path).head(limit)
    return _clean(df.to_dict(orient="records"))


def predict_one(model_path: Path, cve_id: str) -> dict:
    bundle = load_bundle(model_path)
    df = load_cves()
    row = df[df["cve_id"] == cve_id].reset_index(drop=True)
    if row.empty:
        raise KeyError(cve_id)
    result = _predict(bundle, row).to_dict(orient="records")[0]
    result["score_officiel"] = row["cvss3_score"].iloc[0]
    return _clean([result])[0]
