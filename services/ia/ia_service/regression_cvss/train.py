import time
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import HistGradientBoostingRegressor
from sklearn.metrics import mean_absolute_error, mean_squared_error, r2_score
from sklearn.model_selection import GroupShuffleSplit

from ia_service.regression_cvss.features import FEATURES, TARGET, load_cves


def load_bundle(path: Path) -> dict:
    if not path.exists():
        raise FileNotFoundError("Modèle non entraîné : lance POST /ia/train d'abord")
    return joblib.load(path)


def train_model(model_path: Path) -> dict:
    df = load_cves()
    # On n'entraîne que sur les CVE qui ont déjà un score v3 : c'est la vérité terrain
    known = df[df[TARGET].notna()].reset_index(drop=True)
    X = known[FEATURES].astype(float)
    y = known[TARGET].astype(float)

    # Découpage par groupe de description identique : évite qu'une même description
    # soit à la fois en entraînement et en test (la fuite dont parle le nettoyage)
    train_idx, test_idx = next(
        GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42).split(X, y, known["desc_group"])
    )

    t0 = time.time()
    model = HistGradientBoostingRegressor(max_iter=300, learning_rate=0.05, random_state=42)
    model.fit(X.iloc[train_idx], y.iloc[train_idx])
    pred = model.predict(X.iloc[test_idx])
    truth = y.iloc[test_idx].values
    baseline = np.full_like(truth, y.iloc[train_idx].median())

    metrics = {
        "n_entrainement": int(len(train_idx)),
        "n_test": int(len(test_idx)),
        "mae": round(float(mean_absolute_error(truth, pred)), 3),
        "rmse": round(float(np.sqrt(mean_squared_error(truth, pred))), 3),
        "r2": round(float(r2_score(truth, pred)), 3),
        "mae_reference_mediane": round(float(mean_absolute_error(truth, baseline)), 3),
        "duree_s": round(time.time() - t0, 1),
    }

    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": model, "features": FEATURES, "metrics": metrics}, model_path)
    return metrics
