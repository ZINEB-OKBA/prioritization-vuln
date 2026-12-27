"""Entraîne et compare les modèles T1, puis enregistre le meilleur (MLflow + Model Registry).

Protocole :
1. entraînement 2023-2024, réglage et choix du modèle sur 2025 uniquement ;
2. le modèle retenu est réentraîné sur 2023-2025 ;
3. il est évalué une seule fois sur 2026, face à la classe majoritaire.

    uv run python services/ia/scripts/train_t1.py
"""

import json
import os
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import joblib
import lightgbm as lgb
import mlflow
from sklearn.dummy import DummyClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ia_service import t1  # noqa: E402

PARQUET = Path(os.getenv("CVE_PARQUET", "data/clean/cve_enriched.parquet"))
OUT_DIR = Path(os.getenv("T1_OUT_DIR", "data/ia"))
N_JOBS = int(os.getenv("T1_JOBS", "4"))


def logreg(c: float):
    return make_pipeline(
        TfidfVectorizer(ngram_range=(1, 2), min_df=3, max_features=100_000, sublinear_tf=True),
        LogisticRegression(C=c, max_iter=300, class_weight="balanced", tol=1e-3),
    )


def lightgbm(arbres: int):
    return make_pipeline(
        TfidfVectorizer(min_df=20, max_features=8_000, sublinear_tf=True, dtype="float32"),
        lgb.LGBMClassifier(
            n_estimators=arbres,
            learning_rate=0.1,
            num_leaves=63,
            max_bin=63,
            min_child_samples=40,
            colsample_bytree=0.3,
            class_weight="balanced",
            n_jobs=N_JOBS,
            random_state=42,
            verbose=-1,
        ),
    )


CANDIDATS = {
    "logreg_C0.3": lambda: logreg(0.3),
    "logreg_C1": lambda: logreg(1.0),
    "logreg_C3": lambda: logreg(3.0),
    "lightgbm_200": lambda: lightgbm(200),
}


def journaliser(prefixe: str, m: dict) -> None:
    mlflow.log_metrics({f"{prefixe}_{k}": v for k, v in m.items() if isinstance(v, float)})
    mlflow.log_metrics({f"{prefixe}_f1_{i}": v["f1"] for i, v in enumerate(m["par_classe"].values())})
    mlflow.log_dict(m, f"{prefixe}.json")


def main() -> None:
    train, val, test = t1.decouper(t1.charger(PARQUET))
    tailles = {"n_train": len(train), "n_val": len(val), "n_test": len(test)}
    print(tailles, flush=True)

    mlflow.set_tracking_uri(os.getenv("MLFLOW_TRACKING_URI", "sqlite:///mlflow.db"))
    mlflow.set_experiment("T1-severite")

    comparaison = {}
    for nom, fabrique in CANDIDATS.items():
        with mlflow.start_run(run_name=nom):
            debut = time.time()
            modele = fabrique().fit(train["texte"], train["classe"])
            m = t1.evaluer(val["classe"], modele.predict(val["texte"]))
            mlflow.log_params({"modele": nom, "phase": "selection", **tailles})
            mlflow.log_metric("duree_s", time.time() - debut)
            journaliser("validation", m)
        comparaison[nom] = {k: m[k] for k in ("f1_macro", "accuracy", "precision_macro", "recall_macro")}
        print(f"{nom}: F1 macro validation {m['f1_macro']:.4f} ({time.time() - debut:.0f} s)", flush=True)

    gagnant = max(comparaison, key=lambda n: comparaison[n]["f1_macro"])
    print(f"Modèle retenu sur la validation : {gagnant}", flush=True)

    import pandas as pd

    complet = pd.concat([train, val])
    with mlflow.start_run(run_name=f"final_{gagnant}") as run:
        final = CANDIDATS[gagnant]().fit(complet["texte"], complet["classe"])
        m_test = t1.evaluer(test["classe"], final.predict(test["texte"]))
        reference = DummyClassifier(strategy="most_frequent").fit(complet["texte"], complet["classe"])
        m_ref = t1.evaluer(test["classe"], reference.predict(test["texte"]))
        mlflow.log_params({"modele": gagnant, "phase": "final", **tailles})
        journaliser("test", m_test)
        journaliser("reference_majoritaire", m_ref)
        # Modèle scikit-learn local de confiance : cloudpickle couvre aussi le pipeline LightGBM
        info = mlflow.sklearn.log_model(
            final, name="modele_t1", serialization_format="cloudpickle", registered_model_name="t1-severite"
        )
        version = str(info.registered_model_version)
        mlflow.MlflowClient().set_registered_model_alias("t1-severite", "production", version)
        run_id = run.info.run_id

    resume = {
        "version": version,
        "modele": gagnant,
        "mlflow_run_id": run_id,
        "entraine_le": datetime.now(UTC).isoformat(),
        "decoupage": {"entrainement": t1.TRAIN_YEARS, "validation": t1.VAL_YEARS, "test": t1.TEST_YEARS},
        **tailles,
        "comparaison_validation": comparaison,
        "test": m_test,
        "reference_majoritaire": m_ref,
    }
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump({"modele": final, "resume": resume}, OUT_DIR / "t1_bundle.joblib", compress=3)
    (OUT_DIR / "t1_resume.json").write_text(
        json.dumps(resume, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print(f"Test 2026 : F1 macro {m_test['f1_macro']:.4f} (référence {m_ref['f1_macro']:.4f})")


if __name__ == "__main__":
    main()
