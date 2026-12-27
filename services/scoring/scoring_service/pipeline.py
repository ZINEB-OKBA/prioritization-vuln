from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

import pandas as pd
from sqlalchemy import insert, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from vpp_common.db import engine as get_engine
from vpp_common.models import FindingScore, IngestionRun, ScoreSnapshot, ScoringConfig

from scoring_service.engine import check_config, load_config, score_finding

QUERY = """
SELECT f.id AS finding_id, f.asset_id, f.cve_id, f.vuln_key, f.fixed_version, f.status,
       ac.name AS component, ac.version AS component_version,
       a.criticality, a.exposure, a.environment,
       c.cvss3_score, c.cvss4_score, c.cvss3_severity, c.epss_score, c.epss_percentile,
       coalesce(c.is_kev, false) AS is_kev, coalesce(c.kev_ransomware, false) AS ransomware,
       c.ssvc_exploitation, c.ssvc_technical_impact, coalesce(c.ref_has_exploit, false) AS ref_has_exploit
FROM finding f
JOIN asset a ON a.asset_id = f.asset_id
JOIN asset_component ac ON ac.id = f.component_id
LEFT JOIN cve c ON c.cve_id = f.cve_id
WHERE f.status NOT IN ('fixed', 'false_positive')
"""


def rank_metrics(
    df: pd.DataFrame, order_cols: list[str], ascending: list[bool], name: str
) -> tuple[dict, pd.DataFrame]:
    """Mesure où tombent les vulnérabilités KEV dans un classement donné."""
    ranked = df.sort_values(order_cols, ascending=ascending, na_position="last").reset_index(drop=True)
    ranked["position"] = range(1, len(ranked) + 1)
    kev_pos = ranked.loc[ranked.is_kev, "position"]
    top20 = ranked.head(20)
    return {
        "classement": name,
        "KEV dans le top 10": int((kev_pos <= 10).sum()),
        "KEV dans le top 20": int((kev_pos <= 20).sum()),
        "rang de la dernière KEV": int(kev_pos.max()) if len(kev_pos) else None,
        "top 20 : actifs Internet": int((top20.exposure == "internet").sum()),
        "top 20 : actifs isolés": int((top20.exposure == "isolated").sum()),
    }, ranked


def active_config(config_path: Path) -> dict:
    """La plus récente entre le fichier YAML et les versions enregistrées depuis l'interface."""
    cfg = load_config(config_path)
    with get_engine().connect() as conn:
        saved = conn.execute(
            select(ScoringConfig.config).order_by(ScoringConfig.version.desc()).limit(1)
        ).scalar()
    return check_config(saved) if saved and saved["version"] >= cfg["version"] else cfg


def run_scoring(config_path: Path, report_path: Path) -> dict:
    cfg = active_config(config_path)
    engine = get_engine()
    df = pd.read_sql(text(QUERY), engine)
    if df.empty:
        raise ValueError("Aucun finding à scorer : lancer d'abord l'inventaire et la correspondance OSV")

    with engine.begin() as conn:
        run_id = conn.execute(
            pg_insert(IngestionRun)
            .values(source=f"scoring:v{cfg['version']}", rows_in=len(df))
            .returning(IngestionRun.id)
        ).scalar_one()

    status, msg = "success", ""
    try:
        results = [score_finding(row, cfg) for row in df.to_dict(orient="records")]
        rows = []
        for fid, r in zip(df.finding_id, results, strict=True):
            d = r.to_dict()
            d["finding_id"] = int(fid)
            rows.append(d)

        with engine.begin() as conn:
            stmt = pg_insert(FindingScore)
            cols = [k for k in rows[0] if k != "finding_id"]
            set_ = {c: stmt.excluded[c] for c in cols}
            set_["computed_at"] = datetime.now(UTC)
            conn.execute(stmt.on_conflict_do_update(index_elements=["finding_id"], set_=set_), rows)

            conn.execute(
                text(
                    "DELETE FROM finding_score s USING finding f WHERE f.id = s.finding_id "
                    "AND f.status IN ('fixed', 'false_positive')"
                )
            )
            counts = Counter(zip(df.asset_id, (r.decision for r in results), strict=True))
            conn.execute(
                insert(ScoreSnapshot),
                [
                    {"run_id": run_id, "asset_id": a, "decision": d, "total": n}
                    for (a, d), n in counts.items()
                ],
            )

        # Évaluation : notre classement contre les références
        df["decision_rank"] = [r.decision_rank for r in results]
        df["decision_label"] = [r.decision_label for r in results]
        df["score"] = [r.score for r in results]
        df["rule_id"] = [r.rule_id for r in results]

        m_ours, ranked = rank_metrics(
            df, ["decision_rank", "score"], [True, False], "Notre moteur (SSVC + score)"
        )
        m_cvss, _ = rank_metrics(df, ["cvss3_score"], [False], "CVSS seul")
        m_epss, _ = rank_metrics(df, ["epss_score"], [False], "EPSS seul")

        # Variante « à l'aveugle » : on cache KEV et SSVC au moteur
        blind_ctx = df.assign(is_kev=False, ssvc_exploitation=None, ransomware=False).to_dict(
            orient="records"
        )
        blind = [score_finding(c, cfg) for c in blind_ctx]
        df["blind_rank"] = [r.decision_rank for r in blind]
        df["blind_score"] = [r.score for r in blind]
        m_blind, _ = rank_metrics(
            df, ["blind_rank", "blind_score"], [True, False], "Notre moteur sans KEV ni SSVC (à l'aveugle)"
        )
        metrics = pd.DataFrame([m_ours, m_blind, m_cvss, m_epss])

        dist = df.groupby(["decision_rank", "decision_label"]).size().reset_index(name="nb")
        by_asset = pd.crosstab(df.asset_id, df.decision_label)
        top = ranked.head(15)[
            [
                "position",
                "asset_id",
                "vuln_key",
                "component",
                "component_version",
                "decision_label",
                "score",
                "cvss3_score",
                "epss_percentile",
                "is_kev",
                "fixed_version",
            ]
        ]

        report = [
            "# Priorisation des vulnérabilités",
            "",
            f"Configuration : version {cfg['version']} · {len(df)} vulnérabilités ouvertes "
            f"· calculé le {datetime.now(UTC):%Y-%m-%d %H:%M} UTC",
            "",
            "## Répartition par décision",
            "",
            dist[["decision_label", "nb"]].to_markdown(index=False),
            "",
            "## Décisions par actif",
            "",
            by_asset.to_markdown(),
            "",
            "## Top 15 à traiter",
            "",
            top.to_markdown(index=False),
            "",
            "## Comparaison avec des classements de référence",
            "",
            "Plus la dernière vulnérabilité KEV arrive tôt, moins il faut de corrections pour "
            "couvrir toutes les failles réellement exploitées.",
            "",
            metrics.to_markdown(index=False),
            "",
            "Attention : KEV est une entrée du moteur complet, sa première ligne est donc favorisée "
            "par construction. La ligne « à l'aveugle » est la comparaison équitable avec CVSS seul "
            "et EPSS seul.",
            "",
        ]
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text("\n".join(report), encoding="utf-8")

        msg = f"scored={len(rows)} " + ", ".join(
            f"{lab}={n}" for lab, n in zip(dist.decision_label, dist.nb, strict=True)
        )
        summary = {
            "run_id": run_id,
            "scored": len(rows),
            "decisions": {label: int(n) for label, n in zip(dist.decision_label, dist.nb, strict=True)},
            "metrics": metrics.to_dict(orient="records"),
            "report": str(report_path),
        }
    except Exception as exc:
        status, msg = "failed", f"{type(exc).__name__}: {exc}"[:2000]
        raise
    finally:
        with engine.begin() as conn:
            conn.execute(
                update(IngestionRun)
                .where(IngestionRun.id == run_id)
                .values(
                    status=status,
                    rows_written=len(df) if status == "success" else 0,
                    message=msg,
                    finished_at=datetime.now(UTC),
                )
            )

    return summary
