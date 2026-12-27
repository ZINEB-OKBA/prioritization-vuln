"""Chargement PostgreSQL incrémental : seules les CVE nouvelles ou modifiées sont réécrites."""

import logging
from pathlib import Path

import pandas as pd
from sqlalchemy import Connection, delete, func, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from vpp_common.db import engine as get_engine
from vpp_common.models import Cve, CveCwe, CveProduct, CweCatalog

from ingestion_service.enrich import load_epss, load_kev
from ingestion_service.validation import split_valid

CVE_COLUMNS = [c.name for c in Cve.__table__.columns if c.name not in ("ingested_at", "updated_at")]
log = logging.getLogger("load")


def to_records(df: pd.DataFrame) -> list[dict]:
    return df.astype(object).where(df.notna(), None).to_dict(orient="records")


def prepare_cve(df: pd.DataFrame) -> pd.DataFrame:
    out = df.copy()
    for col in ("kev_date_added", "epss_date"):
        if col in out.columns:
            out[col] = pd.to_datetime(out[col], errors="coerce").dt.date
    for col in CVE_COLUMNS:
        if col not in out.columns:
            out[col] = None
    return out[CVE_COLUMNS]


def explode_links(df: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    vide = pd.DataFrame(columns=["cve_id", "cwe_id"]), pd.DataFrame(columns=["cve_id", "vendor", "product"])
    if df.empty:
        return vide
    cwe = df[["cve_id", "cwe_ids"]].dropna()
    cwe = cwe.assign(cwe_id=cwe.cwe_ids.str.split(";")).explode("cwe_id")
    cwe = cwe[cwe.cwe_id.str.startswith("CWE-")][["cve_id", "cwe_id"]].drop_duplicates()

    prod = df[["cve_id", "products"]].dropna()
    if prod.empty:  # pandas ne sait pas découper une colonne vide
        return cwe, vide[1]
    prod = prod.assign(p=prod.products.str.split(";")).explode("p")
    parts = prod.p.str.partition(":")
    prod = pd.DataFrame(
        {"cve_id": prod.cve_id, "vendor": parts[0], "product": parts[2].where(parts[2] != "", "?")}
    )
    return cwe, prod.dropna(subset=["vendor"]).drop_duplicates()


def changed_only(conn: Connection, df: pd.DataFrame) -> pd.DataFrame:
    """Écarte les CVE déjà en base avec la même date de modification."""
    known = {r.cve_id: r.last_modified for r in conn.execute(select(Cve.cve_id, Cve.last_modified))}
    masque = [known.get(i) != m for i, m in zip(df.cve_id, df.last_modified.tolist(), strict=True)]
    return df[masque]


def upsert_cves(conn: Connection, records: list[dict]) -> None:
    stmt = pg_insert(Cve)
    update_cols = {c: stmt.excluded[c] for c in CVE_COLUMNS if c != "cve_id"}
    conn.execute(
        stmt.on_conflict_do_update(index_elements=["cve_id"], set_={**update_cols, "updated_at": func.now()}),
        records,
    )


def load_cwe_catalog(conn: Connection, path: Path) -> int:
    cat = pd.read_parquet(path).rename(
        columns={"cwe_main": "cwe_id", "cwe_name": "name", "cwe_description": "description"}
    )
    cat = cat[["cwe_id", "name", "description"]].drop_duplicates("cwe_id")
    stmt = pg_insert(CweCatalog)
    conn.execute(
        stmt.on_conflict_do_update(
            index_elements=["cwe_id"],
            set_={"name": stmt.excluded.name, "description": stmt.excluded.description},
        ),
        to_records(cat),
    )
    return len(cat)


def refresh_threats(conn: Connection, raw_dir: Path) -> int:
    """Met à jour EPSS et KEV de toutes les CVE, y compris celles que le NVD n'a pas modifiées."""
    epss = load_epss(raw_dir)
    kev = load_kev(raw_dir)
    conn.execute(
        text("CREATE TEMP TABLE t_epss (cve_id text, score float8, pct float8, jour date) ON COMMIT DROP")
    )
    conn.execute(text("CREATE TEMP TABLE t_kev (cve_id text, ajout date, rancongiciel bool) ON COMMIT DROP"))
    raw = conn.connection.cursor()
    with raw.copy("COPY t_epss FROM STDIN") as copie:  # type: ignore[attr-defined]
        for ligne in epss.itertuples(index=False):
            copie.write_row(ligne)
    with raw.copy("COPY t_kev FROM STDIN") as copie:  # type: ignore[attr-defined]
        for ligne in kev[["cve_id", "kev_date_added", "kev_ransomware"]].itertuples(index=False):
            copie.write_row(ligne)
    n = conn.execute(
        text("""UPDATE cve c SET epss_score = t.score, epss_percentile = t.pct, epss_date = t.jour,
            updated_at = now()
        FROM t_epss t WHERE t.cve_id = c.cve_id
          AND (c.epss_score, c.epss_percentile, c.epss_date) IS DISTINCT FROM (t.score, t.pct, t.jour)""")
    ).rowcount
    n += conn.execute(
        text("""UPDATE cve c SET is_kev = t.cve_id IS NOT NULL, kev_date_added = t.ajout,
            kev_ransomware = coalesce(t.rancongiciel, false), updated_at = now()
        FROM cve c2 LEFT JOIN t_kev t ON t.cve_id = c2.cve_id WHERE c2.cve_id = c.cve_id
          AND (c.is_kev, c.kev_date_added, c.kev_ransomware) IS DISTINCT FROM
              (t.cve_id IS NOT NULL, t.ajout, coalesce(t.rancongiciel, false))""")
    ).rowcount
    return n


def load_dataset(clean_dir: Path, raw_dir: Path, chunk: int = 5000) -> dict:
    df = pd.read_parquet(clean_dir / "cve_enriched.parquet")
    rejected = pd.read_parquet(clean_dir / "cve_rejected.parquet", columns=["cve_id", "vuln_status"])
    retirees = rejected[rejected.vuln_status == "Rejected"].cve_id.tolist()
    n_ecrites, rejets = 0, []
    with get_engine().begin() as conn:  # une seule transaction : tout ou rien
        n_cat = load_cwe_catalog(conn, clean_dir / "cwe_catalog.parquet")
        df = changed_only(conn, df)
        cwe_links, prod_links = explode_links(df)
        cve_df = prepare_cve(df)
        for start in range(0, len(cve_df), chunk):
            records, invalides = split_valid(to_records(cve_df.iloc[start : start + chunk]))
            rejets += invalides
            if not records:
                continue
            ids = [r["cve_id"] for r in records]
            upsert_cves(conn, records)
            for model, links in ((CveCwe, cwe_links), (CveProduct, prod_links)):
                conn.execute(delete(model).where(model.cve_id.in_(ids)))  # type: ignore[attr-defined]
                lot = links[links.cve_id.isin(ids)]
                if len(lot):
                    conn.execute(pg_insert(model), to_records(lot))
            n_ecrites += len(records)
        # Rejetées après publication : conservées pour l'historique, mais signalées
        conn.execute(
            text(
                "UPDATE cve SET vuln_status = 'Rejected' WHERE cve_id = ANY(:r) AND vuln_status <> 'Rejected'"
            ),
            {"r": retirees},
        )
        n_menaces = refresh_threats(conn, raw_dir)
    for r in rejets[:20]:
        log.warning("Enregistrement rejeté : %s", r)
    return {
        "rows_written": n_ecrites,
        "summary": f"cve_ecrites={n_ecrites} invalides={len(rejets)} epss_kev_maj={n_menaces} cwe={n_cat}",
    }
