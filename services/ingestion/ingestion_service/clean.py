import hashlib
import re
from pathlib import Path

import pandas as pd

CVE_ID_RE = r"^CVE-\d{4}-\d{4,}$"
SEVERITIES = {"NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"}


def severity_from_score(score):
    if pd.isna(score):
        return None
    if score == 0:
        return "NONE"
    if score < 4:
        return "LOW"
    if score < 7:
        return "MEDIUM"
    if score < 9:
        return "HIGH"
    return "CRITICAL"


def normalize_text(s):
    if not isinstance(s, str):
        return None
    return re.sub(r"\s+", " ", s).strip()


def normalize_product(token):
    token = token.strip().lower()
    return re.sub(r"[\s\-]+", "_", token)


def products_column(row):
    if isinstance(row["cpe_products"], str) and row["cpe_products"]:
        items = [p.split(":", 1)[1] for p in row["cpe_products"].split(";")]
        return ";".join(sorted({normalize_product(p) for p in items})), "cpe_nvd"
    if isinstance(row["affected_products"], str) and row["affected_products"]:
        items = row["affected_products"].split(";")
        return ";".join(sorted({normalize_product(p) for p in items})), "cna_affected"
    return None, None


def clean_dataset(src: Path, out_dir: Path, report: Path) -> dict:
    df = pd.read_parquet(src).reset_index(drop=True)
    log = ["# Journal de nettoyage", "", f"Lignes en entrée : {len(df)}", ""]
    rejected: list[pd.DataFrame] = []

    def drop(mask, reason):
        nonlocal df
        n = int(mask.sum())
        if n:
            r = df[mask].copy()
            r["reject_reason"] = reason
            rejected.append(r)
            df = df[~mask]
        log.append(f"- {reason} : {n} lignes retirées")

    # R1 – Doublons d'identifiant (garde la version la plus récemment modifiée)
    df = df.sort_values("last_modified")
    drop(df.duplicated("cve_id", keep="last"), "R1 doublon de cve_id")

    # R2 – Identifiant mal formé
    drop(~df.cve_id.str.match(CVE_ID_RE), "R2 cve_id mal formé")

    # R3 – CVE rejetées par le CVE Program
    drop(df.vuln_status == "Rejected", "R3 statut Rejected")

    # R4 – Pas de description anglaise exploitable
    df["description_en"] = df["description_en"].map(normalize_text)
    drop(
        df.description_en.isna() | (df.description_en.str.len() < 20),
        "R4 description absente ou < 20 caractères",
    )

    # R5 – Dates en UTC + cohérence
    df["published"] = pd.to_datetime(df["published"], utc=True)
    df["last_modified"] = pd.to_datetime(df["last_modified"], utc=True)
    drop(df.published.isna(), "R5 date de publication illisible")
    bad_dates = df.last_modified < df.published
    log.append(f"- R5b last_modified < published : {int(bad_dates.sum())} lignes (gardées, signalées)")
    df["flag_dates_incoherentes"] = bad_dates
    df["published_year"] = df.published.dt.year

    # R6 – Score CVSS v3 unifié : NIST (Primary) d'abord, sinon CNA (Secondary)
    def pick(row):
        for v in ("v31", "v30"):
            if row[f"{v}_source_type"] == "Primary" and pd.notna(row[f"{v}_score"]):
                return row[f"{v}_score"], row[f"{v}_severity"], row[f"{v}_vector"], "nvd"
        for v in ("v31", "v30"):
            if pd.notna(row[f"{v}_score"]):
                return row[f"{v}_score"], row[f"{v}_severity"], row[f"{v}_vector"], "cna"
        return None, None, None, None

    champs = [f"{v}_{c}" for v in ("v31", "v30") for c in ("source_type", "score", "severity", "vector")]
    picked = pd.DataFrame([pick(r) for r in df[champs].to_dict("records")], index=df.index)
    picked.columns = ["cvss3_score", "cvss3_severity", "cvss3_vector", "cvss3_source"]
    df = pd.concat([df, picked], axis=1)
    out_of_range = df.cvss3_score.notna() & ~df.cvss3_score.between(0, 10)
    df.loc[out_of_range, ["cvss3_score", "cvss3_severity", "cvss3_vector", "cvss3_source"]] = None
    log.append(f"- R6 score CVSS hors [0, 10] mis à vide : {int(out_of_range.sum())}")
    bad_sev = df.cvss3_score.notna() & ~df.cvss3_severity.isin(SEVERITIES)
    df.loc[bad_sev, "cvss3_severity"] = df.loc[bad_sev, "cvss3_score"].map(severity_from_score)
    log.append(f"- R6b sévérité recalculée depuis le score : {int(bad_sev.sum())}")
    df["cvss3_missing"] = df.cvss3_score.isna()
    df["has_nvd_analysis"] = df.cvss3_source.eq("nvd")
    df = df.rename(columns={"v40_score": "cvss4_score", "v40_severity": "cvss4_severity"})

    # R7 – CWE : liste propre + CWE principale
    cwe_lists = df.cwe_ids.fillna("").str.split(";")
    real_cwes = cwe_lists.map(lambda ids: [c for c in ids if c.startswith("CWE-")])
    df["cwe_main"] = real_cwes.map(lambda ids: ids[0] if ids else None)
    df["cwe_count"] = real_cwes.map(len)
    log.append(f"- R7 CVE sans CWE exploitable : {int(df.cwe_main.isna().sum())}")

    # R8 – Produits normalisés (CPE NIST sinon déclaration du CNA)
    prod = pd.DataFrame(
        [products_column(r) for r in df[["cpe_products", "affected_products"]].to_dict("records")],
        index=df.index,
    )
    prod.columns = ["products", "products_source"]
    df = pd.concat([df, prod], axis=1)
    log.append(f"- R8 CVE sans aucun produit identifiable : {int(df.products.isna().sum())}")

    # R9 – Drapeaux et groupes de descriptions identiques (évite la fuite train/test)
    df["is_disputed"] = df.cve_tags.fillna("").str.contains("disputed") | df.description_en.str.startswith(
        "** DISPUTED"
    )
    df["desc_group"] = df.description_en.str.lower().map(
        lambda s: hashlib.md5(s.encode(), usedforsecurity=False).hexdigest()[:12]
    )
    n_dup = df.desc_group.duplicated(keep=False).sum()
    log.append(f"- R9 CVE partageant une description identique (gardées, groupées) : {int(n_dup)}")

    keep = [
        "cve_id",
        "published",
        "published_year",
        "last_modified",
        "vuln_status",
        "source_identifier",
        "description_en",
        "is_disputed",
        "desc_group",
        "cvss3_score",
        "cvss3_severity",
        "cvss3_vector",
        "cvss3_source",
        "cvss3_missing",
        "has_nvd_analysis",
        "cvss4_score",
        "cvss4_severity",
        "cwe_ids",
        "cwe_main",
        "cwe_count",
        "products",
        "products_source",
        "n_cpe_match",
        "ssvc_exploitation",
        "ssvc_automatable",
        "ssvc_technical_impact",
        "n_references",
        "ref_has_exploit",
        "ref_has_patch",
        "ref_has_vendor_advisory",
        "flag_dates_incoherentes",
        "source_file",
    ]
    df = df[keep].sort_values("cve_id").reset_index(drop=True)

    out_dir.mkdir(parents=True, exist_ok=True)
    df.to_parquet(out_dir / "cve_clean.parquet", index=False)
    rejets = pd.concat(rejected) if rejected else df.head(0).assign(reject_reason=None)
    rejets.to_parquet(out_dir / "cve_rejected.parquet", index=False)

    log += [
        "",
        f"Lignes en sortie : {len(df)}",
        "",
        "## Contrôles finaux",
        f"- cve_id uniques : {df.cve_id.is_unique}",
        f"- Score v3 présent : {100 * (~df.cvss3_missing).mean():.1f} %",
        f"- Sans score v3 : {int(df.cvss3_missing.sum())}",
        "",
        "Répartition des sévérités :",
        "",
        df.cvss3_severity.value_counts(dropna=False).to_markdown(),
    ]
    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text("\n".join(log), encoding="utf-8")
    return {"rows": len(df), "summary": f"clean={len(df)}"}
