import gzip
import json
import re
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

import pandas as pd


def latest_file(raw_dir: Path, pattern: str) -> Path:
    files = sorted(raw_dir.glob(pattern))
    if not files:
        raise FileNotFoundError(
            f"Aucun fichier pour {pattern} dans {raw_dir} : lancer /ingestion/collect d'abord"
        )
    return files[-1]


def load_epss(raw_dir: Path) -> pd.DataFrame:
    path = latest_file(raw_dir, "epss_scores_*.csv.gz")
    df = pd.read_csv(path, compression="gzip", comment="#")
    df = df.rename(columns={"cve": "cve_id", "epss": "epss_score", "percentile": "epss_percentile"})
    with gzip.open(path, "rt", encoding="utf-8") as f:
        m = re.search(r"score_date:(\d{4}-\d{2}-\d{2})", f.readline())
    df["epss_date"] = m.group(1) if m else None
    return df[["cve_id", "epss_score", "epss_percentile", "epss_date"]]


def load_kev(raw_dir: Path) -> pd.DataFrame:
    data = json.loads(latest_file(raw_dir, "cisa_kev_*.json").read_text(encoding="utf-8"))
    return pd.DataFrame(
        [
            {
                "cve_id": v["cveID"],
                "is_kev": True,
                "kev_date_added": v.get("dateAdded"),
                "kev_ransomware": v.get("knownRansomwareCampaignUse") == "Known",
            }
            for v in data.get("vulnerabilities", [])
        ]
    )


def load_cwe_catalog(raw_dir: Path) -> pd.DataFrame:
    with zipfile.ZipFile(latest_file(raw_dir, "cwec_latest_*.xml.zip")) as zf:
        xml_name = [n for n in zf.namelist() if n.endswith(".xml")][0]
        with zf.open(xml_name) as f:
            root = ET.parse(f).getroot()  # noqa: S314 - fichier officiel MITRE

    ns_uri = root.tag.split("}")[0].strip("{") if "}" in root.tag else ""
    ns = {"cwe": ns_uri} if ns_uri else {}
    prefix = "cwe:" if ns_uri else ""

    rows = []
    for w in root.findall(f".//{prefix}Weakness", ns):
        desc_el = w.find(f"{prefix}Description", ns)
        rows.append(
            {
                "cwe_main": f"CWE-{w.attrib['ID']}",
                "cwe_name": w.attrib.get("Name", ""),
                "cwe_description": " ".join(desc_el.itertext()).strip() if desc_el is not None else "",
            }
        )
    if not rows:
        raise ValueError(f"Aucune faiblesse CWE extraite (root tag: {root.tag})")
    return pd.DataFrame(rows)


def enrich_dataset(clean_src: Path, raw_dir: Path, clean_dir: Path) -> dict:
    df = pd.read_parquet(clean_src)
    df = df.merge(load_epss(raw_dir), on="cve_id", how="left")

    df = df.merge(load_kev(raw_dir), on="cve_id", how="left")
    df["is_kev"] = df["is_kev"].eq(True)
    df["kev_ransomware"] = df["kev_ransomware"].eq(True)

    cwe_df = load_cwe_catalog(raw_dir)
    clean_dir.mkdir(parents=True, exist_ok=True)
    cwe_df.to_parquet(clean_dir / "cwe_catalog.parquet", index=False)
    df = df.merge(cwe_df[["cwe_main", "cwe_name"]], on="cwe_main", how="left")

    df.to_parquet(clean_dir / "cve_enriched.parquet", index=False)
    return {
        "rows": len(df),
        "kev": int(df["is_kev"].sum()),
        "summary": f"enrich={len(df)} kev={int(df['is_kev'].sum())}",
    }
