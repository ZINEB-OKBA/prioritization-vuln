import gzip
import re
from pathlib import Path

import ijson
import pandas as pd

CVSS_KEYS = {"cvssMetricV40": "v40", "cvssMetricV31": "v31", "cvssMetricV30": "v30", "cvssMetricV2": "v2"}
CPE_RE = re.compile(r"^cpe:2\.3:([aho]):([^:]+):([^:]+):")


def pick_metric(entries):
    if not entries:
        return None
    primary = [e for e in entries if e.get("type") == "Primary"]
    return (primary or entries)[0]


def cvss_fields(metrics, key, prefix):
    m = pick_metric(metrics.get(key, []))
    if m is None:
        return {
            f"{prefix}_score": None,
            f"{prefix}_severity": None,
            f"{prefix}_vector": None,
            f"{prefix}_source_type": None,
        }
    data = m.get("cvssData", {})
    severity = data.get("baseSeverity") or m.get("baseSeverity")
    return {
        f"{prefix}_score": float(data["baseScore"]) if data.get("baseScore") is not None else None,
        f"{prefix}_severity": severity,
        f"{prefix}_vector": data.get("vectorString"),
        f"{prefix}_source_type": m.get("type"),
    }


def extract_cwes(weaknesses):
    primary: list[str] = []
    other: list[str] = []
    for w in weaknesses or []:
        vals = [d["value"] for d in w.get("description", []) if d.get("lang") == "en"]
        (primary if w.get("type") == "Primary" else other).extend(vals)
    return sorted(set(primary or other))


def extract_cpes(configurations):
    products, n_match = set(), 0
    for conf in configurations or []:
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                n_match += 1
                if not m.get("vulnerable", False):
                    continue
                g = CPE_RE.match(m.get("criteria", ""))
                if g:
                    part, vendor, product = g.groups()
                    products.add(f"{part}:{vendor}:{product}")
    return n_match, sorted(products)


def extract_affected(affected):
    out = set()
    for a in affected or []:
        for d in a.get("affectedData", []):
            v, p = d.get("vendor"), d.get("product")
            if v or p:
                out.add(f"{v or '?'}:{p or '?'}")
    return sorted(out)


def extract_ssvc(metrics):
    entries = metrics.get("ssvcV203", [])
    if not entries:
        return {"ssvc_exploitation": None, "ssvc_automatable": None, "ssvc_technical_impact": None}
    opts = {}
    for o in entries[0].get("ssvcData", {}).get("options", []):
        opts.update(o)
    return {
        "ssvc_exploitation": opts.get("exploitation"),
        "ssvc_automatable": opts.get("automatable"),
        "ssvc_technical_impact": opts.get("technicalImpact"),
    }


def flatten(cve, file_name):
    metrics = cve.get("metrics", {})
    desc_en = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), None)
    refs = cve.get("references", [])
    ref_tags = {t for r in refs for t in r.get("tags", [])}
    n_cpe_match, cpe_products = extract_cpes(cve.get("configurations"))

    row = {
        "cve_id": cve["id"],
        "source_identifier": cve.get("sourceIdentifier"),
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "vuln_status": cve.get("vulnStatus"),
        "cve_tags": ";".join(t for tag in cve.get("cveTags", []) for t in tag.get("tags", [])) or None,
        "description_en": desc_en,
        "cwe_ids": ";".join(extract_cwes(cve.get("weaknesses"))) or None,
        "n_cpe_match": n_cpe_match,
        "cpe_products": ";".join(cpe_products) or None,
        "affected_products": ";".join(extract_affected(cve.get("affected"))) or None,
        "n_references": len(refs),
        "ref_has_exploit": "Exploit" in ref_tags,
        "ref_has_patch": "Patch" in ref_tags,
        "ref_has_vendor_advisory": "Vendor Advisory" in ref_tags,
        "source_file": file_name,
    }
    for key, prefix in CVSS_KEYS.items():
        row.update(cvss_fields(metrics, key, prefix))
    row.update(extract_ssvc(metrics))
    return row


def flatten_files(files: list[Path], out: Path, first_year: int = 0) -> int:
    """first_year écarte les CVE antérieures au périmètre (le flux « modified » couvre toutes les années)."""
    rows = []
    for path in files:
        opener = gzip.open if path.suffix == ".gz" else open  # les flux NVD sont compressés
        with opener(path, "rb") as f:
            for wrapper in ijson.items(f, "vulnerabilities.item", use_float=True):
                if int(wrapper["cve"]["id"].split("-")[1]) >= first_year:
                    rows.append(flatten(wrapper["cve"], path.name))
    df = pd.DataFrame(rows)
    out.parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(out, index=False)
    return len(df)
