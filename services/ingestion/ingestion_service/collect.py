"""Téléchargement des sources publiques dans data/raw, avec reprises et écriture atomique."""

import hashlib
import json
import logging
import os
import time
from datetime import UTC, datetime
from pathlib import Path

import httpx

RAW_DIR = Path(os.environ.get("RAW_DIR", "/app/data/raw"))
FIRST_YEAR = int(os.environ.get("FIRST_YEAR", "2023"))
HEADERS = {"User-Agent": "VulnPrioritization/2.0"}
NVD = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{}.json.gz"
KEEP = 5  # versions conservées de chaque source
log = logging.getLogger("collect")


def sources(stamp: str, incremental: bool) -> dict[str, str]:
    menaces = {
        f"epss_scores_{stamp}.csv.gz": "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
        f"cisa_kev_{stamp}.json": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    }
    if incremental:  # le flux « modified » couvre les 8 derniers jours
        return {f"nvdcve-2.0-modified_{stamp}.json.gz": NVD.format("modified"), **menaces}
    annees = range(FIRST_YEAR, datetime.now(UTC).year + 1)
    return {
        **{f"nvdcve-2.0-{a}_{stamp}.json.gz": NVD.format(a) for a in annees},
        **menaces,
        f"cwec_latest_{stamp}.xml.zip": "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip",
    }


def download(client: httpx.Client, url: str, dest: Path, attempts: int = 4) -> str:
    """Un téléchargement interrompu ne remplace jamais un fichier valide."""
    part = dest.with_name(dest.name + ".part")
    for attempt in range(attempts):
        try:
            h = hashlib.sha256()
            with client.stream("GET", url) as r:
                r.raise_for_status()
                with part.open("wb") as f:
                    for chunk in r.iter_bytes(65536):
                        f.write(chunk)
                        h.update(chunk)
            part.replace(dest)
            return h.hexdigest()
        except httpx.HTTPError as exc:
            part.unlink(missing_ok=True)
            if attempt == attempts - 1:
                raise
            log.warning("%s : essai %d échoué (%s)", dest.name, attempt + 1, exc)
            time.sleep(2**attempt)
    raise AssertionError("inatteignable")


def purge(raw_dir: Path) -> None:
    familles: dict[str, list[Path]] = {}
    for f in sorted(raw_dir.glob("*_*")):
        familles.setdefault(f.name.rsplit("_", 1)[0], []).append(f)
    for fichiers in familles.values():
        for ancien in fichiers[:-KEEP]:
            ancien.unlink()


def collect(incremental: bool) -> dict:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%d")
    manifest, failed = [], []
    with httpx.Client(timeout=120.0, follow_redirects=True, headers=HEADERS) as client:
        for filename, url in sources(stamp, incremental).items():
            dest = RAW_DIR / filename
            try:
                empreinte = download(client, url, dest)
                manifest.append(
                    {
                        "file": filename,
                        "url": url,
                        "size_mb": round(dest.stat().st_size / 2**20, 2),
                        "sha256": empreinte,
                        "downloaded_at_utc": datetime.now(UTC).isoformat(),
                    }
                )
            except Exception as exc:  # une source KO n'arrête pas les autres, mais le run finit en échec
                failed.append(f"{filename}: {exc}")
    (RAW_DIR / f"manifest_{stamp}.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    if failed:
        raise RuntimeError("Échec de téléchargement : " + " | ".join(failed))
    purge(RAW_DIR)
    return {"summary": f"files={len(manifest)}"}
