"""RAG : préparation des documents, embeddings, stockage pgvector et recherche."""

import hashlib
import re
import threading
import xml.etree.ElementTree as ET
import zipfile
from functools import lru_cache
from pathlib import Path
from typing import Any

from sqlalchemy import delete, func, tuple_
from sqlalchemy.dialects.postgresql import insert as pg_insert
from vpp_common.db import chunks, engine, fetch
from vpp_common.models import Document

from ia_service.config import settings
from ia_service.glossaire import en_anglais

TAILLE = 900  # caractères par unité : tient largement dans les 512 jetons du modèle
SEUIL = 0.82  # similarité cosinus minimale : e5 donne plus de 0,7 même à des textes sans rapport
_verrou = threading.Lock()


@lru_cache(maxsize=1)
def _modele() -> Any:
    import torch
    from sentence_transformers import SentenceTransformer

    torch.set_num_threads(4)
    return SentenceTransformer(settings.embedding_model, device="cpu")


def embed(textes: list[str], prefixe: str) -> list[list[float]]:
    """e5 attend « query: » pour les questions et « passage: » pour les documents."""
    with _verrou:
        vecteurs = _modele().encode(
            [f"{prefixe}: {t}" for t in textes], normalize_embeddings=True, batch_size=32
        )
    return vecteurs.tolist()


def decouper(texte: str, taille: int = TAILLE) -> list[str]:
    """Découpe aux fins de phrase ; une phrase trop longue est coupée aux espaces."""
    phrases: list[str] = []
    for p in re.split(r"(?<=[.!?])\s+", re.sub(r"\s+", " ", texte).strip()):
        while len(p) > taille:
            coupe = p.rfind(" ", 0, taille)
            coupe = coupe if coupe > 0 else taille
            phrases.append(p[:coupe])
            p = p[coupe:].strip()
        phrases.append(p)
    morceaux, courant = [], ""
    for p in phrases:
        if courant and len(courant) + len(p) + 1 > taille:
            morceaux.append(courant)
            courant = p
        else:
            courant = f"{courant} {p}".strip()
    return [*morceaux, courant] if courant else morceaux


def _texte(el: ET.Element | None) -> str:
    return " ".join(" ".join(el.itertext()).split()) if el is not None else ""


def documents_cwe(raw_dir: Path) -> list[dict]:
    """Une fiche par faiblesse : définition, conséquences et mesures de protection du catalogue MITRE."""
    archives = sorted(raw_dir.glob("cwec_latest_*.xml.zip"))
    if not archives:
        return []
    with (
        zipfile.ZipFile(archives[-1]) as zf,
        zf.open(next(n for n in zf.namelist() if n.endswith(".xml"))) as f,
    ):
        root = ET.parse(f).getroot()  # noqa: S314 - fichier officiel MITRE
    ns = {"c": root.tag.split("}")[0].strip("{")}
    docs = []
    for w in root.findall(".//c:Weakness", ns):
        if w.attrib.get("Status") == "Deprecated":
            continue
        ref, nom = f"CWE-{w.attrib['ID']}", w.attrib.get("Name", "")
        consequences = []
        for c in w.findall("c:Common_Consequences/c:Consequence", ns):
            impacts = ", ".join(_texte(i) for i in c.findall("c:Impact", ns))
            consequences.append(f"{impacts}. {_texte(c.find('c:Note', ns))}".strip())
        mesures = [
            _texte(m.find("c:Description", ns)) for m in w.findall("c:Potential_Mitigations/c:Mitigation", ns)
        ]
        sections = [
            (
                "définition",
                f"{_texte(w.find('c:Description', ns))} {_texte(w.find('c:Extended_Description', ns))}",
            ),
            ("conséquences", " ".join(consequences)),
            ("mesures de protection", " ".join(m if m.endswith(".") else m + "." for m in mesures if m)),
        ]
        n = 0
        for section, texte in sections:
            for morceau in decouper(texte):
                docs.append(
                    {
                        "source": "cwe",
                        "ref": ref,
                        "chunk": n,
                        "title": f"{ref} {nom} ({section})",
                        "content": morceau,
                        "url": f"https://cwe.mitre.org/data/definitions/{ref[4:]}.html",
                    }
                )
                n += 1
    return docs


def documents_cve() -> list[dict]:
    """CVE utiles à l'organisation : celles de l'inventaire et celles exploitées activement (KEV)."""
    rows = fetch("""SELECT cve_id, description_en, cwe_main FROM cve
        WHERE is_kev OR cve_id IN (SELECT cve_id FROM finding)""")
    return [
        {
            "source": "cve",
            "ref": r["cve_id"],
            "chunk": n,
            "title": f"{r['cve_id']} ({r['cwe_main'] or 'CWE inconnue'})",
            "content": m,
            "url": f"https://nvd.nist.gov/vuln/detail/{r['cve_id']}",
        }
        for r in rows
        for n, m in enumerate(decouper(r["description_en"]))
    ]


def indexer(stop: threading.Event | None = None) -> dict[str, int]:
    """Index incrémental : seuls les textes nouveaux ou modifiés passent dans le modèle."""
    docs = documents_cwe(settings.data_dir / "raw") + documents_cve()
    for d in docs:
        d["content_hash"] = hashlib.sha256(
            f"{settings.embedding_model}|{d['title']}|{d['content']}".encode()
        ).hexdigest()[:32]
    connus = {
        (r["source"], r["ref"], r["chunk"]): r["content_hash"]
        for r in fetch("SELECT source, ref, chunk, content_hash FROM document")
    }
    a_faire = [d for d in docs if connus.get((d["source"], d["ref"], d["chunk"])) != d["content_hash"]]
    for lot in chunks(a_faire, 64):
        if stop and stop.is_set():
            return {"documents": len(docs), "indexes": 0, "retires": 0}
        vecteurs = embed([f"{d['title']}. {d['content']}" for d in lot], "passage")
        stmt = pg_insert(Document)
        maj = {c: stmt.excluded[c] for c in ("title", "content", "url", "content_hash", "embedding")}
        with engine().begin() as conn:
            conn.execute(
                stmt.on_conflict_do_update(constraint="uq_document", set_={**maj, "indexed_at": func.now()}),
                [{**d, "embedding": v} for d, v in zip(lot, vecteurs, strict=True)],
            )
    # Une source vide (catalogue pas encore téléchargé) ne fait rien supprimer
    presentes = {d["source"] for d in docs}
    actuels = {(d["source"], d["ref"], d["chunk"]) for d in docs}
    perimes = [c for c in connus if c[0] in presentes and c not in actuels]
    for lot in chunks(perimes, 1000):
        with engine().begin() as conn:
            conn.execute(
                delete(Document).where(tuple_(Document.source, Document.ref, Document.chunk).in_(lot))
            )
    return {"documents": len(docs), "indexes": len(a_faire), "retires": len(perimes)}


def rechercher(
    question: str,
    k: int = 4,
    source: str | None = None,
    refs: list[str] | None = None,
    eng: Any = None,
    seuil: float = SEUIL,
) -> list[dict]:
    """Passages les plus proches ; `refs` limite la recherche à des fiches précises."""
    q = "[" + ",".join(f"{x:.6f}" for x in embed([en_anglais(question)], "query")[0]) + "]"
    # Avec un filtre, le parcours de l'index HNSW continue jusqu'à trouver assez de résultats
    rows = fetch(
        """WITH reglage AS MATERIALIZED (SELECT set_config('hnsw.iterative_scan', 'strict_order', true))
        SELECT d.source, d.ref, d.title, d.content, d.url, 1 - (d.embedding <=> CAST(:q AS vector)) AS similarite
        FROM reglage, document d
        WHERE (CAST(:s AS text) IS NULL OR d.source = :s) AND (CAST(:r AS text[]) IS NULL OR d.ref = ANY(:r))
        ORDER BY d.embedding <=> CAST(:q AS vector) LIMIT :k""",
        eng,
        q=q,
        s=source,
        r=refs,
        k=k,
    )
    return [r for r in rows if refs or r["similarite"] >= seuil]
