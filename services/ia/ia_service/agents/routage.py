"""Compréhension de la question : entités citées, intentions, agents à solliciter."""

import re
import unicodedata
from dataclasses import dataclass, field

ANALYSTE, MENACE, PRIORISATION = "analyste", "threat_intelligence", "priorisation"

# Intention -> agents sollicités
AGENTS = {
    "recherche": [ANALYSTE, MENACE],
    "severite": [ANALYSTE],
    "menace": [MENACE],
    "priorisation": [PRIORISATION],
    "actif": [PRIORISATION, MENACE],
    "explication": [PRIORISATION, ANALYSTE],
    "documentation": [ANALYSTE],
}

_CVE = re.compile(r"\bcve[-\s_]?(\d{4})[-\s_](\d{4,})\b", re.I)
_CWE = re.compile(r"\bcwe[-\s_]?(\d{1,4})\b", re.I)

_MOTS = {
    "severite": r"severite|gravite|\bclasses?\b|classification|classe[er]?\b|cvss",
    "menace": r"epss|\bkev\b|exploit|menace|threat|ransomware|rancongiciel|attaqu",
    "priorisation": r"priorit|prioris|urgen|traiter|corriger|en premier|d'abord|ordre|top \d|agir|remediation|mise a jour",
    "explication": r"pourquoi|explique|justifi|raison|par rapport|compar|plutot que|difference| vs ",
    "documentation": r"qu'est[- ]ce|c'est quoi|definition|comment (?:se |s')?(?:proteg|preven|evit|corrig)|"
    r"bonnes pratiques|faiblesse|\bcwe\b|injection|debordement|overflow|\bxss\b|\bcsrf\b|deserialis",
}
_ECRITURE = re.compile(
    r"^(?:(?:peux|pourrais|veux)[- ]tu |merci de |il faut )?"
    r"(?:supprim|efface|modifi|ajoute|cree|change|desactiv|marque|met(?:s|tre)? .{0,40}(?:statut|critic|expos))"
)


@dataclass
class Demande:
    question: str
    cves: list[str] = field(default_factory=list)
    cwes: list[str] = field(default_factory=list)
    actifs: list[str] = field(default_factory=list)
    intentions: list[str] = field(default_factory=list)
    agents: list[str] = field(default_factory=list)
    ecriture: bool = False
    contexte_repris: bool = False


def normaliser(texte: str) -> str:
    sans_accent = unicodedata.normalize("NFKD", texte.replace("’", "'")).encode("ascii", "ignore").decode()
    return re.sub(r"\s+", " ", sans_accent.lower()).strip()


def _actifs_cites(q: str, actifs: dict[str, str]) -> list[str]:
    """Actifs dont l'identifiant ou le nom figure dans la question, dans l'ordre d'apparition."""
    q_ = re.sub(r"[^a-z0-9]+", " ", q)
    trouves: dict[str, int] = {}
    for asset_id, nom in actifs.items():
        for forme in (asset_id, nom):
            f = re.sub(r"[^a-z0-9]+", " ", normaliser(forme)).strip()
            position = f" {q_} ".find(f" {f} ")
            if f and position >= 0:
                trouves[asset_id] = min(position, trouves.get(asset_id, position))
    return sorted(trouves, key=lambda a: trouves[a])


def comprendre(question: str, actifs: dict[str, str], contexte: dict | None = None) -> Demande:
    q = normaliser(question)
    d = Demande(
        question=question,
        cves=list(dict.fromkeys(f"CVE-{a}-{n}" for a, n in _CVE.findall(question)))[:4],
        cwes=list(dict.fromkeys(f"CWE-{n}" for n in _CWE.findall(question)))[:4],
        actifs=_actifs_cites(q, actifs)[:4],
        ecriture=bool(_ECRITURE.search(q)),
    )
    # « et sa sévérité ? », « pourquoi ? » : la question s'appuie sur l'échange précédent
    if contexte and not (d.cves or d.actifs or d.cwes):
        reference = re.search(r"\b(?:sa|son|ses|elle|il|la|le|cette|cet|celle-ci|celui-ci)\b", q)
        if len(q.split()) <= 12 and (reference or q.startswith(("pourquoi", "et "))):
            d.cves, d.actifs = contexte.get("cves", [])[:4], contexte.get("actifs", [])[:4]
            d.contexte_repris = bool(d.cves or d.actifs)

    mots = [i for i, motif in _MOTS.items() if re.search(motif, q)]
    if (
        len(d.cves) >= 2
        or len(d.actifs) >= 2
        or ("explication" in mots and (d.cves or "priorisation" in mots))
    ):
        d.intentions = ["explication"]
        if d.actifs and not d.cves:
            d.intentions = ["priorisation"]
        elif "severite" in mots and set(mots) <= {"severite", "explication"}:
            d.intentions = ["severite"]
    elif d.cves:
        d.intentions = [i for i in mots if i in ("severite", "menace", "priorisation")] or ["recherche"]
    elif d.actifs:
        d.intentions = ["priorisation"] if mots == ["priorisation"] else ["actif"]
    elif d.cwes or "documentation" in mots:
        d.intentions = ["documentation"]
    elif "priorisation" in mots:
        d.intentions = ["priorisation"]
    elif "menace" in mots:
        d.intentions = ["menace"]
    elif "severite" in mots:
        d.intentions = ["severite"]
    choisir_agents(d)
    return d


def choisir_agents(d: Demande) -> None:
    d.agents = list(dict.fromkeys(a for i in d.intentions for a in AGENTS[i]))
