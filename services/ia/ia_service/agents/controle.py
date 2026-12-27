"""Contrôle de la synthèse du LLM : tout chiffre, identifiant ou décision doit figurer dans les faits."""

import re

_ID = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|CWE-\d+|GHSA(?:-[a-z0-9]{4}){3})\b", re.I)
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
_NOMBRE = re.compile(r"\d+(?:[.,]\d+)*")
_DECISIONS = ("Agir", "Surveiller de près", "Planifier")


def _nombres(texte: str) -> set[str]:
    trouves = set()
    for n in _NOMBRE.findall(_ID.sub(" ", texte)):
        n = n.replace(",", ".")
        if n.count(".") == 1:
            n = n.rstrip("0").rstrip(".")
        trouves.add(n)
    return trouves


def _mal_attribues(corps: str, faits: str) -> set[str]:
    """Chiffres présents dans les faits mais rattachés à la mauvaise CVE.

    Une phrase qui cite plusieurs CVE ne peut porter que des chiffres communs à toutes : sinon rien ne permet de
    vérifier lequel va avec laquelle.
    """
    par_cve: dict[str, set[str]] = {}
    generaux: set[str] = set()
    for ligne in faits.splitlines():
        cves = {i.upper() for i in _CVE.findall(ligne)}
        if len(cves) == 1:
            par_cve.setdefault(cves.pop(), set()).update(_nombres(ligne))
        elif not cves:
            generaux |= _nombres(ligne)
    specifiques = set().union(*par_cve.values())
    faux: set[str] = set()
    for phrase in re.split(r"(?<=[.!?])\s+|\n+", corps):
        cves = {i.upper() for i in _CVE.findall(phrase)}
        if cves:
            communs = set.intersection(*(par_cve.get(c, set()) for c in cves))
            faux |= (_nombres(phrase) & specifiques) - communs - generaux
    return faux


def anomalies(synthese: str, faits: str) -> list[str]:
    """Éléments de la synthèse absents des faits ; liste vide si elle est acceptable."""
    # Les numéros de liste « 1. » en début de ligne ne sont pas des affirmations
    corps = re.sub(r"(?m)^\s*\d+[.)]\s", "", synthese)
    problemes = sorted({i.upper() for i in _ID.findall(corps)} - {i.upper() for i in _ID.findall(faits)})
    problemes += sorted(_nombres(corps) - _nombres(faits))
    problemes += [f"{n} (attribué à la mauvaise CVE)" for n in sorted(_mal_attribues(corps, faits))]
    problemes += [x for x in _DECISIONS if f"« {x} »" in corps and x not in faits]
    if (
        re.search(r"exploit\w* (?:activement|réelle|confirmée)|dans (?:le catalogue )?(?:CISA )?KEV", corps)
        and not re.search(r"KEV depuis|dans le catalogue CISA KEV|dans CISA KEV|exploitées activement", faits)
        and not re.search(r"\b(?:pas|aucune?|absente|non|ni)\b", corps)
    ):
        problemes.append("exploitation non établie")
    if re.search(r"[\u3040-\u30ff\u4e00-\u9fff]", corps):
        problemes.append("caractères inattendus")
    return problemes
