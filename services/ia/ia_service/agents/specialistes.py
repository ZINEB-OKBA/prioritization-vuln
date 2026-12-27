"""Les trois agents spécialisés.

Chacun consulte la plateforme et renvoie des faits vérifiables, un texte composé à partir de ces
faits et ses sources. Aucun n'écrit en base et aucun ne laisse le modèle de langage fournir un chiffre.
"""

from datetime import date, datetime
from typing import Any

from ia_service.agents import outils
from ia_service.agents.routage import ANALYSTE, MENACE, PRIORISATION, Demande

SEVERITES = {"CRITICAL": "Critique", "HIGH": "Élevée", "MEDIUM": "Moyenne", "LOW": "Faible", "NONE": "Nulle"}
CRITICITES = {"critical": "critique", "high": "élevée", "medium": "moyenne", "low": "faible"}
EXPOSITIONS = {"internet": "exposé à Internet", "internal": "interne", "isolated": "isolé"}
FACTEURS = {
    "cvss": "gravité CVSS",
    "epss": "probabilité d'exploitation EPSS",
    "kev": "présence dans CISA KEV",
    "criticality": "criticité de l'actif",
    "exposure": "exposition de l'actif",
}


def nombre(v: float, decimales: int = 1) -> str:
    return f"{v:.{decimales}f}".replace(".", ",")


def pourcent(v: float) -> str:
    return "moins de 0,1 %" if 0 < v < 0.001 else f"{nombre(100 * v)} %"


def jour(v: date | datetime | None) -> str:
    return v.strftime("%d/%m/%Y") if v else "date inconnue"


def source_cve(cve_id: str) -> dict:
    if cve_id.startswith("CVE-"):
        return {
            "type": "cve",
            "ref": cve_id,
            "titre": f"Fiche {cve_id}",
            "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        }
    return {
        "type": "avis",
        "ref": cve_id,
        "titre": f"Avis {cve_id}",
        "url": f"https://osv.dev/vulnerability/{cve_id}",
    }


def source_actif(asset_id: str, nom: str) -> dict:
    return {"type": "actif", "ref": asset_id, "titre": nom, "url": None}


def _resultat(
    agent: str, texte: list[str], faits: list[str], sources: list[dict], trace: outils.Trace
) -> dict:
    return {
        "agent": agent,
        "texte": "\n".join(texte),
        "faits": faits,
        "sources": sources,
        "outils": trace.appels,
    }


def _absentes(demandees: list[str], trouvees: list[dict]) -> list[str]:
    connues = {r["cve_id"] for r in trouvees}
    return [
        f"**{c}** n'est pas dans la base de la plateforme : je ne peux rien affirmer à son sujet."
        for c in demandees
        if c not in connues
    ]


def analyste(d: Demande) -> dict[str, Any]:
    trace, texte, faits, sources = outils.Trace(), [], [], []
    if d.cves:
        cves = trace(outils.lire_cves, d.cves)
        texte += _absentes(d.cves, cves)
        for c in cves:
            texte.append(
                f"**{c['cve_id']}**, publiée le {jour(c['published'])}"
                + (
                    f", type {c['cwe_main']} ({c['cwe_name']})."
                    if c["cwe_main"]
                    else ", type de faiblesse inconnu."
                )
            )
            if c["vuln_status"] == "Rejected":
                texte.append("- Attention : cette CVE a été rejetée après sa publication.")
            if c["cvss3_score"] is not None:
                sev = SEVERITES.get(c["cvss3_severity"], "inconnue")
                origine = "le NVD" if c["cvss3_source"] == "nvd" else "l'éditeur (CNA)"
                ligne = f"Sévérité officielle : {sev}, CVSS v3 de {nombre(c['cvss3_score'])}/10, attribué par {origine}."
            elif c["cvss4_score"] is not None:
                ligne = f"Aucun score CVSS v3 ; CVSS v4 de {nombre(c['cvss4_score'])}/10."
            else:
                ligne = "Aucun score CVSS officiel à ce jour."
            texte.append(f"- {ligne}")
            faits.append(f"{c['cve_id']} : {ligne}")
            if c["classe"]:
                ligne = (
                    f"Classe prédite par le modèle T1 : {c['classe']}, avec une confiance de "
                    f"{pourcent(c['confiance'])} ({c['model_version']})."
                )
                if c["vue_entrainement"]:
                    ligne += " Cette CVE a servi à l'entraînement, la prédiction n'est donc pas une preuve indépendante."
                elif c["cvss3_severity"] and SEVERITES.get(c["cvss3_severity"]) != c["classe"]:
                    ligne += " Elle diffère de la sévérité officielle, qui reste la référence."
                texte.append(f"- {ligne}")
                if "severite" in d.intentions or c["cvss3_score"] is None:
                    faits.append(ligne)
            texte.append(
                f"- Description (NVD) : {c['description_en'][:500]}{'…' if len(c['description_en']) > 500 else ''}"
            )
            faits.append(f"Description : {c['description_en'][:300]}")
            sources.append(source_cve(c["cve_id"]))
        refs = list(dict.fromkeys(c["cwe_main"] for c in cves if c["cwe_main"]))
        docs = trace(outils.chercher_documents, d.question, refs, 1) if refs and len(cves) == 1 else []
    elif d.intentions == ["severite"]:
        rep = trace(outils.repartition_severite)
        detail = ", ".join(f"{SEVERITES.get(r['severite'], 'sans score')} {r['total']}" for r in rep)
        texte.append(f"Sévérité officielle des CVE présentes dans l'inventaire : {detail}.")
        faits.append(texte[-1])
        docs = []
    else:
        docs = trace(outils.chercher_documents, d.question, d.cwes or None, 4)
        if not docs:
            texte.append("La base documentaire ne contient pas de passage assez proche de cette question.")
    for doc in docs:
        texte.append(f"- **{doc['title']}** : {doc['content']}")
        faits.append(f"{doc['title']} : {doc['content'][:350]}")
        sources.append({"type": doc["source"], "ref": doc["ref"], "titre": doc["title"], "url": doc["url"]})
    return _resultat(ANALYSTE, texte, faits, sources, trace)


def _ligne_menace(c: dict) -> str:
    if c["epss_score"] is not None:
        rang = nombre(min(100 * c["epss_percentile"], 99.9))  # « 100 % des CVE » serait faux
        epss = f"probabilité d'exploitation EPSS sous 30 jours de {pourcent(c['epss_score'])}, plus élevée que {rang} % des CVE"
    else:
        epss = "aucune donnée EPSS"
    if c["is_kev"]:
        kev = f"exploitation réelle confirmée par CISA KEV depuis le {jour(c['kev_date_added'])}"
        if c["kev_ransomware"]:
            kev += ", y compris par des rançongiciels"
    else:
        kev = "absente du catalogue CISA KEV"
    return f"{c['cve_id']} : {kev} ; {epss}."


def threat_intelligence(d: Demande) -> dict[str, Any]:
    trace, texte, faits, sources = outils.Trace(), [], [], []
    if d.cves:
        cves = trace(outils.lire_cves, d.cves)
        texte += _absentes(d.cves, cves)
        for c in cves:
            ligne = _ligne_menace(c)
            if c["ssvc_exploitation"]:
                etat = {"active": "active", "poc": "preuve de concept publique", "none": "aucune connue"}
                ligne += f" Exploitation selon la CISA (SSVC) : {etat.get(c['ssvc_exploitation'], c['ssvc_exploitation'])}."
            elif c["ref_has_exploit"]:
                ligne += " Une référence du NVD pointe vers un exploit public."
            texte.append(f"- {ligne}")
            faits.append(ligne)
            sources.append(source_cve(c["cve_id"]))
    else:
        rows = trace(outils.menaces_inventaire, d.actifs)
        texte.append(
            "CVE les plus menaçantes " + ("sur cet actif :" if d.actifs else "dans l'inventaire :")
            if rows
            else "Aucune CVE connue dans ce périmètre."
        )
        for c in rows:
            ligne = _ligne_menace(c)
            texte.append(f"- {ligne} Actifs : {c['actifs']}.")
            faits.append(ligne)
            sources.append(source_cve(c["cve_id"]))
        faits = faits[:3]
    return _resultat(MENACE, texte, faits, sources, trace)


def _ligne_faille(f: dict) -> str:
    correctif = (
        f"passer à la version {f['fixed_version']}"
        if f["fixed_version"]
        else "aucune version corrigée connue"
    )
    return (
        f"{f['vuln_key']} sur {f['actif']} ({f['composant']} {f['version']}) : {f['decision_label']}, "
        f"score {nombre(f['score'])}/100, {correctif}."
    )


def _ecart(a: dict, b: dict) -> str:
    """Compare deux failles : la décision passe avant le score, puis le critère qui pèse le plus."""
    points_b = {x["factor"]: x["points"] for x in b["factors"]}
    ecarts = sorted(((x["points"] - points_b[x["factor"]], x["factor"]) for x in a["factors"]), reverse=True)
    favorables = [f"{FACTEURS[k]} (+{nombre(e)} points)" for e, k in ecarts if e >= 0.05][:3]
    if a["decision_rank"] != b["decision_rank"]:
        base = (
            f"{a['vuln_key']} passe avant {b['vuln_key']} : décision « {a['decision_label']} » (règle {a['rule_id']}) "
            f"contre « {b['decision_label']} » (règle {b['rule_id']})."
        )
    else:
        base = (
            f"{a['vuln_key']} passe avant {b['vuln_key']} : même décision « {a['decision_label']} », mais un score de "
            f"{nombre(a['score'])} contre {nombre(b['score'])}."
        )
    return base + (f" Critères en sa faveur : {', '.join(favorables)}." if favorables else "")


def priorisation(d: Demande) -> dict[str, Any]:
    trace, texte, faits, sources = outils.Trace(), [], [], []
    if d.cves:
        failles = trace(outils.lire_failles, d.cves, d.actifs, 20)
        # Une CVE peut toucher plusieurs actifs : on compare sa situation la plus urgente
        pires: dict[str, dict] = {}
        for f in failles:
            pires.setdefault(f["vuln_key"], f)
        for c in d.cves:
            if c not in pires:
                texte.append(
                    f"**{c}** ne touche aucun composant ouvert de l'inventaire : elle n'a pas de score de priorité."
                )
                faits.append(
                    f"{c} ne touche aucun composant de l'inventaire et n'a pas de score de priorité."
                )
        for f in pires.values():
            texte.append(f"**{_ligne_faille(f)}**")
            texte += [f"- {r}" for r in f["reasons"] if not r.startswith("Correctif")]
            texte.append(
                f"- Calculé le {jour(f['computed_at'])} avec la configuration version {f['config_version']}."
            )
            faits += [_ligne_faille(f), f["reasons"][1]]
        classees = list(pires.values())
        for a, b in zip(classees, classees[1:], strict=False):
            ligne = _ecart(a, b)
            texte.append(ligne)
            faits.insert(0, ligne)
    else:
        failles = trace(outils.lire_failles, None, d.actifs, 5)
        if d.actifs or "actif" in d.intentions or len(d.actifs) >= 2:
            for a in trace(outils.resumer_actifs, d.actifs):
                if a["failles"]:
                    ligne = (
                        f"{a['name']}, actif {EXPOSITIONS[a['exposure']]} de criticité {CRITICITES[a['criticality']]} : "
                        f"{a['failles']} failles ouvertes, dont {a['agir']} à traiter immédiatement, "
                        f"{a['surveiller']} à surveiller de près et {a['kev']} exploitées activement ; "
                        f"score maximal {nombre(a['score_max'])}/100."
                    )
                else:
                    ligne = f"{a['name']} : aucune faille ouverte connue."
                texte.append(f"**{ligne}**")
                faits.append(ligne)
                sources.append(source_actif(a["asset_id"], a["name"]))
        if failles:
            texte.append("Ordre de traitement conseillé :")
            for i, f in enumerate(failles, 1):
                texte.append(f"{i}. {_ligne_faille(f)}")
                faits.append(f"Rang {i} : {_ligne_faille(f)}")
            texte.append(f"Critère décisif pour la première : {failles[0]['reasons'][0]}")
        elif not d.actifs:
            texte.append(
                "Aucune faille ouverte n'a encore de score : lance un calcul depuis la page Priorisation."
            )
        faits = faits[:5]
    vues = set()
    for f in failles:
        if f["vuln_key"] not in vues:
            vues.add(f["vuln_key"])
            sources.append(source_cve(f["vuln_key"]))
        if f["asset_id"] not in {s["ref"] for s in sources}:
            sources.append(source_actif(f["asset_id"], f["actif"]))
    return _resultat(PRIORISATION, texte, faits, sources, trace)


AGENTS = {ANALYSTE: analyste, MENACE: threat_intelligence, PRIORISATION: priorisation}
