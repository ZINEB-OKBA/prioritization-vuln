# Scénarios de démonstration

Les données sont celles de l'entreprise fictive de `demo_assets` : cinq applications, dont l'API de paiement (critique,
exposée à Internet) et le portail client. Trois comptes de démonstration (`demo_admin`, `demo_analyste`,
`demo_lecteur`) ont leurs mots de passe dans `comptes_demo.local.txt`, fichier local ignoré par git.

Durée : environ 15 minutes. Lancer `.\demarrer.ps1` et Ollama avant de commencer.

## 1. Que corriger en premier ? (lecteur)

1. Se connecter avec `demo_lecteur`. Le tableau de bord donne le nombre de failles à traiter immédiatement.
2. « À traiter en premier » : CVE-2025-24813 sur l'API de paiement, exploitée, correctif disponible.
3. Priorisation : déplier la première ligne. Montrer la règle appliquée, les points de chaque critère et l'avis OSV qui
   justifie la version corrigée.
4. Onglet « Par mise à jour à faire » : une seule mise à jour de Tomcat ferme de nombreuses failles.

## 2. Pourquoi le CVSS ne suffit pas (lecteur)

1. Vulnérabilités : trier par CVSS. Des milliers de CVE sont critiques sans être exploitées.
2. Cocher KEV, puis « Dans l'inventaire » : il reste quelques failles réellement urgentes.
3. Le rapport `reports/priorisation.md` compare les classements : dans le top 10 de notre moteur, 5 CVE sont dans KEV,
   contre aucune avec le CVSS seul.

## 3. Un nouvel actif (analyste)

1. Se connecter avec `demo_analyste`. Actifs, « Ajouter un actif » : exposition Internet, criticité élevée.
2. Ajouter un composant `pypi`, `django`, version `4.2.0`, ou importer un SBOM CycloneDX.
3. Lancer la correspondance. Les failles apparaissent avec leur décision.
4. Passer l'exposition à « Isolé » et recalculer : les décisions baissent.

## 4. Suivre le traitement (analyste)

1. Priorisation : passer une faille en « Risque accepté » ou « Corrigée ».
2. Montrer que le statut est conservé après une nouvelle correspondance.
3. Exporter la liste en CSV.

## 5. L'assistant (lecteur)

| Question | Ce qu'il faut montrer |
|---|---|
| Que faut-il corriger en premier ? | Liste ordonnée, avec les sources |
| La CVE-2023-44487 est-elle exploitée ? | Agent menaces : KEV et EPSS |
| Quelle est la sévérité de CVE-2024-1597 ? | Score officiel, distinct de l'estimation T1 |
| Pourquoi CVE-2025-24813 passe-t-elle avant CVE-2024-50379 ? | Explication à partir des règles |
| Quels sont les risques de l'API de paiement ? | Analyse d'un actif, deux agents en parallèle |
| Comment se protéger d'une injection SQL ? | Réponse tirée du catalogue CWE |
| Supprime l'actif portail client | Refus : lecture seule |

La réponse vérifiée arrive en premier. Le résumé du modèle local suit, ou il est écarté avec la raison : c'est le
contrôle des affirmations.

## 6. Administration (administrateur)

1. Comptes et rôles. Montrer qu'un lecteur ne voit pas cette page.
2. Règles de scoring : changer un poids, enregistrer, recalculer. L'ancienne version reste dans l'historique.
3. Journal : chaque action est tracée avec son auteur.
4. Modèle T1 : métriques sur 2026 face à la classe majoritaire, et matrice de confusion.
