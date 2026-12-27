# Plateforme de priorisation des vulnérabilités

Elle répond à une question : parmi toutes les CVE qui touchent mes applications, lesquelles corriger en premier, et pourquoi ?

Sources : NVD, FIRST EPSS, CISA KEV, MITRE CWE et OSV.dev. Tout tourne sur le poste, y compris le modèle de langage.

## Installer sur un nouveau poste

À installer d'abord : [Docker Desktop](https://www.docker.com/products/docker-desktop/), démarré. Facultatif, pour les
synthèses rédigées : [Ollama](https://ollama.com), puis `ollama pull qwen2.5:3b`. Prévoir une quinzaine de Go libres,
8 Go de mémoire au moins et une connexion Internet.

1. Récupérer le code (ou bouton « Code », « Download ZIP » sur GitHub) :

```powershell
git clone https://github.com/ZINEB-OKBA/vulnerability.git
```

2. Dans le dossier, copier `.env.example` en `.env`. Choisir un mot de passe pour `POSTGRES_PASSWORD` (lettres et
   chiffres), le reporter dans `DATABASE_URL`, et mettre une longue suite aléatoire dans `JWT_SECRET`.
3. Démarrer. La première fois, la construction des images est longue :

```powershell
powershell -ExecutionPolicy Bypass -File .\demarrer.ps1 -Construire
```

4. Créer le premier compte (le mot de passe ne s'affiche pas pendant la saisie) :

```powershell
docker compose run --rm auth python scripts/create_user.py
```

5. Ouvrir http://localhost. Page Actifs, « Charger les actifs de démonstration », ou ajouter ses propres applications.
6. Tableau de bord, « Mettre à jour » : collecte, correspondance et calcul des priorités. La collecte démarre aussi
   toute seule au premier lancement.

Les fois suivantes, la même commande sans `-Construire` suffit. Les données et les comptes ne sont pas dans le dépôt :
chaque poste crée les siens et collecte sa base depuis les sources publiques.

> Les données sont dans le volume Docker `vuln-prioritization-platform_vuln_pgdata`. Ne jamais lancer
> `docker compose down -v`, `docker volume rm` ni `docker system prune --volumes`.

### Facultatif : classificateur T1 et recherche documentaire

Le modèle n'est pas dans le dépôt. Après la première collecte, installer [uv](https://docs.astral.sh/uv/), puis :

```powershell
uv run python services/ia/scripts/train_t1.py
```

Ensuite, page Administration, onglet Services : indexer les documents, puis classer les CVE (plusieurs heures sur un
portable sans carte graphique).

## Architecture

| Service | Rôle |
|---|---|
| `traefik` | Point d'entrée unique, écoute sur 127.0.0.1 seulement |
| `frontend` | React, TypeScript, Tailwind, servi par nginx avec une politique de sécurité du contenu |
| `auth` | Connexion, rôles, sessions, comptes, journal d'audit |
| `ingestion` | Collecte et mise à jour incrémentale de la base, une fois par jour |
| `inventaire` | Actifs, composants, SBOM CycloneDX, correspondance avec OSV.dev |
| `scoring` | Arbre de décision SSVC et score de 0 à 100, configurables et versionnés |
| `priorisation` | Tableau de bord, listes, export CSV, plan de correction |
| `ia` | Classification T1, RAG, agents LangGraph |
| `postgres` | PostgreSQL 16 avec pgvector et pg_trgm |
| `migrate`, `droits` | Tâches courtes au démarrage : migrations Alembic et droits des dossiers partagés |

Code partagé dans `services/common`. Une seule liste de dépendances verrouillée (`uv.lock`), un groupe par service.

## Priorisation

Deux résultats par faille, toujours calculés par des règles et jamais par un modèle de langage.

**La décision**, d'après `config/scoring.yaml` (ou la version enregistrée depuis Administration) :

| Décision | Sens |
|---|---|
| Agir | Corriger immédiatement |
| Surveiller de près | Corriger en priorité, suivi rapproché |
| Planifier | À programmer dans le cycle normal |
| Suivre | Surveillance régulière |

**Le score**, pour trier à l'intérieur d'une décision : CVSS 30 %, EPSS 25 %, présence dans KEV 20 %, criticité de
l'actif 15 %, exposition 10 %. Chaque fiche montre les points apportés par chaque critère et les données manquantes.

## Classification de la sévérité (T1)

Quand une CVE n'a pas encore de score officiel, un classificateur propose Faible, Moyenne, Élevée ou Critique à partir
de la description et de la faiblesse CWE. La proposition n'entre jamais dans le score.

Protocole : entraînement sur 2023 et 2024, choix du modèle sur 2025, évaluation unique sur 2026. Les descriptions
identiques sont retirées d'une période à l'autre.

| Sur 104 448 CVE de 2026 | TF-IDF + LightGBM | Classe majoritaire |
|---|---|---|
| F1 macro | 0,473 | 0,148 |
| Exactitude | 0,567 | 0,421 |
| Précision macro | 0,463 | 0,105 |
| Rappel macro | 0,495 | 0,250 |

C'est une aide au tri, pas une référence : la classe Faible reste mal reconnue (F1 de 0,25). Les essais sont
enregistrés dans MLflow :

```powershell
uv run mlflow ui --backend-store-uri sqlite:///mlflow.db
```

L'ancienne régression du score CVSS est conservée dans `services/ia/ia_service/regression_cvss` comme expérience
historique.

## Assistant

```
question → routage → agents en parallèle (analyste, menaces, priorisation) → réponse vérifiée → synthèse du modèle
```

- La réponse vérifiée est composée à partir de la base et des documents, avec ses sources.
- Le modèle local rédige ensuite un résumé. Il est affiché seulement si tous ses chiffres, identifiants et décisions
  se retrouvent dans les faits ; sinon il est écarté et la raison est indiquée.
- Les agents lisent la base avec un rôle PostgreSQL qui n'a que le droit `SELECT`, dans des transactions en lecture
  seule.

Évaluer la recherche documentaire :

```powershell
docker compose exec ia python scripts/evaluer_rag.py
```

Le catalogue CWE est en anglais : un petit glossaire (`ia_service/glossaire.py`) ajoute le terme anglais à la question.
Sur 24 questions de test, la bonne fiche est première dans 79 % des cas et parmi les 4 premières dans 88 % (33 % et
46 % sans glossaire), et 5 questions hors sujet sur 6 restent sans réponse. Le glossaire et le seuil ont été réglés sur
ces mêmes questions : attendre moins bien sur des questions nouvelles.

## Sécurité

- Mots de passe en Argon2id (les anciennes empreintes PBKDF2 sont converties à la première connexion).
- Jeton d'accès de 15 minutes, jeton de renouvellement en cookie HttpOnly et SameSite strict, renouvelé à chaque
  usage. La réutilisation d'un ancien jeton révoque la session.
- Trois rôles : lecteur (consulter), analyste (actifs, statuts, mises à jour), administrateur (comptes, règles, journal).
- Blocage après 5 échecs en 15 minutes et limite de débit à la connexion.
- Conteneurs sans privilèges, base accessible depuis le poste seulement, secrets dans `.env` (ignoré par git).

Avant d'ouvrir l'application à d'autres postes : la placer derrière HTTPS, mettre `COOKIE_SECURE=true` sur le service
`auth`, et ne pas exposer le socket Docker de Traefik.

## Développement

```powershell
uv sync
```

```powershell
uv run pytest tests/unit
```

```powershell
uv run pytest tests/integration
```

```powershell
uv run ruff check .
```

```powershell
uv run mypy services/common/vpp_common services/auth/auth_service services/ingestion/ingestion_service services/inventaire/inventaire_service services/scoring/scoring_service services/priorisation/priorisation_service services/ia/ia_service
```

Les tests d'intégration démarrent leur propre base PostgreSQL jetable (Docker requis). Interface seule :

```powershell
cd frontend; npm install; npm run dev
```

La CI (`.github/workflows/ci.yml`) lance les mêmes vérifications et construit les images.

## API

Toutes les routes, sauf la connexion et le contrôle de santé, demandent un jeton `Bearer`.

| Préfixe | Routes principales |
|---|---|
| `/auth` | `login`, `refresh`, `logout`, `password`, `users`, `audit` |
| `/ingestion` | `sync`, `build`, `runs` |
| `/inventaire` | `assets`, `assets/{id}/components`, `assets/{id}/sbom`, `import`, `match` |
| `/scoring` | `run`, `config` |
| `/priorisation` | `dashboard`, `findings`, `cves`, `cves/{id}`, `remediation`, `export.csv`, `refresh` |
| `/ia` | `status`, `t1`, `classify`, `index`, `search`, `chat`, `conversations` |

## Sauvegarder la base

```powershell
docker compose exec -T postgres sh -c 'pg_dump -Fc -U $POSTGRES_USER $POSTGRES_DB -f /tmp/base.dump'
```

```powershell
docker compose cp postgres:/tmp/base.dump data/backups/base.dump
```

## Dépannage

| Symptôme | Action |
|---|---|
| Une page ou une route ne répond pas | `docker compose ps`, puis `docker compose logs <service> --tail 40` |
| Erreur 503 | Un service est arrêté ou le coupe-circuit est ouvert : attendre 30 secondes après le redémarrage |
| « OSV.dev est injoignable » | Problème réseau passager : relancer. Les anciens résultats sont conservés |
| Pas de synthèse dans l'assistant | Vérifier qu'Ollama est lancé et que `qwen2.5:3b` est installé |
| Docker se fige | Vérifier l'espace libre sur `C:` |

## Limites connues

- Sur un processeur sans carte graphique, la synthèse du modèle local prend souvent plus d'une minute.
- La recherche documentaire porte sur le catalogue CWE (en anglais) et les CVE de l'inventaire ou de KEV.
- Le contrôle de la synthèse vérifie l'origine des chiffres, identifiants et décisions, et qu'un chiffre suit la bonne
  CVE. Il ne vérifie pas le sens des phrases : le détail vérifié affiché en dessous fait foi.
- RAGAS et Phoenix ne sont pas intégrés : l'évaluation de la recherche utilise le script ci-dessus, et le détail des
  agents consultés est affiché avec chaque réponse.

## Scénarios de démonstration

Les scénarios pas à pas sont dans [docs/demonstration.md](docs/demonstration.md).
#   p r i o r i t i z a t i o n - v u l n  
 