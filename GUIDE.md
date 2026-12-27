# Guide : reconstruire la plateforme de priorisation des vulnérabilités

> Ancien guide de la première version, conservé pour mémoire. La documentation à jour est dans [README.md](README.md).

Ce guide liste les étapes dans l'ordre, avec les commandes à lancer depuis la racine du projet
(`vuln-prioritization-platform`), dans PowerShell.

> Règle d'or : après chaque étape, lance la commande de contrôle indiquée avant de passer à la suivante.
> Ne colle jamais de mot de passe ni de token dans un chat, un commit ou un document.

---

## 0. Prérequis

| Outil | Vérification |
|---|---|
| Docker Desktop (démarré, moteur vert) | `docker version` affiche Client et Server |
| uv (Python) | `uv --version` |
| Node.js LTS (frontend) | `node -v` et `npm -v` |
| Git | `git --version` |
| Espace disque libre sur `C:` | `Get-PSDrive C \| Select-Object Free` (au moins 10 Go conseillés) |

Si Docker plante sans raison claire, vérifie d'abord l'espace disque.

---

## 1. Fichier `.env` (secrets, jamais commités)

Copie le modèle :

```powershell
Copy-Item .env.example .env
```

Ouvre `.env` et renseigne :

- `POSTGRES_USER`, `POSTGRES_DB`, `POSTGRES_PORT=5433`
- `POSTGRES_PASSWORD` : choisis un mot de passe fort, et garde-le pour toi
- `DATABASE_URL` : `postgresql+psycopg://<user>:<password>@localhost:5433/<db>` pour les scripts en local
- `JWT_EXPIRE_MINUTES=60`

Génère le secret JWT **sans l'afficher** :

```powershell
$k = uv run python -c "import secrets; print(secrets.token_urlsafe(48))"
Add-Content .env "JWT_SECRET=$k"
Remove-Variable k
```

Contrôle : `Select-String -Path .env -Pattern "^JWT_SECRET=" -Quiet` doit afficher `True`.

---

## 2. Démarrer la stack

```powershell
docker compose up -d --build
docker compose ps
```

Tous les services doivent être `Up`, et `postgres` `healthy`.

Après chaque rebuild, relance aussi Traefik (sinon tu auras des `404`) :

```powershell
docker compose up -d --force-recreate traefik
```

Contrôle :

```powershell
curl.exe -s http://localhost/auth/health
```

---

## 3. Créer l'utilisateur de l'API

Le script demande le nom d'utilisateur et le mot de passe (il ne les affiche pas).

```powershell
$env:DATABASE_URL = "postgresql+psycopg://<user>:<password>@localhost:5433/<db>"
uv run python backend\scripts\10_create_user.py
```

Garde le dossier `backend\scripts\` tant que ce script n'a pas été déplacé.

---

## 4. Se connecter et récupérer un token

```powershell
$t = (curl.exe -s -X POST http://localhost/auth/login -d "username=<utilisateur>&password=<mot de passe>" | ConvertFrom-Json).access_token
```

Contrôle : `$t.Length` doit être supérieur à 0. Si c'est `0` ou vide, le login a échoué.

Le token vaut 60 minutes. Après ce délai, refais cette étape.

Dans Swagger (`http://localhost/auth/docs`), tu peux faire la même chose avec le bouton **Authorize**.

---

## 5. Charger les données (ingestion)

Ordre obligatoire :

```powershell
curl.exe -s -X POST http://localhost/ingestion/collect -H "Authorization: Bearer $t"
```

Attends que le run `collect` passe en `success` :

```powershell
curl.exe -s http://localhost/ingestion/runs -H "Authorization: Bearer $t" | ConvertFrom-Json | Format-Table id,source,status -AutoSize
```

Puis lance le build (aplatissement, nettoyage, enrichissement, chargement) :

```powershell
curl.exe -s -X POST http://localhost/ingestion/build -H "Authorization: Bearer $t"
```

Compte attendu ensuite : environ 226 000 CVE, 800 KEV, 985 CWE (les chiffres grossissent avec les nouvelles CVE).

Le build dure plusieurs minutes. Pendant ce temps, `docker stats vuln-prioritization-ingestion-1 --no-stream` doit montrer du CPU.

---

## 6. Inventaire et matching

```powershell
curl.exe -s -X POST http://localhost/inventaire/import -H "Authorization: Bearer $t"
curl.exe -s -X POST http://localhost/inventaire/match -H "Authorization: Bearer $t"
```

Le premier appel crée les 5 actifs et leurs composants. Le second relie les composants aux CVE via OSV.dev.

---

## 7. Scoring et priorisation

```powershell
curl.exe -s -X POST http://localhost/scoring/run -H "Authorization: Bearer $t"
curl.exe -s http://localhost/priorisation/summary -H "Authorization: Bearer $t"
```

Le scoring doit être relancé après chaque build ou matching, pour que les résultats suivent les nouvelles données.

---

## 8. Frontend React

```powershell
cd frontend
npm install
npm run dev
```

Ouvre `http://localhost:5173`, connecte-toi, et vérifie que les cartes et le tableau se remplissent.

Ne lance `npm install` que dans le dossier `frontend`. Si npm trouve un `package.json` plus haut, il installe les mauvaises dépendances.

---

## 9. Sauvegarder la base

Avant toute opération risquée :

```powershell
docker compose exec -T postgres pg_dump -U <user> <db> > ..\backup_vuln_db.sql
```

Garde ce fichier **hors du dépôt**, et ne le committe jamais.

Ne lance jamais `docker compose down -v` ni `docker system prune -a` : ces commandes peuvent supprimer les données.

---

## 10. Git

```powershell
git status --short
git add -A
git commit -m "message clair" -m "Co-Authored-By: ..."
```

Avant chaque `git add -A`, vérifie que `.env`, `data/`, `reports/` (si tu ne veux pas les suivre) et les sauvegardes SQL n'apparaissent pas dans la liste.

---

## Dépannage rapide

| Symptôme | Cause probable | Action |
|---|---|---|
| `404 page not found` sur une route | Traefik ne voit pas le service | Vérifie `networks: [backend]` dans le compose, puis `docker compose up -d --force-recreate traefik` |
| `Bad Gateway` ou réponse texte « Gateway » | Le service cible est arrêté ou en redémarrage | `docker compose ps`, puis `docker compose logs <service> --tail 30` |
| `401` ou `Jeton invalide` | Token expiré ou vide | Refais l'étape 4 |
| `409 Conflict` | Une tâche est déjà en cours | Attends la fin, puis relance |
| `503` | Service arrêté ou circuit ouvert | Redémarre le service, attends environ 35 secondes |
| Conteneur qui s'arrête tout de suite | Erreur au démarrage | `docker compose logs <service> --tail 40` |
| Erreur d'import Python | Fichier vide ou manquant dans `app/` | Liste les fichiers avec `Get-ChildItem services\<service>\app -Recurse -File` |
| Docker plante | Disque plein ou moteur bloqué | Vérifie `C:`, redémarre Docker Desktop |
| `npm` installe des paquets inattendus | `package.json` parent utilisé | Lance npm depuis le dossier `frontend` |
