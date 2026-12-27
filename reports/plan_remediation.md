# Plan de remédiation par composant

25 mises à jour pour corriger 366 failles (une même mise à jour peut corriger plusieurs failles).

**Lecture du tableau.** « Version cible » corrige toutes les failles du composant. « Version minimale (KEV) » corrige seulement les failles exploitées activement : c'est souvent une mise à jour plus petite, à tester en priorité. « Saut majeur » signale un changement de version majeure, qui peut casser le code et demande des tests.

| # | Actif | Composant | Version actuelle | Version cible | Saut majeur | Version minimale (KEV) | Saut majeur (KEV) | Failles | dont KEV | Décision la plus urgente | Score max |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | API de paiement | tomcat-embed-core | 9.0.70 | 9.0.121 | Non | 9.0.99 | Non | 43 | 2 | Agir | 99.4 |
| 2 | Portail client | pillow | 9.5.0 | 13.0.0 | Oui | 10.0.1 | Oui | 56 | 1 | Agir | 92.4 |
| 3 | Service de notifications | golang.org/x/net | v0.15.0 | 0.62.0 | Non | 0.17.0 | Non | 23 | 1 | Surveiller de près | 76.3 |
| 4 | Portail client | django | 4.2.0 | 5.2.17 | Oui | — | Non | 51 | 0 | Surveiller de près | 70.6 |
| 5 | API de paiement | jackson-databind | 2.13.4 | 2.18.11 | Non | — | Non | 12 | 0 | Surveiller de près | 66.5 |
| 6 | API de paiement | postgresql | 42.5.0 | 42.7.11 | Non | — | Non | 3 | 0 | Surveiller de près | 76.5 |
| 7 | API de paiement | spring-webmvc | 5.3.26 | 5.3.42 | Non | — | Non | 16 | 0 | Suivre | 71.3 |
| 8 | Portail client | urllib3 | 1.26.17 | 2.8.0 | Oui | — | Non | 9 | 0 | Suivre | 66.5 |
| 9 | Portail client | cryptography | 41.0.3 | 49.0.0 | Oui | — | Non | 9 | 0 | Suivre | 63.0 |
| 10 | API de paiement | log4j-core | 2.14.1 | 2.25.4 | Non | — | Non | 8 | 0 | Suivre | 64.7 |
| 11 | Portail client | jinja2 | 3.1.2 | 3.1.6 | Non | — | Non | 5 | 0 | Suivre | 58.2 |
| 12 | Portail client | requests | 2.31.0 | 2.33.0 | Non | — | Non | 3 | 0 | Suivre | 54.8 |
| 13 | Portail client | gunicorn | 21.2.0 | 22.0.0 | Oui | — | Non | 2 | 0 | Suivre | 62.0 |
| 14 | Outil de reporting | aiohttp | 3.8.5 | 3.14.4 | Non | — | Non | 59 | 0 | Planifier | 51.9 |
| 15 | Back-office RH | axios | 1.5.0 | 1.20.0 | Non | — | Non | 32 | 0 | Planifier | 58.7 |
| 16 | Outil de reporting | werkzeug | 2.3.6 | 3.1.9 | Oui | — | Non | 8 | 0 | Planifier | 50.7 |
| 17 | Service de notifications | google.golang.org/grpc | v1.56.2 | 1.83.1 | Non | — | Non | 5 | 0 | Planifier | 56.2 |
| 18 | Back-office RH | lodash | 4.17.20 | 4.18.0 | Non | — | Non | 4 | 0 | Planifier | 64.0 |
| 19 | Back-office RH | ws | 8.13.0 | 8.21.0 | Non | — | Non | 3 | 0 | Planifier | 54.3 |
| 20 | Back-office RH | body-parser | 1.20.1 | 1.20.9 | Non | — | Non | 3 | 0 | Planifier | 52.9 |
| 21 | Back-office RH | follow-redirects | 1.15.2 | 1.16.0 | Non | — | Non | 3 | 0 | Planifier | 49.6 |
| 22 | Back-office RH | jsonwebtoken | 8.5.1 | 9.0.0 | Oui | — | Non | 3 | 0 | Planifier | 27.5 |
| 23 | Service de notifications | github.com/golang-jwt/jwt/v4 | v4.4.2 | 4.5.2 | Non | — | Non | 2 | 0 | Planifier | 47.6 |
| 24 | Back-office RH | express | 4.18.2 | 4.20.0 | Non | — | Non | 2 | 0 | Planifier | 45.4 |
| 25 | Outil de reporting | flask | 2.2.4 | 3.1.3 | Oui | — | Non | 2 | 0 | Planifier | 45.0 |
