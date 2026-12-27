# Priorisation des vulnérabilités

Configuration : version 1 · 371 vulnérabilités ouvertes · calculé le 2026-11-30 23:17 UTC

## Répartition par décision

| decision_label     |   nb |
|:-------------------|-----:|
| Agir               |    3 |
| Surveiller de près |   12 |
| Suivre             |   88 |
| Planifier          |  268 |

## Décisions par actif

| asset_id              |   Agir |   Planifier |   Suivre |   Surveiller de près |
|:----------------------|-------:|------------:|---------:|---------------------:|
| api-paiement          |      2 |          48 |       27 |                    5 |
| backoffice-rh         |      0 |          50 |        0 |                    0 |
| outil-reporting       |      0 |          69 |        0 |                    0 |
| portail-client        |      1 |          69 |       61 |                    6 |
| service-notifications |      0 |          32 |        0 |                    1 |

## Top 15 à traiter

|   position | asset_id              | vuln_key        | component         | component_version   | decision_label     |   score |   cvss3_score |   epss_percentile | is_kev   | fixed_version   |
|-----------:|:----------------------|:----------------|:------------------|:--------------------|:-------------------|--------:|--------------:|------------------:|:---------|:----------------|
|          1 | api-paiement          | CVE-2025-24813  | tomcat-embed-core | 9.0.70              | Agir               |    99.4 |           9.8 |           0.99875 | True     | 9.0.99          |
|          2 | api-paiement          | CVE-2023-44487  | tomcat-embed-core | 9.0.70              | Agir               |    92.5 |           7.5 |           0.99901 | True     | 9.0.81          |
|          3 | portail-client        | CVE-2023-4863   | pillow            | 9.5.0               | Agir               |    92.4 |           8.8 |           0.99226 | True     | 10.0.1          |
|          4 | api-paiement          | CVE-2024-50379  | tomcat-embed-core | 9.0.70              | Surveiller de près |    78.9 |           9.8 |           0.97926 | False    | 9.0.98          |
|          5 | api-paiement          | CVE-2024-56337  | tomcat-embed-core | 9.0.70              | Surveiller de près |    78.7 |           9.8 |           0.97281 | False    | 9.0.98          |
|          6 | api-paiement          | CVE-2024-1597   | postgresql        | 42.5.0              | Surveiller de près |    76.5 |           9.8 |           0.88493 | False    | 42.5.5          |
|          7 | service-notifications | CVE-2023-44487  | golang.org/x/net  | v0.15.0             | Surveiller de près |    76.3 |           7.5 |           0.99901 | True     | 0.17.0          |
|          8 | api-paiement          | CVE-2025-55752  | tomcat-embed-core | 9.0.70              | Surveiller de près |    68.7 |           7.5 |           0.84772 | False    | 9.0.109         |
|          9 | portail-client        | CVE-2026-112900 | pillow            | 9.5.0               | Surveiller de près |    68.3 |           9.8 |           0.7061  | False    | 13.0.0          |
|         10 | portail-client        | CVE-2025-64459  | django            | 4.2.0               | Surveiller de près |    66.8 |           9.1 |           0.73027 | False    | 4.2.26          |
|         11 | portail-client        | CVE-2026-112393 | pillow            | 9.5.0               | Surveiller de près |    66.2 |           9.8 |           0.62539 | False    | 13.0.0          |
|         12 | api-paiement          | CVE-2026-54512  | jackson-databind  | 2.13.4              | Surveiller de près |    64.7 |           8.1 |           0.61784 | False    | 2.18.8          |
|         13 | portail-client        | CVE-2026-112403 | pillow            | 9.5.0               | Surveiller de près |    63.7 |           9.8 |           0.52355 | False    | 13.0.0          |
|         14 | portail-client        | CVE-2026-112398 | pillow            | 9.5.0               | Surveiller de près |    62.7 |           9.8 |           0.48453 | False    | 13.0.0          |
|         15 | portail-client        | CVE-2025-57833  | django            | 4.2.0               | Surveiller de près |    59.3 |           8.1 |           0.55046 | False    | 4.2.24          |

## Comparaison avec des classements de référence

Plus la dernière vulnérabilité KEV arrive tôt, moins il faut de corrections pour couvrir toutes les failles réellement exploitées.

| classement                                  |   KEV dans le top 10 |   KEV dans le top 20 |   rang de la dernière KEV |   top 20 : actifs Internet |   top 20 : actifs isolés |
|:--------------------------------------------|---------------------:|---------------------:|--------------------------:|---------------------------:|-------------------------:|
| Notre moteur (SSVC + score)                 |                    4 |                    4 |                         7 |                         19 |                        0 |
| Notre moteur sans KEV ni SSVC (à l'aveugle) |                    2 |                    3 |                       149 |                         20 |                        0 |
| CVSS seul                                   |                    0 |                    1 |                       182 |                         17 |                        0 |
| EPSS seul                                   |                    4 |                    4 |                         4 |                         15 |                        2 |

Attention : KEV est une entrée du moteur complet, sa première ligne est donc favorisée par construction. La ligne « à l'aveugle » est la comparaison équitable avec CVSS seul et EPSS seul.
