# Priorisation des vulnérabilités

Configuration : version 3 · 383 vulnérabilités ouvertes · calculé le 2026-12-26 08:30 UTC

## Répartition par décision

| decision_label     |   nb |
|:-------------------|-----:|
| Agir               |    4 |
| Surveiller de près |   16 |
| Planifier          |   90 |
| Suivre             |  273 |

## Décisions par actif

| asset_id              |   Agir |   Planifier |   Suivre |   Surveiller de près |
|:----------------------|-------:|------------:|---------:|---------------------:|
| api-paiement          |      3 |          27 |       46 |                    7 |
| backoffice-rh         |      0 |           0 |       52 |                    0 |
| outil-reporting       |      0 |           0 |       69 |                    0 |
| portail-client        |      1 |          63 |       73 |                    7 |
| service-notifications |      0 |           0 |       33 |                    2 |

## Top 15 à traiter

|   position | asset_id              | vuln_key        | component         | component_version   | decision_label     |   score |   cvss3_score |   epss_percentile | is_kev   | fixed_version   |
|-----------:|:----------------------|:----------------|:------------------|:--------------------|:-------------------|--------:|--------------:|------------------:|:---------|:----------------|
|          1 | api-paiement          | CVE-2025-24813  | tomcat-embed-core | 9.0.70              | Agir               |    99.4 |           9.8 |           0.99954 | True     | 9.0.99          |
|          2 | portail-client        | CVE-2023-4863   | pillow            | 9.5.0               | Agir               |    92.6 |           8.8 |           0.99979 | True     | 10.0.1          |
|          3 | api-paiement          | CVE-2023-44487  | tomcat-embed-core | 9.0.70              | Agir               |    92.5 |           7.5 |           0.99998 | True     | 9.0.81          |
|          4 | api-paiement          | CVE-2023-45648  | tomcat-embed-core | 9.0.70              | Agir               |    85.4 |           5.3 |           0.98193 | True     | 9.0.81          |
|          5 | api-paiement          | CVE-2024-50379  | tomcat-embed-core | 9.0.70              | Surveiller de près |    79.1 |           9.8 |           0.98784 | False    | 9.0.98          |
|          6 | api-paiement          | CVE-2024-56337  | tomcat-embed-core | 9.0.70              | Surveiller de près |    78.8 |           9.8 |           0.97669 | False    | 9.0.98          |
|          7 | api-paiement          | CVE-2025-55754  | tomcat-embed-core | 9.0.70              | Surveiller de près |    77.8 |           9.6 |           0.96029 | False    | 9.0.109         |
|          8 | api-paiement          | CVE-2024-1597   | postgresql        | 42.5.0              | Surveiller de près |    77.5 |           9.8 |           0.92446 | False    | 42.5.5          |
|          9 | service-notifications | CVE-2023-44487  | golang.org/x/net  | v0.15.0             | Surveiller de près |    76.3 |           7.5 |           0.99998 | True     | 0.17.0          |
|         10 | portail-client        | CVE-2025-64459  | django            | 4.2.0               | Surveiller de près |    73.2 |           9.1 |           0.9875  | False    | 4.2.26          |
|         11 | api-paiement          | CVE-2024-38819  | spring-webmvc     | 5.3.26              | Surveiller de près |    72.3 |           7.5 |           0.99104 | False    |                 |
|         12 | api-paiement          | CVE-2025-55752  | tomcat-embed-core | 9.0.70              | Surveiller de près |    72.3 |           7.5 |           0.99068 | False    | 9.0.109         |
|         13 | portail-client        | CVE-2026-112403 | pillow            | 9.5.0               | Surveiller de près |    70.3 |           9.8 |           0.78758 | False    | 13.0.0          |
|         14 | portail-client        | CVE-2025-57833  | django            | 4.2.0               | Surveiller de près |    70   |           8.1 |           0.97934 | False    | 4.2.24          |
|         15 | portail-client        | CVE-2026-112900 | pillow            | 9.5.0               | Surveiller de près |    68.7 |           9.8 |           0.7221  | False    | 13.0.0          |

## Comparaison avec des classements de référence

Plus la dernière vulnérabilité KEV arrive tôt, moins il faut de corrections pour couvrir toutes les failles réellement exploitées.

| classement                                  |   KEV dans le top 10 |   KEV dans le top 20 |   rang de la dernière KEV |   top 20 : actifs Internet |   top 20 : actifs isolés |
|:--------------------------------------------|---------------------:|---------------------:|--------------------------:|---------------------------:|-------------------------:|
| Notre moteur (SSVC + score)                 |                    5 |                    5 |                         9 |                         18 |                        0 |
| Notre moteur sans KEV ni SSVC (à l'aveugle) |                    3 |                    4 |                        42 |                         18 |                        0 |
| CVSS seul                                   |                    0 |                    1 |                       310 |                         17 |                        0 |
| EPSS seul                                   |                    4 |                    5 |                        15 |                         17 |                        1 |

Attention : KEV est une entrée du moteur complet, sa première ligne est donc favorisée par construction. La ligne « à l'aveugle » est la comparaison équitable avec CVSS seul et EPSS seul.
