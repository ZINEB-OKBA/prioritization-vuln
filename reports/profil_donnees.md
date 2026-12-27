# Profil des données NVD

Lignes : 215301

## Identifiants
- Doublons de cve_id : 0

## Fichier source vs année de publication
Les fichiers NVD sont rangés par année de l'IDENTIFIANT, pas par date de publication.

| source_file          |   2023 |   2024 |   2025 |   2026 |
|:---------------------|-------:|-------:|-------:|-------:|
| nvdcve-2.0-2023.json |  23686 |   5398 |   2014 |    419 |
| nvdcve-2.0-2024.json |      2 |  33119 |   5781 |    482 |
| nvdcve-2.0-2025.json |      0 |      0 |  39355 |   6197 |
| nvdcve-2.0-2026.json |      0 |      0 |      0 |  98848 |

## Statut NVD
| vuln_status         |   count |
|:--------------------|--------:|
| Analyzed            |   77022 |
| Deferred            |   64015 |
| Modified            |   48431 |
| Awaiting Analysis   |   12847 |
| Received            |    7386 |
| Rejected            |    4936 |
| Undergoing Analysis |     664 |

CVE non rejetées : 210365

## Scores CVSS (CVE non rejetées)
- v40 présent : 22.7 %
- v31 présent : 92.6 %
- v30 présent : 2.2 %
- v2 présent : 8.1 %
- Score v3 calculé par le NIST (Primary) : 34.9 %
- Aucun score CVSS : 4206 CVE

Part des CVE avec score v3 du NIST, par année de publication :

|   pub_year | 0      |
|-----------:|:-------|
|       2023 | 90.9 % |
|       2024 | 57.0 % |
|       2025 | 32.9 % |
|       2026 | 15.0 % |

## CWE
- Sans CWE : 3.5 %
- Seulement NVD-CWE-noinfo / Other : 6.6 %

Top 20 :

| cwe_ids        |   count |
|:---------------|--------:|
| CWE-79         |   28634 |
| NVD-CWE-noinfo |   12603 |
| CWE-89         |   12318 |
| CWE-862        |   10661 |
| CWE-787        |    6902 |
| CWE-416        |    6082 |
| CWE-22         |    6025 |
| CWE-284        |    5869 |
| CWE-352        |    5539 |
| CWE-125        |    5436 |
| CWE-78         |    4348 |
| CWE-94         |    3991 |
| CWE-863        |    3989 |
| CWE-200        |    3694 |
| CWE-918        |    3562 |
| CWE-476        |    3436 |
| CWE-639        |    3414 |
| CWE-74         |    3333 |
| CWE-20         |    2981 |
| CWE-306        |    2948 |

## Produits
- Avec configuration CPE (NIST) : 59.8 %
- Avec produits déclarés par le CNA (champ affected) : 99.8 %

## SSVC (CISA)
- Présent : 93.5 %

| ssvc_exploitation   |   count |
|:--------------------|--------:|
| none                |  153569 |
| poc                 |   42427 |
| active              |     751 |

## Descriptions
- Longueur médiane : 333 caractères (min 10, max 3998)
- Descriptions identiques à une autre : 15402
- Marquées disputed : 448
