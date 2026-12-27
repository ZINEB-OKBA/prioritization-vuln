# Journal de nettoyage

Lignes en entrée : 232125

- R1 doublon de cve_id : 0 lignes retirées
- R2 cve_id mal formé : 0 lignes retirées
- R3 statut Rejected : 5250 lignes retirées
- R4 description absente ou < 20 caractères : 4 lignes retirées
- R5 date de publication illisible : 0 lignes retirées
- R5b last_modified < published : 0 lignes (gardées, signalées)
- R6 score CVSS hors [0, 10] mis à vide : 0
- R6b sévérité recalculée depuis le score : 0
- R7 CVE sans CWE exploitable : 23761
- R8 CVE sans aucun produit identifiable : 444
- R9 CVE partageant une description identique (gardées, groupées) : 17363

Lignes en sortie : 226871

## Contrôles finaux
- cve_id uniques : True
- Score v3 présent : 92.4 %
- Sans score v3 : 17182

Répartition des sévérités :

| cvss3_severity   |   count |
|:-----------------|--------:|
| MEDIUM           |   93509 |
| HIGH             |   83261 |
| CRITICAL         |   26462 |
| nan              |   17182 |
| LOW              |    6440 |
| NONE             |      17 |