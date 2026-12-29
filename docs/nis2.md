# PQC Radar et NIS 2

> Ce document n'est pas un avis juridique. L'outil produit des éléments de preuve ; il ne rend
> personne conforme.

## Où en est le texte (29 décembre 2026)

La loi n° 2026-1234 du 23 décembre 2026, qui transpose notamment NIS 2, a été publiée au Journal
officiel du 24 décembre d'après des reproductions tierces
([exemple](https://kohenavocats.com/journal-officiel/textes/loi-n-2026-1234-du-23-decembre-2026-relative-a-la-resilience-des-infrastructures-critiques-et-au-renforcement/)).
À vérifier sur Légifrance. Les obligations concrètes dépendent de décrets à paraître, et du
référentiel de l'ANSSI (ReCyF, encore en version de travail).

## Qui est concerné

- Les entités « essentielles » et « importantes » des secteurs listés par la directive, en
  général à partir de 50 salariés ou 10 M€ de chiffre d'affaires, avec des exceptions.
- **La chaîne d'approvisionnement** : un prestataire hors périmètre peut se voir imposer des
  exigences par contrat.

**Et l'éditeur de PQC Radar ?** Une personne seule qui publie un logiciel n'est pas, à ce titre,
une entité NIS 2. Une société qui proposerait une console hébergée ou de l'infogérance pourrait
le devenir (fournisseur de services numériques ou infogérés), selon sa taille, et aurait en
tout cas des exigences de ses clients. Le logiciel vendu relèverait du Cyber Resilience Act.

## Ce que l'outil apporte à l'article 21.2

| Point | Thème | Élément fourni | Ce qui manque encore |
|---|---|---|---|
| d | chaîne d'approvisionnement | sonde des services publics des fournisseurs | registre des fournisseurs, suivi contractuel |
| f | évaluation de l'efficacité | indice d'exposition, régressions | historique long, objectifs |
| h | cryptographie | inventaire des échanges de clés, CBOM, audit de configurations | la politique écrite elle-même, le chiffrement au repos |
| i | gestion des actifs | services observés sur le réseau | les actifs muets, les propriétaires |

Les points non listés (gestion des incidents, continuité, formation, contrôle d'accès…) sont
hors du champ de l'outil.

## Utilisation en pratique

1. Deux semaines de capture sur un port miroir.
2. Rapport « direction » : la phrase de synthèse et les décisions prioritaires.
3. Rapport « technique » et `cbom.json` : joints au dossier, avec la date et le périmètre
   observé.
4. Sonde des fournisseurs critiques, avec leur accord.
5. Refaire la mesure chaque trimestre et après chaque changement.
