# Feuille de route

Les priorités supposent que les entretiens prévus par [l'étude de marché](etude-de-marche.md)
confirment le besoin. Sinon, ils la réécrivent.

## 0.2 — fait

Capture et analyse TLS, QUIC, SSH, IKE, WireGuard, STARTTLS, PostgreSQL, RDP, DNS, HTTP et protocoles en clair ; sondes ; audit ; CBOM ; rapports ; console HUD ;
capteur distant ; MCP, skill, agent LLM local ; bouclier ; laboratoire et intégration continue.

## 0.3 — éprouver sur le terrain

- essai sur un vrai port miroir, mesure des paquets perdus et des connexions manquées ;
- ECH ; nommer DoT et DoH ; MySQL avec TLS négocié ; OpenVPN ; RDP sur UDP ;
- certificats TLS 1.2 observés passivement ;
- un jeton par capteur, nom du site sur chaque service ;
- paquets `.deb`, binaires signés, SBOM du projet ;
- fuzzing continu des analyseurs.

## 0.4 — rendre utile dans la durée

- historique et tendances (base de données), alertes (courriel, webhook, SIEM) ;
- comptes nominatifs et journal d'accès (OIDC) ;
- registre des fournisseurs et sonde planifiée ;
- rapports planifiés, marque blanche.

## Plus tard

- console multi-clients pour infogéreurs ;
- certificats post-quantiques (ML-DSA) quand l'écosystème suivra ;
- capteur sur équipement réseau ou boîtier dédié.

## Ne pas faire

- déchiffrer le trafic des utilisateurs ;
- inventer une cryptographie maison ;
- promettre la conformité ou l'anonymat.
