# L'interface, et les écrans OLED transparents

![Console sur fond noir](captures/hud.png)

## Pourquoi elle est faite ainsi

Sur un OLED transparent, **un pixel noir est une vitre** et un pixel allumé flotte devant le
monde réel. D'où les règles suivies :

| Règle | Raison |
|---|---|
| fond en noir pur, aucun aplat ni dégradé de fond | tout ce qui n'est pas noir masque la vue |
| traits fins, texte clair et lumineux | lisibilité quand l'arrière-plan bouge |
| verdict donné par la **forme** (rond, triangle, carré, losange) et le texte, pas seulement la couleur | les couleurs se dénaturent selon ce qu'il y a derrière, et pour les daltoniens |
| décalage de quelques pixels toutes les 45 s, atténuation au repos | marquage des dalles OLED |
| mode miroir | affichage par réflexion (pare-brise, vitre sans tain) |

Lors des essais automatisés, environ 93 % des pixels de la console sont noirs.

## Lire le radar

- **Plus un point est près du centre, plus le service est exposé.** Anneaux : exposé, classique,
  protégé.
- Forme et couleur donnent le verdict. Un clic ouvre la fiche : constat, action, sonde.
- « À traiter » classe par urgence.

## Commandes

| Touche | Effet |
|---|---|
| `/` | ligne de commande : `sonde hôte:443`, `ssh hôte`, `filtre texte`, `aide` |
| `T` | mode transparent (retire les derniers aplats) |
| `M` | miroir |
| `F` | plein écran |
| `V` | annonces vocales, avec les voix installées sur la machine uniquement |
| `Échap` | fermer |

Le curseur de luminosité s'adapte à la lumière ambiante.

![Mode transparent](captures/hud-transparent.png)

## Sur un écran de supervision

Installez le certificat de la console (`cert.pem`) dans le magasin du poste, puis :

```bash
chromium --kiosk "https://console:8443/#<jeton>"
```

Le jeton dans la ligne de commande est lisible par les autres utilisateurs de la machine :
réservez cela à un poste dédié.

## Essayé, pas essayé

Essayé dans Chromium piloté, en 1920×1080, 1440×900, 1280×720 et au format téléphone.
**Aucun écran OLED transparent réel n'a été utilisé** : les réglages de luminosité et la
lisibilité devant un décor restent à valider sur le matériel.
