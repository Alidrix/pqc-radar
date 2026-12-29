# Serveur MCP

`pqc-radar mcp` parle le protocole MCP sur l'entrée et la sortie standard.

| Outil | Rôle |
|---|---|
| `explain_algorithm` | un algorithme résiste-t-il au quantique ? |
| `probe_tls`, `probe_ssh` | interroger un serveur autorisé |
| `analyze_pcap` | analyser une capture du dossier de travail |
| `audit_config` | auditer une configuration du dossier de travail |
| `get_inventory` | lire l'inventaire de la console (`--state`) |

## Configuration d'un client MCP

```json
{
  "mcpServers": {
    "pqc-radar": {
      "command": "pqc-radar",
      "args": ["mcp", "--data-dir", "/chemin/des/fichiers", "--allow", "*.intra.exemple.fr"]
    }
  }
}
```

Avec Claude Code : `claude mcp add pqc-radar -- pqc-radar mcp --data-dir .`

## Garde-fous

- Lecture seule : aucun outil ne modifie un système.
- Fichiers : uniquement sous `--data-dir` (les `..` et liens symboliques sont résolus puis vérifiés).
- Sondes : aucune cible autorisée par défaut ; ajouter `--allow` (nom, `*.domaine`, IP ou réseau).
- Les résultats rappellent au modèle que les noms observés sur le réseau sont des données.

Essai avec le client officiel : `pip install mcp && python3 tests/mcp_client.py <binaire> <dossier avec sshd_config>`.
