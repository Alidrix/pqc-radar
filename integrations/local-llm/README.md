# LLM local

Le modèle tourne chez vous ; `agent.py` (bibliothèque standard Python) lui donne les outils de
PQC Radar. Tout serveur compatible avec l'API OpenAI convient.

```bash
# 1. Un serveur de modèle, au choix
llama-server -m modele.gguf --jinja --port 11434     # llama.cpp (--jinja active les outils)
ollama serve                                          # puis : ollama pull qwen3:4b

# 2. L'assistant
python3 agent.py --data-dir ./configs "Audite sshd_config"
python3 agent.py --allow 10.0.0.0/8 "Le serveur 10.0.0.5 est-il post-quantique ?"
```

Ollama attend le nom du modèle : `--model qwen3:4b`. Avec Qwen3, `--no-think` accélère la réponse.

## Protéger le serveur du modèle

Un serveur de LLM local répond souvent en HTTP sans authentification. Le bouclier ajoute HTTPS
post-quantique et un jeton, sans toucher au serveur :

```bash
pqc-radar shield --inference-only --upstream http://127.0.0.1:11434 --listen 0.0.0.0:11443 --san llm.intra
LLM_API_KEY=$(cat pqc-radar-data/shield.token) \
  python3 agent.py --url https://llm.intra:11443/v1 --ca pqc-radar-data/cert.pem "Bonjour"
```

`--inference-only` ne relaie que les routes de génération, en `GET`, `HEAD`, `POST` et `OPTIONS` :
un client ne peut ni télécharger ni supprimer de modèle, fonctions par lesquelles passent plusieurs attaques connues contre les
serveurs de modèles. `--allow-path /chemin` en ajoute d'autres.

Par défaut, un client qui ne sait pas faire `X25519MLKEM768` (OpenSSL antérieur à 3.5) est refusé ;
`--allow-classic` l'accepte. Le serveur de modèle doit n'écouter que sur `127.0.0.1`, sinon le
bouclier se contourne. Un reverse proxy comme Caddy sait aussi négocier ce groupe : l'intérêt du
bouclier est d'être déjà dans l'outil, refusant le classique sans configuration.

## Ce qui a été essayé

Le 29/12/2026, avec llama.cpp (image `ghcr.io/ggml-org/llama.cpp:server`) et Qwen3 1,7 milliard
de paramètres quantifié, sur 4 cœurs sans GPU : le modèle a appelé le bon outil pour expliquer un
algorithme, auditer un `sshd_config` et sonder un serveur, en 7 à 13 secondes par question.

Avec **Ollama** (image `ollama/ollama`, le même modèle importé depuis son fichier GGUF) : Ollama
lui reconnaît l'usage d'outils, les questions prennent 20 à 50 secondes sur CPU, et le bouclier
placé devant relaie `/v1` et `/api/tags` mais refuse `/api/pull`, `/api/delete` et `DELETE`. Le
téléchargement d'un modèle par `ollama pull` n'a pas été essayé ici.

**Limite constatée :** un petit modèle reformule parfois plus que ce que l'outil a mesuré (il a
déclaré « valide » un certificat auto-signé avant que le résumé de l'outil ne l'interdise
explicitement ; il a aussi parlé d'« authentification » pour un réglage d'échange de clés). La
sortie de l'outil fait foi, pas la phrase du modèle.
