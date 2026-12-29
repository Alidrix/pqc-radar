#!/bin/sh
# Serveur TLS de test avec un certificat jetable. GROUP choisit l'échange de clés.
set -eu
openssl req -x509 -newkey ed25519 -keyout /tmp/key.pem -out /tmp/cert.pem -nodes -days 30 -subj /CN=lab
exec openssl s_server -key /tmp/key.pem -cert /tmp/cert.pem -accept "$PORT" -groups "$GROUP" -www
