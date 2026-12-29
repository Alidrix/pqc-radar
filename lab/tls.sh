#!/bin/sh
# Serveur TLS de test avec un certificat jetable. usage : tls.sh hybride|classique|tls12|rsa PORT
set -eu
openssl req -x509 -newkey rsa:2048 -keyout /tmp/key.pem -out /tmp/cert.pem -nodes -days 30 -subj /CN=lab 2>/dev/null
case "$1" in
  hybride) set -- -accept "$2" -groups X25519MLKEM768:X25519 ;;
  classique) set -- -accept "$2" -groups X25519 ;;
  tls12) set -- -accept "$2" -tls1_2 -groups X25519 ;;
  # Échange de clés RSA : aucune confidentialité persistante.
  rsa) set -- -accept "$2" -tls1_2 -cipher 'AES128-GCM-SHA256:@SECLEVEL=1' ;;
esac
exec openssl s_server -key /tmp/key.pem -cert /tmp/cert.pem -quiet -www "$@"
