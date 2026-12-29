#!/bin/sh
# Ouvre une connexion vers chaque serveur. SERVER = adresse du serveur vue depuis un autre PC.
set -u
for target in "${SERVER:-hybride}:4433 X25519MLKEM768" "${SERVER:-classique}:4434 X25519"; do
  set -- $target
  if openssl s_client -connect "$1" -groups "$2" -servername lab.local </dev/null >/dev/null 2>&1; then
    echo "OK     $1 ($2)"
  else
    echo "ECHEC  $1 ($2)"
  fi
done
