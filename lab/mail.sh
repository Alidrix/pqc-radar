#!/bin/sh
# Serveur de messagerie et d' annuaire du laboratoire, avec un certificat jetable.
set -eu
openssl req -x509 -newkey rsa:2048 -keyout /tmp/key.pem -out /tmp/cert.pem -nodes -days 30 -subj /CN=lab 2>/dev/null
exec python3 /lab/mail.py
