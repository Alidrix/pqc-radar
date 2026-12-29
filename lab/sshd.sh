#!/bin/sh
# Serveur SSH de test. usage : sshd.sh [liste KexAlgorithms]
set -eu
mkdir -p /run/sshd
ssh-keygen -A >/dev/null
if [ $# -gt 0 ]; then
  exec /usr/sbin/sshd -D -e -o "KexAlgorithms=$1" -o PasswordAuthentication=no
fi
exec /usr/sbin/sshd -D -e -o PasswordAuthentication=no
