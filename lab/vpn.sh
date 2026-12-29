#!/bin/sh
# VPN du laboratoire. Les secrets sont jetables et propres au laboratoire.
#   passerelle <propositions>   répondeur IKEv2 (strongSwan)
#   wireguard                   serveur WireGuard
#   ike <passerelle> <propositions>   et   wg <serveur>   côté client
set -eu
conf() { # nom, adresse distante, propositions
  printf 'connections { %s { version = 2\n remote_addrs = %s\n proposals = %s\n local { auth = psk }\n remote { auth = psk }\n children { %s { } } } }\nsecrets { ike-lab { secret = "laboratoire-pqc" } }\n' \
    "$1" "$2" "$3" "$1" > /etc/swanctl/conf.d/lab.conf
}
charon() {
  [ -S /var/run/charon.vici ] && return 0
  /usr/lib/ipsec/charon >/dev/null 2>&1 &
  sleep 1
}
# Clé WireGuard dérivée d'un libellé : aucune clé privée n'est écrite dans le dépôt.
key() {
  python3 -c 'import base64,hashlib,sys;print(base64.b64encode(hashlib.sha256(sys.argv[1].encode()).digest()).decode())' "$1"
}
tunnel() { # clé locale, clé distante, adresse locale, adresse distante, options du pair
  wireguard-go wg0 >/dev/null 2>&1
  umask 077
  key "$1" > /tmp/wg.key
  # shellcheck disable=SC2086
  wg set wg0 private-key /tmp/wg.key peer "$(key "$2" | wg pubkey)" allowed-ips "$4/32" $5
  ip addr add "$3/24" dev wg0
  ip link set wg0 up
}
case "$1" in
  passerelle)
    conf labo %any "$2"
    charon
    swanctl --load-all >/dev/null 2>&1
    exec sleep infinity
    ;;
  wireguard)
    tunnel labo-serveur labo-client 10.9.0.1 10.9.0.2 ""
    wg set wg0 listen-port 51820
    exec sleep infinity
    ;;
  ike)
    charon
    conf "$2" "$2" "$3"
    swanctl --load-all >/dev/null 2>&1
    # La SA IKE suffit, sans tunnel ESP : c'est elle qui porte l'échange de clés observé.
    swanctl --initiate --ike "$2" 2>&1 | grep -q "IKE_SA $2\[.*established"
    ;;
  wg)
    tunnel labo-client labo-serveur 10.9.0.2 10.9.0.1 "endpoint $2:51820"
    ping -c 1 -W 8 10.9.0.1
    ;;
esac
