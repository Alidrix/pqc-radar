#!/bin/sh
# Une connexion de chaque sorte, vers les serveurs du laboratoire.
# SERVER : adresse de l'hôte du laboratoire, quand le trafic part d'un autre PC.
set -u
S="${SERVER:-}"
run() {
  label=$1; shift
  if timeout 15 "$@" >/dev/null 2>&1 </dev/null; then echo "OK     $label"; else echo "ECHEC  $label ($?)"; fi
}
TLS="openssl s_client -connect"
run "TLS hybride"        $TLS "${S:-hybride}:4433" -servername hybride.lab -groups X25519MLKEM768
run "TLS classique"      $TLS "${S:-classique}:4434" -servername classique.lab -groups X25519MLKEM768:X25519
run "TLS client ancien"  $TLS "${S:-hybride}:4433" -servername ancien-client.lab -groups X25519
run "TLS 1.2"            $TLS "${S:-tls12}:4435" -servername tls12.lab -tls1_2
run "TLS échange RSA"    $TLS "${S:-rsa}:4436" -servername rsa.lab -tls1_2 -cipher AES128-GCM-SHA256:@SECLEVEL=1
SSH="ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
# L'authentification échoue : seul l'échange de clés nous intéresse.
run "SSH hybride"        sh -c "$SSH -p $([ -n "$S" ] && echo 2201 || echo 22) lab@${S:-ssh-hybride} true 2>&1 | grep -q denied"
run "SSH classique"      sh -c "$SSH -p $([ -n "$S" ] && echo 2202 || echo 22) lab@${S:-ssh-classique} true 2>&1 | grep -q denied"
run "DNS en clair"       dig +short +tries=2 "@${S:-dns}" paie.exemple.lab
run "HTTP en clair"      curl -sf -H "Host: imprimante.lab" "http://${S:-web}:80/"
run "QUIC hybride"       quic_lab client "${S:-quic}:4443" quic.lab
run "QUIC classique"     python3 /lab/quic_classic.py "${S:-quic}" 4443 quic-ancien.lab
