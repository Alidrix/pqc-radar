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
# Depuis un autre PC, on passe par les ports publiés, souvent différents : port interne, port publié.
p() { [ -n "$S" ] && echo "$2" || echo "$1"; }
run "TLS hybride"        $TLS "${S:-hybride}:4433" -servername hybride.lab -groups X25519MLKEM768
run "TLS classique"      $TLS "${S:-classique}:4434" -servername classique.lab -groups X25519MLKEM768:X25519
run "TLS client ancien"  $TLS "${S:-hybride}:4433" -servername ancien-client.lab -groups X25519
run "TLS 1.2"            $TLS "${S:-tls12}:4435" -servername tls12.lab -tls1_2
run "TLS échange RSA"    $TLS "${S:-rsa}:4436" -servername rsa.lab -tls1_2 -cipher AES128-GCM-SHA256:@SECLEVEL=1
SSH="ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
# L'authentification échoue : seul l'échange de clés nous intéresse.
run "SSH hybride"        sh -c "$SSH -p $(p 22 2201) lab@${S:-ssh-hybride} true 2>&1 | grep -q denied"
run "SSH classique"      sh -c "$SSH -p $(p 22 2202) lab@${S:-ssh-classique} true 2>&1 | grep -q denied"
run "DNS en clair"       dig +short +tries=2 -p "$(p 53 53535)" "@${S:-dns}" paie.exemple.lab
run "HTTP en clair"      curl -sf -H "Host: imprimante.lab" "http://${S:-web}:$(p 80 8880)/"
# Messagerie, FTP, annuaire, Telnet.
M="${S:-mail}"
SMTP=$(p 25 2525); IMAP=$(p 143 1143); POP=$(p 110 1110); FTP=$(p 21 2121); LDAP=$(p 389 1389); TELNET=$(p 23 2323)
run "SMTP STARTTLS"      $TLS "$M:$SMTP" -starttls smtp -servername smtp.lab
run "IMAP STARTTLS"      $TLS "$M:$IMAP" -starttls imap -servername imap.lab
run "LDAP StartTLS"      $TLS "$M:$LDAP" -starttls ldap -servername annuaire.lab
# En clair : le serveur refuse le mot de passe, il est pourtant déjà passé sur le réseau.
run "IMAP en clair"      sh -c "curl -s -m 5 --user lab:secret imap://$M:$IMAP/; true"
run "POP3 en clair"      sh -c "curl -s -m 5 --user lab:secret pop3://$M:$POP/; true"
run "FTP en clair"       sh -c "curl -s -m 5 --user lab:secret ftp://$M:$FTP/; true"
run "LDAP en clair"      python3 -c "import socket; s=socket.create_connection(('$M', $LDAP), 5); s.sendall(bytes.fromhex('3015020101601002010304036c61628006736563726574')); s.recv(100)"
run "Telnet en clair"    python3 -c "import socket; s=socket.create_connection(('$M', $TELNET), 5); s.recv(100); s.sendall(b'\xff\xfc\x18lab\r\n')"
run "QUIC hybride"       quic_lab client "${S:-quic}:4443" quic.lab
run "QUIC classique"     python3 /lab/quic_classic.py "${S:-quic}" 4443 quic-ancien.lab
# VPN : seulement depuis le réseau du laboratoire (les ports 500 et 4500 ne sont pas publiés).
if [ -z "$S" ]; then
  PQ=aes256gcm16-prfsha384-x25519-ke1_mlkem768
  run "IPsec hybride"    /lab/vpn.sh ike vpn-hybride "$PQ"
  run "IPsec classique"  /lab/vpn.sh ike vpn-classique "$PQ,aes256gcm16-prfsha384-x25519"
  run "WireGuard"        /lab/vpn.sh wg wireguard
fi
