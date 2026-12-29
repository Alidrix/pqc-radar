#!/usr/bin/env python3
"""Messagerie, FTP, annuaire et Telnet de laboratoire : juste assez de chaque protocole pour que de
vrais clients (openssl -starttls, curl) s'y connectent. Ne sert à rien d'autre."""
import socketserver
import ssl
import threading

CONTEXT = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
CONTEXT.load_cert_chain("/tmp/cert.pem", "/tmp/key.pem")

# Pour chaque port : bannière, commande de passage en TLS, réponses (mot-clé -> réponse).
TEXT = {
    25: (b"220 mail.lab ESMTP\r\n", b"STARTTLS", b"220 go ahead\r\n",
         {b"EHLO": b"250-mail.lab\r\n250 STARTTLS\r\n", b"MAIL": b"250 ok\r\n", b"QUIT": b"221 bye\r\n"}),
    143: (b"* OK IMAP4rev1 mail.lab\r\n", b"STARTTLS", b"{tag} OK begin TLS\r\n",
          {b"CAPABILITY": b"* CAPABILITY IMAP4rev1 STARTTLS\r\n{tag} OK done\r\n", b"LOGIN": b"{tag} NO refused\r\n"}),
    110: (b"+OK POP3 mail.lab\r\n", b"STLS", b"+OK begin TLS\r\n",
          {b"CAPA": b"+OK\r\nUSER\r\n.\r\n", b"USER": b"+OK\r\n", b"PASS": b"-ERR refused\r\n"}),
    21: (b"220 ftp.lab\r\n", b"AUTH", b"234 begin TLS\r\n",
         {b"USER": b"331 password\r\n", b"PASS": b"530 refused\r\n", b"QUIT": b"221 bye\r\n"}),
}


class Text(socketserver.BaseRequestHandler):
    def handle(self):
        port = self.server.server_address[1]
        banner, upgrade, ready, replies = TEXT[port]
        sock = self.request
        sock.settimeout(10)
        sock.sendall(banner)
        lines = sock.makefile("rb", buffering=0)
        while line := lines.readline(1000):
            words = line.split()
            if not words:
                continue
            tag = words[0] if port == 143 else b""
            verb = words[1 if port == 143 and len(words) > 1 else 0].upper()
            if verb == upgrade:
                sock.sendall(ready.replace(b"{tag}", tag))
                with CONTEXT.wrap_socket(sock, server_side=True) as secure:
                    secure.recv(1000)
                return
            sock.sendall(replies.get(verb, b"500 unknown\r\n").replace(b"{tag}", tag))
            if verb in (b"QUIT", b"PASS", b"LOGIN"):
                return


class Ldap(socketserver.BaseRequestHandler):
    """Répond « succès » à StartTLS et aux liaisons."""

    def handle(self):
        sock = self.request
        sock.settimeout(10)
        request = sock.recv(1000)
        if len(request) < 7 or request[0] != 0x30:
            return
        result = bytes([0x0A, 1, 0, 0x04, 0, 0x04, 0])
        identifier = request[4:5] if request[1] < 0x80 else b"\x01"
        start_tls = b"1.3.6.1.4.1.1466.20037" in request
        operation = bytes([0x78 if start_tls else 0x61, len(result)]) + result
        body = bytes([0x02, 1]) + identifier + operation
        sock.sendall(bytes([0x30, len(body)]) + body)
        if start_tls:
            with CONTEXT.wrap_socket(sock, server_side=True) as secure:
                secure.recv(1000)


class Telnet(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        self.request.sendall(b"\xff\xfd\x18login: ")
        self.request.recv(100)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass  # Les clients d'essai coupent sans préavis.


servers = [Server(("0.0.0.0", port), Text) for port in TEXT]
servers += [Server(("0.0.0.0", 389), Ldap), Server(("0.0.0.0", 23), Telnet)]
for server in servers[1:]:
    threading.Thread(target=server.serve_forever, daemon=True).start()
servers[0].serve_forever()
