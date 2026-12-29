# OpenSSL 3.5 : première série avec ML-KEM.
FROM ubuntu:26.04
RUN apt-get update && apt-get install -y --no-install-recommends openssl && rm -rf /var/lib/apt/lists/*
COPY server.sh client.sh /usr/local/bin/
RUN chmod +x /usr/local/bin/server.sh /usr/local/bin/client.sh
