# Ubuntu 26.04 : OpenSSL 3.5 (première série avec ML-KEM) pour le laboratoire.
FROM ubuntu:26.04 AS build
RUN apt-get update && apt-get install -y --no-install-recommends cargo rustc gcc g++ cmake make libc6-dev libpcap-dev ca-certificates
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY web ./web
COPY examples ./examples
RUN cargo build --release --locked

FROM build AS lab-build
RUN cargo build --release --locked --example quic_lab

# Outils du laboratoire : docker compose les utilise, la production n'en a pas besoin.
FROM ubuntu:26.04 AS lab
RUN apt-get update && apt-get install -y --no-install-recommends openssl openssh-server openssh-client \
    dnsmasq-base bind9-dnsutils python3 python3-aioquic curl \
    strongswan-charon strongswan-swanctl libstrongswan-standard-plugins wireguard-go wireguard-tools iproute2 iputils-ping && rm -rf /var/lib/apt/lists/*
COPY --from=lab-build /src/target/release/examples/quic_lab /usr/local/bin/
COPY lab/ /lab/

FROM ubuntu:26.04 AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends libpcap0.8t64 && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/pqc-radar /usr/local/bin/
VOLUME /data
ENV PQC_RADAR_DATA=/data
ENTRYPOINT ["pqc-radar"]
CMD ["run", "--demo", "--listen", "0.0.0.0:8443"]
