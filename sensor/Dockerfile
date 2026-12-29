FROM ubuntu:26.04 AS build
RUN apt-get update && apt-get install -y --no-install-recommends cargo rustc gcc libc6-dev libpcap-dev ca-certificates
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM ubuntu:26.04
RUN apt-get update && apt-get install -y --no-install-recommends libpcap0.8t64 && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/pqc-radar-sensor /usr/local/bin/
ENTRYPOINT ["pqc-radar-sensor"]
