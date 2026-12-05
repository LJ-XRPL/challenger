FROM rust:slim-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential perl make pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .

RUN cargo build --release -p xrpl-light-relay

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /src/target/release/xrpl-light-relay /usr/local/bin/xrpl-light-relay
COPY light /srv/light

USER 65534:65534
EXPOSE 8080

ENTRYPOINT ["xrpl-light-relay"]
CMD ["--listen", "0.0.0.0:8080", "--network", "mainnet", "--max-clients", "15000", "--static-dir", "/srv/light"]
