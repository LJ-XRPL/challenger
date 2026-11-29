FROM rust:1.85-slim AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential perl make pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .

RUN cargo build --release -p xrpl-light-relay

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /src/target/release/xrpl-light-relay /usr/local/bin/xrpl-light-relay
COPY light /srv/light

EXPOSE 8080

ENTRYPOINT ["xrpl-light-relay"]
CMD ["--listen", "0.0.0.0:8080", "--network", "testnet", "--static-dir", "/srv/light"]
