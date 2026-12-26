FROM rust:1.89-bookworm@sha256:948f9b08a66e7fe01b03a98ef1c7568292e07ec2e4fe90d88c07bb14563c84ff AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential perl make pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY experimental ./experimental
COPY tools ./tools
COPY fixtures ./fixtures

RUN cargo build --release --locked -p xrpl-light-relay \
    && strip target/release/xrpl-light-relay

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /src/target/release/xrpl-light-relay /usr/local/bin/xrpl-light-relay
RUN chmod 0555 /usr/local/bin/xrpl-light-relay
COPY light /srv/light

USER 65534:65534
EXPOSE 8080

ENTRYPOINT ["xrpl-light-relay"]
CMD ["--listen", "0.0.0.0:8080", "--network", "mainnet", "--max-clients", "15000", "--static-dir", "/srv/light"]
