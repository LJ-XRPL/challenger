# Multi-stage hardened image for challenger-mesh.
# Final stage is minimal non-root (UID 65532) Debian slim.

FROM rust:1.89-bookworm AS builder
WORKDIR /src

# Build dependencies for vendored OpenSSL (perl, make, gcc)
RUN apt-get update && apt-get install -y --no-install-recommends \
    perl make gcc libc6-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml ./
COPY src ./src

ARG RUSTFLAGS=""
RUN RUSTFLAGS="${RUSTFLAGS}" cargo build --release \
    && strip target/release/challenger-mesh

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /src/target/release/challenger-mesh /usr/local/bin/challenger-mesh
RUN chmod 0555 /usr/local/bin/challenger-mesh

USER 65532:65532
WORKDIR /data
EXPOSE 8090

ENTRYPOINT ["/usr/local/bin/challenger-mesh"]
CMD ["--listen", "0.0.0.0:8090", "--network", "mainnet", "--probe-interval-secs", "15"]
