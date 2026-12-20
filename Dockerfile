# Multi-stage hardened image for Challenger (XRPL Rust Validator).
# Final stage is minimal non-root (UID 65532) Debian slim.

FROM rust:1.89-bookworm AS builder
WORKDIR /src

# Build dependencies for vendored OpenSSL (perl, make, gcc)
RUN apt-get update && apt-get install -y --no-install-recommends \
    perl make gcc libc6-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY experimental ./experimental
COPY tools ./tools
COPY fixtures ./fixtures

ARG RUSTFLAGS=""
RUN RUSTFLAGS="${RUSTFLAGS}" cargo build --release --locked -p xrpl-validator \
    && strip target/release/challenger

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/challenger /usr/local/bin/challenger
RUN chmod 0555 /usr/local/bin/challenger

USER 65532:65532
WORKDIR /data
EXPOSE 5095 51235

ENTRYPOINT ["/usr/local/bin/challenger"]
# Safe default: standalone loopback mode. Opt in to networking explicitly with `--net`.
CMD ["--conf", "/data/xrpld.cfg", "--standalone", "--fg"]
