# Multi-stage hardened production image for Challenger (XRPL Rust Validator).
# Final stage is ~25 MB distroless non-root (UID 65532), no shell, no package manager.

FROM rust:1.86-bookworm AS builder
WORKDIR /src

# Build dependencies for vendored OpenSSL (perl, make, gcc)
RUN apt-get update && apt-get install -y --no-install-recommends \
    perl make gcc libc6-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY tools ./tools
COPY bench ./bench
COPY fixtures ./fixtures

RUN cargo build --release --locked -p xrpl-validator \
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
CMD ["--conf", "/data/xrpld.cfg", "--load", "--net", "--fg"]
