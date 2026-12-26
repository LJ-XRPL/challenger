# Multi-stage hardened image for Challenger (XRPL Rust Validator).
# Final stage is minimal non-root (UID 65532) Debian slim.

FROM rust:1.89-bookworm@sha256:948f9b08a66e7fe01b03a98ef1c7568292e07ec2e4fe90d88c07bb14563c84ff AS builder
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
RUN if [ "$(uname -m)" = "aarch64" ]; then \
      export JEMALLOC_SYS_WITH_LG_PAGE=16; \
      export AARCH64_UNKNOWN_LINUX_GNU_JEMALLOC_SYS_WITH_LG_PAGE=16; \
    fi \
    && RUSTFLAGS="${RUSTFLAGS}" cargo build --release --locked -p xrpl-validator \
    && strip target/release/challenger

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -o 65532 -g 65532 -m 0750 /data
COPY --from=builder /src/target/release/challenger /usr/local/bin/challenger
RUN chmod 0555 /usr/local/bin/challenger

USER 65532:65532
WORKDIR /data
EXPOSE 5095 51235

ENTRYPOINT ["/usr/local/bin/challenger"]
# Safe default: standalone loopback mode respecting /data/xrpld.cfg without wiping /data on restart. Opt in to networking explicitly with `--conf /data/xrpld.cfg --net`.
CMD ["--conf", "/data/xrpld.cfg", "--standalone", "--fg"]
