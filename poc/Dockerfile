# Multi-stage Rust 1.98.0 container build for AegisMesh v2 Track B (`aegis-mcpd`, `aegisctl`).
# Every base image is pinned to an immutable `@sha256:` multi-arch OCI index digest (ADR 0006).

FROM rust:1.98.0-slim-bookworm@sha256:1469a27c125cb5a3aebfa4f4e4665d935b02fb72cc093b2c974b3d740e43f157 AS builder
WORKDIR /workspace

# Required on Linux strictly for the build-dependency `cmw 0.1.2 -> reqwest -> openssl-sys`
# pulled by `ear 0.6.0` (not linked into the compiled runtime binaries).
RUN apt-get update \
    && apt-get install -y --no-install-recommends pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# Preserve relative layout so `include_str!("../../../../docs/schemas/...")` resolves cleanly.
COPY docs/schemas ./docs/schemas
COPY poc ./poc

WORKDIR /workspace/poc
RUN cargo build --release --locked --bin aegis-mcpd --bin aegisctl

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS runtime
RUN useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin aegis
COPY --from=builder /workspace/poc/target/release/aegis-mcpd /usr/local/bin/aegis-mcpd
COPY --from=builder /workspace/poc/target/release/aegisctl /usr/local/bin/aegisctl
COPY poc/policies/mcp_policy.cel /etc/aegismesh/mcp_policy.cel
COPY poc/data /etc/aegismesh/data

USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/aegis-mcpd"]
CMD ["--serve-http", "0.0.0.0:8080"]
