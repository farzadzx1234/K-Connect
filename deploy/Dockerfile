# Multi-stage hardened container build for kconnect-server
FROM rust:1-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    cmake \
    pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

# Copy workspace manifests and M1/M2 crates
COPY Cargo.toml Cargo.lock ./
COPY crates/kconnect-proto crates/kconnect-proto
COPY crates/kconnect-crypto crates/kconnect-crypto
COPY crates/kconnect-server crates/kconnect-server

# Scope workspace members to the Linux server crates so Windows/Tauri workspace members are excluded
RUN awk 'BEGIN{in_m=0} /^members = \[/{print "members = [\n    \"crates/kconnect-proto\",\n    \"crates/kconnect-crypto\",\n    \"crates/kconnect-server\",\n]"; in_m=1; next} in_m && /^\]/{in_m=0; next} !in_m{print}' Cargo.toml > Cargo.toml.tmp \
    && mv Cargo.toml.tmp Cargo.toml \
    && cargo build --release -p kconnect-server \
    && strip /build/target/release/kconnect-server

FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 kconnect \
    && useradd --system --uid 10001 --gid kconnect --home-dir /var/lib/kconnect --shell /usr/sbin/nologin kconnect \
    && mkdir -p /var/lib/kconnect /etc/kconnect \
    && chown -R kconnect:kconnect /var/lib/kconnect \
    && chmod 0700 /var/lib/kconnect

COPY --from=builder /build/target/release/kconnect-server /usr/local/bin/kconnect-server

USER kconnect:kconnect
WORKDIR /var/lib/kconnect

VOLUME ["/var/lib/kconnect"]

EXPOSE 7443/tcp
EXPOSE 3478/udp

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/7445 && printf 'GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' >&3 && grep -q '200 OK' <&3"]

ENTRYPOINT ["/usr/local/bin/kconnect-server"]
CMD ["serve"]
