# =============================================================================
# Stage 1: Hardened Native Rust Builder (Full RELRO + NX Stack + Locked Lockfile)
# =============================================================================
FROM rust:slim-bookworm@sha256:86234e857a413004348b471d11a4ebe1aa92d2eae2b6b143cac68fd1ac3c48be AS builder

WORKDIR /build
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc libc6-dev pkg-config libssl-dev ca-certificates binutils \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY src ./src

ENV RUSTFLAGS="-C link-arg=-Wl,-z,relro,-z,now -C link-arg=-Wl,-z,noexecstack"
RUN cargo build --release --locked \
    && strip --strip-all /build/target/release/oniontalk-relay-rs

# =============================================================================
# Stage 2: Hardened Debian Bookworm Slim Runtime (dist-upgrade + Tor 0.4.9.18 + Non-Root UID 10014)
# =============================================================================
FROM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc

LABEL org.opencontainers.image.title="OnionTalk Federated Relay Node (Rust Native Tokio/Axum)" \
      org.opencontainers.image.version="1.8.4" \
      org.opencontainers.image.description="Zero-Trust Tor v3 Hidden Service (0.4.9.18 Equi-X PoW) & E2EE Gossip Relay for OnionTalk Messenger (oniontalk-relay-rs)" \
      org.opencontainers.image.authors="OnionTalk Core <security@oniontalk.org>"

# Install OS security patches (dist-upgrade), strictly GPG-verified Tor 0.4.9.18 (Equi-X PoW enabled) from TorProject Bookworm repo, tini PID-1 reaper and non-root UID 10014
RUN export DEBIAN_FRONTEND=noninteractive \
    && apt-get update \
    && apt-get dist-upgrade -y \
    && apt-get install -y --no-install-recommends \
        gnupg gpgv apt-transport-https tini curl ca-certificates procps libcap2 \
    && curl -fsSL https://deb.torproject.org/torproject.org/A3C4F0F979CAA22CDBA8F512EE8CBC9E886DDD89.asc -o /tmp/tor-archive-key.asc \
    && gpg_out="$(gpg --show-keys --with-colons /tmp/tor-archive-key.asc)" \
    && pub_count="$(printf '%s\n' "$gpg_out" | awk -F: '$1 == "pub" { c++ } END { print c + 0 }')" \
    && primary_fpr="$(printf '%s\n' "$gpg_out" | awk -F: '$1 == "pub" { seen=1; next } seen && $1 == "fpr" { print $10; exit }')" \
    && [ "$pub_count" -eq 1 ] \
    && [ "$primary_fpr" = "A3C4F0F979CAA22CDBA8F512EE8CBC9E886DDD89" ] \
    && gpg --dearmor -o /usr/share/keyrings/deb.torproject.org-keyring.gpg /tmp/tor-archive-key.asc \
    && chmod 0644 /usr/share/keyrings/deb.torproject.org-keyring.gpg \
    && echo "deb [signed-by=/usr/share/keyrings/deb.torproject.org-keyring.gpg] https://deb.torproject.org/torproject.org bookworm main" \
       > /etc/apt/sources.list.d/tor.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        tor deb.torproject.org-keyring tor-geoipdb \
    && rm -f /tmp/tor-archive-key.asc \
    && apt-mark manual tor tini curl ca-certificates procps libcap2 \
    && apt-get purge -y --auto-remove gnupg apt-transport-https \
    && rm -rf /var/lib/apt/lists/* /root/.gnupg \
    && tor --version \
    && tor --list-modules | grep -qi "pow: yes" \
    && (find / -xdev -perm /6000 -type f -exec chmod a-s {} + 2>/dev/null || true) \
    && groupadd -g 10014 oniontalk \
    && useradd -u 10014 -g 10014 -d /data -s /usr/sbin/nologin -M oniontalk \
    && mkdir -p /data /app \
    && chown -R 10014:10014 /data /app \
    && chmod 700 /data

WORKDIR /app
COPY --from=builder /build/target/release/oniontalk-relay-rs /usr/local/bin/oniontalk-relay-rs
COPY entrypoint.sh /app/entrypoint.sh
RUN sed -i 's/\r$//' /app/entrypoint.sh \
    && chmod 0555 /usr/local/bin/oniontalk-relay-rs /app/entrypoint.sh

USER 10014:10014
VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=25s --retries=3 \
    CMD curl -fsS http://127.0.0.1:${PORT:-8080}/health >/dev/null && ( [ "${EXTERNAL_TOR:-0}" = "1" ] || [ -s "${DATA_DIR:-/data}/hidden_service/hostname" ] ) || exit 1

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["/app/entrypoint.sh"]
