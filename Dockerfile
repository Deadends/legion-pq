# =============================================================================
# Legion-PQ sidecar: static musl binary in a `FROM scratch` image.
# No OS packages, no shell, runs as non-root UID 65532.
#
#   docker build -t legion-pq-sidecar .
# =============================================================================

# --- build stage -------------------------------------------------------------
# Pinned. Edition-2024 dependencies (Plonky3 0.8) need a recent toolchain.
FROM rust:1.100-alpine AS builder
RUN apk add --no-cache musl-dev
WORKDIR /src

# Only manifests + sources enter the build (see .dockerignore: no secrets, no target/).
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked --bin sidecar \
 && cp target/release/sidecar /legion-pq-sidecar

# A writable state dir owned by the runtime user. `scratch` has no mkdir/chown, so it is
# prepared here; Docker copies this ownership into a fresh named volume mounted at /data.
RUN mkdir -p /data-skel && chown 65532:65532 /data-skel && chmod 700 /data-skel

# --- runtime stage -----------------------------------------------------------
FROM scratch
LABEL org.opencontainers.image.source="https://github.com/Deadends/legion-pq" \
      org.opencontainers.image.description="Zero-secret post-quantum ZK-STARK TLS 1.3 reverse-proxy sidecar" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"
COPY --from=builder /legion-pq-sidecar /legion-pq-sidecar
COPY --from=builder --chown=65532:65532 /data-skel /data
USER 65532:65532
EXPOSE 9443
ENV LEGION_LISTEN="0.0.0.0:9443" \
    LEGION_DATA_DIR="/data" \
    LEGION_CERT="/certs/cert.pem" \
    LEGION_KEY="/certs/key.pem"
ENTRYPOINT ["/legion-pq-sidecar"]
