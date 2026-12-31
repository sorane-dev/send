# syntax=docker/dockerfile:1
# Base image: debian:bookworm-slim pinned by digest (minimal glibc + ca-certificates + non-root send user
# + bash /dev/tcp health probe without installing curl or wget).
FROM rust:1.100-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --locked --release -p send-relay-bin

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
RUN useradd --system --create-home --home-dir /data send && \
    apt-get update && apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/*
COPY --from=builder --chown=root:root --chmod=0555 /app/target/release/send-relay-bin /usr/local/bin/send-relay-bin
USER send
ENV PORT=8080 DB_PATH=/data/send-relay.sqlite
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD ["bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/${PORT:-8080} && printf 'GET /healthz HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n' >&3 && head -n 1 <&3 | grep -q ' 200 '"]
CMD ["send-relay-bin"]
