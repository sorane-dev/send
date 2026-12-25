# syntax=docker/dockerfile:1
FROM rust:1.100-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --locked --release -p send-relay-bin

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
RUN useradd --system --create-home --home-dir /data send && \
    apt-get update && apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/send-relay-bin /usr/local/bin/send-relay-bin
USER send
ENV PORT=8080 DB_PATH=/data/send-relay.sqlite
EXPOSE 8080
CMD ["send-relay-bin"]
