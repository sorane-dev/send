# syntax=docker/dockerfile:1
FROM rust:1.89-bookworm AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --locked --release -p send-relay-bin

FROM debian:bookworm-slim
RUN useradd --system --create-home --home-dir /data send && \
    apt-get update && apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/send-relay-bin /usr/local/bin/send-relay-bin
USER send
ENV PORT=8080 DB_PATH=/data/send-relay.sqlite
EXPOSE 8080
CMD ["send-relay-bin"]
