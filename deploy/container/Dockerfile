# syntax=docker/dockerfile:1
# Base image: node:26-alpine pinned by digest (required for Node 26 node:sqlite + HTTP relay).
# Immutable app files under /app are owned read-only by root:root; only /data is writable by USER node.
FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS builder
WORKDIR /app
COPY package.json package-lock.json tsconfig.json ./
RUN npm ci --ignore-scripts
COPY protocol ./protocol
COPY worker ./worker
RUN npm run build

FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33
WORKDIR /app
ENV PORT=8080
ENV BLOB_DIR=/data/blobs
ENV DB_PATH=/data/delivery.sqlite
COPY --chown=root:root --chmod=0444 package.json ./
COPY --chown=root:root --from=builder /app/protocol ./protocol/
COPY --chown=root:root --from=builder /app/worker/*.js ./worker/
COPY --chown=root:root --chmod=0444 deploy/container/server.mjs ./deploy/container/server.mjs
RUN chmod -R a+rX,go-w,u-w /app && mkdir -p /data/blobs && chown -R node:node /data
VOLUME ["/data"]
USER node
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:'+(process.env.PORT||'8080')+'/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"]
CMD ["node", "deploy/container/server.mjs"]
