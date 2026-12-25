# syntax=docker/dockerfile:1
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
RUN mkdir -p /data/blobs && chown -R node:node /data /app
VOLUME ["/data"]
COPY --chown=node:node package.json ./
COPY --chown=node:node --from=builder /app/protocol ./protocol/
COPY --chown=node:node --from=builder /app/worker/*.js ./worker/
COPY --chown=node:node deploy/container/server.mjs ./deploy/container/server.mjs
USER node
EXPOSE 8080
CMD ["node", "deploy/container/server.mjs"]
