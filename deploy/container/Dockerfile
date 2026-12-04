# syntax=docker/dockerfile:1
FROM node:26-alpine@sha256:0b8e30cad39525bc7475b098af04fae90f37a981945a51bc129288087ec9129f AS builder
WORKDIR /app
COPY package.json package-lock.json tsconfig.json ./
RUN npm ci --ignore-scripts
COPY protocol ./protocol
COPY worker ./worker
RUN npm run build

FROM node:26-alpine@sha256:0b8e30cad39525bc7475b098af04fae90f37a981945a51bc129288087ec9129f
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
