# syntax=docker/dockerfile:1
FROM node:22-alpine@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a AS builder
WORKDIR /app
COPY package.json package-lock.json tsconfig.json ./
RUN npm ci --ignore-scripts
COPY protocol ./protocol
COPY worker ./worker
COPY deploy/firebase ./deploy/firebase
RUN npm run build

FROM node:22-alpine@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a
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
