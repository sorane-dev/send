# syntax=docker/dockerfile:1
FROM node:25-alpine@sha256:bdf2cca6fe3dabd014ea60163eca3f0f7015fbd5c7ee1b0e9ccb4ced6eb02ef4 AS builder
WORKDIR /app
COPY package.json package-lock.json tsconfig.json ./
RUN npm ci --ignore-scripts
COPY protocol ./protocol
COPY worker ./worker
COPY deploy/firebase ./deploy/firebase
RUN npm run build

FROM node:25-alpine@sha256:bdf2cca6fe3dabd014ea60163eca3f0f7015fbd5c7ee1b0e9ccb4ced6eb02ef4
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
