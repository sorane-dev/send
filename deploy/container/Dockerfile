FROM node:22-alpine AS builder
WORKDIR /app
COPY package.json package-lock.json tsconfig.json ./
RUN npm ci --ignore-scripts
COPY protocol ./protocol
COPY worker ./worker
COPY deploy/firebase ./deploy/firebase
RUN npm run build

FROM node:22-alpine
WORKDIR /app
ENV PORT=8080
ENV BLOB_DIR=/data/blobs
ENV DB_PATH=/data/delivery.sqlite
VOLUME ["/data"]
COPY package.json ./
COPY --from=builder /app/protocol ./protocol/
COPY --from=builder /app/worker/*.js ./worker/
COPY deploy/container/server.mjs ./deploy/container/server.mjs
EXPOSE 8080
CMD ["node", "deploy/container/server.mjs"]
