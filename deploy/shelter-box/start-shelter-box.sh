#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# One-command launcher for an offline-capable municipal shelter edge box:
# serves both /api/delivery/v1/* relay endpoints (including /forms/{id}) and
# static /app/ & /spot/ PWA assets from a single Rust binary over local LAN Wi-Fi.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PORT="${PORT:-8080}"
DATA_DIR="${DATA_DIR:-${ROOT_DIR}/deploy/shelter-box/data}"
DB_PATH="${DB_PATH:-${DATA_DIR}/shelter-relay.sqlite}"
STATIC_SITE_DIR="${STATIC_SITE_DIR:-${ROOT_DIR}/dist}"
RELAY_PUBLIC_URL="${RELAY_PUBLIC_URL:-http://127.0.0.1:${PORT}/api/delivery/v1}"

mkdir -p "${DATA_DIR}"

if [ ! -d "${STATIC_SITE_DIR}/app" ] || [ ! -d "${STATIC_SITE_DIR}/spot" ]; then
  echo "[shelter-box] Building static PWA (/app/ & /spot/)..."
  (cd "${ROOT_DIR}" && npm run build:site)
fi

BIN="${ROOT_DIR}/target/release/send-relay-bin"
if [ ! -x "${BIN}" ]; then
  BIN="${ROOT_DIR}/target/debug/send-relay-bin"
fi
if [ ! -x "${BIN}" ]; then
  echo "[shelter-box] Building Rust relay binary (send-relay-bin)..."
  (cd "${ROOT_DIR}" && cargo build --release -p send-relay-bin)
  BIN="${ROOT_DIR}/target/release/send-relay-bin"
fi

echo "[shelter-box] Starting offline shelter box"
echo "  Organizer PWA : http://127.0.0.1:${PORT}/app/"
echo "  Spot Form     : http://127.0.0.1:${PORT}/spot/"
echo "  Relay API     : ${RELAY_PUBLIC_URL}"
echo "  SQLite DB     : ${DB_PATH}"
echo "  Static Dir    : ${STATIC_SITE_DIR}"

exec env \
  PORT="${PORT}" \
  DB_PATH="${DB_PATH}" \
  STATIC_SITE_DIR="${STATIC_SITE_DIR}" \
  RELAY_PUBLIC_URL="${RELAY_PUBLIC_URL}" \
  "${BIN}"
