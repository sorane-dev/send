#!/usr/bin/env bash
# Zero-cost / Free-tier Google Cloud Run + Firestore + GCS deployment script
# for Sorane Send Relay (Rust or Node.js immutable KVS container).
#
# Usage:
#   PROJECT_ID=my-gcp-project ./deploy/gcp/deploy-cloud-run.sh
#
# Optional environment variables:
#   REGION                   (default: asia-northeast1 — Cloud Run Tier 1 & Firestore free tier eligible)
#   SERVICE_NAME             (default: sorane-send-relay)
#   RUNTIME                  (default: rust | node)
#   BUILD_MODE               (default: cloudbuild | docker)
#   GCS_BUCKET               (default: ${PROJECT_ID}-send-blobs)
#   AR_REPO                  (default: sorane-send)
#   SA_NAME                  (default: send-relay-sa)
#   RATE_LIMIT_PER_MIN       (default: 120 — safe non-zero per-client rate limit)
#   RELAY_SIGNING_KEY_SECRET (optional Secret Manager secret name for RELAY_SIGNING_KEY_JWK)
#   CLOUDBUILD_DOCKER_IMAGE  (optional digest-pinned gcr.io/cloud-builders/docker@sha256:... image)
#   ENABLE_SCHEDULER         (default: false | true — creates 1 free Cloud Scheduler job using OIDC auth)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

PROJECT_ID="${PROJECT_ID:-$(gcloud config get-value project 2>/dev/null || true)}"
if [[ -z "${PROJECT_ID}" || "${PROJECT_ID}" == "(unset)" ]]; then
  echo "ERROR: PROJECT_ID is required. Example: PROJECT_ID=my-gcp-project $0" >&2
  exit 1
fi

REGION="${REGION:-asia-northeast1}"
SERVICE_NAME="${SERVICE_NAME:-sorane-send-relay}"
RUNTIME="${RUNTIME:-rust}"
BUILD_MODE="${BUILD_MODE:-cloudbuild}"
GCS_BUCKET="${GCS_BUCKET:-${PROJECT_ID}-send-blobs}"
AR_REPO="${AR_REPO:-sorane-send}"
SA_NAME="${SA_NAME:-send-relay-sa}"
SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
RATE_LIMIT_PER_MIN="${RATE_LIMIT_PER_MIN:-120}"
RELAY_SIGNING_KEY_SECRET="${RELAY_SIGNING_KEY_SECRET:-}"
CLOUDBUILD_DOCKER_IMAGE="${CLOUDBUILD_DOCKER_IMAGE:-}"
ENABLE_SCHEDULER="${ENABLE_SCHEDULER:-false}"

case "${RUNTIME}" in
  rust)
    DOCKERFILE="deploy/rust/Dockerfile"
    MEMORY="256Mi"
    ;;
  node)
    DOCKERFILE="deploy/container/Dockerfile"
    MEMORY="256Mi"
    ;;
  *)
    echo "ERROR: RUNTIME must be 'rust' or 'node' (got: ${RUNTIME})" >&2
    exit 1
    ;;
esac

IMAGE_TAG="$(git -C "${REPO_ROOT}" rev-parse --short HEAD 2>/dev/null || date +%Y%m%d%H%M%S)"
IMAGE_REPO="${REGION}-docker.pkg.dev/${PROJECT_ID}/${AR_REPO}/${SERVICE_NAME}-${RUNTIME}"
IMAGE_URI="${IMAGE_REPO}:${IMAGE_TAG}"

echo "==> Project: ${PROJECT_ID} | Region: ${REGION} | Service: ${SERVICE_NAME} | Runtime: ${RUNTIME}"

echo "==> [1/8] Enabling required Google Cloud APIs..."
APIS=(
  run.googleapis.com
  firestore.googleapis.com
  storage.googleapis.com
  artifactregistry.googleapis.com
  secretmanager.googleapis.com
)
if [[ "${BUILD_MODE}" == "cloudbuild" ]]; then
  APIS+=(cloudbuild.googleapis.com)
fi
if [[ "${ENABLE_SCHEDULER}" == "true" ]]; then
  APIS+=(cloudscheduler.googleapis.com)
fi
gcloud services enable "${APIS[@]}" --project="${PROJECT_ID}" --quiet

echo "==> [2/8] Ensuring minimal-privilege Service Account (${SA_EMAIL})..."
if ! gcloud iam service-accounts describe "${SA_EMAIL}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
  gcloud iam service-accounts create "${SA_NAME}" \
    --display-name="Sorane Send Relay (${SERVICE_NAME})" \
    --project="${PROJECT_ID}" \
    --quiet
fi
gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
  --member="serviceAccount:${SA_EMAIL}" \
  --role="roles/datastore.user" \
  --condition=None \
  --quiet >/dev/null

echo "==> [3/8] Ensuring Firestore Standard (default) database, composite indexes, and TTL policy..."
if ! gcloud firestore databases describe --database="(default)" --project="${PROJECT_ID}" >/dev/null 2>&1; then
  gcloud firestore databases create \
    --database="(default)" \
    --location="${REGION}" \
    --type=firestore-native \
    --project="${PROJECT_ID}" \
    --quiet
fi

# Composite indexes matching deploy/gcp/firestore.indexes.json (pk ASC, sk ASC / DESC)
gcloud firestore indexes composite create \
  --database="(default)" \
  --collection-group="sdd_kv" \
  --query-scope="COLLECTION" \
  --field-config="field-path=pk,order=ascending" \
  --field-config="field-path=sk,order=ascending" \
  --project="${PROJECT_ID}" \
  --async --quiet >/dev/null 2>&1 || true

gcloud firestore indexes composite create \
  --database="(default)" \
  --collection-group="sdd_kv" \
  --query-scope="COLLECTION" \
  --field-config="field-path=pk,order=ascending" \
  --field-config="field-path=sk,order=descending" \
  --project="${PROJECT_ID}" \
  --async --quiet >/dev/null 2>&1 || true

gcloud firestore fields ttls update expireAt \
  --database="(default)" \
  --collection-group="sdd_kv" \
  --enable-ttl \
  --project="${PROJECT_ID}" \
  --async --quiet >/dev/null 2>&1 || true

echo "==> [4/8] Ensuring GCS bucket (gs://${GCS_BUCKET}) + lifecycle policy..."
if ! gcloud storage buckets describe "gs://${GCS_BUCKET}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
  gcloud storage buckets create "gs://${GCS_BUCKET}" \
    --location="${REGION}" \
    --uniform-bucket-level-access \
    --public-access-prevention \
    --project="${PROJECT_ID}" \
    --quiet
fi
gcloud storage buckets update "gs://${GCS_BUCKET}" \
  --lifecycle-file="${SCRIPT_DIR}/gcs-lifecycle.json" \
  --project="${PROJECT_ID}" \
  --quiet
gcloud storage buckets add-iam-policy-binding "gs://${GCS_BUCKET}" \
  --member="serviceAccount:${SA_EMAIL}" \
  --role="roles/storage.objectAdmin" \
  --project="${PROJECT_ID}" \
  --quiet >/dev/null

echo "==> [5/8] Ensuring GCS HMAC key & maintenance token in Secret Manager (free tier: <=6 active versions)..."
HMAC_ID_SECRET="${SERVICE_NAME}-gcs-hmac-id"
HMAC_KEY_SECRET="${SERVICE_NAME}-gcs-hmac-secret"
MAINT_SECRET="${SERVICE_NAME}-maintenance-token"

ensure_secret_access() {
  local secret_name="$1"
  gcloud secrets add-iam-policy-binding "${secret_name}" \
    --member="serviceAccount:${SA_EMAIL}" \
    --role="roles/secretmanager.secretAccessor" \
    --project="${PROJECT_ID}" \
    --quiet >/dev/null
}

secret_has_latest_version() {
  local secret_name="$1"
  gcloud secrets versions describe latest --secret="${secret_name}" --project="${PROJECT_ID}" >/dev/null 2>&1
}

# Verify BOTH HMAC secrets exist and have active versions before skipping creation.
if ! secret_has_latest_version "${HMAC_ID_SECRET}" || ! secret_has_latest_version "${HMAC_KEY_SECRET}"; then
  HMAC_JSON="$(gcloud storage hmac create "${SA_EMAIL}" --project="${PROJECT_ID}" --format=json)"
  HMAC_ACCESS_ID="$(printf '%s' "${HMAC_JSON}" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("metadata",{}).get("accessId") or d.get("accessId",""))')"
  HMAC_SECRET_VAL="$(printf '%s' "${HMAC_JSON}" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("secret",""))')"
  if [[ -z "${HMAC_ACCESS_ID}" || -z "${HMAC_SECRET_VAL}" ]]; then
    echo "ERROR: Failed to parse GCS HMAC credentials" >&2
    exit 1
  fi
  gcloud secrets create "${HMAC_ID_SECRET}" --replication-policy="user-managed" --locations="${REGION}" --project="${PROJECT_ID}" --quiet >/dev/null 2>&1 || true
  printf '%s' "${HMAC_ACCESS_ID}" | gcloud secrets versions add "${HMAC_ID_SECRET}" --data-file=- --project="${PROJECT_ID}" --quiet >/dev/null
  gcloud secrets create "${HMAC_KEY_SECRET}" --replication-policy="user-managed" --locations="${REGION}" --project="${PROJECT_ID}" --quiet >/dev/null
  printf '%s' "${HMAC_SECRET_VAL}" | gcloud secrets versions add "${HMAC_KEY_SECRET}" --data-file=- --project="${PROJECT_ID}" --quiet >/dev/null
  unset HMAC_JSON HMAC_ACCESS_ID HMAC_SECRET_VAL
fi
ensure_secret_access "${HMAC_ID_SECRET}"
ensure_secret_access "${HMAC_KEY_SECRET}"

if ! secret_has_latest_version "${MAINT_SECRET}"; then
  gcloud secrets create "${MAINT_SECRET}" --replication-policy="user-managed" --locations="${REGION}" --project="${PROJECT_ID}" --quiet >/dev/null 2>&1 || true
  openssl rand -hex 32 | tr -d '\n' | gcloud secrets versions add "${MAINT_SECRET}" --data-file=- --project="${PROJECT_ID}" --quiet >/dev/null
fi
ensure_secret_access "${MAINT_SECRET}"

SECRETS_ARG="S3_ACCESS_KEY_ID=${HMAC_ID_SECRET}:latest,S3_SECRET_ACCESS_KEY=${HMAC_KEY_SECRET}:latest,MAINTENANCE_AUTH_TOKEN=${MAINT_SECRET}:latest"
if [[ -n "${RELAY_SIGNING_KEY_SECRET}" ]]; then
  if ! secret_has_latest_version "${RELAY_SIGNING_KEY_SECRET}"; then
    echo "ERROR: RELAY_SIGNING_KEY_SECRET '${RELAY_SIGNING_KEY_SECRET}' does not exist or has no active version in Secret Manager." >&2
    exit 1
  fi
  ensure_secret_access "${RELAY_SIGNING_KEY_SECRET}"
  SECRETS_ARG="${SECRETS_ARG},RELAY_SIGNING_KEY_JWK=${RELAY_SIGNING_KEY_SECRET}:latest"
fi

echo "==> [6/8] Ensuring Artifact Registry (${AR_REPO}) with 3-version cleanup policy (<=0.5 GB free tier)..."
if ! gcloud artifacts repositories describe "${AR_REPO}" --location="${REGION}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
  gcloud artifacts repositories create "${AR_REPO}" \
    --repository-format=docker \
    --location="${REGION}" \
    --project="${PROJECT_ID}" \
    --quiet
fi
gcloud artifacts repositories set-cleanup-policies "${AR_REPO}" \
  --location="${REGION}" \
  --policy="${SCRIPT_DIR}/artifact-cleanup-policy.json" \
  --project="${PROJECT_ID}" \
  --quiet >/dev/null

echo "==> [7/8] Building & pushing container image (${IMAGE_URI}) via ${BUILD_MODE}..."
if [[ "${BUILD_MODE}" == "cloudbuild" ]]; then
  if [[ -z "${CLOUDBUILD_DOCKER_IMAGE}" ]]; then
    BUILDER_DIGEST="$(gcloud container images describe gcr.io/cloud-builders/docker:latest --format='value(image_summary.digest)' 2>/dev/null || true)"
    if [[ "${BUILDER_DIGEST}" =~ ^sha256:[0-9a-f]{64}$ ]]; then
      CLOUDBUILD_DOCKER_IMAGE="gcr.io/cloud-builders/docker@${BUILDER_DIGEST}"
    else
      echo "ERROR: Failed to resolve immutable @sha256 digest for gcr.io/cloud-builders/docker. Set CLOUDBUILD_DOCKER_IMAGE=gcr.io/cloud-builders/docker@sha256:<digest>." >&2
      exit 1
    fi
  elif [[ ! "${CLOUDBUILD_DOCKER_IMAGE}" =~ @sha256:[0-9a-f]{64}$ ]]; then
    echo "ERROR: CLOUDBUILD_DOCKER_IMAGE must be pinned by @sha256 digest (got: ${CLOUDBUILD_DOCKER_IMAGE})" >&2
    exit 1
  fi
  TMP_CB="$(mktemp)"
  trap 'rm -f "${TMP_CB}"' EXIT
  cat >"${TMP_CB}" <<EOF
steps:
  - name: '${CLOUDBUILD_DOCKER_IMAGE}'
    args: ['build', '-f', '${DOCKERFILE}', '-t', '${IMAGE_URI}', '.']
images:
  - '${IMAGE_URI}'
EOF
  gcloud builds submit "${REPO_ROOT}" \
    --config="${TMP_CB}" \
    --region="${REGION}" \
    --project="${PROJECT_ID}" \
    --quiet
  rm -f "${TMP_CB}"
  trap - EXIT
elif [[ "${BUILD_MODE}" == "docker" ]]; then
  gcloud auth configure-docker "${REGION}-docker.pkg.dev" --quiet
  docker build --platform linux/amd64 -f "${REPO_ROOT}/${DOCKERFILE}" -t "${IMAGE_URI}" "${REPO_ROOT}"
  docker push "${IMAGE_URI}"
else
  echo "ERROR: BUILD_MODE must be 'cloudbuild' or 'docker' (got: ${BUILD_MODE})" >&2
  exit 1
fi

BUILT_DIGEST="$(gcloud artifacts docker images describe "${IMAGE_URI}" --project="${PROJECT_ID}" --format='value(image_summary.digest)')"
if [[ ! "${BUILT_DIGEST}" =~ ^sha256:[0-9a-f]{64}$ ]]; then
  echo "ERROR: Failed to resolve pushed image SHA-256 digest for ${IMAGE_URI}" >&2
  exit 1
fi
DEPLOY_IMAGE="${IMAGE_REPO}@${BUILT_DIGEST}"

echo "==> [8/8] Deploying Cloud Run service (${SERVICE_NAME}) by digest (${DEPLOY_IMAGE}) with scale-to-zero..."
gcloud run deploy "${SERVICE_NAME}" \
  --image="${DEPLOY_IMAGE}" \
  --region="${REGION}" \
  --project="${PROJECT_ID}" \
  --service-account="${SA_EMAIL}" \
  --allow-unauthenticated \
  --min-instances=0 \
  --max-instances=2 \
  --cpu=1 \
  --memory="${MEMORY}" \
  --cpu-throttling \
  --concurrency=80 \
  --timeout=60 \
  --set-env-vars="STORAGE_BACKEND=firestore,FIRESTORE_PROJECT_ID=${PROJECT_ID},FIRESTORE_DATABASE_ID=(default),FIRESTORE_COLLECTION=sdd_kv,S3_ENDPOINT=https://storage.googleapis.com,S3_BUCKET=${GCS_BUCKET},S3_REGION=auto,S3_FORCE_PATH_STYLE=true,TRUST_PROXY=true,RATE_LIMIT_PER_MIN=${RATE_LIMIT_PER_MIN}" \
  --set-secrets="${SECRETS_ARG}" \
  --quiet

SERVICE_URL="$(gcloud run services describe "${SERVICE_NAME}" --region="${REGION}" --project="${PROJECT_ID}" --format='value(status.url)')"
gcloud run services update "${SERVICE_NAME}" \
  --region="${REGION}" \
  --project="${PROJECT_ID}" \
  --update-env-vars="RELAY_PUBLIC_URL=${SERVICE_URL}/api/delivery/v1" \
  --quiet >/dev/null

if [[ "${ENABLE_SCHEDULER}" == "true" ]]; then
  JOB_NAME="${SERVICE_NAME}-maintenance"
  # Grant the service account Cloud Run invoker permission and use short-lived Google OIDC tokens
  # instead of storing a static bearer secret in Cloud Scheduler job headers.
  gcloud run services add-iam-policy-binding "${SERVICE_NAME}" \
    --region="${REGION}" \
    --project="${PROJECT_ID}" \
    --member="serviceAccount:${SA_EMAIL}" \
    --role="roles/run.invoker" \
    --quiet >/dev/null
  gcloud scheduler jobs delete "${JOB_NAME}" --location="${REGION}" --project="${PROJECT_ID}" --quiet >/dev/null 2>&1 || true
  gcloud scheduler jobs create http "${JOB_NAME}" \
    --location="${REGION}" \
    --schedule="0 */6 * * *" \
    --uri="${SERVICE_URL}/internal/maintenance/storage" \
    --http-method=POST \
    --oidc-service-account-email="${SA_EMAIL}" \
    --oidc-token-audience="${SERVICE_URL}" \
    --project="${PROJECT_ID}" \
    --quiet >/dev/null
fi

echo ""
echo "Deployment complete!"
echo "  Deployed image: ${DEPLOY_IMAGE}"
echo "  Relay URL:      ${SERVICE_URL}"
echo "  Health check:   ${SERVICE_URL}/healthz"
echo "  Receipt issuer: ${SERVICE_URL}/api/delivery/v1/receipt-issuer"
echo ""
echo "Verify with:"
echo "  curl -fsS ${SERVICE_URL}/healthz && echo"
echo "  curl -fsS ${SERVICE_URL}/api/delivery/v1/receipt-issuer && echo"
