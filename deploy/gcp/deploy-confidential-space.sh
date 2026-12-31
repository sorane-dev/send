#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Production ISMAP / Japan-resident deployment script for soraneSend Relay
# on Google Cloud Confidential Space (AMD SEV-SNP / Intel TDX) + WIF + Cloud KMS HSM.
#
# Matches environment variables consumed by:
#   - crates/send-relay-bin/src/tee_gcp.rs
#   - crates/send-relay-bin/src/main.rs
#
# Usage:
#   PROJECT_ID=my-gcp-project \
#   PROJECT_NUMBER=123456789012 \
#   IMAGE_URI=asia-northeast1-docker.pkg.dev/my-gcp-project/sorane-send/relay@sha256:<64-hex> \
#   RELAY_SIGNING_KEY_CIPHERTEXT_B64=<kms-wrapped-base64> \
#   ./deploy/gcp/deploy-confidential-space.sh [--dry-run]

set -euo pipefail

DRY_RUN=false
for arg in "$@"; do
  case "$arg" in
    --dry-run)
      DRY_RUN=true
      ;;
    -h|--help)
      sed -n '2,15p' "$0"
      exit 0
      ;;
    *)
      echo "ERROR: Unknown argument: ${arg}" >&2
      exit 1
      ;;
  esac
done

PROJECT_ID="${PROJECT_ID:-}"
PROJECT_NUMBER="${PROJECT_NUMBER:-}"
REGION="${REGION:-asia-northeast1}"
ZONE="${ZONE:-${REGION}-a}"
INSTANCE_NAME="${INSTANCE_NAME:-sorane-send-tee}"
SA_NAME="${SA_NAME:-send-tee-sa}"
IMAGE_URI="${IMAGE_URI:-}"
TEE_PLATFORM="${TEE_PLATFORM:-amd_sev_snp}"
WIF_POOL="${WIF_POOL:-send-confidential-space-pool}"
WIF_PROVIDER="${WIF_PROVIDER:-confidential-space-oidc}"
KMS_KEYRING="${KMS_KEYRING:-send-tee-ring}"
KMS_KEY="${KMS_KEY:-send-relay-signing-wrap}"
RELAY_SIGNING_KEY_CIPHERTEXT_B64="${RELAY_SIGNING_KEY_CIPHERTEXT_B64:-}"
RATE_LIMIT_PER_MIN="${RATE_LIMIT_PER_MIN:-120}"
MACHINE_TYPE="${MACHINE_TYPE:-n2d-standard-2}"
LOG_REDIRECT="${LOG_REDIRECT:-cloud_logging}"
ATTESTATION_AUDIENCE="${ATTESTATION_AUDIENCE:-https://send.sorane.dev/relay/attestation}"

# Never allow plaintext signing key metadata in Confidential Space deployments.
if [[ -n "${RELAY_SIGNING_KEY_JWK:-}" ]]; then
  echo "ERROR: Plaintext RELAY_SIGNING_KEY_JWK is forbidden in Confidential Space mode. Wrap it with Cloud KMS and set RELAY_SIGNING_KEY_CIPHERTEXT_B64." >&2
  exit 1
fi

if [[ -z "${PROJECT_ID}" ]]; then
  if [[ "${DRY_RUN}" == "true" ]]; then
    echo "ERROR: PROJECT_ID is required." >&2
    exit 1
  fi
  PROJECT_ID="$(gcloud config get-value project 2>/dev/null || true)"
fi
if [[ -z "${PROJECT_ID}" || "${PROJECT_ID}" == "(unset)" ]]; then
  echo "ERROR: PROJECT_ID is required." >&2
  exit 1
fi

# Enforce Japan ISMAP-eligible residency.
case "${REGION}" in
  asia-northeast1|asia-northeast2) ;;
  *)
    echo "ERROR: REGION must be a Japan ISMAP-eligible region (asia-northeast1 or asia-northeast2), got: ${REGION}" >&2
    exit 1
    ;;
esac

if [[ "${ZONE}" != "${REGION}-"* ]]; then
  echo "ERROR: ZONE (${ZONE}) must belong to REGION (${REGION})." >&2
  exit 1
fi

# Enforce immutable @sha256 digest pin on the container image.
if [[ ! "${IMAGE_URI}" =~ @sha256:([0-9a-f]{64})$ ]]; then
  echo "ERROR: IMAGE_URI is required and must be pinned by @sha256:<64-hex> digest (got: ${IMAGE_URI:-<empty>})." >&2
  exit 1
fi
IMAGE_DIGEST="sha256:${BASH_REMATCH[1]}"

# Normalize and validate hardware TEE platform.
case "$(printf '%s' "${TEE_PLATFORM}" | tr '[:upper:]' '[:lower:]')" in
  amd_sev_snp|sev_snp|sev-snp)
    TEE_PLATFORM="amd_sev_snp"
    CONFIDENTIAL_COMPUTE_TYPE="SEV_SNP"
    WIF_HWMODEL="GCP_AMD_SEV_SNP"
    ;;
  intel_tdx|tdx)
    TEE_PLATFORM="intel_tdx"
    CONFIDENTIAL_COMPUTE_TYPE="TDX"
    WIF_HWMODEL="GCP_INTEL_TDX"
    ;;
  *)
    echo "ERROR: TEE_PLATFORM must be amd_sev_snp or intel_tdx (got: ${TEE_PLATFORM})." >&2
    exit 1
    ;;
esac

case "${LOG_REDIRECT}" in
  cloud_logging|false) ;;
  *)
    echo "ERROR: LOG_REDIRECT must be cloud_logging or false (got: ${LOG_REDIRECT})." >&2
    exit 1
    ;;
esac

if [[ -z "${RELAY_SIGNING_KEY_CIPHERTEXT_B64}" ]]; then
  echo "ERROR: RELAY_SIGNING_KEY_CIPHERTEXT_B64 is required (Cloud KMS-wrapped signing key)." >&2
  exit 1
fi

if [[ -z "${PROJECT_NUMBER}" ]]; then
  if [[ "${DRY_RUN}" == "true" ]]; then
    echo "ERROR: PROJECT_NUMBER is required with --dry-run." >&2
    exit 1
  fi
  PROJECT_NUMBER="$(gcloud projects describe "${PROJECT_ID}" --format='value(projectNumber)')"
fi

if [[ ! "${PROJECT_NUMBER}" =~ ^[0-9]+$ ]]; then
  echo "ERROR: PROJECT_NUMBER must be numeric (got: ${PROJECT_NUMBER})." >&2
  exit 1
fi

# Strictly production Confidential Space image family (no -debug images allowed).
VM_IMAGE_PROJECT="confidential-space-images"
VM_IMAGE_FAMILY="confidential-space"
SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
WIF_AUDIENCE="//iam.googleapis.com/projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${WIF_POOL}/providers/${WIF_PROVIDER}"
KMS_KEY_RESOURCE="projects/${PROJECT_ID}/locations/${REGION}/keyRings/${KMS_KEYRING}/cryptoKeys/${KMS_KEY}"
WIF_PRINCIPAL_SET="principalSet://iam.googleapis.com/projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${WIF_POOL}/attribute.image_digest/${IMAGE_DIGEST}"

# Pin all four attestation claims in the WIF OIDC provider attribute condition.
WIF_ATTRIBUTE_CONDITION="assertion.swname == 'CONFIDENTIAL_SPACE' && assertion.hwmodel == '${WIF_HWMODEL}' && assertion.submods.container.image_digest == '${IMAGE_DIGEST}' && assertion.dbgstat == 'disabled-since-boot'"

METADATA_CSV="tee-image-reference=${IMAGE_URI}"
METADATA_CSV+=",tee-container-log-redirect=${LOG_REDIRECT}"
METADATA_CSV+=",tee-restart-policy=Always"
METADATA_CSV+=",block-project-ssh-keys=TRUE"
METADATA_CSV+=",enable-oslogin=FALSE"
METADATA_CSV+=",tee-env-TEE_ATTESTATION_MODE=confidential-space"
METADATA_CSV+=",tee-env-TEE_PLATFORM=${TEE_PLATFORM}"
METADATA_CSV+=",tee-env-TEE_IMAGE_DIGEST=${IMAGE_DIGEST}"
METADATA_CSV+=",tee-env-TEE_ATTESTATION_AUDIENCE=${ATTESTATION_AUDIENCE}"
METADATA_CSV+=",tee-env-TEE_KEY_PROVIDER=gcp-kms"
METADATA_CSV+=",tee-env-TEE_WIF_AUDIENCE=${WIF_AUDIENCE}"
METADATA_CSV+=",tee-env-TEE_KMS_KEY_RESOURCE=${KMS_KEY_RESOURCE}"
METADATA_CSV+=",tee-env-RELAY_SIGNING_KEY_CIPHERTEXT_B64=${RELAY_SIGNING_KEY_CIPHERTEXT_B64}"
METADATA_CSV+=",tee-env-TRUST_PROXY=true"
METADATA_CSV+=",tee-env-RATE_LIMIT_PER_MIN=${RATE_LIMIT_PER_MIN}"

run_cmd() {
  if [[ "${DRY_RUN}" == "true" ]]; then
    printf '[dry-run] %q' "$1"
    shift
    for a in "$@"; do
      printf ' %q' "$a"
    done
    printf '\n'
  else
    "$@"
  fi
}

echo "==> Confidential Space target: project=${PROJECT_ID} region=${REGION} zone=${ZONE} platform=${CONFIDENTIAL_COMPUTE_TYPE} digest=${IMAGE_DIGEST}"

# 1. Enable required APIs
run_cmd gcloud services enable \
  compute.googleapis.com \
  confidentialcomputing.googleapis.com \
  iam.googleapis.com \
  iamcredentials.googleapis.com \
  sts.googleapis.com \
  cloudkms.googleapis.com \
  logging.googleapis.com \
  --project="${PROJECT_ID}" --quiet

# 2. Dedicated VM service account (least privilege: logging/metrics only; KMS unwrap goes through WIF attestation!)
run_cmd gcloud iam service-accounts create "${SA_NAME}" \
  --display-name="soraneSend Confidential Space (${INSTANCE_NAME})" \
  --project="${PROJECT_ID}" --quiet

# 3. Cloud KMS KeyRing & HSM CryptoKey (90-day rotation)
run_cmd gcloud kms keyrings create "${KMS_KEYRING}" \
  --location="${REGION}" \
  --project="${PROJECT_ID}" --quiet

run_cmd gcloud kms keys create "${KMS_KEY}" \
  --location="${REGION}" \
  --keyring="${KMS_KEYRING}" \
  --purpose=encryption \
  --protection-level=hsm \
  --rotation-period=90d \
  --project="${PROJECT_ID}" --quiet

# 4. Workload Identity Pool & OIDC Provider pinning all four Confidential Space claims
run_cmd gcloud iam workload-identity-pools create "${WIF_POOL}" \
  --location=global \
  --display-name="soraneSend Confidential Space Pool" \
  --project="${PROJECT_ID}" --quiet

run_cmd gcloud iam workload-identity-pools providers create-oidc "${WIF_PROVIDER}" \
  --location=global \
  --workload-identity-pool="${WIF_POOL}" \
  --issuer-uri="https://confidentialcomputing.googleapis.com" \
  --allowed-audiences="${WIF_AUDIENCE}" \
  --attribute-mapping="google.subject=assertion.sub,attribute.image_digest=assertion.submods.container.image_digest,attribute.hwmodel=assertion.hwmodel,attribute.dbgstat=assertion.dbgstat" \
  --attribute-condition="${WIF_ATTRIBUTE_CONDITION}" \
  --project="${PROJECT_ID}" --quiet

# 5. Bind KMS decrypter ONLY to the attested image digest principalSet
run_cmd gcloud kms keys add-iam-policy-binding "${KMS_KEY}" \
  --location="${REGION}" \
  --keyring="${KMS_KEYRING}" \
  --member="${WIF_PRINCIPAL_SET}" \
  --role="roles/cloudkms.cryptoKeyDecrypter" \
  --project="${PROJECT_ID}" --quiet

# 6. Launch Confidential Space VM (production image, SSH disabled, shielded VM enabled)
run_cmd gcloud compute instances create "${INSTANCE_NAME}" \
  --project="${PROJECT_ID}" \
  --zone="${ZONE}" \
  --machine-type="${MACHINE_TYPE}" \
  --confidential-compute-type="${CONFIDENTIAL_COMPUTE_TYPE}" \
  --maintenance-policy=TERMINATE \
  --shielded-secure-boot \
  --shielded-vtpm \
  --shielded-integrity-monitoring \
  --scopes=cloud-platform \
  --service-account="${SA_EMAIL}" \
  --image-project="${VM_IMAGE_PROJECT}" \
  --image-family="${VM_IMAGE_FAMILY}" \
  --metadata="${METADATA_CSV}"

echo "==> Done. Verify attestation with:"
echo "    curl -fsS https://<relay-endpoint>/api/delivery/v1/attestation | jq ."
