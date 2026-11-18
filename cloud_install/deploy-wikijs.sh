#!/bin/bash
# =============================================================================
# Wiki.js 3 — Cloud Run Deployment
# =============================================================================
#
# Builds and deploys Wiki.js 3 to Cloud Run with Cloud SQL PostgreSQL.
# The database has a private IP only, so the service attaches to the VPC with
# Direct VPC egress and connects to the instance's private IP over TCP.
#
# Prerequisites:
#   - provision-wikijs.sh has been run
#   - GOOGLE_CLOUD_PROJECT set
#   - CLOUD_RUN_REGION set (must match the region the instance was created in)
#
# Usage:
#   export GOOGLE_CLOUD_PROJECT="your-project-id"
#   export CLOUD_RUN_REGION="your-region"
#   bash cloud_install/deploy-wikijs.sh
#
# Optional:
#   WIKIJS_SERVICE_NAME  Cloud Run service name (default: wikijs)
#   WIKIJS_VPC_NETWORK   VPC network (default: default)
#   WIKIJS_VPC_SUBNET    Subnet for Direct VPC egress (default: default)
#   ALLOW_UNAUTH         "false" requires IAM (roles/run.invoker) to reach the wiki
# =============================================================================

set -e

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

PROJECT_ID="${GOOGLE_CLOUD_PROJECT:-your-project-id}"
REGION="${CLOUD_RUN_REGION:-northamerica-northeast2}"
SERVICE_NAME="${WIKIJS_SERVICE_NAME:-wikijs}"
IMAGE_NAME="${REGION}-docker.pkg.dev/${PROJECT_ID}/eventmill/wikijs"

# Cloud SQL
SQL_INSTANCE_NAME="${WIKIJS_SQL_INSTANCE:-wikijs-db}"
SQL_DB_NAME="wikijs"

# VPC (Direct VPC egress to reach the private IP)
VPC_NETWORK="${WIKIJS_VPC_NETWORK:-default}"
VPC_SUBNET="${WIKIJS_VPC_SUBNET:-default}"

# Secrets
SECRET_DB_USERNAME="${WIKIJS_SECRET_DB_USERNAME:-wikijs-db-user}"
SECRET_DB_PASSWORD="wikijs-db-password"
SECRET_ADMIN_EMAIL="wikijs-admin-email"
SECRET_ADMIN_PASSWORD="wikijs-admin-password"

ALLOW_UNAUTH="${ALLOW_UNAUTH:-true}"

# Service account
SA_NAME="wikijs-runner"
SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"

echo "⚙ Wiki.js 3 — Cloud Run Deployment"
echo "==================================="
echo "Project:  ${PROJECT_ID}"
echo "Region:   ${REGION}"
echo "Service:  ${SERVICE_NAME}"
echo "SQL:      ${SQL_INSTANCE_NAME}"
echo "VPC:      ${VPC_NETWORK}/${VPC_SUBNET}"
echo "SA:       ${SA_EMAIL}"
echo ""

if [ "${PROJECT_ID}" = "your-project-id" ]; then
    echo "ERROR: Set GOOGLE_CLOUD_PROJECT before running this script."
    exit 1
fi

# Get the Cloud SQL private IP
SQL_PRIVATE_IP=$(gcloud sql instances list \
    --project="${PROJECT_ID}" \
    --filter="name=${SQL_INSTANCE_NAME} AND ipAddresses.type=PRIVATE" \
    --flatten="ipAddresses[]" \
    --format="value(ipAddresses.ipAddress)" 2>/dev/null)

if [ -z "${SQL_PRIVATE_IP}" ]; then
    echo "ERROR: Cloud SQL instance '${SQL_INSTANCE_NAME}' not found or has no private IP."
    echo "  Run provision-wikijs.sh first."
    exit 1
fi
echo "SQL private IP: ${SQL_PRIVATE_IP}"
echo ""

AUTH_FLAG="--no-allow-unauthenticated"
if [ "${ALLOW_UNAUTH}" = "true" ]; then
    AUTH_FLAG="--allow-unauthenticated"
fi

# ---------------------------------------------------------------------------
# Step 1: Build the container image
# ---------------------------------------------------------------------------
echo "📦 Building Wiki.js container image..."

gcloud builds submit \
    --project="${PROJECT_ID}" \
    --config=cloud_install/cloudbuild-wikijs.yaml \
    --substitutions="_REGION=${REGION}" \
    .

# ---------------------------------------------------------------------------
# Step 2: Deploy to Cloud Run
# ---------------------------------------------------------------------------
echo ""
echo "🚀 Deploying Wiki.js to Cloud Run..."

gcloud run deploy "${SERVICE_NAME}" \
    --project="${PROJECT_ID}" \
    --region="${REGION}" \
    --image="${IMAGE_NAME}:latest" \
    --platform=managed \
    --port=3000 \
    --memory=2Gi \
    --cpu=2 \
    --no-cpu-throttling \
    --min-instances=1 \
    --max-instances=1 \
    --timeout=300 \
    --concurrency=80 \
    --service-account="${SA_EMAIL}" \
    --network="${VPC_NETWORK}" \
    --subnet="${VPC_SUBNET}" \
    --vpc-egress=private-ranges-only \
    --set-env-vars="DB_HOST=${SQL_PRIVATE_IP},DB_PORT=5432,DB_NAME=${SQL_DB_NAME},DB_SSL=false" \
    --set-secrets="DB_USER=${SECRET_DB_USERNAME}:latest,DB_PASS=${SECRET_DB_PASSWORD}:latest,ADMIN_EMAIL=${SECRET_ADMIN_EMAIL}:latest,ADMIN_PASS=${SECRET_ADMIN_PASSWORD}:latest" \
    ${AUTH_FLAG}

# ---------------------------------------------------------------------------
# Step 3: Display URL
# ---------------------------------------------------------------------------
echo ""
echo "=============================================="
SERVICE_URL=$(gcloud run services describe "${SERVICE_NAME}" \
    --project="${PROJECT_ID}" \
    --region="${REGION}" \
    --format="value(status.url)" 2>/dev/null)

echo "✓ Wiki.js deployed!"
echo ""
echo "URL:     ${SERVICE_URL}"
echo "Service: ${SERVICE_NAME}"
echo "Region:  ${REGION}"
echo ""
echo "Sign in with the admin email and password stored in ${SECRET_ADMIN_EMAIL}"
echo "and ${SECRET_ADMIN_PASSWORD}, then go to Administration -> Security and"
echo "enable 'Trust X-Forwarded-* Proxy Headers' (required behind Cloud Run)."
if [ "${ALLOW_UNAUTH}" != "true" ]; then
    echo "The service requires IAM; grant roles/run.invoker or use:"
    echo "  gcloud run services proxy ${SERVICE_NAME} --region=${REGION}"
fi
echo ""
