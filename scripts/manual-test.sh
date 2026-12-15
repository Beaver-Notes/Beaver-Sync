#!/bin/sh
# Bring up the local Beaver-Sync stack and seed two manual-test accounts.
#
# Usage: sh scripts/manual-test.sh [plan-a] [email-a] [plan-b] [email-b]
#   defaults: starter/manual-a@example.test  pro/manual-b@example.test
# Password for both accounts is fixed: TestPassword123!
#
# Env overrides: PLAN_A PLAN_B EMAIL_A EMAIL_B API_PORT PASSWORD

set -e

PLAN_A=${1:-${PLAN_A:-starter}}
PLAN_B=${3:-${PLAN_B:-pro}}
EMAIL_A=${2:-${EMAIL_A:-manual-a@example.test}}
EMAIL_B=${4:-${EMAIL_B:-manual-b@example.test}}
PASSWORD=${PASSWORD:-TestPassword123!}

# compose publishes the API container's 3000 as host port ${API_PORT:-4000}
API_PORT=${API_PORT:-4000}
HEALTH_URL="http://localhost:${API_PORT}/health"

# run from the repo root so docker-compose.yml and .env resolve
cd "$(dirname "$0")/.."

echo "== 1/4 docker =="
if ! docker info >/dev/null 2>&1; then
  echo "ERROR: cannot reach the Docker daemon." >&2
  echo "Start Docker Desktop (or dockerd) and re-run: sh scripts/manual-test.sh" >&2
  exit 1
fi
docker compose version >/dev/null 2>&1 || {
  echo "ERROR: the 'docker compose' plugin is not installed." >&2
  exit 1
}

echo "== 2/4 docker compose up -d --build =="
docker compose up -d --build

# the API depends on healthy postgres + seaweedfs, so give it a bounded wait
echo "== 3/4 waiting for ${HEALTH_URL} =="
attempt=1
max_attempts=60
until curl -fsS "$HEALTH_URL" >/dev/null 2>&1; do
  if [ "$attempt" -ge "$max_attempts" ]; then
    echo "ERROR: API never became healthy after ${max_attempts} attempts." >&2
    echo "--- last 50 log lines of the api container ---" >&2
    docker compose logs --tail=50 api >&2
    echo "See scripts/manual-test.md for the common causes." >&2
    exit 1
  fi
  attempt=$((attempt + 1))
  sleep 2
done
echo "API is healthy."

# seed-test-tier.mjs talks to the host-published Postgres, not the container network
echo "== 4/4 seeding accounts =="
node scripts/seed-test-tier.mjs "$PLAN_A" "$EMAIL_A" "$PASSWORD"
node scripts/seed-test-tier.mjs "$PLAN_B" "$EMAIL_B" "$PASSWORD"

cat <<EOF

Done. Log in with either account (password for both: ${PASSWORD})

  ${PLAN_A}  ${EMAIL_A}
  ${PLAN_B}  ${EMAIL_B}

Local endpoints
  API       http://localhost:${API_PORT}
  Relay     ws://localhost:8080
  SeaweedFS http://localhost:9000   (S3, beaver / beaver-dev-secret, bucket beaver-sync)
  Postgres  localhost:5432          (beaver / beaver / beaver)

Next
  Logs     docker compose logs -f api
  Teardown docker compose down -v

Run scripts/manual-test.md for the scenario checklist.
EOF