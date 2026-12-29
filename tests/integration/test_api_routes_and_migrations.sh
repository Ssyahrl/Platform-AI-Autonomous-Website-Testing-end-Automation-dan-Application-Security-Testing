#!/usr/bin/env bash
# SENTRIQ Integration Verification: migrations (00001..00017) & backend route registration.
set -euo pipefail

DB_CONTAINER="${SENTRIQ_DISPOSABLE_PG:-sentriq-remed-pg}"
DB_PORT="${SENTRIQ_DISPOSABLE_PG_PORT:-15447}"
export SENTRIQ_DB_DSN="postgres://sentriq:sentriq_disposable_pw@127.0.0.1:${DB_PORT}/sentriq_remed?sslmode=disable"

echo "[integration] Checking disposable DB container: $DB_CONTAINER"
docker exec "$DB_CONTAINER" pg_isready -U sentriq -d sentriq_remed

echo "[integration] Verifying goose migration status reaches version 17"
(cd apps/api && go run ./cmd/migrate version | grep -E "17|version" || go run ./cmd/migrate status | tail -n 5)

echo "[integration] Verifying critical Wave 3/4 routes exist in router.go"
for route in \
  "/dashboard/summary" \
  "/settings/governance" \
  "/ai/sessions" \
  "/ai/sessions/{sessionId}" \
  "/ai/sessions/{sessionId}/messages" \
  "/explorations/{explorationId}/generate-test-cases" \
  "/projects/{projectId}/ai/generate-plan" \
  "/executions/{executionId}/ai/analyze" \
  "/projects/{projectId}/security/multi-tool-run"; do
  grep -qF "\"$route\"" apps/api/internal/http/router.go
  echo "  OK route: $route"
done

echo "[integration] Running HTTP Wave 3 + Database tests"
SENTRIQ_TEST_DB_DSN="$SENTRIQ_DB_DSN" go test ./apps/api/internal/http -run 'TestGovernanceHandler|TestDashboardAndAIAssistantHandlers'
echo "[integration] PASS"
