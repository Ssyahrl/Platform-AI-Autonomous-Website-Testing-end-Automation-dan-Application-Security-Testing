SHELL := /bin/bash
.PHONY: help check-env fmt lint test build build-cli run-api db-up db-down migrate-up migrate-down migrate-status migrate-version

GO ?= go
GOLANGCI_LINT ?= golangci-lint
COMPOSE_DEV := docker compose --env-file .env -f deploy/docker-compose.dev.yml

help:
	@echo "SENTRIQ Monorepo Targets:"
	@echo "  make check-env       Verify required toolchain & Phase 0 environment"
	@echo "  make fmt             Format Go source files with gofmt"
	@echo "  make lint            Run golangci-lint across Go workspace modules"
	@echo "  make test            Run Go unit tests across workspace"
	@echo "  make build           Compile Go workspace packages"
	@echo "  make build-cli       Build sentriq-cli binary to apps/api/bin/sentriq-cli"
	@echo "  make run-api         Run Control Plane HTTP server (reads .env)"
	@echo "  make db-up           Start local dev PostgreSQL 16 container (127.0.0.1:5433)"
	@echo "  make db-down         Stop local dev PostgreSQL 16 container (preserves volume)"
	@echo "  make migrate-up      Apply pending SQL migrations using SENTRIQ_DB_DSN from .env"
	@echo "  make migrate-down    Roll back latest SQL migration"
	@echo "  make migrate-status  Show status of SQL migrations"
	@echo "  make migrate-version Show current database schema version"

check-env:
	@$(GO) version
	@$(GOLANGCI_LINT) --version
	@node -v
	@npm -v
	@docker --version
	@docker network inspect sentriq-worker-internal >/dev/null
	@docker network inspect sentriq-lab-targets >/dev/null
	@echo "Environment OK"

fmt:
	@gofmt -w ./apps/api ./db ./services/ai-orchestrator ./workers/egress-proxy

lint:
	@cd apps/api && $(GOLANGCI_LINT) run -c ../../.golangci.yml ./...
	@cd db && $(GOLANGCI_LINT) run -c .././.golangci.yml ./...
	@cd services/ai-orchestrator && $(GOLANGCI_LINT) run -c ../../.golangci.yml ./...
	@cd workers/egress-proxy && $(GOLANGCI_LINT) run -c ../../.golangci.yml ./...

test:
	@$(GO) test ./apps/api/... ./db/... ./services/ai-orchestrator/... ./workers/egress-proxy/...

build:
	@$(GO) build ./apps/api/... ./db/... ./services/ai-orchestrator/... ./workers/egress-proxy/...

build-cli:
	@mkdir -p apps/api/bin && cd apps/api && $(GO) build -o bin/sentriq-cli ./cmd/cli

run-api:
	@set -a && source .env && set +a && cd apps/api && $(GO) run ./cmd/server

db-up:
	@$(COMPOSE_DEV) up -d postgres

db-down:
	@$(COMPOSE_DEV) stop postgres

migrate-up:
	@set -a && source .env && set +a && cd apps/api && $(GO) run ./cmd/migrate up

migrate-down:
	@set -a && source .env && set +a && cd apps/api && $(GO) run ./cmd/migrate down

migrate-status:
	@set -a && source .env && set +a && cd apps/api && $(GO) run ./cmd/migrate status

migrate-version:
	@set -a && source .env && set +a && cd apps/api && $(GO) run ./cmd/migrate version
