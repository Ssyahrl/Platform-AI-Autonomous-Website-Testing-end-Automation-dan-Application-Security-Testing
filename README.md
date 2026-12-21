# SENTRIQ — AI-Powered Quality Assurance and Application Security Testing Platform

SENTRIQ mengintegrasikan **Automation Testing (Playwright)**, **Dynamic Security Testing (OWASP ZAP & Nuclei)**, dan **Source-Code Audit (GitHub Read-Only + Gitleaks/Semgrep + Hybrid AI)** di bawah kendali **Human Approval** berbasis *canonical execution plan hash* dan isolasi Docker worker.

---

## 1. Struktur Repository

```text
sentriq/
├── apps/
│   ├── api/                 # Go 1.27.4 Control Plane API, CLI, & migrator
│   └── web/                 # React 18 + TypeScript + Vite + Semi Design UI (Phase 1 E1-T05)
├── services/
│   └── ai-orchestrator/     # Hybrid AI Orchestrator, Model Router, Privacy Gate, & 5 Agents
├── workers/
│   ├── automation-playwright/
│   ├── security-zap/
│   ├── security-nuclei/
│   ├── source-audit/
│   ├── egress-proxy/        # Controlled Egress Proxy (anti-SSRF & DNS rebinding)
│   └── pdf-renderer/        # Isolated Chromium PDF export (--network=none)
├── packages/
│   └── contracts/           # OpenAPI 3.1 & JSON Schemas (job-spec, worker-result, agents)
├── db/
│   └── migrations/          # SQL migrations (pressly/goose)
├── deploy/
│   └── images.lock          # Pinned container tags & immutable SHA-256 digests
├── tests/                   # integration/, e2e/, security/, fixtures/, ai-eval/
└── docs/
    ├── architecture/        # System Design v1.1
    └── implementation/      # Implementation Plan v1.0 & Backlog
```

---

## 2. Prasyarat & Konfigurasi Environment

### Versi Toolchain Terverifikasi (Phase 0)
- **Go:** `1.27.4` (`linux/amd64`)
- **Linter:** `golangci-lint` v2
- **Frontend:** Node.js `v24.21.0`, `npm 11.19.0`
- **Database:** PostgreSQL `16` / `18`
- **Container Runtime:** Docker `29.9.0`, Docker Compose `v5.6.0`
- **Local AI:** Ollama `0.40.3` (`qwen3:4b`, `qwen2.5-coder:3b`) pada RTX 3050 6GB

### Setup Environment
Salin `.env.example` menjadi `.env` (jangan pernah commit `.env` atau secret ke Git):
```bash
cp .env.example .env
```
Catatan port host lokal:
- Go Control Plane API menggunakan **`127.0.0.1:8090`** (port `8080` pada host dev sudah dipakai container lain).
- PostgreSQL development (`postgres:16-alpine`) berjalan via Docker Compose pada **`127.0.0.1:5433`** (terpisah dari PostgreSQL host `:5432`).
- Ollama menggunakan **`127.0.0.1:11434`**.

---

## 3. Perintah Build, Database, Lint, dan Test

```bash
make check-env       # Verifikasi toolchain & Docker network Phase 0
make db-up           # Jalankan container postgres:16-alpine (127.0.0.1:5433)
make migrate-up      # Terapkan seluruh SQL migrations (pressly/goose)
make migrate-status  # Cek status migrasi database
make migrate-down    # Rollback 1 langkah migrasi terbaru
make fmt             # Format kode Go (gofmt)
make lint            # Jalankan golangci-lint v2 di seluruh Go modules
make test            # Jalankan unit test Go workspace
make build           # Kompilasi Go packages
```

### Menjalankan Backend & Memeriksa Health Check

Konfigurasi HTTP Control Plane (lihat `.env.example`):
- `SENTRIQ_HTTP_HOST` (default `127.0.0.1`), `SENTRIQ_HTTP_PORT` (default `8090`)
- `SENTRIQ_HTTP_READ_TIMEOUT` (`15s`), `SENTRIQ_HTTP_WRITE_TIMEOUT` (`30s`), `SENTRIQ_HTTP_IDLE_TIMEOUT` (`60s`), `SENTRIQ_HTTP_REQUEST_TIMEOUT` (`30s`), `SENTRIQ_SHUTDOWN_TIMEOUT` (`10s`)
- `SENTRIQ_LOG_LEVEL` (`debug` | `info` | `warn` | `error`)
- `SENTRIQ_DB_DSN`, `SENTRIQ_JWT_SECRET` (minimal 32 byte non-placeholder), `SENTRIQ_MASTER_KEY` (32-byte key berformat base64 untuk Credential Vault AES-256-GCM, generate dengan `openssl rand -base64 32`), `SENTRIQ_COOKIE_SECURE` (wajib `true` saat `SENTRIQ_ENV=production`), `SENTRIQ_ALLOWED_ORIGINS` (allowlist CSRF `Origin`/`Referer`)

```bash
# Jalankan Control Plane HTTP server
make run-api

# Periksa health check root (di luar /api/v1)
curl -s http://127.0.0.1:8090/healthz
```

### Bootstrap & Provisioning Akun QA Engineer (`sentriq-cli` — ADR-012)
Password **dilarang** dikirim lewat argumen CLI (`--password` ditolak). Gunakan prompt terminal interaktif (TTY masked) atau `--password-stdin`:

```bash
# Build binary sentriq-cli
make build-cli

# Seed akun qa_engineer pertama (interaktif TTY prompt)
set -a && source .env && set +a
./apps/api/bin/sentriq-cli seed-user --email qa@sentriq.local --full-name "Lead QA Engineer"

# Provision akun qa_engineer tambahan
./apps/api/bin/sentriq-cli provision-user --email qa2@sentriq.local --full-name "Junior QA Engineer"
```

### Menjalankan Test & Frontend
- **Backend tests:** `make test` (atau `go test -v ./apps/api/...`)
- **Frontend (`apps/web` — React 18 + TypeScript + Vite + Semi Design):**
  - Install dependencies: `cd apps/web && npm install`
  - Sinkronkan tipe dari OpenAPI: `cd apps/web && npm run gen:types`
  - Jalankan dev server: `cd apps/web && npm run dev`
  - Jalankan lint, typecheck, test, dan build produksi:
    - `cd apps/web && npm run typecheck`
    - `cd apps/web && npm run lint`
    - `cd apps/web && npm test`
    - `cd apps/web && npm run build`
