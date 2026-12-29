# SENTRIQ v1 — FINAL ACCEPTANCE REPORT

**Tanggal:** 2026-12-28
**Workspace:** `/home/rylight/Documents/Kerja Praktik`
**Branch / HEAD:** `main` / `bde1333e3afd620676084e6eea788539ef9cb920` (tidak ada commit/push/reset/checkout/clean)

---

## Final Status

- **Engineering Scope v1 (Phases 1–7):** **`PASS`** — Seluruh implementasi lokal, integrasi, security guardrails, offline SCA, AST source-audit context, 8 deterministic non-destructive validators, frontend API parity, singleton manager lock, dan end-to-end multi-module Docker acceptance lulus dengan **exit code `0`**.
- **External Acceptance Item (`E10-T01` Live GitHub API & Browser Acceptance):** **`BLOCKED`** — Memerlukan kredensial GitHub resmi yang dimasukkan langsung oleh pengguna melalui UI `/source-audit`. Item ini **tidak** diklaim sebagai PASS.
- **Keputusan Release Keseluruhan:** **`PASS` untuk seluruh scope teknis v1 lokal; `E10-T01` live GitHub acceptance tetap `BLOCKED` (dependensi kredensial eksternal).**

---

## 1. Implementasi yang Selesai

### Phase 1 — Operational Closure
- `SENTRIQ_EXECUTION_MANAGER_ENABLED` didokumentasikan di `.env.example` beserta `SENTRIQ_EXECUTION_WORK_DIR`, `SENTRIQ_EXECUTION_POLL_INTERVAL`, `SENTRIQ_EXECUTION_HEAVY_CONCURRENCY`, `SENTRIQ_EXECUTION_LIGHT_CONCURRENCY`, dan `SENTRIQ_ALLOW_NON_TMPFS_SECRETS=false`.
- Default di `apps/api/internal/config/config.go`: `true` untuk `SENTRIQ_ENV=development` (mencegah job macet diam-diam di `Queued`), tetap `false` (explicit opt-in) untuk `test` dan `production`, serta menghormati override eksplisit.
- Ditambahkan `AcquireManagerSingletonLock` (PostgreSQL `pg_try_advisory_lock` berbasis `db_scope` pada koneksi khusus) di `apps/api/internal/execution/manager.go` dan dipasang di `apps/api/cmd/server/main.go` untuk mencegah double manager / double worker pada database yang sama.
- Jika `ExecutionManagerEnabled=false`, server mencatat peringatan eksplisit `execution_manager_disabled` di log startup.
- Diverifikasi dengan test `TestControlPlaneDoubleManagerLockRejectedAndRecoversAfterShutdown` (menolak instance ke-2, melepaskan lock saat graceful shutdown, dan instance ke-3 pulih bersih).

### Phase 2 — Frontend Integration Closure
- Memindahkan **seluruh** raw `fetch()` di luar `apiClient.ts` (`SecurityPage.tsx` `/validate-evidence` dan `/triage`) ke `apiClient` sehingga auto-refresh token dan error handling terpusat.
- Verifikasi: **`ZERO_RAW_FETCH_OUTSIDE_APICLIENT`**.
- Menambahkan 6 endpoint user-facing ke `apps/web/src/services/apiClient.ts` dan menghubungkannya ke UI dengan loading, empty, error, dan retry states:
  - `GET /explorations/{explorationId}/inventory/links` → `QATestCaseSpreadsheet.tsx`
  - `GET /explorations/{explorationId}/inventory/receipt` → `QATestCaseSpreadsheet.tsx`
  - `GET /executions/{executionId}/turns` → `ExecutionDetailPage.tsx` (panel *Autonomous Execution Turns & Recovery*)
  - `GET /executions/{executionId}/turns/recovery` → `ExecutionDetailPage.tsx`
  - `GET /executions/{executionId}/turns/{seq}` → `ExecutionDetailPage.tsx` (modal inspeksi turn detail)
  - `POST /evidence/{evidenceId}/link` → `ExecutionDetailPage.tsx` (modal *Link Evidence*)
- Mengubah default `showDemoBanner` pada `AppShell.tsx` menjadi `false` (tidak ada mock data dirender pada alur operasional; `mockData.ts` dibiarkan aman sebagai konstanta `DEMO_DATA_LABEL` tanpa menghapus referensi).

### Phase 3 — Offline SCA Scanner
- Implementasi paket `apps/api/internal/sca/scanner.go`: zero-network, read-only, menolak symlink, mem-parse `go.mod`, `package-lock.json`, `package.json`, dan `requirements.txt` secara deterministik.
- Mendukung verifikasi SHA-256 local advisory DB dengan metadata provenance (`db_version`, `provenance`, `generated_at`, `max_age_days`).
- Kejujuran status: DB hilang / checksum gagal → `INCOMPLETE_DB_UNAVAILABLE`; DB kedaluwarsa → `INCOMPLETE_DB_STALE` (**tidak pernah** mengklaim aman saat DB tidak valid/usang).
- Menyertakan seed DB kurasi lokal `workers/source-audit/rules/sca-local-db.json` (`1.0.0-seed`, secara eksplisit menyatakan tidak menyediakan cakupan OSV/Trivy penuh).

### Phase 4 — SourceAuditAgent AST & Cross-File Context
- Menambahkan `services/ai-orchestrator/agents/source_context.go` (`ExtractBoundedCodeContext`): menggunakan `go/parser` + `go/ast` untuk file Go (dan ekstraksi terbatas JS/TS/Python), menghubungkan imports, enclosing function, call sites, sources, sinks, sanitizers, dan relasi lintas-file lokal (dibatasi maksimal 4 sibling file, 128 KiB/file, tanpa symlink).
- Terintegrasi ke `SourceAuditAgent.Review` (`services/ai-orchestrator/agents/source_audit_agent.go`):
  - Redaksi ketat tetap dipertahankan (`gitleaks` selalu `[REDACTED_SECRET]`).
  - Repository `confidential` tetap diblokir dari provider cloud AI.
  - Konteks AST yang tidak lengkap (`ContextComplete=false`) menurunkan verdict `confirmed` menjadi `needs_validation` dengan `severity=nil` (`incomplete_ast_context`).
  - Output malformed/hallucinated file atau line tetap gagal fail-closed.

### Phase 5 — Deterministic Non-Destructive Vulnerability Validation
- Implementasi overlay registry dan 8 validator non-destruktif di `apps/api/internal/secassessment/deterministic_validators.go` (**tanpa** mengubah 6 file frozen checkpoint `E7-T04-1` atau mengubah 77 entri katalog `vulnintel` secara massal):
  1. `security_headers`
  2. `cookie_attributes` (dengan guard false-positive cookie preferensi `theme`/`lang`)
  3. `cors_misconfiguration` (membedakan wildcard tanpa credentials vs origin reflection + credentials)
  4. `redirect_behavior`
  5. `reflected_marker` *(lab-only, benign marker, tanpa klaim XSS eksekusi)*
  6. `http_methods` *(lab-only)*
  7. `tls_config` *(melaporkan `INSUFFICIENT_EVIDENCE` bila bukti TLS tidak ada)*
  8. `authz_multi_account` *(lab-only, guard false-positive resource publik)*
- Setiap validator memverifikasi `ScopeVerified` & `ApprovalVerified`, menghasilkan `EvidenceSHA256`, `ExpectedBehavior`, `ActualBehavior`, `FalsePositiveNotes`, dan `RequiresHumanReview: true` (tidak pernah memintas konfirmasi manusia Stage 4).

### Phase 6 — Autonomous Multi-Module E2E
- Test nyata `TestSENTRIQV1AutonomousMultiModuleWorkflowE2E` (`apps/api/internal/execution/v1_autonomous_multimodule_e2e_test.go`) pada ephemeral DB (`sentriq-remed-pg`) + Docker daemon + dummy HTTP lab app (`allocateUnusedLabIP`, tanpa IP hardcoded):
  - Penolakan enqueue tanpa approval valid.
  - Playwright functional worker berjalan via `egress-proxy` (`Completed`, `TargetContacted=true`, artifact PNG tervalidasi).
  - Offline SCA (`1` finding `golang.org/x/crypto`) + AST context (`SearchHandler`, source/sink extraction).
  - DAST Nuclei worker via `egress-proxy` (`Completed`).
  - Persist `security_findings` (`CWE-693`, `A05:2021`) & `source_audit_findings` (`dependency_risk`) + linked SHA-256 `evidence`.
  - Cross-project read ditolak fail-closed.
  - AI actor ditolak pada Stage 4 `PersistHumanConfirmation`.
  - Stage 3 `AssessAndPersistEvidenceValidation` → `EVIDENCE_VALIDATED` → Stage 4 Human Confirmation sukses.
  - Job worker gagal (`exit 7`) tetap tercatat `Failed` (tidak disamarkan sebagai `Completed`).
  - Report DB-grounded dibuat dengan pemisahan 3 entitas (`sec_findings=1`, `sa_findings=1`).
  - Integritas hash-chain `audit_logs` terverifikasi (`VerifyChain` PASS).

---

## 2. Daftar File yang Berubah / Ditambahkan (Finalization Program v1)

**Diubah:**
- `.env.example`
- `apps/api/internal/config/config.go`
- `apps/api/internal/config/config_runtime_test.go`
- `apps/api/internal/execution/manager.go`
- `apps/api/cmd/server/main.go`
- `apps/api/cmd/server/main_test.go`
- `apps/web/src/services/apiClient.ts`
- `apps/web/src/components/AppShell.tsx`
- `apps/web/src/pages/SecurityPage.tsx`
- `apps/web/src/pages/ExecutionDetailPage.tsx`
- `apps/web/src/components/QATestCaseSpreadsheet.tsx`
- `services/ai-orchestrator/agents/source_audit_agent.go`

**Ditambahkan:**
- `apps/api/internal/sca/scanner.go`
- `apps/api/internal/sca/scanner_test.go`
- `workers/source-audit/rules/sca-local-db.json`
- `services/ai-orchestrator/agents/source_context.go`
- `services/ai-orchestrator/agents/source_context_test.go`
- `apps/api/internal/secassessment/deterministic_validators.go`
- `apps/api/internal/secassessment/deterministic_validators_test.go`
- `apps/api/internal/execution/v1_autonomous_multimodule_e2e_test.go`
- `SENTRIQ-V1-FINAL-ACCEPTANCE.md`

**Migrasi yang digunakan:** Tidak ada migrasi baru (tetap pada versi `18` di ephemeral test DB; `sentriq-dev-postgres` tidak pernah dimigrasi atau dimodifikasi).

---

## 3. Hasil Test Acceptance & Exit Code

| Suite | Command | Hasil | Exit Code |
|---|---|---|---|
| Phase 1 Config & Server Lock | `go test -count=1 ./apps/api/internal/config/... ./apps/api/cmd/server/...` | PASS (`0.011s` + `1.873s`) | `0` |
| Phase 2 Frontend | `cd apps/web && npm run typecheck && npm run lint && npm test && npm run build` | PASS (`0` raw `fetch`, semua Vitest PASS, build `4.68s`) | `0` |
| AI Orchestrator & Egress Proxy | `go test -count=1 ./services/ai-orchestrator/... ./workers/egress-proxy/...` | PASS (`adapters`, `agents`, `engine`, `router`, `vulnintel`, `egress-proxy` `10.226s`) | `0` |
| API Unit & Integration Suite | `SENTRIQ_SKIP_DOCKER_TESTS=1 go test -count=1 -timeout 240s ./apps/api/cmd/... ./apps/api/internal/{config,sca,secassessment,ssrf,runtime,report,database,execution,http}/...` | PASS (`execution` `60.893s`, `http` `60.036s`, `database` `16.589s`, `runtime` `6.689s`, `secassessment` `0.600s`, `sca` `0.007s`) | `0` |
| Docker Acceptance Reconfirm | `go test -count=1 -timeout 240s -run '^(TestOrphanReaperCrossDBOwnershipIsolationDockerE2E\|TestSENTRIQV1AutonomousMultiModuleWorkflowE2E)$' ./apps/api/internal/execution/... && go test -count=1 -timeout 120s ./apps/api/internal/runtime/...` | PASS (`46.395s` + `5.791s`) | `0` |
| Multi-Module E2E Detail | `TestSENTRIQV1AutonomousMultiModuleWorkflowE2E` | PASS (`4.00s`, `SENTRIQ_V1_MULTIMODULE_E2E_OK`) | `0` |
| Security Guardrails & Checkpoint | `python3 tests/security/test_guardrails_and_isolation.py` | PASS (`E7-T04-1` SHA-256 utuh, ZAP 7/7, `images.lock` valid) | `0` |
| Reporting & AI Grounding | `bash tests/ai-eval/test_reporting_and_grounding.sh` | PASS (termasuk probe Ollama `qwen3:4b` lokal) | `0` |
| Build & Vet | `go build -o apps/api/bin/sentriq-server ./apps/api/cmd/server && go vet ./apps/api/... ./services/ai-orchestrator/...` | PASS | `0` |
| Lint File/Package Baru & Ubah | `golangci-lint run ./internal/sca/... ./internal/runtime/... ./cmd/server/... && golangci-lint run ./internal/secassessment/deterministic_validators*.go` | PASS (`0 issues`) | `0` |
| Diff Check | `git diff --check` | PASS | `0` |

> **Catatan Lint Pre-existing:** `golangci-lint` pada `./internal/config/...` melaporkan 1 temuan pre-existing (`apps/api/internal/config/config_runtime_test.go:171` `gosec G304`) pada file/baris yang tidak disentuh oleh program ini.

---

## 4. Security Regression, Local-Only & Protected Resource Integrity

- **Checkpoint `E7-T04-1` (6 file):** SHA-256 **utuh byte-for-byte** (diverifikasi ulang via `test_guardrails_and_isolation.py`).
- **Checkpoint `E10-T01` (GitHub Integration):** Timestamp seluruh file tetap **2026-12-23** (tidak diubah).
- **Database dev `sentriq-dev-postgres`:** `schema_ver=18`, `gh_conns=0` — tidak pernah dimigrasi atau dimodifikasi.
- **Database test `sentriq-remed-pg`:** hanya tersisa database bersih `postgres` dan `sentriq_remed` (seluruh DB ephemeral terhapus otomatis).
- **Docker networks `label=sentriq.managed=true`:** `0` tersisa.
- **Local-only:** Control plane default bind `127.0.0.1`, Postgres dev `127.0.0.1:5433`, Ollama lokal `127.0.0.1:11434`, tidak ada deployment publik.
- **Cross-project, cross-DB, SSRF, egress proxy, approval gate, evidence SHA-256, dan append-only audit chain:** seluruhnya lulus tanpa melemahkan guardrail.

---

## 5. Known Limitations & External Blockers

1. **`E10-T01` Live GitHub API & Browser Acceptance (`BLOCKED`):** Menunggu kredensial GitHub resmi yang dimasukkan melalui UI `/source-audit` oleh pengguna. Tidak diklaim PASS.
2. **Cakupan Offline SCA (`workers/source-audit/rules/sca-local-db.json`):** Berisi seed advisory kurasi lokal (4 entri Go/npm/PyPI untuk pengujian & baseline reproducible). **Tidak** menyediakan cakupan penuh OSV/Trivy sampai feed offline terkurasi diperbarui secara berkala.
3. **Cakupan Validasi Otomatis (`vulnintel`):** 8 validator non-destruktif berada pada overlay registry `DeterministicValidatorCatalog()` (di luar file `vulnintel/catalog.go` yang di-freeze oleh `E7-T04-1`). Kelas kerentanan lain tetap jujur berada pada `DETECTION_SUPPORTED` / `DOCUMENTED` / `UNSUPPORTED`.
4. **Controlled Exploitation:** Sengaja tidak mengimplementasikan exploit destruktif maupun pengujian di luar target lab yang diotorisasi.
5. **Produksi Execution Manager:** `SENTRIQ_EXECUTION_MANAGER_ENABLED` tetap default `false` di `production` dan `test` (explicit opt-in untuk keamanan akses Docker daemon).
