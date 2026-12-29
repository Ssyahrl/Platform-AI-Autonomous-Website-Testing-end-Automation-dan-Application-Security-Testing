# SENTRIQ — PRODUCTION INTEGRATION CLOSURE REPORT

**Tanggal:** 2026-12-28
**Workspace:** `/home/rylight/Documents/Kerja Praktik`
**Branch / HEAD:** `main` / `bde1333e3afd620676084e6eea788539ef9cb920` (tidak ada `git commit`/`push`/`reset`/`checkout`/`clean`)
**Baseline Temuan:** [SENTRIQ-V1-INDEPENDENT-RELEASE-VERIFICATION.md](file:///home/rylight/Documents/Kerja%20Praktik/SENTRIQ-V1-INDEPENDENT-RELEASE-VERIFICATION.md)

---

## Final Status

- **Engineering Remediation (Gaps #1, #2, #3):** **`PASS`** — Seluruh gap integrasi produksi, mismatch kontrak JSON/query API↔UI, dan real multi-module E2E (dengan image Docker worker asli + HTTP API nyata) telah diperbaiki dan terverifikasi dengan **exit code `0`**.
- **External Dependency (`E10-T01` Live GitHub API & Browser Acceptance):** **`BLOCKED`** — Memerlukan kredensial GitHub resmi yang dimasukkan pengguna melalui UI `/source-audit`.

---

## 1. Baseline & Protected Resource Integrity

Seluruh SHA-256 hash terverifikasi **identik byte-for-byte** sebelum dan sesudah remediation:

### Checkpoint `E7-T04-1` (6 file — TIDAK DIUBAH)
- `docs/architecture/E7-T04-1-vulnerability-intelligence-taxonomy.md`: `f05a86f08409c60fda757d152855e6e2708cff2c563b75ce5aaaf79fbb5fcae9`
- `packages/contracts/vulnintel/vulnerability-intelligence.v1.schema.json`: `e6cc8ed9418762648960ac5fbca81d363ffae50a6eec85e28a9a6b3f86f880c2`
- `services/ai-orchestrator/vulnintel/types.go`: `b11e8d8a23219d313526d85df16746a5c3d6ed07bf8ae3de81ccda35d38800e1`
- `services/ai-orchestrator/vulnintel/catalog.go`: `80c00d2d2bcee21c898b3da16e16d2fda66ab10076fae85e97df5d1ff5a18ba6`
- `services/ai-orchestrator/vulnintel/validator.go`: `926ed4923ae9241b40509d5c533165bb42230d094f4e1866d660837bc126e1ea`
- `services/ai-orchestrator/vulnintel/vulnintel_test.go`: `2c474c986befa1bfe7b9ab088099859636d8924df87cdc108c7cba07a0d7c552`

### Checkpoint `E10-T01` (6 file — TIDAK DIUBAH)
- `apps/api/internal/githubconn/client.go`: `11fdc5f615e799513d78dad7520a17379a790de163e35d3bac5e61eec3a50071`
- `apps/api/internal/githubconn/githubconn_test.go`: `1ab5d85c1fa9d2bc4b8e906af4ce1102c7452a19fd38fd8c040d82dfa8b557b4`
- `apps/api/internal/githubconn/model.go`: `26757a1f93575a3c38639272bed058f0d7b2cd4185f47b176ea60b8833e84761`
- `apps/api/internal/githubconn/repository.go`: `686cf379fd5a26c7eeabee31d666cec06ada3edf4f4b019ad12c2fa6ceae757f`
- `apps/api/internal/githubconn/service.go`: `9996b722fa0b25f024ab92f79aa28df9baac50e8ca0472e5745faef71d10ecc7`
- `apps/api/internal/http/handlers/github_handler.go`: `6d1f3fb6e5c99896f5406bd00f18c0ae72e116a71dff768aff8656b5e1f1c0f5`

### Database & Docker State (Sesudah Remediation)
- **`sentriq-dev-postgres` (`127.0.0.1:5433`):** `schema_ver=18` (`goose_db_version`), `gh_conns=0` — **tidak pernah dimigrasi atau dimodifikasi**.
- **`sentriq-remed-pg` (`127.0.0.1:15447`):** hanya tersisa database bersih `postgres` dan `sentriq_remed`.
- **Docker networks `label=sentriq.managed=true`:** `0` tersisa.
- **Migrasi baru:** Tidak ada (tetap versi `18`).

---

## 2. Root Cause Setiap Gap & File yang Diubah

### Gap #1 — Production Path Integration
- **Root Cause:** `sca.ScanRepository`, `agents.ExtractBoundedCodeContext`, dan `secassessment.RunDeterministicValidator` sebelumnya hanya dipanggil dari unit test dan `v1_autonomous_multimodule_e2e_test.go`, sementara `SourceAuditHandler.HandleReview` meninggalkan `CodeContext: nil` dan memakai `verifyLine` tautologis.
- **Perbaikan:**
  - **B1 (Offline SCA):** Membuat `apps/api/internal/execution/source_audit_host_enhancers.go` dan menghubungkannya ke `Manager.dispatch` (`runHostSideSCAScan`) serta `Manager.ingestCompletedWorkspace` (`loadOrRunHostSCAReport`, `StageWorkerEvidence` → `host-sca/sca-report.json`, `persistHostSCAFindings` → `source_audit_findings` dengan `analyzer_source='sca_offline'`, `finding_category='dependency_risk'`, `verdict='needs_validation'`, `severity=NULL`).
  - **B2 (AST Context & Real Disk Verifier):** Menambahkan `agents.VerifyRepoLineRange` (`services/ai-orchestrator/agents/source_context.go`), mengekspos `CodeContext` pada `SourceAuditReviewResult` (`services/ai-orchestrator/agents/source_audit_agent.go`), menambahkan `buildHostASTContextArtifact` + `enrichPersistedFindingsWithASTSummary` di `execution` (menyimpan `host-ast/ast-context.json` dan `[ast_context ...]`), serta menghubungkan `WithRepoRootResolver` / `WithLocalRepoRoot` pada `SourceAuditHandler.HandleReview` (`apps/api/internal/http/handlers/sourceaudit_handler.go`) dengan perilaku fail-closed (`repo_snapshot_unavailable`) bila snapshot lokal tidak tersedia.
  - **B3 (Deterministic Validators):** Menambahkan status kanonikal `ValidationStatus` (`VALIDATED`, `NOT_VALIDATED`, `INCONCLUSIVE`, `NEEDS_MANUAL_REVIEW`, `ERROR`) pada `apps/api/internal/secassessment/deterministic_validators.go`; menambahkan `DeterministicValidation` pada `ProofOfImpactReport` + `AssessAndPersistProofOfImpactInput` + `GetLatestDeterministicValidation` (read-back dari `audit_logs`, bug `ORDER BY seq DESC` → `ORDER BY id DESC` ditemukan & diperbaiki oleh test) pada `proof_of_impact.go` / `proof_of_impact_service.go`; menghubungkannya ke `serveValidateEvidence` (`finding_stage_and_agent_helper.go`), `serveGetLatestVerification` (`finding_verification_helper.go`), serta mendaftarkan `GET /api/v1/security/validators` (`securityfinding_handler.go`, `router.go`).
  - **Server wiring:** `apps/api/cmd/server/main.go` meneruskan `SENTRIQ_SCA_VULN_DB_PATH`, `SENTRIQ_SCA_VULN_DB_SHA256`, dan `SENTRIQ_SOURCE_AUDIT_LOCAL_REPO_ROOT`.

### Gap #2 — API/UI Contract Closure
- **Root Cause:** `ExecutionDetailPage.tsx` membaca `event_type`/`phase` (tidak ada di `AutonomousTurnDTO`) dan `status`/`recovery_state`/`last_seq` (tidak ada di `TurnRecoverySnapshot`); `QATestCaseSpreadsheet.tsx` membaca `digest` (backend mengembalikan `sha256_digest`) dan tidak memiliki error/retry state pada `inventoryLinksQuery`; `HandleListTurns` mengabaikan query param `after_seq`.
- **Perbaikan:**
  - `apps/api/internal/http/handlers/autonomous_turn_handler.go`: membaca & memvalidasi `after_seq` (`uint64`, `400 VALIDATION_FAILED` bila tidak valid, filter `t.Seq > afterSeq`).
  - `apps/web/src/services/apiClient.ts`: menambahkan interface ketat (`InventoryLinkItem`, `InventoryLinksResponse`, `InventoryReceipt`, `AutonomousTurnItem`, `AutonomousTurnDetail`, `AutonomousTurnsSummary`, `PaginatedAutonomousTurns`, `AutonomousTurnRecoverySnapshot`, `DeterministicValidatorDescriptor`) dan fungsi `listDeterministicValidators()`.
  - `apps/web/src/pages/ExecutionDetailPage.tsx`: kolom turn memakai `seq`, `agent_name`, `state`, `cmd_action`, `verification_status`; banner recovery memakai `last_obs_seq`, `last_cmd_seq`, `incomplete_turns_found`, `divergence_detected`, `transitioned_failed`, `termination_reason`; menambahkan loading/error/Retry states.
  - `apps/web/src/components/QATestCaseSpreadsheet.tsx`: membaca `sha256_digest` serta menambahkan loading, error, dan tombol `Retry Links` / `Retry Receipt`.

### Gap #3 — Real Production Multi-Module E2E
- **Root Cause:** `TestSENTRIQV1AutonomousMultiModuleWorkflowE2E` menggunakan shell script sintetis, menyisipkan finding/evidence manual via SQL/repo, dan melewati HTTP router.
- **Perbaikan:** Menambahkan 3 suite pengujian nyata tanpa menghapus test lama:
  - `apps/api/internal/execution/source_audit_sca_ast_integration_test.go` (`TestSourceAuditHostSCAAndASTProductionPathDockerE2E`)
  - `apps/api/internal/http/production_integration_closure_test.go` (`TestProductionIntegrationClosureHTTP`)
  - `apps/api/internal/execution/real_production_multimodule_e2e_test.go` (`TestSENTRIQRealProductionMultiModuleE2E`)
  - `apps/web/src/test/production_contracts.test.tsx` (Vitest)

---

## 3. Production Call Graph (Sebelum vs Sesudah)

| Komponen | Sebelum | Sesudah (Production Path) |
|---|---|---|
| **Offline SCA** | Hanya unit test & direct call di `v1_autonomous_multimodule_e2e_test.go` | `Manager.dispatch` → `runHostSideSCAScan` → `sca.ScanRepository` (host-only `sca-report.json`) → `Manager.ingestCompletedWorkspace` → `StageWorkerEvidence` (`static_scan_json`) → `persistHostSCAFindings` → `source_audit_findings` (`sca_offline`) + `audit_logs` (`source_audit.sca_scanned`, `source_audit.sca_ingested`) |
| **AST Cross-File Context** | Hanya unit test; `HandleReview` selalu `CodeContext: nil` & tautological `verifyLine` | (1) Ingestion path: `Manager.ingestCompletedWorkspace` → `buildHostASTContextArtifact` → `agents.ExtractBoundedCodeContext` → `host-ast/ast-context.json` (`evidence`) + `[ast_context ...]` di `source_audit_findings.rationale` + `audit_logs` (`source_audit.ast_context_enriched`). (2) HTTP review path: `POST /api/v1/source-audit-findings/{id}/review` → `SourceAuditHandler.HandleReview` → `ExtractBoundedCodeContext` + `VerifyRepoLineRange` (fail-closed `repo_snapshot_unavailable` bila tidak ada snapshot) → `SourceAuditAgent.Review` → mengembalikan `code_context` |
| **Deterministic Validators** | Hanya unit test & direct call di `v1_autonomous_multimodule_e2e_test.go` | `GET /api/v1/security/validators` → `DeterministicValidatorCatalog()` (8 validator). `POST /api/v1/{security-findings,source-audit-findings}/{id}/validate-evidence` → `serveValidateEvidence` (server-enforced `ScopeVerified` & `ApprovalVerified`) → `RunDeterministicValidator` → `AssessAndPersistEvidenceValidation` → `finding_intel_verifications` + `audit_logs` (`deterministic_validation`) → read-back via `GET /api/v1/security-findings/{id}/verification` |

---

## 4. Docker Image Pinned yang Benar-Benar Digunakan

| Worker | Image & Digest (`deploy/images.lock`) | Bukti Runtime |
|---|---|---|
| `automation-playwright` | `sentriq/automation-playwright:0.1.0` (`sha256:eb7dd740504c003e4cc9d4a21329447a6746f9347bc6200c5b4439f52277550d`) | Exit `0`, mediated via `egress-proxy`, `exploration_inventory_receipts` (`sha256_digest`) |
| `security-nuclei` | `sentriq/security-nuclei:0.1.0` (`sha256:3b0f814ddf2fbc25db74866f9d2815e1867a39852f16228f0b2839cd0818a055`) | Exit `0`, mediated via `egress-proxy`, real `security_findings` + `nuclei_jsonl` |
| `source-audit` | `sentriq/source-audit:0.1.0` (`sha256:07ec235952b7b7daea68cb6a08a1912ee82baf5cdd231f86fbf30eccea30e95b`) | Exit `0`, `NetworkNone`, `/work/repo:ro`, zero proxy, zero secrets, real Gitleaks + Semgrep + `sca_offline` + `ast-context.json` |
| `egress-proxy` | `sentriq/egress-proxy:0.1.0` (`sha256:5d3c639f429d5960191732d1a1e7d3cffe344d5391198d813cb24e4276dd4e8a`) | Dijalankan untuk Playwright & Nuclei, dihentikan & dibersihkan otomatis |
| `dummy-web-app` | `tests/fixtures/dummy-web-app` (IP dinamis `allocateUnusedLabIP`) | Local controlled target |

---

## 5. Hasil Pengujian & Exit Code

| Suite / Command | Bukti Hasil | Exit Code |
|---|---|---|
| `go test -v -run '^TestSourceAuditHostSCAAndASTProductionPathDockerE2E$' ./apps/api/internal/execution/...` | `PROD_SOURCE_AUDIT_SCA_AST_OK job=ed8b1955-... sca_findings=1 worker_findings=2 ast_enriched=2 sca_ev=1 ast_ev=1` (`6.19s`) | `0` |
| `go test -v -run '^TestProductionIntegrationClosureHTTP$' ./apps/api/internal/http/...` | `HTTP_PRODUCTION_INTEGRATION_CLOSURE_OK validators=8 ast_func=SearchHandler related=[sanitize.go]` (`0.83s`) | `0` |
| `go test -v -run '^TestSENTRIQRealProductionMultiModuleE2E$' ./apps/api/internal/execution/...` | `REAL_PROD_MULTIMODULE_E2E_OK pw=Completed nuc=Completed sa=Completed fail=Failed sca_findings=1` (`5.62s`, 10/10 HTTP routes `200`/`201`, real digest-mismatch `Failed` preserved, `VerifyChain` PASS) | `0` |
| `go test -v -run '^(TestSENTRIQRealProductionMultiModuleE2E\|TestSourceAuditWorkerThroughManagerDockerE2E\|TestOrphanReaperCrossDBOwnershipIsolationDockerE2E)$' ./apps/api/internal/execution/...` | `SOURCE_AUDIT_MANAGER_E2E_OK` (`56.30s`), total `112.245s` (`1m54s`) | `0` |
| `go test -count=1 ./apps/api/internal/{sca,secassessment,config}/... ./services/ai-orchestrator/agents/... ./apps/api/cmd/server/...` | `sca` `0.003s`, `secassessment` `0.558s`, `agents` `0.005s`, `config` `0.010s`, `cmd/server` `1.840s` | `0` |
| `cd apps/web && npm run typecheck && npm run lint && npm run build` | `tsc`, `eslint`, `vite build` (`4.46s`) | `0` |
| `cd apps/web && npm test` | **14/14 test files, 51/51 tests PASS** (`8.87s`), termasuk `production_contracts.test.tsx` (`2/2`) | `0` |
| `python3 tests/security/test_guardrails_and_isolation.py` | `E7-T04-1` SHA-256 utuh, ZAP 7/7, `deploy/images.lock` valid, `ALL PASS` | `0` |
| `go build -o apps/api/bin/sentriq-server ./apps/api/cmd/server && go vet ./apps/api/... ./services/ai-orchestrator/...` | Bersih | `0` |
| `cd apps/api && golangci-lint run ./internal/sca/... ./cmd/server/... && golangci-lint run ./internal/secassessment/deterministic_validators*.go` | `0 issues` | `0` |
| `git diff --check` | Bersih | `0` |

### Bukti HTTP Verbatim (`TestSENTRIQRealProductionMultiModuleE2E`)
- `GET  /api/v1/explorations/{id}/inventory/receipt` → `200` (`sha256_digest`)
- `GET  /api/v1/explorations/{id}/inventory/links` → `200`
- `GET  /api/v1/executions/{id}/turns?after_seq=0` → `200`
- `GET  /api/v1/executions/{id}/turns/recovery` → `200` (`last_obs_seq`)
- `POST /api/v1/evidence/{id}/link` → `200`
- `GET  /api/v1/security/validators` → `200` (8 validators)
- `POST /api/v1/security-findings/{id}/validate-evidence` → `201` (real `RunDeterministicValidator`)
- `GET  /api/v1/security-findings/{id}/verification` → `200` (`deterministic_validation`)
- `POST /api/v1/source-audit-findings/{id}/review` → `200` (`code_context` AST)
- `POST /api/v1/projects/{id}/reports` → `201` (DB-grounded report)

---

## 6. Known Limitations & External Blockers

1. **`E10-T01` Live GitHub API & Browser Acceptance (`BLOCKED`):** Memerlukan kredensial GitHub resmi melalui UI `/source-audit`.
2. **Cakupan Offline SCA (`workers/source-audit/rules/sca-local-db.json`):** Berisi seed advisory kurasi lokal (4 entri Go/npm/PyPI), bukan feed penuh OSV/Trivy.
3. **Pengujian Browser Live vs Vitest:** UI kontrak baru telah diuji menyeluruh melalui Vitest (`14/14` file, `51/51` test) dan `tsc`/`eslint`/`vite build`; otomasi browser live terhadap `sentriq-server` belum dijalankan ulang dalam sesi ini.
4. **Seed Prasyarat di `TestSENTRIQRealProductionMultiModuleE2E`:** Prasyarat `project`/`target`/`plan`/`approval` disiapkan lewat fixture seed DB existing (`seedApprovedExplorationPlan`, `seedPassiveNucleiJob`, `seedApprovedSourceAuditJob`), sementara eksekusi worker Docker asli, ingestion, SCA, AST enrichment, receipt/links, turns/recovery, evidence linking, deterministic validation + read-back, AST review, dan pembuatan laporan berjalan lewat jalur produksi nyata.
