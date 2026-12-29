# SENTRIQ v1 — POST-V1 INDEPENDENT RELEASE VERIFICATION

**Tanggal:** 2026-12-28
**Mode:** STRICT READ-ONLY (tidak ada perubahan source code, konfigurasi, migrasi, dev DB, maupun resource Docker)
**Workspace:** `/home/rylight/Documents/Kerja Praktik`
**Branch / HEAD:** `main` / `bde1333e3afd620676084e6eea788539ef9cb920`
**Laporan Baseline yang Diverifikasi:** [SENTRIQ-V1-FINAL-ACCEPTANCE.md](file:///home/rylight/Documents/Kerja%20Praktik/SENTRIQ-V1-FINAL-ACCEPTANCE.md)

---

## Final Verdict

**`NOT RELEASE READY`**

Walaupun **fondasi kontrol, guardrail keamanan, singleton Execution Manager lock, dan library unit-level benar-benar ada dan lulus**, audit independen menemukan **3 gap integrasi kritis + 4 mismatch kontrak UI↔API nyata + overclaim cakupan pada E2E**:

1. **Offline SCA, AST/cross-file `SourceAuditAgent` context, dan 8 Deterministic Validators belum terhubung ke jalur produksi mana pun** (API handler, `execution.Manager`, maupun worker). Ketiganya hanya berupa library standalone yang dipanggil dari unit test dan `v1_autonomous_multimodule_e2e_test.go`.
2. **`TestSENTRIQV1AutonomousMultiModuleWorkflowE2E` tidak membuktikan integrasi end-to-end API/UI/worker nyata** — test memakai shell script sintetis (bukan image Playwright/Nuclei/Source-Audit sesungguhnya), menyisipkan finding & evidence secara manual ke DB (`UpsertTx` / `INSERT INTO evidence`), tidak melewati HTTP API, dan memanggil SCA/AST/validator secara langsung in-process di Go.
3. **Komponen UI baru Phase 2 memiliki mismatch field JSON nyata terhadap DTO backend** sehingga data turn trace, recovery snapshot, dan digest receipt tidak tampil sebagaimana diklaim.
4. **External `E10-T01` live GitHub API & Browser acceptance tetap `BLOCKED`** (memerlukan kredensial GitHub resmi via UI).

---

## 1. Matriks Verifikasi Independen (13 Kriteria)

| # | Kriteria | Klaim Sebelumnya | Status Independen | Ringkasan Bukti Aktual |
|---|---|---|---|---|
| 1 | Seluruh file yang diklaim ada | 21 file diubah/ditambah | **PASS** | Semua 21/21 file terverifikasi hadir (`OK`). |
| 2 | Execution Manager default (`dev`/`test`/`prod`) | `dev=true`, `test/prod=false`, env override | **PASS** | `apps/api/internal/config/config.go:369-379` & `.env.example:34-40` sesuai klaim. |
| 3 | PostgreSQL advisory singleton lock & recovery | Lock berbasis `db_scope`, dilepas saat shutdown | **PASS** | `manager.go:146-195`, `main.go:408-412` (`defer releaseMgrLock()` sebelum `srv.Run`, lalu `execMgr.Wait()` & `execScheduler.Wait()` dijalankan sebelum return di baris 624–628). |
| 4 | Keenam endpoint baru benar-benar digunakan UI & sesuai kontrak | Wired dengan loading/empty/error/retry | **FAIL** | Semua 6 endpoint **memang dipanggil** dari UI dan terdaftar di `router.go`, tetapi ditemukan **4 mismatch kontrak JSON / param** dan error/retry belum lengkap pada `inventoryLinksQuery`. |
| 5 | Tidak ada raw `fetch()` di luar `apiClient.ts` & tidak ada mockData operasional | `ZERO_RAW_FETCH_OUTSIDE_APICLIENT`, `showDemoBanner=false` | **PASS** | `grep` hanya menemukan `fetch(` di `apiClient.ts:223,254,393`; `mockData` hanya diimpor sebagai `DEMO_DATA_LABEL` di `AppShell.tsx:22` dengan default `showDemoBanner = false` (`AppShell.tsx:65`). |
| 6 | SCA benar-benar offline, read-only, checksum-verified, jujur 4 entri, dan terintegrasi | Implemented & integrated | **FAIL** *(unit: PASS, integrasi: FAIL)* | Implementasi library `apps/api/internal/sca/scanner.go` & DB seed 4 entri `workers/source-audit/rules/sca-local-db.json` **sangat baik & jujur**. **Namun 0 pemanggil di produksi** (hanya `sca_test` & `v1_autonomous_multimodule_e2e_test.go:101`). |
| 7 | AST/cross-file `SourceAuditAgent` menghasilkan evidence valid & terintegrasi | Terintegrasi ke `SourceAuditAgent.Review` | **FAIL** *(unit: PASS, integrasi API: FAIL)* | `ExtractBoundedCodeContext` (`source_context.go`) & guard `incomplete_ast_context` (`source_audit_agent.go:264-269`) nyata di level unit. **Namun `SourceAuditHandler.HandleReview` (`sourceaudit_handler.go:223-269`) tidak pernah mengisi `CodeContext`**, dan `verifyLine` bersifat tautologis (`relPath == det.FilePath && start >= 1 && end >= start`). |
| 8 | Kedelapan validator nyata (bukan mock) & terintegrasi | 8 validator non-destruktif implemented | **FAIL** *(unit: PASS, integrasi: FAIL)* | Semua 8 validator di `deterministic_validators.go` adalah logika nyata (bukan mock) dengan precondition & SHA-256. **Namun 0 pemanggil di API/manager/worker** (hanya `deterministic_validators_test.go` & `v1_autonomous_multimodule_e2e_test.go:215`). |
| 9 | `TestSENTRIQV1AutonomousMultiModuleWorkflowE2E` menghubungkan komponen nyata | Full multi-module autonomous E2E | **FAIL** *(overclaim)* | Memakai DB ephemeral + Docker + egress proxy + `Report` + `AuditChain` nyata, **tetapi** menyuntikkan shell script sintetis via `newTestManagerForE2E`, melewati HTTP API, menyisipkan findings/evidence manual via DB/repo, tidak menjalankan `autonomous_turns`, dan tidak mengaitkan SAST→DAST. |
| 10 | Workflow autonomous dapat diakses QA Engineer melalui API & UI | End-to-end QA workflow | **FAIL** *(parsial)* | Route dasar ada di `router.go` (plans, approvals, execute, executions, turns, evidence link, validate-evidence, confirm, triage, review, reports, `/security/multi-tool-run`). **Namun** SCA offline, AST context enrichment, dan 8 deterministic validators **tidak punya entry point API/UI** sama sekali; dan UI turn trace/receipt rusak karena mismatch JSON. |
| 11 | Approval gate, authz, SSRF, egress, ownership, audit log, evidence integrity, local-only | Seluruhnya PASS | **PASS** | `test_guardrails_and_isolation.py` exit `0`, default bind `127.0.0.1`, dev DB `127.0.0.1:5433`, Ollama lokal `127.0.0.1:11434`, `E7-T04-1` utuh, `/security-findings/{id}/triage` & `/source-audit-findings/{id}/review` dilindungi `RequireAuth` + `RequireResourceOwner`. |
| 12 | Protected files `E7-T04-1` & `E10-T01` tidak berubah | Utuh | **PASS** | `E7-T04-1` 6 file SHA-256 utuh byte-for-byte; seluruh file `apps/api/internal/githubconn/` bertanggal `2026-12-23`. |
| 13 | Database dev, container, network, dan ephemeral DB bersih | Tidak berubah / bersih | **PASS** | `sentriq-dev-postgres`: `schema_ver=18` (`goose_db_version`), `gh_conns=0`, port `127.0.0.1:5433`. `sentriq-remed-pg`: hanya `postgres` dan `sentriq_remed`. `docker network ls --filter label=sentriq.managed=true`: `0` network tersisa. |

> **Status Eksternal Tambahan:** `E10-T01` Live GitHub API & Browser Acceptance = **`BLOCKED`** (menunggu kredensial GitHub resmi dari pengguna melalui UI `/source-audit`).

---

## 2. Temuan Detail & Bukti Kode Aktual

### A. Temuan Kritis — Library Tidak Terhubung ke Runtime Produksi (Phases 3, 4, 5)
1. **Offline SCA (`apps/api/internal/sca/scanner.go`)**
   - Pemanggil di seluruh repository: hanya `apps/api/internal/execution/v1_autonomous_multimodule_e2e_test.go:101` (dan `scanner_test.go`).
   - `grep -rn 'sca-local-db\|internal/sca\|sca\.Scan' workers/ apps/api/internal/http/ apps/api/cmd/` → **0 hasil**.
   - **Dampak:** Scanner offline memang akurat sebagai paket Go, tetapi tidak dijalankan oleh worker source-audit, `execution.Manager`, maupun API.
2. **AST & Cross-File Context (`services/ai-orchestrator/agents/source_context.go`)**
   - Pemanggil `ExtractBoundedCodeContext`: hanya `source_context_test.go` dan `v1_autonomous_multimodule_e2e_test.go:111`.
   - Bahkan di `v1_autonomous_multimodule_e2e_test.go:111`, `astSnap` tidak diteruskan ke `SourceAuditAgent.Review`.
   - Pada jalur HTTP nyata `apps/api/internal/http/handlers/sourceaudit_handler.go:246-269`:
     - `CodeContext` tidak pernah diisi (selalu `nil`).
     - `verifyLine` hanya mengecek `relPath == det.FilePath && start >= 1 && end >= start` (tidak memverifikasi isi file repository di disk).
3. **8 Deterministic Validators (`apps/api/internal/secassessment/deterministic_validators.go`)**
   - Pemanggil `RunDeterministicValidator` / `DeterministicValidatorCatalog`: hanya `deterministic_validators_test.go` dan `v1_autonomous_multimodule_e2e_test.go:215`.
   - `HandleValidateEvidence` di `securityfinding_handler.go:222-238` dan `sourceaudit_handler.go:174-190` tidak pernah memanggil `RunDeterministicValidator`.
   - **Dampak:** Logika 8 validator nyata dan non-destruktif, tetapi QA Engineer tidak dapat menjalankannya dari API maupun UI.

### B. Temuan Tinggi — Mismatch Kontrak Frontend ↔ Backend (Phase 2)
Ke-6 endpoint baru **terdaftar** di `apps/api/internal/http/router.go` (`341, 342, 403, 404, 405, 422`) dan **dipanggil** oleh `apps/web/src/services/apiClient.ts`, **tetapi**:
1. **`ExecutionDetailPage.tsx:492-495` (tabel turns):** membaca `event_type`, `phase`, dan `verification_status` — **tidak ada** pada `AutonomousTurnDTO` (`apps/api/internal/http/handlers/autonomous_turn_handler.go:75-98`, yang mengembalikan `seq`, `agent_name`, `state`, `termination_reason`, `obs_seq`, `cmd_action`, `reasoning_step`, `replan_count`, dll.). Tiga kolom akan selalu tampil `-`.
2. **`ExecutionDetailPage.tsx:468-469` (banner recovery):** membaca `status`, `recovery_state`, `last_seq` — **tidak ada** pada `TurnRecoverySnapshot` (`apps/api/internal/execution/autonomous_runtime.go:410-424`, yang mengembalikan `last_obs_seq`, `last_cmd_seq`, `incomplete_turns_found`, `divergence_detected`, `transitioned_failed`, `termination_reason`). Banner selalu jatuh ke fallback `'ok'`.
3. **`QATestCaseSpreadsheet.tsx:850` (inventory receipt):** membaca `inventoryReceiptQuery.data?.digest` — **tidak ada** pada `InventoryReceiptInfo` (`apps/api/internal/exploration/inventory.go:47-62`, yang mengembalikan `sha256_digest`, `worker_raw_digest`, `server_stored_redacted_digest`). Digest receipt tidak pernah ditampilkan.
4. **`apiClient.ts:820-824` (`listExecutionTurns`):** mengirim query param `after_seq`, sedangkan `HandleListTurns` (`autonomous_turn_handler.go:174-191`) hanya membaca `page`, `limit`, dan `state` (`after_seq` diabaikan).
5. **`QATestCaseSpreadsheet.tsx:192-197, 849` (`inventoryLinksQuery`):** tidak menampilkan error state maupun tombol retry ketika `inventoryLinksQuery.isError` (`retry: false`).

### C. Temuan Tinggi — Evaluasi Jujur `TestSENTRIQV1AutonomousMultiModuleWorkflowE2E`
File: `apps/api/internal/execution/v1_autonomous_multimodule_e2e_test.go`

- **Yang benar-benar diuji:**
  - Ephemeral DB + real `execution.Manager` + Docker container creation + `sentriq-egress-proxy` HTTP traffic ke lab container ber-IP dinamis (`allocateUnusedLabIP`).
  - Penolakan enqueue approval tidak valid (`00000000-...`).
  - Penolakan cross-project `execSvc.GetDetail`.
  - Stage 4 menolak aktor `ai_agent`; Stage 3 `AssessAndPersistEvidenceValidation` → `EVIDENCE_VALIDATED` → Stage 4 human confirmation sukses.
  - Preservation status `Failed` untuk job `exit 7`.
  - `report.Create` DB-grounded dengan pemisahan `SecurityFindings` vs `SourceAuditFindings`.
  - `auditSvc.VerifyChain` lulus.
- **Yang TIDAK diuji (berbeda dari klaim "Autonomous Multi-Module E2E"):**
  - Tidak melewati HTTP router, auth cookie, CSRF/CORS, atau UI React.
  - Tidak menjalankan image worker nyata (`playwright`, `nuclei`, `zap`, `source-audit`) — memakai perintah `/bin/sh` sintetis dari `newTestManagerForE2E`.
  - Tidak menjalankan alur Discovery → Inventory → AI Test Planning → `autonomous_turns`.
  - Tidak memanggil worker ingestion untuk membuat finding/evidence — baris `security_findings`, `source_audit_findings`, dan `evidence` di-insert manual di test.
  - Tidak memakai hasil SCA/AST/SAST untuk memprioritaskan DAST secara dinamis.

### D. Perbedaan Jenis Pengujian Aktual
| Lapisan | Apa yang Sebenarnya Terbukti | Status |
|---|---|---|
| **Unit Tests** | Logika `sca`, `source_context`, `source_audit_agent`, `deterministic_validators`, `config` | **PASS** (terverifikasi ulang) |
| **Integration Tests (DB/HTTP)** | Singleton lock, handler route, auth/ownership, turn store, evidence link, Stage 3/4 store *(diklaim di laporan sebelumnya; tidak dijalankan ulang di sesi read-only ini agar tidak memodifikasi DB)* | Tercatat di laporan sebelumnya |
| **Docker E2E** | `execution.Manager` + Docker isolation + `egress-proxy` + lab target sintetis (`v1_autonomous_multimodule_e2e_test.go`, `orphan_reaper_isolation`) | **PARSIAL** — belum memakai worker image asli + HTTP API + UI end-to-end |
| **Live Acceptance** | Live GitHub API & Browser `/source-audit` dengan kredensial resmi | **`BLOCKED`** |

---

## 3. Perintah Verifikasi Read-Only yang Dijalankan & Exit Code

| Perintah | Hasil | Exit Code |
|---|---|---|
| `git branch --show-current && git rev-parse HEAD && git status --short && git diff --stat` | `main` / `bde1333e3afd620676084e6eea788539ef9cb920` | `0` |
| Verifikasi eksistensi 21 file klaim | 21/21 `OK` | `0` |
| `grep -rn '\bfetch(' apps/web/src/` | Hanya `apiClient.ts:223,254,393` | `0` |
| `grep -rn 'mockData' apps/web/src/` | Hanya `AppShell.tsx:22` (`DEMO_DATA_LABEL`) | `0` |
| `grep -rn` callers `sca`, `ExtractBoundedCodeContext`, `RunDeterministicValidator` | 0 pemanggil produksi | `0` |
| `docker ps -a`, `docker network ls --filter label=sentriq.managed=true` | `0` managed networks tersisa | `0` |
| `psql` read-only pada `sentriq-dev-postgres` (`goose_db_version`, `github_connections`) | `schema_ver=18`, `gh_conns=0`, bind `127.0.0.1:5433` | `0` |
| `psql` read-only pada `sentriq-remed-pg` | Hanya `postgres`, `sentriq_remed` | `0` |
| `python3 tests/security/test_guardrails_and_isolation.py` | `E7-T04-1` SHA-256 utuh, ZAP 7/7, `images.lock` valid, `ALL PASS` | `0` |
| `git diff --check` | Bersih | `0` |
| `go vet ./apps/api/... ./services/ai-orchestrator/...` | Bersih | `0` |
| `go test -count=1 ./apps/api/internal/sca/... ./apps/api/internal/secassessment/... ./services/ai-orchestrator/agents/... ./apps/api/internal/config/...` | `sca` `0.003s`, `secassessment` `0.559s`, `agents` `0.004s`, `config` `0.010s` — semua PASS | `0` |
| `curl -s --max-time 3 http://127.0.0.1:11434/api/tags` | Ollama lokal aktif (`qwen3:4b`) | `0` |

> **Catatan:** Test Docker / DB-mutating sengaja **tidak** dijalankan ulang karena instruksi mode **STRICT READ-ONLY**. Perintah pertama dengan asumsi tabel `schema_migrations` & role `postgres` keluar kode `2` (tidak ada mutasi), lalu diverifikasi ulang dengan tabel/role aktual (`goose_db_version` & `$POSTGRES_USER` → exit `0`).

---

## 4. Kesimpulan Release Readiness

**Verdict: `NOT RELEASE READY`**

Agar layak dinyatakan `RELEASE READY` untuk penggunaan lokal, gap berikut harus ditutup terlebih dahulu:
1. Hubungkan `sca.ScanRepository`, `agents.ExtractBoundedCodeContext` (beserta `verifyLine` berbasis file disk nyata), dan `secassessment.RunDeterministicValidator` ke jalur produksi (`execution.Manager`/worker/HTTP API) sehingga dapat dijalankan oleh QA Engineer.
2. Perbaiki 4 mismatch kontrak JSON/param di `ExecutionDetailPage.tsx`, `QATestCaseSpreadsheet.tsx`, dan `apiClient.ts`, serta tambahkan error/retry state pada `inventoryLinksQuery`.
3. Perluas atau bedakan secara jujur E2E multi-module sehingga ada test yang melewati HTTP API + image worker nyata (`playwright`, `nuclei`, `source-audit`) + ingestion nyata (bukan shell script sintetis dan manual DB insert).
4. Selesaikan `E10-T01` live GitHub API & Browser acceptance setelah kredensial resmi tersedia melalui UI `/source-audit`.
