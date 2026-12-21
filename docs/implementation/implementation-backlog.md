# SENTRIQ — Implementation Backlog (v1.4 — Reconciled Pre-Implementation Baseline)

Backlog terstruktur per Epic/Phase (`Phase 0` s.d. `Phase 11`) yang sinkron dengan System Design v1.4 (**ADR-015–017**, **WC-01**, **API-01**), [SENTRIQ_AUTONOMOUS_PRODUCT_ALIGNMENT_AUDIT.md](../audits/SENTRIQ_AUTONOMOUS_PRODUCT_ALIGNMENT_AUDIT.md), `database-implementation.md` (v1.4), dan kondisi aktual repository (18 Des 2026).  
**Skala Estimasi:** `S` (≤1 hari kerja), `M` (2–3 hari kerja), `L` (4–5 hari kerja).  
**Prioritas:** `P0` (Kritis MVP/Autonomous Core/Keamanan), `P1` (Core Feature & Assessment), `P2` (Hardening/Lanjutan).  
**Aturan Status Ketat:** Tugas yang belum terimplementasi tidak boleh ditandai `PASS`; tugas dengan komponen terimplementasi tetapi memiliki gap visi dipecah ke sub-task eksplisit (`E4-T02b`, `E5-T03b`, `E6-T02b`, `E6-T02c`, `E6-T03b`).

---

## Epic 0 (Phase 0): Environment Readiness

| ID | Feature / Task | Prio | Dep | Est | Status | Acceptance Criteria | Modul / Path Terdampak |
|---|---|---|---|---|---|---|---|
| `E0-T01` | Instal & verifikasi Go `1.27.4` (atau patch terbaru line `1.27`) | P0 | - | S | **PASS** | `go version` output `go1.27.4+` dan `go test` sampel lulus | Host toolchain |
| `E0-T02` | Sinkronisasi driver NVIDIA (`595.112`) & verifikasi Ollama CUDA VRAM | P0 | - | S | **PASS** | `nvidia-smi` exit `0`; `ollama run qwen3:4b` memakai RTX 3050 (`5.6 GiB` VRAM) tanpa error | Host GPU / Ollama |
| `E0-T03` | Pre-pull Docker images & catat immutable SHA-256 digests | P0 | - | S | **PASS** | Digests untuk `playwright`, `zaproxy:stable`, `nuclei`, `semgrep/semgrep`, `gitleaks` terdokumentasi di `deploy/` | `deploy/images.lock` |
| `E0-T04` | Verifikasi network isolation & port dev (`:8090`, PG `:5432`, Ollama `:11434`) | P0 | - | S | **PASS** | Port `:8090` bebas; skrip uji membuat `sentriq-worker-internal` (`--internal`) & `sentriq-lab-targets` | `deploy/` |

---

## Epic 1 (Phase 1): Repository Foundation & Project Structure

| ID | Feature / Task | Prio | Dep | Est | Status | Acceptance Criteria | Modul / Path Terdampak |
|---|---|---|---|---|---|---|---|
| `E1-T01` | Inisialisasi struktur monorepo, `go.mod`, `Makefile`, & linter | P0 | `E0-T01` | S | **PASS** | Seluruh direktori monorepo (`apps/`, `services/`, `workers/`, `packages/`, `db/`, `tests/`) siap; `golangci-lint` lulus | Root, `apps/api/go.mod` |
| `E1-T02` | Setup `pressly/goose` & runner migrasi DB | P0 | `E1-T01` | S | **PASS** | `goose up/down` berjalan pada `00001_enable_extensions.sql` & `00002_create_users.sql` | `db/migrations/`, `apps/api/cmd/migrate/` |
| `E1-T03` | Kerangka Go Control Plane (`chi` v5, config env, graceful shutdown, `/healthz`) | P0 | `E1-T01` | M | **PASS** | Server bind di `:8090`, `GET /healthz` mengembalikan status DB & `200 OK` | `apps/api/cmd/server/`, `apps/api/internal/http/` |
| `E1-T04` | Kontrak OpenAPI v1 & JSON Schema dasar *(Paralel dengan `E1-T03`)* | P0 | `E1-T01` | M | **PASS** | `sentriq-v1.yaml` valid terhadap OpenAPI 3.1 linter | `packages/contracts/` |
| `E1-T05` | Kerangka Frontend React 18 + TS + Vite + Semi Design (11 menu navigasi) *(Paralel)* | P0 | `E1-T01` | M | **PASS** | `npm run build` lulus; sidebar menampilkan 11 menu PRD 10.1 | `apps/web/` |

---

## Epic 2 (Phase 2): Authentication, User Provisioning, & RBAC

| ID | Feature / Task | Prio | Dep | Est | Status | Acceptance Criteria | Modul / Path Terdampak |
|---|---|---|---|---|---|---|---|
| `E2-T01` | Implementasi migrasi `users` & `audit_logs` (append-only trigger + `entry_hash`) | P0 | `E1-T02` | M | **PASS** | `UPDATE/DELETE` pada `audit_logs` ditolak PostgreSQL; `entry_hash` terhitung otomatis | `db/migrations/00002_*`, `00003_create_audit_logs.sql`, `00004_restrict_audit_logs_actor_fk.sql`, `apps/api/internal/auditlog/` |
| `E2-T02` | CLI `sentriq-cli seed-user` & `provision-user` dengan Argon2id (`qa_engineer`) | P0 | `E2-T01` | S | **PASS** | Akun pertama ter-seed ke DB; password tersimpan sebagai Argon2id hash | `apps/api/cmd/cli/`, `apps/api/internal/auth/`, `apps/api/internal/user/` |
| `E2-T03` | Auth endpoints (`/login`, `/refresh`, `/logout`, `/me`) + `HttpOnly` JWT & rate limit | P0 | `E2-T02` | M | **PASS** | Login valid set `HttpOnly` cookie; 5x gagal kena `429`; refresh merotasi `refresh_token_hash` | `db/migrations/00005_*`, `apps/api/internal/auth/`, `apps/api/internal/http/` |
| `E2-T04` | Invitation provisioning (`/invitations`, `/accept-invitation`, `/audit-logs`) tanpa `/register` publik | P0 | `E2-T03` | M | **PASS** | `POST /auth/register` return `404`; token undangan hanya valid 1x dalam 24 jam; semua tercatat di `audit_logs` | `apps/api/internal/auth/`, `apps/api/internal/user/`, `apps/api/internal/http/handlers/` |
| `E2-T05` | Middleware isolasi kepemilikan `created_by` & UI Login / Accept Invitation | P0 | `E2-T03`, `E1-T05` | M | **PASS** | User B ditolak `403/404` mengakses resource milik user A; UI Login redirect ke Dashboard | `apps/api/internal/http/middleware/ownership.go`, `apps/web/src/contexts/`, `apps/web/src/pages/` |

---

## Epic 3 (Phase 3): Project, Target, Scope, Credential Vault, & Target Accounts

| ID | Feature / Task | Prio | Dep | Est | Status | Acceptance Criteria | Modul / Path Terdampak |
|---|---|---|---|---|---|---|---|
| `E3-T01` | Migrasi `00006` (`projects`, `project_targets`, `target_scopes`, `test_email_providers`, `target_accounts`) | P0 | `E2-T05` | M | **PASS** | `goose up/down/up` lulus pada DB bersih tanpa menyentuh `00001`–`00005`; constraint `UNIQUE (created_by, name)`, `is_private_lab`, `allow_auto_register`, `consent_policy`, dan batas repo `100MB/250MB/15000/2MB` aktif | `db/migrations/00006_*`, `apps/api/internal/database/` |
| `E3-T02` | Credential Vault AES-256-GCM + AAD (`SENTRIQ_MASTER_KEY`) | P0 | `E1-T03` | M | **PASS** | Enkripsi/dekripsi dengan random 96-bit nonce + AAD (`<table>:<id>:<project_id>`) menolak ciphertext tertukar baris/proyek; plaintext tidak pernah masuk log/JSON/error | `apps/api/internal/crypto/`, `apps/api/internal/config/` |
| `E3-T03` | CRUD `projects`, `project_targets`, URL/SSRF Validator, `target_scopes`, & Isolasi `RequireResourceOwner` | P0 | `E3-T01`, `E3-T02` | L | **PASS** | Seluruh endpoint `/projects*`, `/targets*`, `/targets/{id}/scope` menegakkan `created_by == caller.ID`; `127.0.0.1`, `169.254.169.254`, `userinfo@`, `2130706433`, dan `is_private_lab=true` tanpa `private_lab_endpoints` ditolak `422`; semua mutasi menulis `audit_logs` | `apps/api/internal/ssrf/`, `apps/api/internal/project/`, `apps/api/internal/target/`, `apps/api/internal/scope/`, `apps/api/internal/http/handlers/` |
| `E3-T04` | API `target_accounts`, `test_email_providers` (`00007`), `target_scopes.{allow_auto_register,consent_policy}`, Sinkronisasi OpenAPI v1.2, & Integrasi Live Frontend | P0 | `E3-T03` | M | **PASS** | CRUD akun uji & provider email sandbox menyimpan secret terenkripsi AES-256-GCM + AAD dan selalu mem-mask response; uji koneksi real (`mailpit`/`mailhog`/`sandbox_webhook`); `register-auto` ditolak `422` jika `allow_auto_register=false`; `sentriq-v1.yaml` v1.2 + UI React live tanpa Demo Data | `db/migrations/00007_*`, `apps/api/internal/targetaccount/`, `packages/contracts/openapi/`, `apps/web/src/pages/` |
| `E3-T05` | Frontend Projects & Project Detail Lengkap (CRUD/Archive Proyek, Create/Edit Target, Registrasi/Revoke `is_private_lab`, Granular Scope Editor, Target Accounts, Email Provider) | P1 | `E3-T04` | L | **PASS** | QA Engineer dapat CRUD/archive proyek, menambah/mengubah `web_url` + `github_repo`, mendaftar & mencabut `is_private_lab` (`Revoke Lab`), mengatur scope granular & email provider, serta melihat akun uji ter-mask dari browser; 18/18 Vitest + Vite build lulus | `apps/web/src/pages/ProjectsPage.tsx`, `apps/web/src/pages/ProjectDetailPage.tsx`, `apps/web/src/test/ProjectsAndScopes.test.tsx` |

---

## Epic 4 (Phase 4): Approval Engine, Explorations/Test Cases Schema, & Execution Job Queue

| ID | Feature / Task | Prio | Dep | Est | Status | Acceptance Criteria | Modul / Path Terdampak |
|---|---|---|---|---|---|---|---|
| `E4-T01` | Migrasi `00009` (`test_plans`, `approvals`, `execution_jobs`, `browser_sessions`, `execution_results`, `evidence`) & `00010` (`explorations`, `exploration_observations`, `features`, `test_cases`, `test_case_executions`, `execution_step_results`) | P0 | `E3-T04` | M | **PASS** | `goose up/down/up` lulus; constraint `max_executions=1`, `attempt_number<=2`, `idempotency_key`, trigger non-bypassable `trg_exec_jobs_approval_gate` & `trg_exec_jobs_target_contacted_monotonic`, `trg_tc_exec_require_approved`, `source_type` provenance, dan 8 execution status aktif | `db/migrations/00009_*`–`00010_*`, `apps/api/internal/database/` |
| `E4-T02` | Canonical Plan-Hash Engine (RFC 8785 + SHA-256) & CRUD Features / Test Plans / Test Cases | P0 | `E4-T01` | L | **PASS (Static Baseline)** | Perubahan 1 field pada target/scope/plan/test case menghasilkan `plan_hash` berbeda secara deterministik *(Terimplementasi: `apps/api/internal/{planhash,plan,testcase,feature}`)* | `apps/api/internal/planhash/`, `plan/`, `testcase/` |
| `E4-T02b` | **Autonomous Session Envelope** dalam Canonical `plan_hash` (`1.2` Static / `1.3` Autonomous, `ADR-016`) | P0 | `E4-T02`, `E4-T03` | M | **PENDING** | Mode statis mempertahankan `schema_version = "1.2"` & `test_cases_digest` bit-identical; mode otonom memakai `"1.3"` mengunci `autonomous_envelope` (11 field wajib: `mode`, `allowed_hosts`, `include_paths`, `exclude_paths`, `allowed_methods`, `mutation_policy`, `max_pages`, `max_reasoning_steps`, `max_replans`, `repeat_state_limit`, `authorized_account_ids`); replanning ditolak `409 ENVELOPE_EXPANSION_REQUIRES_APPROVAL` bila melampaui batas; skenario delta hanya direkam di `autonomous_turns` + draft `ai_suggested` tanpa melonggarkan `trg_tc_exec_require_approved` | `apps/api/internal/planhash/`, `plan/`, `execution/builder.go` |
| `E4-T03` | Approval State Machine (24h TTL, Single-Use, Atomic Auto-Invalidation pada Edit) | P0 | `E4-T02` | L | **PASS (Static Baseline)** | Edit scope/target/plan/test case otomatis meng-invalidate approval `Pending`/`Approved` dalam 1 TX + `audit_logs` *(Terimplementasi: `apps/api/internal/approval/`)* | `apps/api/internal/approval/` |
| `E4-T04` | PG Job Queue (`FOR UPDATE SKIP LOCKED`), TTL Sweeper, Zero-Contact Retry API, & Route Timeout Split | P0 | `E4-T03` | L | **PASS** | `/execute` tanpa `Approved` ditolak `409`; `/retry` cek `target_contacted=false`; route SSE/WS bebas `chimw.Timeout(30s)` | `apps/api/internal/execution/`, `apps/api/internal/http/router.go` |
| `E4-T05` | UI Test Plans Tab & Approval Center (`plan_hash`, TTL 24h, banner `is_private_lab`/`active`) | P1 | `E4-T03` | M | **PASS** | QA melihat snapshot plan, hash, dan tombol Approve/Reject/Execute *(Terimplementasi: `ApprovalsPage.tsx`, `ProjectDetailPage.tsx`)* | `apps/web/src/pages/ApprovalsPage.tsx` |

---

## Epic 5 (Phase 5): Docker Worker Infra, Controlled Egress, Live Relay, & Core Evidence Ingestor

| ID | Feature / Task | Prio | Dep | Est | Status | Acceptance Criteria | Modul / Path Terdampak |
|---|---|---|---|---|---|---|---|
| `E5-T01` | **Controlled Egress Proxy** (allowlist, DNS guard, `net.Dialer.Control`, lab pinning, `target_contacted`) | P0 | `E4-T04` | L | **PASS** | Proxy memblokir `127.0.0.1`, `169.254.169.254`, `:8090`, `:5432`, `:11434`, serta IPv4/IPv6/NAT64 terlarang; mengizinkan `sentriq-lab-targets` pinned only; set `target_contacted=true` | `workers/egress-proxy/`, `packages/ssrf/` |
| `E5-T02-A` | **Docker Runtime Foundation & Worker Base Image** (Docker SDK adapter, container hardening, `NetworkInspect` internal enforcement, manifest digest pinning, daemon TLS validation, `workers/base/`) | P0 | `E0-T03`, `E0-T04`, `E4-T04` | M | **PASS** | Container non-root `10001:10001`, `--read-only`, `--cap-drop=ALL`, `no-new-privileges`, `Internal=true` via `NetworkInspect`, manifest `RepoDigests` verified, fail-closed daemon TLS & `workers/base/` | `apps/api/internal/runtime/`, `apps/api/internal/execution/runtime_adapter.go`, `workers/base/` |
| `E5-T02-B` | **Go Execution Manager Orchestrator & Egress Wiring** (dispatcher ↔ `DockerRuntime`, semaphore 1/2, `HTTP_PROXY` ke Egress Proxy, secrets `0400` di `tmpfs` & wipe pasca-exit, timeout `docker kill`, cancel, crash recovery) | P0 | `E5-T01`, `E5-T02-A` | M | **PASS** | Orchestrator mem-wire `DispatchOrchestrator` dengan `DockerRuntime` + Controlled Egress Proxy, semaphore 1/2, wipe secrets pasca-exit, hard timeout & cancel | `apps/api/internal/execution/` |
| `E5-T03` | Live Monitoring Broker (SSE `/events` + WebSocket/SSE Pre-Masked Frame Relay `/live` & `/steps`) | P0 | `E5-T02-B` | M | **PASS** | Status, step progress, durasi, log, & JPEG frame ter-mask masuk browser real-time tanpa membuka port CDP | `apps/api/internal/http/handlers/`, `apps/api/internal/execution/{broker,live_ipc}.go` |
| `E5-T03b` | **Hardened Orchestrator–Worker Staged Turn IPC & Worker Contract `1.1`** (`/work/out/ipc/obs_<seq>.json` `:rw` ↔ `/work/control/cmd_<seq>.json` `:ro`, `ADR-017`, `WC-01`) | P0 | `E5-T02-B`, `E5-T03` | M | **PENDING** | Memenuhi seluruh 13 invarian `ADR-017`: atomic `.tmp`+`fsync`+`rename`, abaikan `.tmp*`, `(execution_id, attempt_number, seq)` binding & monotonic anti-replay, `os.Root` + `O_NOFOLLOW\|O_NONBLOCK` + `S_ISREG` + `Nlink==1`, permission `:ro` `0555`/`0444` vs `0750`/`0640` (`10001:10001`), kuota IPC terpisah (`<=256 KiB`/`obs`, `<=512` file/`64 MiB`), turn deadline, re-validasi command di worker, crash recovery `autonomous_turns` anti-replay `CMD_ISSUED`, + explicit version dispatch `job-spec`/`worker-result` `"1.0"`/`"1.1"` (`WC-01`) | `apps/api/internal/execution/`, `workers/automation-playwright/src/{ipc,spec}.ts`, `packages/contracts/` |
| `E5-T04` | **Core Evidence Ingestor** (`O_NOFOLLOW`, SHA-256, secret/trace scrubber, `/download` & `/trace`) | P0 | `E5-T02-B` | M | **PASS** | Symlink ditolak; hash SHA-256 diverifikasi saat simpan & unduh (`trace.zip`, screenshot, DOM snapshot, logs); token secret ter-mask | `apps/api/internal/evidence/` |

---

## Epic 6 (Phase 6): Real Playwright Automation, Website Exploration, Interactive Element Inventory, & Target Account Prep *(MVP E2E + Discovery Foundation)*

| ID | Feature / Task | Prio | Dep | Est | Status | Acceptance Criteria | Modul / Path Terdampak |
|---|---|---|---|---|---|---|---|
| `E6-T01` | Dummy Vulnerable & Multi-Flow Web App Fixture pada `sentriq-lab-targets` | P0 | `E0-T04` | S | **PASS** | Dummy app (Register, Login, Validation, Checkout, halaman CAPTCHA mock) berjalan stabil di container lab | `tests/fixtures/dummy-web-app/` |
| `E6-T02` | Playwright Worker Mode `explore` (Public Passive BFS) & `execute_cases` (`--shm-size=1g`, `HTTP_PROXY`, `page.route`, DOM password mask, screencast, `trace.zip`) | P0 | `E5-T04`, `E6-T01` | L | **PASS (Static Functional & Passive Public Explorer)** | Explorer mengobservasi URL/form dasar publik; Executor menulis `test_case_executions`, `execution_step_results`, `PASS/FAIL/BLOCKED/ERROR`, & `trace.zip` *(Gap elemen & interaksi dilanjutkan ke `E6-T02b`/`E6-T02c`)* | `workers/automation-playwright/` |
| `E6-T02b` | **Comprehensive Element Discovery, Scope Tracking, N:M Mapping, & Ground Truth (`00014`, `ADR-015`, `WC-01`)** | P0 | `E6-T02`, `E5-T03b` | L | **PENDING** | Menghapus cap `60` kontrol/halaman di `inspector.ts`; menangkap dropdown/combobox/modal/tab/accordion/pagination/file-upload/date-picker/tooltip/custom interactive + AX Tree & safe UI expansion; lulus recall deterministik terhadap manifest ground-truth fixture lokal; migrasi forward-only `00014` (`discovered_pages`, `interactive_elements` dengan `scope_status` `IN_SCOPE\|OUT_OF_SCOPE` + `out_of_scope_reason`, `disposition_status` `PENDING\|HAS_TEST_CASE\|BLOCKED\|INACCESSIBLE\|SKIPPED_WITH_REASON` tanpa `TESTED`/`DISCOVERED`, `test_case_element_links` N:M, `test_cases.classification` `'Edge Case'`, `test_plans.scan_mode` otonom, `execution_results.outcome` `'Blocked'`); invariant `COUNT(ACTIVE & IN_SCOPE) == PENDING+HAS_TEST_CASE+BLOCKED+INACCESSIBLE+SKIPPED_WITH_REASON`; `execution_status` murni dari hasil worker & `test_case_executions` | `db/migrations/00014_*`, `workers/automation-playwright/src/{explorer,inspector}.ts`, `apps/api/internal/exploration/`, `packages/contracts/` |
| `E6-T02c` | **Authenticated Discovery Pass (`target_accounts` Independen dari OTP):** Eksplorasi halaman ber-autentikasi memakai kredensial `target_accounts` vault tanpa bergantung pada OTP provider | P0 | `E6-T02b`, `E3-T04` | M | **PENDING** | `explorer.ts` menerima `auth_secret_file` opsional dari `target_accounts`, menjalankan login aman & crawl permukaan terautentikasi, dan memetakan elemen pasca-login tanpa mewajibkan `E6-T03b` | `workers/automation-playwright/src/{runtime,explorer}.ts`, `apps/api/internal/execution/builder.go` |
| `E6-T03` | Playwright Mode `register_account` + Vault Storage & Anti-Bypass CAPTCHA/Consent Guard | P1 | `E6-T02`, `E3-T04` | L | **PASS (Core Guarded Registration)** | Akun sintetis sukses dibuat & diverifikasi login ke `target_accounts`; CAPTCHA, consent policy mismatch, dan email OTP wall ditandai `BLOCKED` tanpa bypass | `workers/automation-playwright/src/registration-executor.ts`, `apps/api/internal/execution/autoreg.go` |
| `E6-T03b` | **Optional OTP Provider Polling Integration (`test_email_providers`):** Pengambilan kode/link verifikasi oleh Control Plane untuk `register_account` *(Non-Blocking untuk `E6-T02c` Discovery)* | P2 | `E6-T03`, `E3-T04` | M | **PENDING** | Saat `EMAIL_OTP_WALL_PATTERN` muncul dan `test_email_providers` aktif, Control Plane mengambil OTP/tautan verifikasi via SSRF-safe client dan meneruskannya ke worker; tanpa provider tetap `BLOCKED` eksplisit | `apps/api/internal/execution/`, `apps/api/internal/targetaccount/`, `workers/automation-playwright/src/registration-executor.ts` |
| `E6-T04` | Backend Test Case Management, Execution History (`00010` + `00012`), Auto-Defect Creation, & CSV/XLSX Exporter | P0 | `E6-T02` | M | **PASS** | Re-run menciptakan record baru tanpa menimpa history; CSV/XLSX 12-kolom mem-mask secret; skenario gagal (`assertion_failure`) membuat `defects` tertaut screenshot `evidence_id` | `db/migrations/00010_*`, `00012_*`, `apps/api/internal/{testcase,defect,export}/` |
| `E6-T05` | Frontend QA Spreadsheet (12-Col), Live Browser Viewer, Evidence/Trace Viewer, Execution Logs, & Defects Tab + CSV/XLSX Downloads | P0 | `E6-T04`, `E5-T03` | L | **IN PROGRESS (Final Integrated Live E2E Pending Resumption)** | Seluruh komponen terimplementasi & unit/component tests lulus; perbaikan 4 gap (auto-defect, `trace.zip`, StrictMode SSE logs, CSV/XLSX Blob download) lulus verifikasi terarah; tersisa 1 final integrated browser E2E pasca-takeover user *(Catatan: PDF export & Dashboard summary terpisah di `E10-T02`/`E10-T03`, bukan blocker E6)* | `apps/web/src/pages/`, `apps/web/src/components/` |

---

## Epic 7 (Phase 7): Hybrid AI Orchestrator & Core Autonomous Agents *(Prioritas Utama: QA & Automation Agents sebelum Security/SourceAudit/Reporting)*

| ID | Feature / Task | Prio | Dep | Est | Status | Acceptance Criteria | Modul / Path Terdampak |
|---|---|---|---|---|---|---|---|
| `E7-T01` | BYOAI Foundation — Per-User Settings AI Models (`00008`), Owner-only Local AI, Separate Cloud/Local SSRF Egress, 9 `Provider` Adapters, & Live UI | P0 | `E3-T02` | L | **PASS** | Isolasi ketat `owner_user_id == caller.ID`; Local AI khusus `users.is_owner = TRUE` (DB trigger + API + Router + UI); AES-256-GCM AAD; uji koneksi nyata lulus | `db/migrations/00008_*`, `apps/api/internal/aimodel/`, `services/ai-orchestrator/{provider,adapters}/`, `apps/web/src/pages/SettingsPage.tsx` |
| `E7-T02` | Core Router & Privacy Gate — Per-User Model Router, Fail-Closed Privacy Gate, Secret Sanitizer, & Zero Cross-User Fallback | P0 | `E7-T01` | L | **PASS** | `confidential` & private key material diblokir dari Cloud AI; user tanpa API key mendapat `ErrNoProvider` eksplisit tanpa memakai key Owner/user lain | `services/ai-orchestrator/router/`, `apps/api/internal/aimodel/` |
| `E7-T03` | **AI Orchestrator Engine (`Observe → Think → Act → Verify → Replan`), P0 `QA Agent` & `Automation Agent`, + `API-01` Routing (`ADR-015`, `ADR-016`, `ADR-017`, `API-01`)** | P0 | `E7-T02`, `E4-T02b`, `E5-T03b`, `E6-T02b`, `E6-T04` *(opsional `E6-T02c` untuk aksi `authenticate`)* | L | **PENDING** | **Wajib selesai sebelum `Security`/`SourceAudit`/`Reporting` Agents:** (1) `QA Agent` bersama (`API-01`) menyokong `/explorations/{id}/generate-test-cases` & `/projects/{id}/ai/generate-plan` (`automation` wajib ber-`exploration_id`), menghasilkan `Positive`/`Negative`/`Boundary`/`Edge Case` & `HAS_TEST_CASE` via `test_case_element_links` (`PENDING == 0` untuk full sign-off, zero `TESTED`/`DISCOVERED`, zero selector fiktif); (2) Engine menjalankan loop bounded `turn_tool_call.v1` terikat `autonomous_envelope`, `max_reasoning_steps`, `max_replans`, `repeat_state_limit`, & `autonomous_turns` (delta hanya `ai_suggested`, tidak pernah menulis `test_case_executions`); (3) `Automation Agent` menganalisis kegagalan memakai `evidence_ids` + `autonomous_turns` tanpa mengubah `PASS/FAIL`; (4) Rute `/ai/*`, `/explorations/{id}/generate-test-cases`, `/executions/{id}/turns` terpasang di `router.go` | `services/ai-orchestrator/{orchestrator,prompts,agents}/`, `apps/api/internal/http/{router.go,handlers/}` |
| `E7-T04` | **Frontend AI Assistant, One-Click "Explore & Generate", & Element Coverage Matrix UI** *(Tanpa ketergantungan pada PDF Renderer atau Dashboard polish)* | P0 | `E7-T03`, `E6-T02c` | M | **PENDING** | QA meluncurkan Discovery (`public`/`authenticated`) & `QA Agent` tanpa menulis tes manual, meninjau **100% Element Accounting** (`ACTIVE & IN_SCOPE`: `PENDING == 0` + `OUT_OF_SCOPE` terpisah), berkomunikasi lewat `AIAssistantPage.tsx` live (`mockData.ts` & `PreviewNoticeModal` dihapus), lalu menyetujui via Approval Center | `apps/web/src/pages/{AIAssistantPage,AutomationPage,ProjectDetailPage}.tsx` |

---

## Epic 8 (Phase 8): Dynamic Security Testing *(Dependensi Bersyarat: Worker `E8-T01` pasca `E5-T04`; `Security Agent` `E8-T02` menunggu `E7-T03` Core AI)*

| ID | Feature / Task | Prio | Dep | Est | Status | Acceptance Criteria | Modul / Path Terdampak |
|---|---|---|---|---|---|---|---|
| `E8-T01` | OWASP ZAP (`3.5 GiB`, serial semaphore=1) & Nuclei (`1 GiB`, `-rl`, `-duc`, templates `:ro`) Docker Workers + Command Builder & Ingestion | P1 | `E5-T04`, `E6-T01` | L | **PENDING** | Passive scan berjalan; active scan terblokir `422` jika `allow_active_scan=false`; `command_builder.go` & `ingestion.go` mendukung `zap`/`nuclei` *(dapat dibangun paralel sebelum `E7-T03`; saat ini `.gitkeep` 0-byte)* | `workers/security-zap/`, `workers/security-nuclei/`, `apps/api/internal/execution/` |
| `E8-T02` | Ingestion Deduplikasi `security_findings` (`Critical`–`Informational`, `CWE/OWASP`) + `Security Agent` | P1 | `E8-T01`, `E7-T03` | L | **PENDING** | Temuan ZAP/Nuclei tersimpan terpisah dari `defects`, merujuk raw alert, ter-redact, dan dianalisis `Security Agent` setelah P0 Agents (`E7-T03`) selesai | `apps/api/internal/{execution,securityfinding}/`, `services/ai-orchestrator/agents/security_agent.go` |
| `E8-T03` | UI Security Testing Live & Tab Dynamic Security Findings (`SecurityPage.tsx` tanpa `mockData.ts`) | P1 | `E8-T02` | M | **PENDING** | QA membuat security plan live dari `SecurityPage.tsx`, melihat alert per severity, dan melakukan triage di `FindingsPage.tsx` | `apps/web/src/pages/SecurityPage.tsx` |

---

## Epic 9 (Phase 9): Source-Code Audit *(Dependensi Bersyarat: Worker `E9-T01` pasca `E5-T04`; `Source Audit Agent` `E9-T02` menunggu `E7-T03` Core AI)*

| ID | Feature / Task | Prio | Dep | Est | Status | Acceptance Criteria | Modul / Path Terdampak |
|---|---|---|---|---|---|---|---|
| `E9-T01` | Read-Only GitHub Fetcher (tarball/shallow clone via proxy, `100MB/250MB/15k file/2MB`, anti-symlink) + `Gitleaks`/`Semgrep` | P1 | `E5-T04` | L | **PENDING** | Repo >100 MB atau >15.000 file ditolak aman; symlink traversal ditolak; zero target code execution *(dapat dibangun paralel sebelum `E7-T03`; saat ini `.gitkeep` 0-byte)* | `workers/source-audit/`, `apps/api/internal/execution/` |
| `E9-T02` | `Source Audit Agent` (6-fase Cloudflare discipline) + `source_audit_findings` Ingestion & Verifier Path/Baris | P1 | `E9-T01`, `E7-T03` | L | **PENDING** | File/baris tidak valid ditolak/diturunkan ke `needs_validation` dengan `severity=NULL`; confidential repo dipaksa ke Ollama *(Setelah P0 Agents `E7-T03`)* | `apps/api/internal/{execution,sourceaudit}/`, `services/ai-orchestrator/agents/source_audit_agent.go` |
| `E9-T03` | UI Source Code Audit Live (`SourceAuditPage.tsx` tanpa `mockData.ts`) & Tab Source Audit Findings | P1 | `E9-T02` | M | **PENDING** | QA mengaudit repo dummy live, melihat temuan per `verdict`, dan meninjau snippet ter-redact | `apps/web/src/pages/SourceAuditPage.tsx` |

---

## Epic 10 (Phase 10): Evidence Management Lanjutan, Coverage Reporting, & PDF Export *(Tidak memblokir Discovery/Autonomous Testing E6/E7)*

| ID | Feature / Task | Prio | Dep | Est | Status | Acceptance Criteria | Modul / Path Terdampak |
|---|---|---|---|---|---|---|---|
| `E10-T01` | Pipeline Redaction Lanjutan (Video/HAR Masking) & Background Evidence Retention Sweeper (`30 hari`) | P1 | `E6-T02` | M | **PENDING** | Audit sample HAR/video/log/trace nol secret plaintext; file >30 hari terhapus otomatis (`O_NOFOLLOW`) & tercatat di `audit_logs` | `apps/api/internal/evidence/`, `workers/automation-playwright/` |
| `E10-T02` | Consolidated Reports (`00013`), **Page Coverage, Element Accounting (`ACTIVE & IN_SCOPE`), & Execution Coverage Metrics (`ADR-015`)**, LLM `Reporting Agent`, & Isolated Chromium PDF (`--network=none`, `1 GiB`) | P1 | `E6-T02b`, `E6-T04`, `E7-T03`, `E8-T02`, `E9-T02` | L | **PARTIAL (Backend Deterministic MD/HTML/JSON PASS; Page/Element Coverage, `Reporting Agent`, & `workers/pdf-renderer` PENDING)** | Backend memisahkan `defects`, `security_findings`, `source_audit_findings` beserta export MD/JSON/HTML PASS (`00013` + `internal/report/`); penambahan metrik Page Coverage, Element Accounting (`PENDING == 0` check, `OUT_OF_SCOPE` terpisah), & Deterministic Execution Coverage (`test_case_executions`), `Reporting Agent`, dan `workers/pdf-renderer/` diselesaikan di Epic ini tanpa menjadi blocker `E6`/`E7` | `db/migrations/00013_*`, `apps/api/internal/report/`, `services/ai-orchestrator/agents/reporting_agent.go`, `workers/pdf-renderer/` |
| `E10-T03` | UI Live Dashboard (`DashboardPage` `/dashboard/summary`), Consolidated Reports (`ReportsPage`/`ReportDetailPage`), & `SettingsPage` Governance | P1 | `E10-T02` | M | **PENDING (UI Placeholder/Mock Only Today)** | Menghapus `mockData.ts` & `PreviewNoticeModal` dari `DashboardPage`, `ReportsPage`, `ReportDetailPage`, `ProjectDetail` Reports Tab, & `SettingsPage` Governance; QA meninjau Page/Element Coverage & mengunduh MD/JSON/HTML/PDF | `apps/web/src/pages/` |

---

## Epic 11 (Phase 11): Integration, Hardening, Autonomous Evaluation, & Acceptance Testing

| ID | Feature / Task | Prio | Dep | Est | Status | Acceptance Criteria | Modul / Path Terdampak |
|---|---|---|---|---|---|---|---|
| `E11-T01` | Suite Security & Isolation Tests (SSRF IPv4/IPv6/NAT64, DNS rebinding, `--internal`, `--network=none`, CAPTCHA guard, prompt injection, **Autonomous Envelope Anti-Expansion, IPC 13 Invariants, & Delta Approval Governance**) | P0 | `E7-T03`, `E8-T02`, `E9-T02` | L | **PENDING** | 100% negative security test lulus tanpa bypass di `tests/security/`, termasuk replay/out-of-order `seq`, FIFO/`os.Root` traversal, quota IPC, anti-replay `CMD_ISSUED`, perluasan envelope, dan penolakan mutasi `PASS/FAIL` oleh AI | `tests/security/`, `apps/api/internal/` |
| `E11-T02` | Suite Autonomous AI Eval (`tests/ai-eval/`), Integration, & E2E Tests (Siklus penuh `Discover → Understand → Generate → Approve → Execute/Replan → Report`) | P0 | `E7-T04`, `E10-T02`, `E10-T03` | L | **PENDING** | 0% halusinasi selector/evidence; recall fixture ground-truth terukur; `PENDING == 0` untuk `ACTIVE & IN_SCOPE` (`OUT_OF_SCOPE` terpisah); `WC-01` `"1.0"`/`"1.1"` kompatibel; alur penuh ketiga modul hingga PDF report lulus | `tests/ai-eval/`, `tests/integration/`, `tests/e2e/` |
| `E11-T03` | Stress & Memory Profiling Host **`16 GB` Physical RAM + `~5.6 GiB` Usable VRAM`** + Verifikasi PRD v5 (`AC-001`–`AC-018`) & Autonomous Acceptance (`FR-055`–`FR-062`) | P0 | `E11-T01`, `E11-T02` | M | **PENDING** | Peak memory aman pada `16 GB` physical RAM tanpa OOM (`exit 137`) & Ollama tetap di `~5.6 GiB` VRAM; seluruh acceptance criteria PRD + audit lulus dengan bukti eksekusi | `deploy/`, `docs/` |
