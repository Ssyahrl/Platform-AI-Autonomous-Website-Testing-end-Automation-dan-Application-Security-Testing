# SENTRIQ — Implementation Roadmap & Dependency Map (v1.4)

**Baseline Arsitektur:** System Design v1.4 (**ADR-015–017**, **WC-01**, **API-01**, `docs/architecture/`, [SENTRIQ_AUTONOMOUS_PRODUCT_ALIGNMENT_AUDIT.md](../audits/SENTRIQ_AUTONOMOUS_PRODUCT_ALIGNMENT_AUDIT.md))  
**Target Bahasa Backend:** Go `1.27.4` (atau patch terbaru pada release line `1.27`)  
**Kebijakan Multi-User MVP:** Semua akun memiliki role `qa_engineer`; akses proyek terisolasi berdasarkan `created_by` (kolaborasi lintas akun di luar MVP).  
**Hardware Baseline:** Host Linux **`16 GB` physical RAM** + RTX 3050 (**`~5.6 GiB` usable VRAM**).

---

## 1. Dependency Map Fase & Pemisahan Jalur Kritis (v1.3)

```mermaid
flowchart TD
    P0["Phase 0-3 (PASS): Toolchain, Monorepo, Auth/Audit, Vault/Targets"] --> P4A["E4-T01..T05 (PASS Static): PlanHash, Approval Gate, PG Queue"]
    P4A --> P5A["E5-T01..T04 (PASS Core): Egress Proxy, Docker --internal, Live Broker, Evidence SHA-256"]
    P5A --> P6A["E6-T01..T04 & E6-T05* (Static Playwright, Auto-Reg Guard, Spreadsheet)"]

    P4A --> E4B["E4-T02b: Autonomous Envelope plan_hash 1.2/1.3 (ADR-016)"]
    P5A --> E5B["E5-T03b: Hardened Turn IPC & Contract 1.1 (ADR-017, WC-01)"]
    P6A --> E6B["E6-T02b: Element Inventory, Scope Tracking, N:M Links (ADR-015)"]
    E5B --> E6B
    E6B --> E6C["E6-T02c: Authenticated Discovery via target_accounts"]

    E4B --> E7C["E7-T03 (P0 Core AI): Reasoning Loop + QA/Automation Agents + API-01"]
    E5B --> E7C
    E6B --> E7C
    E6C -. "enriches auth surface (opsional untuk authenticate turn)" .-> E7C
    E7C --> E7D["E7-T04: Live AI Assistant, Auto-Generate UI, & Element Accounting Matrix"]

    P5A --> E8W["E8-T01: ZAP & Nuclei Deterministic Workers (P1)"]
    E6A_LAB["E6-T01 (PASS): Dummy Lab Fixture"] --> E8W
    E8W --> E8A["E8-T02..T03: Security Agent + Security UI (P1)"]
    E7C --> E8A

    P5A --> E9W["E9-T01: GitHub RO + Gitleaks/Semgrep Worker (P1)"]
    E9W --> E9A["E9-T02..T03: Source Audit Agent + Source Audit UI (P1)"]
    E7C --> E9A

    P6A --> E6OTP["E6-T03b (P2): Optional OTP Polling via test_email_providers\n(Decoupled — NEVER blocks Discovery/E7)"]
    E6B --> P10["E10-T01..T03: 30d Retention + Page/Element/Exec Coverage + Reporting Agent + PDF (--network=none) + Dashboard Live\n(Downstream — NEVER blocks E6/E7)"]
    E7C --> P10
    E8A --> P10
    E9A --> P10

    E7D --> P11["E11-T01..T03: Security/IPC/Envelope/AI Eval + Full E2E + Stress (16 GB RAM / ~5.6 GiB VRAM)"]
    P10 --> P11
```

### Keputusan Urutan & Dependensi Wajib (Audit Alignment v1.3)
1. **Prioritas AI Agent (`E7-T03` P0 sebelum `E8`/`E9`/`E10`):** `Orchestrator Engine` (`Observe → Think → Act → Verify → Replan`), `QA Agent`, dan `Automation Agent` diselesaikan lebih dulu di atas fondasi `E7-T01`/`E7-T02` sebelum membangun `Security Agent`, `Source Audit Agent`, dan `Reporting Agent`.
2. **Pemisahan Authenticated Discovery (`E6-T02c`) dari OTP Polling (`E6-T03b`):** Exploration terautentikasi memakai kredensial `target_accounts` berjalan mandiri tanpa menunggu implementasi polling inbox `test_email_providers`.
3. **Decoupling PDF Renderer (`workers/pdf-renderer`) & Dashboard Polish (`E10-T02`/`E10-T03`):** Export PDF dan wiring grafik dashboard bukan dependency bagi `E6` (Discovery & Element Inventory) maupun `E7` (Autonomous AI Test Generation/Execution).
4. **Konkurensi pada `16 GB` Physical RAM & `~5.6 GiB` Usable VRAM:** Saat pengujian lokal, heavy workers (`zap`) dan model lokal Ollama tetap dibatasi serial (`concurrency = 1`).

---

## 2. Rincian Fase, Deliverable, Dependensi, & Definition of Done

### Phase 0: Environment Readiness
- **Tujuan:** Menyiapkan host dev (`Ubuntu 26.04.1 LTS`, **`16 GB` physical RAM**, RTX 3050 **`~5.6 GiB` usable VRAM**) agar siap kompilasi dan isolasi container.
- **Deliverable:**
  - Go `1.27.4` terpasang dan terverifikasi (`go version`).
  - Sinkronisasi kernel/library NVIDIA driver sehingga `nvidia-smi` dan Ollama `0.40.3` berjalan bersih tanpa mismatch.
  - Pre-pull & catat SHA-256 digest base image (`postgres:16-alpine` atau PG 18 host, `mcr.microsoft.com/playwright`, `ghcr.io/zaproxy/zaproxy:stable`, `ghcr.io/projectdiscovery/nuclei`, `semgrep/semgrep`, `ghcr.io/gitleaks/gitleaks`).
  - Definisi jaringan Docker terisolasi (`sentriq-worker-internal` dengan `--internal`, dan `sentriq-lab-targets`).
  - Verifikasi port API `:8090` bebas (menghindari bentrok `:8080` di host).
- **Dependensi:** Tidak ada (gerbang masuk).
- **Definition of Done (DoD):** Seluruh checklist environment lulus verifikasi command line tanpa error; PoC Ollama `qwen3:4b` & `qwen2.5-coder:3b` berjalan di VRAM `5.6 GiB`.

### Phase 1: Repository Foundation dan Project Structure
- **Tujuan:** Membentuk struktur monorepo, kontrak schema awal, migrasi DB dasar, dan kerangka aplikasi web + API yang dapat di-build.
- **Deliverable:**
  - Struktur folder monorepo sesuai blueprint (`apps/api`, `apps/web`, `services/ai-orchestrator`, `workers/*`, `packages/contracts`, `db/migrations`, `deploy`, `tests`).
  - Konfigurasi linter (`golangci-lint`, `eslint`/`tsc`), Makefile/Taskfile, dan Docker Compose dev.
  - Setup `pressly/goose` + migrasi tabel awal (`users`, `audit_logs`) + skeleton Go `chi` API `:8090` (`/healthz`).
  - Skeleton Frontend React 18 + TypeScript + Vite + Semi Design layout 11 menu navigasi.
- **Dependensi:** Phase 0.
- **DoD:** `go test ./...`, `npm run build`, dan `goose up/down` berjalan sukses di lingkungan lokal.

### Phase 2: Authentication, User Provisioning, dan RBAC
- **Tujuan:** Mengimplementasikan autentikasi `qa_engineer`, CLI seed, invitation flow, dan isolasi proyek per `created_by`.
- **Deliverable:**
  - `sentriq-cli seed-user` & `sentriq-cli provision-user` (Argon2id hash).
  - Endpoints `/auth/login`, `/auth/refresh`, `/auth/logout`, `/auth/me`, `/auth/invitations`, `/auth/accept-invitation` (tanpa public self-registration).
  - Middleware JWT (`HttpOnly` cookie), CSRF guard, rate limiter login, append-only `audit_logs` (`entry_hash` chain), dan otorisasi `created_by == user_id`.
  - Halaman Login & Accept Invitation di Frontend + manajemen sesi.
- **Dependensi:** Phase 1.
- **DoD:** Akun pertama ter-seed via CLI, login sukses, endpoint publik tidak bisa register mandiri, user B mendapat `403/404` saat mengakses resource milik user A, seluruh event auth tercatat di `audit_logs`.

### Phase 3: Project, Target, Scope, Target Accounts, & BYOAI Foundation *(PASS — E3-T01 through E3-T05 + BYOAI Complete)*
- **Tujuan:** Pengelolaan proyek, target (`web_url` & `github_repo`), Authorized Lab Target (`is_private_lab`), scope, akun uji target (`target_accounts`), provider email sandbox (`test_email_providers`), credential vault, serta fondasi BYOAI per-pengguna.
- **Deliverable:**
  - Migrasi & implementasi `projects`, `project_targets`, `target_scopes`, `test_email_providers` (`00006`–`00007`), serta `ai_model_configs`, `ai_sessions`, `ai_messages` + `users.is_owner` (`00008`).
  - Enkripsi AES-256-GCM + AAD (`SENTRIQ_MASTER_KEY`) untuk `project_targets`, `target_accounts`, `test_email_providers`, dan `ai_model_configs`.
  - URL canonicalizer, GitHub URL validator (`https://github.com/owner/repo`), validator `private_lab_endpoints`, serta kebijakan SSRF terpisah untuk Cloud AI (HTTPS publik saja) dan Local AI khusus Owner (`SENTRIQ_LOCAL_AI_ALLOWED_ENDPOINTS`).
  - UI live Projects, Project Detail (Target Accounts & Test Email Provider), dan Settings → AI Models (Owner Cloud+Local vs Invited QA Engineer Cloud-only, tanpa Demo Data).
- **Dependensi:** Phase 2.
- **DoD:** QA Engineer mengelola proyek, target, scope, akun uji ter-mask, dan konfigurasi AI pribadi; Local AI ditolak `403` bagi non-Owner; uji koneksi nyata Ollama lokal lulus.

### Phase 4: Approval Engine dan Execution Job Queue *(Static Baseline PASS; `E4-T02b` Autonomous Envelope Pending)*
- **Tujuan:** Membangun gerbang governance sebelum eksekusi worker apa pun diizinkan berjalan.
- **Deliverable:**
  - Migrasi `00009` & `00010` (`test_plans`, `approvals`, `execution_jobs`, `browser_sessions`, `execution_results`, `evidence`, `explorations`, `exploration_observations`, `features`, `test_cases`, `test_case_executions`, `execution_step_results`) — **PASS**.
  - Engine `plan_hash` (RFC 8785 Canonical JSON + SHA-256 `schema_version = "1.2"` & `"test_cases_digest"`) & CRUD Features / Test Plans / Test Cases (`E4-T02` — **PASS Static**).
  - **`E4-T02b` (Pending):** Perluasan `plan_hash` ke dual-schema `"1.2"` (static immutable) vs `"1.3"` (`autonomous_envelope` 11 field wajib), anti-ekspansi `409 ENVELOPE_EXPANSION_REQUIRES_APPROVAL`, dan aturan delta `ai_suggested` menjaga trigger `trg_tc_exec_require_approved`.
  - State machine approval (`Draft` → `Pending Approval` → `Approved`/`Rejected`/`Invalidated`/`Expired`), TTL **24 jam**, `max_executions = 1`, dan **invalidation otomatis** dalam 1 transaksi DB saat target/scope/plan/test case diubah (`E4-T03`).
  - PostgreSQL Job Queue (`FOR UPDATE SKIP LOCKED`), background TTL expiration sweeper, serta `POST /executions/{id}/retry` dengan verifikasi `target_contacted == false` (`E4-T04`).
  - UI Approval Center & Test Plans tab (`E4-T05`).
- **Dependensi:** Phase 3.
- **DoD:** Eksekusi tanpa approval, approval `Expired`, perluasan envelope tanpa approval baru, atau `plan_hash` berubah ditolak `409`/`403` dan tercatat di `audit_logs`; edit scope otomatis meng-invalidate approval aktif.

### Phase 5: Docker Worker Infrastructure, Controlled Egress, & Core Evidence *(Core PASS; `E5-T03b` Staged Turn IPC & `WC-01` Pending)*
- **Tujuan:** Menyediakan fondasi eksekusi terisolasi yang aman sebelum modul pengujian apa pun dihubungkan.
- **Deliverable:**
  - **Controlled Egress Proxy (`E5-T01` — PASS):** Go service di Docker dengan allowlist dinamis per `execution_id`, DNS pinning IPv4/IPv6/NAT64, pemblokiran CIDR privat/metadata di `net.Dialer.Control`, pemblokiran port Control Plane (`8090`/`5432`/`11434`), validasi `private_lab_endpoints`, dan update atomik `execution_jobs.target_contacted = true`.
  - **Docker Runtime Foundation (`E5-T02-A` — PASS) & Go Execution Manager (`E5-T02-B` — PASS):** Docker SDK lifecycle (`apps/api/internal/runtime/` & `workers/base/`), `--cap-drop=ALL`, `--read-only`, non-root `10001:10001`, `--pids-limit`, memory/CPU cap, semaphore konkurensi (`1` heavy / `2` light), hard timeout (`docker kill`), cancellation, dan SSE/WS live broker (`E5-T03` — PASS).
  - **Core Evidence Ingestor (`E5-T04` — PASS):** validasi `os.Root` + `O_NOFOLLOW`, SHA-256 checksum, secret/log scrubber, dan `GET /evidence/{id}/download`.
  - **`E5-T03b` (Pending):** Hardened Staged Turn IPC (`obs_<seq>.json` `:rw` ↔ `cmd_<seq>.json` `:ro`) memenuhi 13 invarian `ADR-017` + kontrak worker `WC-01` (`"1.0"` immutable + `"1.1"`).
- **Dependensi:** Phase 4.
- **DoD:** Test container di `sentriq-worker-internal` berhasil menjangkau dummy app di `sentriq-lab-targets` melalui proxy, gagal menjangkau `169.254.169.254`/`127.0.0.1:5432`/`127.0.0.1:8090`, dan Turn IPC menegakkan atomic rename, monotonic `seq`, `os.Root`/`S_ISREG`, kuota, serta anti-replay crash recovery.

### Phase 6: Playwright Automation Testing & Comprehensive Discovery *(Static MVP `E6-T01`–`T04` PASS; `E6-T05` Final Live E2E Pending; Discovery `E6-T02b`/`T02c` Pending)*
- **Tujuan:** Mencapai **MVP Automation Testing** sekaligus fondasi **Comprehensive Element Discovery, Scope Tracking, dan Authenticated Surface Exploration**.
- **Deliverable:**
  - `E6-T01`–`E6-T04` (**PASS Static/Core**) & `E6-T05` (**In Progress — 1 final integrated browser E2E remaining**): Worker Node.js 24 + Playwright, kontrak `1.0`, `test_case_executions` + auto-defect + `trace.zip`, & QA Spreadsheet 12-kolom.
  - `E6-T02b` (**Pending P0**): AX Tree + full widget DOM + safe UI expansion tanpa cap `60` item (diuji terhadap manifest ground-truth fixture), migrasi forward-only `00014` (`discovered_pages`, `interactive_elements` dengan `scope_status` `IN_SCOPE`/`OUT_OF_SCOPE`, `disposition_status` `PENDING`/`HAS_TEST_CASE`/`BLOCKED`/`INACCESSIBLE`/`SKIPPED_WITH_REASON` tanpa `TESTED`/`DISCOVERED`, `test_case_element_links` N:M, `'Edge Case'`, `test_plans.scan_mode` otonom, `execution_results.outcome` `'Blocked'`), dan `WC-01` `"1.1"`.
  - `E6-T02c` (**Pending P0**): Authenticated discovery memakai `target_accounts` (`auth_secret_file`) secara mandiri tanpa bergantung pada `E6-T03b` OTP polling (`P2`).
- **Dependensi:** Phase 5 (`E5-T03b` untuk `E6-T02b`).
- **DoD:** Discovery mencapai 100% recall terhadap manifest ground-truth fixture; `OUT_OF_SCOPE` terpisah dari denominator; authenticated exploration berjalan tanpa OTP.

### Phase 7: Hybrid AI Integration *(BYOAI/Router `E7-T01`–`E7-T02` PASS; Engine & P0 Agents `E7-T03`–`E7-T04` Pending)*
- **Tujuan:** Mengintegrasikan AI Orchestrator (`Observe → Think → Act → Verify → Replan`), `QA Agent`, `Automation Agent`, serta antarmuka live AI sebelum ekspansi agent Security/SourceAudit/Reporting.
- **Deliverable:**
  - `E7-T01` & `E7-T02` (**PASS**): Migrasi `00008` (`ai_model_configs`, `ai_sessions`, `ai_messages`), `LLMProvider` adapters (Gemini, OpenAI-compat, Anthropic, Ollama `127.0.0.1:11434` semaphore=1), Fail-Closed Privacy Gate (`NFR-014`), dan zero cross-user fallback.
  - `E7-T03` (**Pending P0**): Orchestrator Engine bounded (`turn_tool_call.v1`, anti-ekspansi `autonomous_envelope`, delta `ai_suggested` tanpa menyentuh `test_case_executions`), `QA Agent` bersama (`API-01`: `/explorations/{id}/generate-test-cases` & `/projects/{id}/ai/generate-plan` dengan `Positive`/`Negative`/`Boundary`/`Edge Case` & N:M `test_case_element_links` tanpa `TESTED`/`DISCOVERED`), dan `Automation Agent` (analisis kegagalan memakai `evidence_ids` + `autonomous_turns` tanpa mengubah `PASS/FAIL`).
  - `E7-T04` (**Pending P0**): Live AI Assistant (`AIAssistantPage.tsx`), One-Click "Explore & Generate", & Element Accounting Matrix UI (`ACTIVE & IN_SCOPE`: `PENDING == 0` check + `OUT_OF_SCOPE` terpisah).
- **Dependensi:** `E7-T02` (**PASS**), `E4-T02b` (PlanHash `1.2`/`1.3`), `E5-T03b` (Hardened Turn IPC + `WC-01`), `E6-T02b` (Inventory + `00014`), `E6-T04` (`E6-T02c` memperkaya authenticated surface untuk aksi `authenticate`).
- **DoD:** AI menyusun draft `test_cases` tertaut `interactive_elements` tanpa selector fiktif dan tidak bisa bypass approval atau melonggarkan `trg_tc_exec_require_approved`; loop berhenti deterministik di dalam envelope; payload `confidential` diblokir ke Cloud AI.

### Phase 8: Dynamic Security Testing *(Dependensi Bersyarat: Worker `E8-T01` pasca `Phase 5`; `Security Agent` `E8-T02` pasca `E7-T03`)*
- **Tujuan:** Integrasi OWASP ZAP dan Nuclei dalam container terpisah untuk passive dan approved active scanning.
- **Deliverable:**
  - `E8-T01` (Worker Deterministik — dapat dikerjakan paralel setelah Phase 5 + `E6-T01`): ZAP Automation Framework (`3.5 GiB` RAM, serial semaphore=1) & Nuclei (`1 GiB` RAM, `-rl`, `-duc`, templates `:ro`).
  - `E8-T02` & `E8-T03` (AI Triage & UI — bergantung pada `E7-T03` Core AI): Parser & deduplikasi ke `security_findings` (`Critical`–`Informational`, `CWE/OWASP`), `Security Agent`, serta UI Security Testing & tab Dynamic Security Findings.
- **Dependensi:** `E8-T01` ← `Phase 5` (`E5-T04`) + `E6-T01`; `E8-T02` ← `E8-T01` + `E7-T03` Core AI.
- **DoD:** Passive scan berjalan dengan approval; active scan ditolak `422` bila `allow_active_scan=false`; temuan tersimpan di `security_findings` terpisah dari `defects`.

### Phase 9: Source-Code Audit *(Dependensi Bersyarat: Worker `E9-T01` pasca `Phase 5`; `Source Audit Agent` `E9-T02` pasca `E7-T03`)*
- **Tujuan:** Audit repository GitHub secara read-only menggunakan static analyzer deterministik + workflow 6-fase Cloudflare Security Audit Skill.
- **Deliverable:**
  - `E9-T01` (Worker Deterministik — dapat dikerjakan paralel setelah Phase 5): Read-only GitHub fetcher (tarball/shallow clone via Egress Proxy ke `github.com`, batas 100 MB archive / 250 MB extracted / 15.000 file / 2 MB per file, exclusion globs, anti symlink-traversal, zero code execution) + runner `Gitleaks` & `Semgrep`.
  - `E9-T02` & `E9-T03` (AI Audit & UI — bergantung pada `E7-T03` Core AI): `Source Audit Agent` (`needs_validation` wajib `severity = NULL`), programmatic file/line verifier, `source_audit_findings`, & UI Source Code Audit.
- **Dependensi:** `E9-T01` ← `Phase 5` (`E5-T04`); `E9-T02` ← `E9-T01` + `E7-T03` Core AI.
- **DoD:** Audit repo dummy mendeteksi hardcoded secret & pola berisiko dengan lokasi file/baris tepat; repo >100 MB atau >15.000 file ditolak aman; secret ter-redact sebelum dikirim ke Cloud AI (atau dipaksa ke Ollama).

### Phase 10: Evidence Management Lanjutan, Coverage Reporting, & PDF Export *(Downstream — Bukan Blocker `E6`/`E7`)*
- **Tujuan:** Melengkapi redaksi video/HAR, retensi otomatis 30 hari, consolidated reporting lintas modul + metrik coverage `ADR-015`, ekspor PDF terisolasi, dan Dashboard summary live.
- **Deliverable:**
  - `E10-T01`: Pipeline redaction lengkap (Playwright video/HAR/logs) + background retention sweeper **30 hari** (`O_NOFOLLOW` + `audit_logs`).
  - `E10-T02` (**Partial: backend MD/JSON/HTML `00013` PASS**): Perluasan `SummaryStats` dengan **Page Coverage (%)**, **Element Accounting (`ACTIVE & IN_SCOPE`, `OUT_OF_SCOPE` terpisah)**, dan **Deterministic Execution Coverage (%)** (`FR-062`), `Reporting Agent`, serta **Isolated Chromium PDF Renderer (`report-pdf-renderer`, `--network=none`, `1 GiB` RAM)**.
  - `E10-T03`: UI Live Dashboard (`/dashboard/summary`), Reports UI (`ReportsPage`/`ReportDetailPage`), & `SettingsPage` Governance.
- **Dependensi:** `E6-T02b` (Inventory), `E6-T04`, `E7-T03` (`QA/Automation`), `E8-T02`, `E9-T02` *(Catatan: `E10` bersifat downstream dan tidak pernah menjadi prasyarat bagi `E6` Discovery maupun `E7` Autonomous AI Testing)*.
- **DoD:** Consolidated report menggabungkan hasil ketiga modul tanpa mencampur defect & vulnerability serta memisahkan metrik accounting vs execution coverage; PDF ter-export lewat container `--network=none`; sweeper menghapus file >30 hari.

### Phase 11: Integration, Hardening, Autonomous Evaluation, dan Acceptance Testing
- **Tujuan:** Verifikasi keamanan, integritas IPC/envelope, akurasi benchmark AI, dan pemenuhan 18 Acceptance Criteria (`AC-001`–`AC-018`) + `FR-055`–`FR-062`.
- **Deliverable:**
  - `E11-T01`: Suite Security & Isolation (`SSRF` IPv4/IPv6/NAT64, DNS rebinding, `--internal`, `--network=none`, CAPTCHA guard, prompt injection, 13 invarian IPC `ADR-017`, anti-ekspansi envelope `ADR-016`, imutabilitas `PASS/FAIL` & `trg_tc_exec_require_approved`).
  - `E11-T02`: Suite Autonomous AI Eval (`tests/ai-eval/`, ground-truth fixture recall, `PENDING == 0`, 0% halusinasi), backward compatibility kontrak `WC-01` (`"1.0"`/`"1.1"`), serta E2E siklus penuh `Discover → Understand → Generate → Approve → Execute/Replan → Report`.
  - `E11-T03`: Load/memory stress test pada host **`16 GB` physical RAM** + **`~5.6 GiB` usable VRAM** dan audit final kesiapan.
- **Dependensi:** `E7-T04`, `E8-T03`, `E9-T03`, `E10-T03`.
- **DoD:** Load/memory stress test lulus tanpa OOM; seluruh test suite lulus; 0 celah SSRF/approval/envelope/IPC kritis; seluruh 10 acceptance criteria terpisah di `testing-strategy.md` terverifikasi.
