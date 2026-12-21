# SENTRIQ — Comprehensive Architecture Gap Analysis & QA Automation Requirements (v1.2 Review)

**Status:** `HISTORICAL BASELINE SNAPSHOT (9 Des 2026)` — *Sebagian implementasi Phase 2–6 telah selesai; status terbaru, kesenjangan visi autonomous testing, dan persetujuan arsitektur final (`ADR-015–017`, `WC-01`, `API-01`, serta koreksi hardware `14 GiB` → `16 GB physical RAM`) mengacu pada [SENTRIQ_AUTONOMOUS_PRODUCT_ALIGNMENT_AUDIT.md](../audits/SENTRIQ_AUTONOMOUS_PRODUCT_ALIGNMENT_AUDIT.md) dan baseline terkini **v1.4** (`architecture-decisions.md`). Dokumen ini dipertahankan sebagai arsip historis.*  
**Tanggal Evaluasi:** 9 Desember 2026  
**Acuan Utama:** PRD v5, System Design v1.1 (`docs/architecture/`), ADR-001 s.d. ADR-013, Implementation Backlog v1.0 (`docs/implementation/`), OpenAPI 3.1 (`packages/contracts/openapi/sentriq-v1.yaml`), dan Audit Aktual Repository.  

---

## 1. Executive Summary

Audit menyeluruh terhadap repository SENTRIQ menunjukkan bahwa fondasi teknis **Phase 0 (`E0-T01`–`E0-T04`), Phase 1 (`E1-T01`–`E1-T05`), serta `E2-T01`, `E2-T02`, dan `E2-T03`** telah benar-benar terimplementasi dan memiliki automated test (termasuk PostgreSQL integration tests dengan `-race` serta production Vite build + browser QA). Namun, **seluruh inti eksekusi QA & Security Automation belum ada di repository**:

- Hanya **3 tabel PostgreSQL** yang eksis (`users`, `audit_logs`, `goose_db_version`) dari 18 tabel desain v1.1.
- Dari **52 path / 62 operasi OpenAPI `/api/v1`**, baru **4 operasi auth sesi** (`POST /auth/login`, `POST /auth/refresh`, `POST /auth/logout`, `GET /auth/me`) plus `GET /healthz` yang berjalan; **58 operasi lainnya belum diimplementasikan**.
- Seluruh **14 halaman modul + 1 shell layout Frontend** masih berjalan di atas `mockData.ts` (**DEMO ONLY**); satu-satunya pemanggilan live ke backend hanya tombol manual `Check /healthz` pada `AppShell.tsx`.
- Seluruh folder worker (`workers/automation-playwright`, `workers/security-zap`, `workers/security-nuclei`, `workers/source-audit`, `workers/pdf-renderer`, `workers/egress-proxy`), `services/ai-orchestrator`, dan `tests/*` baru berisi `.gitkeep` / `doc.go`.

Lebih jauh, pembandingan antara desain **System Design v1.1** dengan **kebutuhan QA Automation end-to-end nyata** mengungkap **7 gap arsitektur struktural** yang tidak cukup diselesaikan oleh desain v1.1 saat ini:

1. **Ketiadaan Engine & Siklus Eksplorasi Website Nyata (`Website Exploration`):** Desain v1.1 membuat `QA Agent` merancang test plan hanya dari URL dan deskripsi teks tanpa tahap observasi DOM/route/form aktual menggunakan browser sungguhan.
2. **Model `test_scenarios` Terlalu Sederhana untuk Test Case Management & QA Spreadsheet:** Tidak ada pemisahan klasifikasi (`Positive`/`Negative`/`Boundary`), provenance/grounding (`observed` vs `ai_recommended`), review/approval per test case, assignee/notes, maupun ekspor CSV/XLSX 12-kolom standar QA.
3. **Absennya Riwayat Eksekusi Per-Test-Case & Per-Step Assertion Engine:** Desain v1.1 baru mencatat metrik agregat di `execution_results` (`outcome`, `summary_metrics`), belum menyimpan rekaman historis per test case, actual vs expected result deterministik, step-by-step log, serta dukungan `playwright_trace` (`.zip`) di tabel `evidence`.
4. **Ketiadaan Siklus Registrasi Akun Target Otomatis (`Target Accounts`) & OTP/CAPTCHA Guard:** `project_targets` hanya menyimpan satu blob `auth_config_encrypted` manual; belum ada entitas akun sintetis target website terpisah dari `users`, integrasi provider email/OTP terotorisasi, dan status deterministik `BLOCKED` saat menghadapi CAPTCHA/anti-bot/consent.
5. **Ketiadaan Live Browser Monitoring yang Aman:** Desain v1.1 hanya memiliki SSE teks (`GET /executions/{id}/events`), belum menyediakan streaming viewport browser per-step/screencast yang aman tanpa membuka port CDP atau memicu OOM pada laptop `14 GiB` RAM.
6. **Ketegangan Batas 18 Tabel (Decision 7) & Konflik Kontrak v1.1:** Mempertahankan batas kaku "16 + 2 = 18 tabel" dan kontrak `test_plans`/`test_scenarios` v1.1 tanpa ekstensi forward-only (usul **ADR-014**) akan memaksa anti-pattern JSONB besar dan merusak traceability relasional.
7. **Ketiadaan Pipeline Keamanan & Test Fixtures Lokal:** Belum ada *dummy vulnerable web app*, *fixture repo*, Controlled Egress Proxy, ZAP/Nuclei/Gitleaks/Semgrep runner, serta *Playwright Trace/Evidence Viewer* terhubung.

**Prinsip Inti yang Dikunci:** *AI bertugas mengeksplorasi, merencanakan, dan menganalisis secara terstruktur berbasis bukti observasi; Control Plane menjaga otorisasi, scope, approval, dan audit log; Deterministic Execution Workers menjalankan browser/scanner dan menetapkan hasil (`PASS`/`FAIL`/`BLOCKED`/`SKIPPED`/`ERROR`) murni berdasarkan bukti aktual.*

---

## 2. Current Architecture Assessment (Section A & Baseline Audit)

### 2.1 Verifikasi Faktual Repository Saat Ini

| Komponen / Task Klaim | Status Verifikasi Nyata di Repository | Bukti Aktual di Repository | Catatan / Temuan |
|---|---|---|---|
| **Phase 0 (`E0-T01`–`E0-T04`)** | **VERIFIED IN REPO** | `go.work` (`go 1.27.4`), `deploy/images.lock` (digest SHA-256 `postgres`, `playwright`, `zaproxy`, `nuclei`, `semgrep`, `gitleaks`), `deploy/docker-compose.dev.yml` (`sentriq-dev-postgres` healthy di `:5433`) | Catatan port: PG dev berada di `127.0.0.1:5433`, bukan `:5432` host. |
| **`E1-T01` Monorepo & Tooling** | **VERIFIED IN REPO** | `Makefile`, `.golangci.yml`, `.env.example`, `go.work`, struktur `apps/`, `services/`, `workers/`, `packages/`, `db/`, `tests/` | `services/ai-orchestrator`, `workers/*`, dan `tests/*` masih kerangka `.gitkeep`/`doc.go`. |
| **`E1-T02` Database & Goose** | **VERIFIED IN REPO** | `apps/api/cmd/migrate/main.go`, `apps/api/internal/database/migrator.go`, `db/migrations/embed.go` | Runner `pressly/goose/v3` berjalan baik di `:5433`. |
| **`E1-T03` Go Control Plane Bootstrap** | **VERIFIED IN REPO** | `apps/api/cmd/server/main.go`, `apps/api/internal/config/config.go`, `apps/api/internal/http/router.go`, `server.go` | Mendukung `GET /healthz`, security headers, RequestID, panic recovery, graceful shutdown. |
| **`E1-T04` OpenAPI 3.1 & Schemas** | **VERIFIED IN REPO** | `packages/contracts/openapi/sentriq-v1.yaml` (52 path, 62 operasi), `packages/contracts/schemas/{canonical-execution-plan,job-spec,worker-result}.v1.schema.json` | Belum mencakup modul Exploration, Test Case Management spreadsheet, Target Accounts, dan Live Frame Streaming. |
| **`E1-T05` Frontend Foundation** | **VERIFIED UI ONLY (`DEMO ONLY`)** | `apps/web/src/App.tsx` (14 route), 11 menu di `navigation.ts`, Semi Design `@douyinfe/semi-ui`, `openapi.generated.ts`, `App.test.tsx` | **Seluruh 14 halaman masih memakai `mockData.ts`.** Belum ada halaman `/login`, belum ada Test Case Spreadsheet, belum ada Live Browser/Trace Viewer. |
| **`E2-T01` Audit Log Infrastructure** | **VERIFIED IN REPO** | `db/migrations/00003_create_audit_logs.sql`, `00004_restrict_audit_logs_actor_fk.sql`, `apps/api/internal/auditlog/{hash,model,repository,service}.go` | Append-only trigger (UPDATE/DELETE/TRUNCATE ditolak), `pg_advisory_xact_lock`, hash chain `sentriq.audit.v1`, `ON DELETE RESTRICT`. |
| **`E2-T02` User Mgmt & CLI Provisioning** | **VERIFIED IN REPO** | `db/migrations/00002_create_users.sql`, `apps/api/internal/auth/password/argon2id.go`, `apps/api/internal/user/*`, `apps/api/cmd/cli/*` | `sentriq-cli seed-user` & `provision-user` menolak password di CLI argv; single role `qa_engineer`. |
| **`E2-T03` Authentication API** | **VERIFIED IN REPO *(Melampaui asumsi prompt bahwa belum dikerjakan)*** | `db/migrations/00005_add_users_refresh_token_expiry.sql`, `apps/api/internal/auth/{token,ratelimit,service}.go`, `middleware/{auth,csrf}.go`, `handlers/auth_handler.go`, `http/auth_integration_test.go` | Implementasi `E2-T03` **sudah ada dan teruji** (`POST /auth/login`, `/refresh`, `/logout`, `GET /auth/me`, 15m JWT, 7d rotating refresh, CSRF, 5-attempt rate limit, 1 MiB JSON cap). |
| **`E2-T04` & `E2-T05`** | **NOT IMPLEMENTED** | `POST /auth/invitations`, `POST /auth/accept-invitation`, `GET /audit-logs`, `ownership.go`, Frontend Login/AuthContext | Harus diselesaikan sebelum masuk ke Phase 3. |
| **Phase 3–11 (Domain, Workers, AI, Security, Reporting)** | **NOT IMPLEMENTED** | `workers/*`, `services/ai-orchestrator`, `tests/*` kosong | Baru tersedia dalam dokumentasi desain & kontrak JSON Schema dasar. |

---

## 3. Requirement Coverage Matrix (Section B)

| No | Requirement (PRD v5 + QA Automation Reqs) | Current Status | Existing Implementation | Gap | Priority |
|---|---|---|---|---|---|
| 1 | Single-role `qa_engineer`, CLI seed, login/refresh/logout/me, audit trail dasar | **IMPLEMENTED** | `00002`–`00005`, `internal/auditlog`, `internal/user`, `sentriq-cli`, `POST /auth/{login,refresh,logout}`, `GET /auth/me` | Masih perlu verifikasi konsistensi lanjutan saat `E2-T04`/`E2-T05` selesai. | P0 |
| 2 | Invitation provisioning (`POST /invitations`, `/accept-invitation`), `GET /audit-logs`, ownership middleware `created_by`, Frontend Login UI | **NOT IMPLEMENTED** | Kolom DB (`invitation_token_hash`, dll.) dan kontrak OpenAPI sudah ada; form preview di `SettingsPage.tsx` masih demo | Handler invitation, endpoint audit-logs, middleware `RequireResourceOwner`, `AuthContext`, & `/login` UI belum ada. | P0 |
| 3 | Project CRUD, Target (`web_url` & `github_repo`), Authorized Lab Target (`is_private_lab`), Scope & Vault AES-256-GCM | **DEMO ONLY** | UI `ProjectsPage` & `ProjectDetailPage` memakai `mockData.ts`; kontrak di OpenAPI | Tabel DB `projects`, `project_targets`, `target_scopes`, crypto vault, URL/SSRF validator, dan Go handlers belum ada. | P0 |
| 4 | AI-Driven Real Website Exploration (DOM, routes, forms, auth/register flow, screenshot + observation log) | **NOT IMPLEMENTED** | Belum ada baik di DB, OpenAPI, Orchestrator, maupun UI | Butuh fase & worker eksplorasi deterministik Playwright + tabel `explorations` & `exploration_observations`. | P0 |
| 5 | AI-Generated & Manual Test Case Management (Positive/Negative/Boundary, Grounding Provenance, Review/Edit/Approve/Delete) | **PARTIALLY IMPLEMENTED *(Desain Saja)*** | `test_plans`/`test_scenarios` di OpenAPI/DB Design baru mendukung langkah dasar; UI `AutomationPage` **DEMO ONLY** | Tidak ada klasifikasi Positive/Negative/Boundary, source grounding (`observed` vs `ai_recommended`), review status per test case, maupun tabel QA spreadsheet. | P0 |
| 6 | Standard 12-Column QA Test Case Spreadsheet UI + CSV/XLSX Export | **NOT IMPLEMENTED** | `AutomationPage.tsx` memakai tabel sederhana 5 kolom (`Code, Title, Category, Steps, Plan`) | Perlu tabel 12 kolom (`No` s.d. `NOTES`), dual summary metrics (Classification vs Execution Summary), grouping, & generator CSV/XLSX bersih dari secret. | P1 |
| 7 | Human Approval Gate (`plan_hash` SHA-256, 24h TTL, Single-Use 1/1, Auto-Invalidation) | **DEMO ONLY** | `canonical-execution-plan.v1.schema.json` + UI `ApprovalsPage` demo | Tabel `approvals` & `test_plans`, RFC 8785 hasher, state machine TX invalidation, & TTL sweeper belum ada. | P0 |
| 8 | Real Playwright Execution & Deterministic Assertion Engine (per-step & per-case history) | **DEMO ONLY** | `workers/automation-playwright/.gitkeep`, `job-spec.v1`/`worker-result.v1` JSON schema, UI demo | Runner Node.js Playwright, deterministic assertion engine, `test_case_executions` history, serta `ExecutionManager` & `Controlled Egress Proxy` belum ada. | P0 |
| 9 | Live Browser Monitoring (melihat browser bekerja aktual, langkah, screenshot per-step, durasi, cancel) | **NOT IMPLEMENTED** | Baru ada spesifikasi SSE teks (`status`, `log`, `metric`) di `api-specification.md` | Perlu live step-frame / pre-masked screencast relay ke Frontend tanpa mengekspos CDP atau OOM host. | P1 |
| 10 | Automated Target Website Registration, Synthetic Test Data, Email/OTP Config, & CAPTCHA=`BLOCKED` | **NOT IMPLEMENTED** | Hanya ada `auth_config_encrypted` statis pada `project_targets` di desain v1.1 | Perlu `target_accounts`, `test_email_providers`, DOM field analyzer, synthetic data generator, dan guard CAPTCHA/consent -> `BLOCKED`. | P1 |
| 11 | Execution Evidence Storage, Trace (`.zip`), HAR/Video/Log Redaction, SHA-256 Verification, & 30d Sweeper | **DEMO ONLY** | `ExecutionDetailPage.tsx` menampilkan tabel evidence mock | Local storage ingestor (`O_NOFOLLOW`), redactor video/HAR/logs, Playwright Trace Viewer integration, & 30d sweeper belum ada. | P0 |
| 12 | Website Security Testing (OWASP ZAP & Nuclei + Scope Enforcement + `security_findings`) | **DEMO ONLY** | Image digest terkunci di `deploy/images.lock`; `SecurityPage.tsx` demo | Container wrappers ZAP & Nuclei, parser deduplikasi, `Security Agent`, & endpoint belum ada. | P1 |
| 13 | Repository Security Testing (GitHub RO, 100MB/15k limits, Gitleaks + Semgrep + `Source Audit Agent`) | **DEMO ONLY** | Image digest terkunci di `deploy/images.lock`; `SourceAuditPage.tsx` demo | Read-only archive fetcher, exclusion globs, Gitleaks/Semgrep runner, & programmatic file:line verifier belum ada. | P1 |
| 14 | Hybrid AI Orchestrator (5 Agents, Model Router, Gemini + Ollama, Privacy Gate *fail-closed*, Evidence Grounding) | **DEMO ONLY** | `AIAssistantPage.tsx` & `SettingsPage.tsx` demo; `services/ai-orchestrator/` kosong | Seluruh Go Orchestrator, adapters, sanitizer, JSON schema validator, & anti-hallucination gate belum ada. | P0 |
| 15 | Consolidated Reporting & Isolated PDF Renderer (`--network=none`) + Audit Completeness | **DEMO ONLY** | `ReportDetailPage.tsx` demo (3 seksi terpisah sudah di UI) | `reports` table, `Reporting Agent`, `workers/pdf-renderer`, & wiring event audit untuk seluruh modul baru belum ada. | P1 |

---

## 4. Architecture Gap Analysis (Section C & Conflict Evaluation)

### 4.1 Gap & Konflik Desain v1.1 terhadap Kebutuhan QA Automation Nyata

1. **Gap Eksplorasi Target Website (*"AI Plans Without Eyes"*):**
   - *Masalah:* Pada `execution-workflow.md` Diagram A, QA Engineer mengirim URL ke `POST /projects/{id}/ai/generate-plan`, lalu AI langsung menulis `test_scenarios` dengan selector CSS fiktif (`#promo-code`). Tanpa browser observasi terlebih dahulu, hampir semua selector Playwright yang dihasilkan AI akan gagal saat dijalankan nyata (*flaky/hallucinated selectors*).
   - *Solusi:* Pisahkan **Discovery/Exploration Job** (`Playwright Explorer`) sebagai fase resmi sebelum *Test Case Generation*. Explorer mengumpulkan daftar route, navigation tree, interactive elements + resilient locators (`data-testid`, ARIA role/name, CSS), forms + HTML validation attributes, auth/register endpoints, serta screenshot/DOM snapshot ke `explorations` dan `exploration_observations`.

2. **Gap Pemodelan Test Case & Standard QA Spreadsheet:**
   - *Masalah:* Entitas `test_scenarios` pada `database-design.md` v1.1 hanya memodelkan skenario ringan di dalam `test_plans` tanpa atribut `classification` (`Positive`/`Negative`/`Boundary`), `source_type` (`observed` vs `ai_recommended` vs `manual`), `observation_id`, `preconditions`, `test_data`, `expected_result`, `assertions`, `priority`, `review_status`, `assignee_1`, `assignee_2`, `notes`, maupun status eksekusi standar 8-nilai (`NOT EXECUTED`, `QUEUED`, `RUNNING`, `PASS`, `FAIL`, `BLOCKED`, `SKIPPED`, `ERROR`).
   - *Konflik Klasifikasi vs Status:* Di `database-design.md` v1.1, `execution_results.outcome` hanya memiliki 4 nilai (`Passed`, `Failed`, `Skipped`, `Error`) dan `test_scenarios` tidak memiliki status `BLOCKED` atau `NOT EXECUTED`. Padahal *real automation* (CAPTCHA, OTP tidak terkonfigurasi, target unreachable) wajib mendukung `BLOCKED`.

3. **Gap Eksekusi Deterministik & Riwayat Eksekusi Per-Test-Case:**
   - *Masalah:* Pada v1.1, hasil Playwright hanya disimpan agregat di `execution_results` dan defect di `defects`. Jika 1 suite berisi 20 test case, 18 `PASS` dan 2 `FAIL`, tidak ada tabel relasional `test_case_executions` & `execution_step_results` yang mencatat *actual result*, *assertion detail*, *duration*, dan *screenshot/trace* untuk ke-18 test case yang `PASS` maupun yang di-rerun berkali-kali.
   - *Tambahan Bukti Evidence:* `evidence.evidence_type` di `database-design.md` v1.1 belum mencantumkan `playwright_trace` (`.zip` Playwright Trace Viewer) dan `dom_snapshot`.

4. **Gap Automated Target Website Registration & Isolation Credentials:**
   - *Masalah:* Target aplikasi sering membutuhkan registrasi & login sebelum fitur inti diuji. Di v1.1, hanya ada satu `auth_config_encrypted` per `project_targets`, yang tidak memisahkan akun login manual milik pemilik aplikasi dengan akun **hasil registrasi otomatis sintetis** oleh Playwright (`target_accounts`). Selain itu, tidak ada entitas konfigurasi **Test Email / OTP Provider** yang terotorisasi serta mekanisme `BLOCKED` eksplisit untuk CAPTCHA/anti-bot/consent.

5. **Gap Live Browser Monitoring yang Aman pada Host `14 GiB` RAM:**
   - *Masalah:* Desain v1.1 hanya memiliki SSE teks (`status`, `log`, `metric`, `completed`). Untuk memenuhi kebutuhan *"QA Engineer melihat browser benar-benar melakukan pengujian"*, membuka port CDP (`--remote-debugging-port`) ke luar worker berbahaya secara keamanan (RCE/SSRF lewat CDP), sedangkan menjalankan Xorg + VNC/noVNC pada banyak container berat bagi RAM `14 GiB`.
   - *Solusi Arsitektur Aman:* **Screencast Frame + Step Telemetry via Isolated IPC Relay.** Di dalam container Playwright, runner memakai CDP internal `Page.startScreencast` (hanya *loopback in-process*, **tanpa membuka port jaringan**), melakukan DOM masking pada input password terlebih dahulu, lalu menulis frame JPEG ter-throttle (`2–4 FPS`) + event langkah ke direktori staging/Unix socket job → Go Execution Manager meneruskan ke browser QA Engineer lewat WebSocket/SSE terautentikasi (`RequireAuth` + `created_by`).

6. **Konflik dengan Decision 7 (Batas 16 + 2 = 18 Tabel):**
   - *Konflik Eksplisit:* Decision 7 di System Design v1.1 mengunci tepat 18 tabel. Mengakomodasi Exploration, Test Case Management 12-kolom + Execution History per Test Case, Target Accounts + Email Provider Config, dan Live Browser Sessions secara bersih membutuhkan ekspansi skema relasional.
   - *Rekomendasi Penyelesaian:* Jangan melanggar aturan diam-diam; terbitkan **usul ADR-014 (Domain Expansion v1.2 — Exploration, Test Case Lifecycle, & Target Accounts)** dengan migrasi forward-only (`00006+`) setelah persetujuan user. Migrasi `00001`–`00005` tetap **tidak disentuh**.

---

## 5. Proposed End-to-End System Workflow (Section D & 4)

```mermaid
flowchart TD
    S1["1. Project & Target Setup\n(web_url / github_repo / Private Lab + Scope + Auth Policy)"]
    S2["2. Target Authorization & Approval\n(Exploration / Execution Approval terikat plan_hash)"]
    S3["3. Real Website Exploration\n(Playwright Explorer di Docker --internal via Egress Proxy)"]
    S4{"CAPTCHA / Anti-Bot /\nMissing OTP Config?"}
    S4B["Tandai BLOCKED + Catat Audit Log\n(Minta Intervensi QA / Jalur Uji Resmi)"]
    S5["4. Optional: Autonomous Target Registration\n(Generate Synthetic Data -> Playwright Register -> Verify Login -> Vault AES-256-GCM)"]
    S6["5. AI Observation Analysis & Test Case Generation\n(Observed Features + Positive / Negative / Boundary Cases + Provenance)"]
    S7["6. Test Case Management (12-Col QA Spreadsheet)\n(Review, Edit, Add/Delete, Approve, Export CSV/XLSX)"]
    S8["7. Approved Real Playwright Execution\n(Dual Approval Hash Check -> Docker Playwright + Assertion Engine)"]
    S9["8. Live Browser Monitoring & Controls\n(WS/SSE Masked Viewport Frames + Step Progress + Logs + Stop/Cancel)"]
    S10["9. Evidence & Per-Case History Ingestion\n(Screenshot, Trace .zip, HAR/Video Redacted, SHA-256, PASS/FAIL/BLOCKED/ERROR)"]
    S11["10. Security Testing (Parallel/Integrated)\n(Website: ZAP/Nuclei | Repo RO: Gitleaks/Semgrep/SAST)"]
    S12["11. AI Result Analysis & Consolidated Report\n(Grounded in Evidence IDs + 3 Separated Finding Types + PDF --network=none)"]

    S1 --> S2 --> S3 --> S4
    S4 -- "Ya" --> S4B
    S4 -- "Tidak" --> S5
    S5 -- "Butuh Akun & Sukses" --> S6
    S5 -- "Gagal/Blocked" --> S4B
    S3 -- "Publik / Akun Ada" --> S6
    S6 --> S7 --> S8
    S8 <--> S9
    S8 --> S10 --> S11 --> S12
```

**Aturan Alur Kunci:**
1. Eksplorasi website maupun active security scan **tetap melewati validasi target (`allowed_hosts`, SSRF guard, `is_private_lab`) dan approval QA Engineer**. Untuk eksplorasi read-only awal (*passive/crawl* dalam `include_paths` dan `GET` only), QA Engineer dapat mengajukan *Exploration Job Approval* terpisah yang tetap tercatat di `approvals` dan `audit_logs`.
2. Jika target website memiliki fitur registrasi dan kebijakan target mengizinkan `auto_register_test_account = true`, Playwright dapat menjalankan alur registrasi otonom sebagai job terotorisasi sebelum menjalankan test case terautentikasi.
3. Setiap pengulangan (*re-execute*) pada test case membuat baris baru pada `test_case_executions` tanpa pernah menimpa riwayat sebelumnya.

---

## 6. High-Level Architecture & Live Monitoring (Section E, Sections 5–16)

### 6.1 Updated Architecture Diagram (Section 17 & E)

```mermaid
flowchart TB
    QA["QA Engineer (Single Role: qa_engineer)\nWeb UI: QA Spreadsheet + Live Browser Viewer + Trace/Evidence Viewer"]

    subgraph CP["Go Control Plane (:8090) — No In-Process Browser/Scanner Execution"]
        API["Chi HTTP API + Auth/CSRF + Ownership MW"]
        WS["SSE & Live Frame Stream Broker\n(/executions/:id/events & /live)"]
        Gov["Approval & Plan-Hash Engine (RFC 8785 + SHA-256)"]
        Vault["AES-256-GCM Secret Vault\n(SENTRIQ_MASTER_KEY)"]
        ExecMgr["Execution Manager + PG SKIP LOCKED Queue\n(Semaphore: 1 Heavy / 2 Light)"]
        Ingestor["Evidence Ingestor & Secret Redactor\n(O_NOFOLLOW + SHA-256 + 30d Sweeper)"]
        Audit["Append-Only Hash-Chained Audit Service"]
    end

    subgraph AI["AI Orchestrator Layer (Go — No Worker/Approval Bypass)"]
        Router["Model Router + Fail-Closed Privacy Gate"]
        Agents["5 Internal Agents + Exploration Analyzer\n(QA | Automation | Security | SourceAudit | Reporting)"]
        Cloud["Cloud Adapter (Gemini API Candidate)"]
        Ollama["Local Ollama (127.0.0.1:11434, RTX 3050 5.6GB)"]
    end

    subgraph Data["Persistence & Storage"]
        PG[("PostgreSQL 16/18 (:5433 dev)\nusers, projects, targets, explorations,\ntest_cases, approvals, executions, findings, audit_logs")]
        ObjStore[("Evidence Storage (/var/lib/sentriq/evidence)\nScreenshots, Traces (.zip), Redacted Videos/HAR, Logs, Reports")]
    end

    subgraph Docker["Docker Isolation Boundary — Network: sentriq-worker-internal (--internal)"]
        PW["Playwright Worker (Node 24 + Chromium)\nModes: explore | register_account | execute_cases\nIn-process Screencast + Deterministic Assertions"]
        ZAP["OWASP ZAP Container (3.5 GiB, Serial)"]
        Nuclei["Nuclei Container (1 GiB)"]
        SrcW["Source Audit Container (Git RO + Gitleaks + Semgrep)"]
        PDFW["Chromium PDF Renderer (--network=none, 1 GiB)"]
    end

    Proxy["Controlled Egress Proxy\n(Allowlist, DNS Pinning, net.Dialer.Control,\nLab Pinning, target_contacted tracker)"]
    Lab["sentriq-lab-targets\n(Dummy Web & Vulnerable App)"]
    Target["Authorized External Web / GitHub RO"]

    QA <-->|"HTTPS Cookie Auth + SSE/WS"| API
    QA <-->|"Live Pre-Masked Frames + Step Progress"| WS
    API --> Gov
    API --> Vault
    API --> Agents
    API --> Audit
    Gov --> ExecMgr
    ExecMgr -->|"Docker SDK (no docker.sock in workers)"| Docker
    ExecMgr --> WS
    ExecMgr --> Ingestor
    Ingestor --> ObjStore
    Ingestor --> PG
    ExecMgr <--> PG
    Audit --> PG
    Agents --> Router
    Router --> Cloud
    Router --> Ollama

    PW -->|"IPC Pre-Masked Frames & Logs"| ExecMgr
    PW -->|"HTTP_PROXY"| Proxy
    ZAP -->|"HTTP_PROXY"| Proxy
    Nuclei -->|"HTTP_PROXY"| Proxy
    SrcW -->|"HTTP_PROXY (GitHub RO)"| Proxy
    Proxy -->|"is_private_lab=true (Pinned IP:Port)"| Lab
    Proxy -->|"Authorized Public IP Only"| Target
```

### 6.2 Pembatasan Tanggung Jawab Antara Komponen
- **AI Orchestrator (`services/ai-orchestrator`):** Hanya membaca observasi, menyusun kandidat test case (`source_type: 'observed'` atau `'ai_recommended'`), menyiapkan draf data sintetis terstruktur, menjelaskan root cause berdasarkan `evidence_ids`, dan menyusun narasi laporan. **Dilarang** menetapkan status `PASS`, mengubah hasil assertion, memanggil Docker, melewati CAPTCHA, atau mengakses secret target plaintext saat mengirim ke Cloud AI.
- **Playwright Worker (`workers/automation-playwright`):** Satu container ephemeral per job yang mendukung 3 mode terkelola oleh `job-spec.json`:
  1. `explore`: Melakukan crawl terkontrol dalam `scope`, mengekstrak struktur DOM, route, tombol, form, validasi client-side, mendeteksi login/register form dan detektor CAPTCHA/anti-bot, lalu menghasilkan `exploration_observations` + screenshots.
  2. `register_account`: Membaca aturan field registrasi dari `spec.json`, menghasilkan/memakai data sintetis unik, mengisi dan submit form, mengecek provider email/OTP terotorisasi (atau langsung berhenti & menandai `BLOCKED` jika bertemu CAPTCHA/OTP tak terkonfigurasi), menguji login ulang, lalu menyerahkan status verifikasi agar Control Plane mengenkripsi dan menyimpan kredensial ke `target_accounts`.
  3. `execute_cases`: Menjalankan daftar `test_cases` terpilih (`steps` + `assertions`), menyuntikkan mask DOM pada `input[type="password"]`/token sebelum screenshot/screencast, mengevaluasi assertion secara deterministik (`PASS`/`FAIL`/`BLOCKED`/`SKIPPED`/`ERROR`), dan menulis `trace.zip`, screenshots, console/network logs, serta `execution_step_results`.
- **Live Browser Monitoring (Section 10 & 6):**
  - Karena worker berjalan di `sentriq-worker-internal` (`internal: true`) tanpa akses inbound dari browser pengguna, Control Plane memproyeksikan sesi eksekusi melalui mekanisme **Screencast Frame Relay** (`Page.startScreencast` in-process dengan DOM password masking → ditulis ke ring-buffer file di shared `tmpfs`/staging dir atau socket lokal milik job → Go Control Plane me-stream frame terbaru + event langkah via WebSocket/SSE `/api/v1/executions/{id}/live`).
  - QA Engineer dapat melihat tampilan browser bergerak antar halaman/langkah, langkah aktif, progres suite (`x/N` test cases), log konsol/eksekusi, durasi berjalan, dan menekan tombol **Stop Execution** (`POST /api/v1/executions/{id}/cancel` → `docker kill`).
  - **Keunggulan Keamanan:** Zero inbound port ke container worker, zero akses CDP ke user browser, dan zero kebocoran input password karena DOM masking dieksekusi di halaman sebelum frame di-encode.

### 6.3 Sequence Diagrams (Section F & 18)

#### Sequence 1: AI-Driven Website Exploration → Grounded Test Case Generation
```mermaid
sequenceDiagram
    actor QA as QA Engineer
    participant UI as React Frontend
    participant API as Go Control Plane
    participant Approval as Approval Gate
    participant Exec as Execution Manager
    participant PW as Playwright Explorer (Docker)
    participant Proxy as Controlled Egress Proxy
    participant AI as QA Agent (AI Orchestrator)
    participant DB as PostgreSQL

    QA->>UI: Pilih Target URL & klik "Explore Website"
    UI->>API: POST /targets/{targetId}/explorations
    API->>Approval: Buat & verifikasi Approval (mode=explore, scope-bound)
    Approval-->>API: Approved (plan_hash)
    API->>Exec: Enqueue Job (worker_mode=explore)
    Exec->>Proxy: Register allowlist & GET-safe crawl policy
    Exec->>PW: Spawn container (net=internal, mem=2GiB)
    PW->>Proxy: Navigasi halaman target (cek CAPTCHA/reachability)
    alt Terhalang CAPTCHA / HTTP Error / DNS Block
        PW-->>Exec: Outcome = BLOCKED / ERROR + screenshot + reason
        Exec->>DB: Simpan Exploration status=blocked
    else Halaman Dapat Diakses
        PW->>PW: Ekstrak routes, nav, forms, locators, auth/register flow, screenshots
        PW-->>Exec: exploration_result.json + screenshot evidence
        Exec->>DB: Simpan explorations & exploration_observations (SHA-256)
        QA->>UI: Klik "Generate Test Cases from Observations"
        UI->>API: POST /explorations/{id}/generate-test-cases
        API->>AI: Kirim ringkasan observasi (tanpa secret)
        AI-->>API: Kandidat Test Cases (Positive, Negative, Boundary + observation_id)
        API->>DB: Simpan test_cases (review_status='ai_suggested', execution_status='NOT EXECUTED')
        API->>DB: Insert audit_logs ("test_cases.ai_generated")
        API-->>UI: 201 Daftar Kandidat Test Cases di QA Spreadsheet
    end
```

#### Sequence 2: Autonomous Target Account Registration & Verification
```mermaid
sequenceDiagram
    actor QA as QA Engineer
    participant API as Go Control Plane
    participant Vault as AES-256-GCM Vault
    participant Exec as Execution Manager
    participant PW as Playwright Worker
    participant OTP as Authorized Test Email/OTP Provider
    participant DB as PostgreSQL

    Note over QA,DB: Target membutuhkan akun; QA menyetujui Approval mode=register_account
    Exec->>PW: Spawn container dengan target_url + form field metadata + synthetic data config
    PW->>PW: Buka halaman Register & deteksi CAPTCHA / consent gate
    alt CAPTCHA / Anti-Bot terdeteksi atau Consent tanpa policy eksplisit
        PW-->>Exec: status = BLOCKED (reason: captcha_detected / consent_required)
        Exec->>DB: Simpan log & audit ("target_account.registration_blocked")
    else Form Register Siap
        PW->>PW: Isi form dengan data sintetis unik (mask password di DOM & trace!)
        PW->>PW: Submit form registrasi
        opt Butuh Email Verification / OTP
            alt Provider OTP Terkonfigurasi & Diotorisasi
                PW->>OTP: Ambil kode verifikasi / link dari mailbox testing resmi
                OTP-->>PW: Token/OTP valid
                PW->>PW: Selesaikan verifikasi
            else Provider OTP Tidak Tersedia
                PW-->>Exec: status = BLOCKED (reason: otp_provider_unconfigured)
            end
        end
        PW->>PW: Navigasi ke halaman Login & verifikasi login berhasil menggunakan akun baru
        alt Login Terverifikasi Berhasil
            PW-->>Exec: registration_verified=true + secret_payload_ephemeral
            Exec->>Vault: Enkripsi password/session akun target (AES-256-GCM)
            Exec->>DB: Simpan target_accounts (status='active', audit 'target_account.provisioned')
            Note over Exec,Vault: Wipe plaintext secret file dari tmpfs worker segera
        else Registrasi / Login Gagal
            PW-->>Exec: status = FAIL + screenshot + actual_result
            Exec->>DB: Tidak menyimpan akun aktif; catat kegagalan
        end
    end
```

#### Sequence 3: Real Playwright Test Execution + Live Browser Monitoring + Evidence
```mermaid
sequenceDiagram
    actor QA as QA Engineer
    participant UI as QA Spreadsheet & Live Viewer
    participant API as Go Control Plane
    participant Exec as Execution Manager
    participant PW as Playwright Worker
    participant Store as Evidence Storage
    participant DB as PostgreSQL
    participant AI as Automation Agent

    QA->>UI: Pilih Test Cases (Approved) -> Approve Execution -> Klik "Run Test"
    UI->>API: POST /approvals/{id}/execute
    API->>DB: TX Cek Approved, belum Expired, executions_used=0, plan_hash cocok
    API->>DB: Set test_case_executions status='QUEUED' & execution_jobs='Queued'
    UI->>API: Buka WS/SSE /api/v1/executions/{id}/live
    Exec->>PW: Spawn container + mount /work/secrets (0400, :ro) jika butuh login target
    loop Untuk tiap Test Case & Step
        PW->>PW: Mask input password/token di DOM
        PW-->>Exec: Emit step event + pre-masked JPEG frame + console/log line
        Exec-->>UI: Relay Live Browser Preview & Step Duration via WS/SSE
        PW->>PW: Jalankan action & evaluasi Deterministic Assertion Engine
    end
    PW->>Store: Tulis result.json, screenshots (.png), trace.zip, video (.webm), HAR
    PW-->>Exec: Exit 0
    Exec->>Store: Verify O_NOFOLLOW, redact HAR/logs/video, hitung SHA-256
    Exec->>DB: TX Simpan execution_results, evidence, test_case_executions (PASS/FAIL/BLOCKED/ERROR), execution_step_results, defects (jika FAIL)
    Exec->>DB: Catat audit_logs ("execution.completed")
    opt QA meminta analisis AI atau otomatis untuk FAIL
        Exec->>AI: Kirim failed step + actual vs expected + redacted logs + evidence_ids
        AI-->>Exec: Root cause hypothesis & recommendation (dilarang ubah PASS/FAIL!)
        Exec->>DB: Update ai_summary terikat evidence_ids
    end
    Exec-->>UI: Push final results -> Spreadsheet ter-update otomatis
```

---

## 7. Database Schema & ERD Review (Section G, Section 12, Section 19)

### 7.1 Evaluasi Skema Saat Ini vs Kebutuhan Baru
- **Migrasi Terpasang (`00001`–`00005`):** Jangan diubah.
- **Kesimpulan Evaluasi Tabel:** Desain v1.1 merencanakan 18 tabel (`00001`–`00018`). Untuk mendukung *Exploration*, *Test Case Management 12-kolom + Riwayat Eksekusi Per-Step*, *Target Accounts terpisah*, dan *Live Browser Sessions* secara ternormalisasi tanpa menimpa riwayat atau menjejalkan data ke JSONB besar, **diperlukan penambahan 8 tabel domain terfokus melalui migrasi forward-only** (usul **ADR-014**):

| Tabel Baru / Penyesuaian | Fungsi Utama | Relasi Kunci |
|---|---|---|
| **`explorations`** *(Baru)* | Sesi eksplorasi website nyata (status: `QUEUED`, `RUNNING`, `COMPLETED`, `BLOCKED`, `FAILED`), `target_id`, `execution_job_id`, `summary`, `blocked_reason`, `started_at`, `finished_at` | `projects`, `project_targets`, `execution_jobs` |
| **`exploration_observations`** *(Baru)* | Bukti observasi aktual: `observation_type` (`route`, `nav`, `form`, `auth_flow`, `register_flow`, `validation`, `interactive_element`), `observed_url`, `dom_selector_candidates JSONB`, `form_fields JSONB`, `screenshot_evidence_id`, `observed_at` | `explorations`, `evidence` |
| **`features`** *(Baru)* | Pengelompokan modul/fitur target (`name`, `description`, `source_observation_id`) untuk kolom *Feature (Scenario Name)* di QA Spreadsheet | `projects`, `explorations` |
| **`test_cases`** *(Pengembangan/pengganti konseptual `test_scenarios` pada modul Automation)* | Menyimpan atribut lengkap QA Test Case: `test_case_code` (`TC-AUTH-001`), `feature_id`, `classification` (`Positive`/`Negative`/`Boundary`), `title`, `objective`, `source_type` (`observed`/`ai_recommended`/`manual`), `observation_id`, `preconditions`, `test_data JSONB`, `steps JSONB`, `expected_result`, `assertions JSONB`, `priority`, `dependencies JSONB`, `review_status` (`ai_suggested`/`approved`/`rejected`), `assignee_1`, `assignee_2`, `notes`, `latest_execution_status` (`NOT EXECUTED`..`ERROR`), `latest_execution_case_id` | `projects`, `project_targets`, `features`, `exploration_observations`, `test_plans` |
| **`test_case_executions`** *(Baru)* | **Immutable execution history** per eksekusi test case (tidak pernah ditimpa saat re-run): `execution_job_id`, `test_case_id`, `status` (`QUEUED`, `RUNNING`, `PASS`, `FAIL`, `BLOCKED`, `SKIPPED`, `ERROR`), `actual_result`, `expected_result`, `assertion_summary JSONB`, `browser_version`, `os_environment`, `duration_ms`, `triggered_by`, `started_at`, `finished_at` | `execution_jobs`, `test_cases`, `users` |
| **`execution_step_results`** *(Baru)* | Hasil per langkah di dalam `test_case_executions`: `step_index`, `action`, `target_locator`, `status`, `actual_output`, `error_message`, `screenshot_evidence_id`, `duration_ms` | `test_case_executions`, `evidence` |
| **`target_accounts`** *(Baru)* | Akun uji khusus untuk **target website** (terpisah total dari tabel `users` SENTRIQ!): `project_id`, `target_id`, `username`, `email`, `password_encrypted BYTEA`, `password_nonce BYTEA`, `profile_data_encrypted BYTEA`, `account_origin` (`manual`/`auto_registered`), `registration_status` (`pending`/`verified`/`login_verified`/`blocked`/`revoked`), `blocked_reason`, `created_by`, `revoked_at` | `projects`, `project_targets`, `users` |
| **`test_email_providers`** *(Baru)* | Konfigurasi provider email/OTP testing terotorisasi per proyek/target (mis. Mailpit/Mailhog lab atau webhook sandbox), terenkripsi AES-256-GCM (`api_config_encrypted`) | `projects`, `users` |
| **`browser_sessions`** *(Baru)* | Metadata sesi live browser worker per `execution_job_id`: `browser_name`, `browser_version`, `viewport`, `stream_status` (`inactive`/`streaming`/`closed`), `frames_emitted`, `last_frame_at` | `execution_jobs` |
| **Ekstensi pada `evidence` & `project_targets`** | Tambahkan `'playwright_trace'`, `'dom_snapshot'`, dan `'exploration_log'` pada `evidence.evidence_type CHECK`; tambahkan flag `allow_auto_register BOOLEAN DEFAULT FALSE` dan `consent_policy VARCHAR(30)` pada `target_scopes` | Penyesuaian pada definisi migrasi `00006+` |

### 7.2 Updated ERD (Section 19 & G)

```mermaid
erDiagram
    users ||--o{ projects : "owns (created_by)"
    users ||--o{ audit_logs : "performs (ON DELETE RESTRICT)"
    users ||--o{ approvals : "decides"

    projects ||--o{ project_targets : "has"
    projects ||--o{ features : "organizes"
    projects ||--o{ test_cases : "manages"
    projects ||--o{ test_plans : "groups"
    projects ||--o{ execution_jobs : "runs"
    projects ||--o{ target_accounts : "provisions"
    projects ||--o{ test_email_providers : "configures"
    projects ||--o{ reports : "generates"

    project_targets ||--|| target_scopes : "governed_by"
    project_targets ||--o{ explorations : "explored_in"
    project_targets ||--o{ target_accounts : "authenticates_via"

    explorations ||--o{ exploration_observations : "captures"
    exploration_observations ||--o{ test_cases : "grounds"
    features ||--o{ test_cases : "categorizes"

    test_plans ||--o{ test_cases : "includes"
    test_plans ||--o{ approvals : "locked_by_plan_hash"
    approvals ||--o{ execution_jobs : "authorizes (single-use)"

    execution_jobs ||--|| execution_results : "summarizes"
    execution_jobs ||--o| browser_sessions : "streams_live"
    execution_jobs ||--o{ test_case_executions : "records_history"

    test_cases ||--o{ test_case_executions : "executed_many_times"
    test_case_executions ||--o{ execution_step_results : "logs_steps"

    execution_results ||--o{ evidence : "stores_sha256"
    execution_results ||--o{ defects : "logs_functional"
    execution_results ||--o{ security_findings : "logs_dast"
    execution_results ||--o{ source_audit_findings : "logs_sast"
```

---

## 8. API & Contract Gap Analysis (Section H & 13)

### 8.1 Status Endpoint Saat Ini
- **Sudah Berjalan (5 endpoint):** `GET /healthz`, `POST /api/v1/auth/login`, `POST /api/v1/auth/refresh`, `POST /api/v1/auth/logout`, `GET /api/v1/auth/me`.
- **Sudah Ada di OpenAPI v1 Tapi Belum Diimplementasi (58 operasi):** Auth invitations (`2`), Audit Logs (`1`), Dashboard (`1`), Projects (`5`), Targets & Scopes (`7`), Test Plans (`7`), AI (`6`), Approvals (`5`), Executions & SSE (`6`), Findings (`6`), Evidence (`2`), Reports (`4`), Settings (`6`).

### 8.2 Endpoint Baru yang Dibutuhkan (Menjembatani Gap ke OpenAPI v1.2 Setelah Disetujui)

| Domain | Rekomendasi Endpoint Baru | Tujuan |
|---|---|---|
| **Explorations** | `POST /projects/{id}/explorations`, `GET /projects/{id}/explorations`, `GET /explorations/{id}`, `GET /explorations/{id}/observations` | Memicu Playwright Explorer (via Approval) & melihat observasi DOM/route/form/screenshot. |
| **Test Cases (QA Spreadsheet)** | `POST /explorations/{id}/generate-test-cases`, `GET /projects/{id}/test-cases` *(filter feature, classification, status, search)*, `POST /projects/{id}/test-cases`, `PATCH /test-cases/{id}`, `DELETE /test-cases/{id}`, `POST /test-cases/{id}/review` *(approve/reject)*, `POST /test-cases/{id}/execute`, `GET /test-cases/{id}/executions` *(history)*, `GET /projects/{id}/test-cases/export?format=csv\|xlsx` | CRUD penuh QA Test Cases, pemisahan metrik Classification vs Execution Summary, history re-run, & ekspor CSV/XLSX 12-kolom tanpa secret. |
| **Target Accounts & OTP Config** | `GET /projects/{id}/target-accounts`, `POST /targets/{id}/accounts/register-auto`, `POST /targets/{id}/accounts` *(manual)*, `DELETE /target-accounts/{id}` *(revoke/delete)*, `GET/PUT /projects/{id}/test-email-provider` | Siklus akun target website terisolasi, registrasi otonom terotorisasi, dan konfigurasi OTP sandbox. |
| **Live Browser Monitoring** | `GET /executions/{id}/live` *(WebSocket / SSE live pre-masked screencast frames + step state)*, `GET /executions/{id}/steps` | Melihat aktivitas browser & durasi per langkah secara langsung (dikombinasikan dengan `POST /executions/{id}/cancel` yang sudah ada). |
| **Trace & Evidence Viewer** | `GET /executions/{id}/trace` *(stream trace.zip aman)* | Mendukung Playwright Trace inspection melalui viewer UI tanpa expose path filesystem. |

---

## 9. Frontend Dashboard Gap Analysis (Section I & 14)

| Halaman (`apps/web/src/pages/`) | Status Aktual | Gap Teridentifikasi | Rekomendasi Perubahan UI/UX |
|---|---|---|---|
| **Auth Flow (Baru)** | **NOT IMPLEMENTED** | Belum ada `AuthContext`, `ProtectedRoute`, `/login`, maupun `/accept-invitation`. `apiClient.ts` belum menangani HTTP `204` (`logout`) & refresh `401`. | Implementasikan `/login`, `/accept-invitation`, `AuthContext` (`GET /auth/me`), serta perbaiki `apiClient.ts`. |
| **Dashboard (`DashboardPage`)** | **DEMO ONLY** | Memakai `mockData.ts`. Belum ada dual metrics *Test Case Classification* vs *Execution Summary* & belum terhubung SSE. | Sambungkan ke `/dashboard/summary` + SSE; tampilkan penanda transparan apabila proyek belum pernah dieksekusi. |
| **Projects & Detail (`ProjectsPage`, `ProjectDetailPage`)** | **DEMO ONLY** | 9 tab memakai data statis; tab `Targets` belum mendukung config `allow_auto_register`, `Test Email Provider`, maupun `Target Accounts`. | Hubungkan CRUD real API; tambahkan panel **Explorations**, **Target Accounts**, dan **Test Cases Spreadsheet** di Project Detail. |
| **Automation (`AutomationPage`)** | **DEMO ONLY** | Baru menampilkan 2 tabel kecil (5 kolom). **Belum ada** tabel 12-kolom QA Spreadsheet, belum ada *Website Explorer*, belum ada Edit/Approve/Re-run per test case, dan belum ada Export CSV/XLSX. | **Prioritas UI Utama:** Bangun **QA Test Case Spreadsheet** 12 kolom (`No | Test Case ID | Feature | Test Case | Actual Result | Expected Result | Evidence | Test Data | Test Date | Assignee 1 | Assignee 2 | NOTES`), filter klasifikasi/status, inline/drawer editor, tombol `Run Selected` / `Re-run`, dan Export CSV/XLSX. |
| **Executions (`ExecutionsPage`, `ExecutionDetailPage`)** | **DEMO ONLY** | Baru Steps statis dan tabel evidence mock. Tidak ada **Live Browser Preview**, step timeline durasi, maupun Trace Viewer. | **Prioritas UI Utama:** Tambahkan **Live Browser Viewer** (canvas/img frame stream + active step indicator + duration timer + console logs + tombol `Stop Execution`) serta **Evidence & Trace Viewer** terpadu. |
| **AI Assistant (`AIAssistantPage`)** | **DEMO ONLY** | Chat statis dari `mockData.ts`; belum ada tombol *"Explore Website with AI"* atau *"Generate Grounded Test Cases from Observations"*. | Hubungkan ke `/ai/sessions` & `/explorations`; tampilkan badge sumber observasi/evidence untuk mencegah klaim fiktif. |
| **Approvals, Findings, Security, Source Audit, Reports** | **DEMO ONLY** | Semuanya memakai `mockData.ts`. (Pemisahan 3 tab di `FindingsPage` dan 3 seksi di `ReportDetailPage` sudah tepat sesuai PRD). | Hubungkan ke endpoint masing-masing; pastikan **Findings** menampilkan raw scanner ref & **first/last detected**; Report Detail mendukung Export MD/JSON/HTML/PDF. |
| **Settings (`SettingsPage`)** | **DEMO ONLY** | Tab `User Provisioning` & `Audit Logs` masih memunculkan `PreviewNoticeModal`. | Di `E2-T05`, langsung hubungkan tab `User Provisioning` (`POST /auth/invitations`) & `Audit Logs` (`GET /audit-logs`); tab `AI Models` & `Governance` di Phase 7/10. |

---

## 10. Security & Risk Assessment (Section J & 16, 22)

| Ancaman / Risiko | Dampak Jika Terjadi | Kontrol & Mitigasi Wajib |
|---|---|---|
| **1. Unauthorized Target Access & SSRF / DNS Rebinding** | Worker dipakai memindai pihak ketiga tanpa izin atau mengakses `:8090`/`:5432`/`:11434`/`169.254.169.254`. | `sentriq-worker-internal` (`--internal`), **Controlled Egress Proxy** dengan DNS pinning di `net.Dialer.Control`, validasi `declared_authorized`, `is_private_lab` strict `(host, ip, port)` pinning, dan approval hash lock. |
| **2. Unsafe Active Scanning** | OWASP ZAP/Nuclei active probe merusak data aplikasi target. | `target_scopes.allow_active_scan = false` by default; `422` jika `active` tanpa opt-in; rate limit `-rl` & `max_requests_per_sec` dipaksakan di Egress Proxy + wrapper. |
| **3. Target Credential Leakage (Log / Screenshot / Trace / Export)** | Password akun uji atau PAT bocor ke trace `.zip`, screenshot, video, CSV/XLSX, atau Cloud AI. | Enkripsi AES-256-GCM (`SENTRIQ_MASTER_KEY`); mount secret `0400` di `tmpfs` dan wipe saat stop; DOM password masking **sebelum** screenshot/screencast; HAR/log/trace sanitizer; kolom `Test Data` pada ekspor CSV/XLSX wajib menyembunyikan secret (`[REDACTED_SECRET]`). |
| **4. CAPTCHA / Anti-Bot / Consent Bypass Violation** | Pelanggaran hukum/etika, akun target terblokir, atau loop error tak berujung. | **Larangan keras** mengimplementasikan solver/bypass CAPTCHA/Turnstile/anti-bot. Deteksi CAPTCHA atau consent tanpa kebijakan eksplisit wajib langsung menghentikan worker step tersebut, menandai status **`BLOCKED`**, mengambil bukti screenshot, dan meminta jalur testing resmi dari QA Engineer. |
| **5. Live Browser Monitoring Exposure / Host OOM (`14 GiB` RAM)** | Port CDP terbuka ke jaringan (RCE di container) atau Chromium + ZAP berjalan bersamaan memicu OOM `exit 137`. | Zero inbound port pada container worker (streaming frame via in-process screencast ke staging/socket lokal → Control Plane relay); semaphore keras: **maks 1 ZAP (`3.5 GiB`)** atau **maks 2 lightweight worker (`2 GiB` Playwright)**; batas screencast FPS (`2–4 FPS`, resolusi 720p). |
| **6. AI Hallucination & False `PASS` Verdict** | AI menyatakan test case lulus atau membuat vulnerability palsu tanpa eksekusi/bukti nyata. | **Strict Separation of Authority:** AI **tidak pernah** diberi izin menulis `test_case_executions.status` atau `security_findings` langsung. Status `PASS`/`FAIL`/`BLOCKED` murni output assertion engine Playwright; temuan scanner wajib merujuk raw tool alert/file:line; temuan kode tanpa bukti dipaksa `needs_validation` tanpa `severity`. |
| **7. Audit Tampering & Cross-User Access** | Jejak bukti perubahan plan/credential/eksekusi dihapus atau user B mengakses proyek user A. | Trigger PostgreSQL append-only (`00003`), `ON DELETE RESTRICT` (`00004`), serialized hash chain `sentriq.audit.v1`, plus middleware `RequireResourceOwner` (`created_by == currentUser.id`) pada seluruh endpoint proyek. |

---

## 11. Proposed Implementation Backlog & Dependencies (Section K, 20, 21)

Urutan backlog berikut mempertahankan pekerjaan yang **sudah benar-benar PASS** (`Phase 0`, `Phase 1`, `E2-T01`, `E2-T02`, `E2-T03`) dan menyusun sisa pengembangan secara modular berdasarkan dependensi teknis:

### Phase 2 (Penyelesaian Sisa Auth & Ownership Isolation)
| Task ID | Nama Task | Tujuan & Scope | Dependencies | Acceptance Criteria & Testing | Est / Prio |
|---|---|---|---|---|---|
| **`E2-T04`** | Invitation Provisioning & `GET /audit-logs` | Implementasi `POST /auth/invitations`, `POST /auth/accept-invitation` (token 1x 24h), verifikasi `404` pada `/auth/register`, dan `GET /audit-logs` terfilter ownership. | `E2-T03` (**PASS**) | Token aktivasi 1x pakai & kadaluarsa 24h; user baru bisa login; `/auth/register` return `404`. **Test:** PG HTTP integration test siklus invite→accept→reuse ditolak→expired ditolak. | M / P0 |
| **`E2-T05`** | Ownership Middleware (`created_by`) & Frontend Auth UI | Middleware `RequireResourceOwner`; perbaikan `204` & auto-refresh di `apiClient.ts`; `AuthContext`, `ProtectedRoute`, halaman `/login` & `/accept-invitation`; live wiring `Settings -> User Provisioning` & `Audit Logs`. | `E2-T04`, `E1-T05` (**PASS**) | User belum login redirect ke `/login`; User B ditolak `403/404` oleh `RequireResourceOwner`; `AppShell` menampilkan user asli + `Logout`; Vitest + browser E2E lulus. | M / P0 |

### Phase 3 (Project, Target, Scope, Vault, & Target Accounts Schema)
| Task ID | Nama Task | Tujuan & Scope | Dependencies | Acceptance Criteria & Testing | Est / Prio |
|---|---|---|---|---|---|
| **`E3-T01`** | Migrasi `projects`, `project_targets`, `target_scopes` (+ ekstensi `target_accounts`, `test_email_providers` via **ADR-014**) | Migrasi Goose `00006+` forward-only lengkap dengan `is_private_lab`, `allow_active_scan`, repo limits `100MB/250MB/15000`, & isolasi `created_by`. | `E2-T05` | `goose up/down/up` lulus; constraint scope & unique `(created_by, name)` aktif. **Test:** Migrasi & PG constraint tests. | M / P0 |
| **`E3-T02`** | AES-256-GCM Credential Vault (`internal/crypto/`) | Enkripsi/dekripsi `auth_config_encrypted`, `target_accounts.password_encrypted`, `test_email_providers`, dan `ai_model_configs` memakai `SENTRIQ_MASTER_KEY`. | `E1-T03` (**PASS**) | Ciphertext + random nonce berbeda tiap enkripsi; plaintext tidak pernah muncul di JSON/log. **Test:** Unit test encrypt/decrypt/tamper rejection. | M / P0 |
| **`E3-T03`** | CRUD Projects, Targets (`web_url` + `github_repo`), URL/SSRF Validator, & Scopes API | Implementasi handler `/projects*`, `/targets*`, `/targets/{id}/scope`, serta CRUD `target_accounts` & `test_email_providers` + pencatatan `audit_logs`. | `E3-T01`, `E3-T02` | `127.0.0.1`, `169.254.169.254`, `userinfo@`, `2130706433`, dan `is_private_lab=true` tanpa endpoint eksplisit ditolak `422`. **Test:** Unit URL validator + API integration tests. | L / P0 |
| **`E3-T04`** | Frontend Wiring Projects & Targets/Scope/Accounts | Hubungkan `ProjectsPage` & `ProjectDetailPage` (Overview, Targets, Authorized Lab registrasi/cabut, Target Accounts & Email Provider settings) ke live API. | `E3-T03` | QA CRUD proyek, tambah web+repo+lab target, & lihat akun target ter-mask dari browser. **Test:** Vitest + Playwright UI test. | M / P1 |

### Phase 4 (Approval Engine, Plan-Hash, & Job Queue)
| Task ID | Nama Task | Tujuan & Scope | Dependencies | Acceptance Criteria & Testing | Est / Prio |
|---|---|---|---|---|---|
| **`E4-T01`** | Migrasi `explorations`, `features`, `test_plans`, `test_cases`, `approvals`, `execution_jobs`, `browser_sessions` | Migrasi forward-only untuk governance approval, test case lifecycle (classification, grounding, review status, 12-col fields), dan antrean job. | `E3-T01` | Constraint `max_executions=1`, `attempt_number <= 2`, dan 8 execution status aktif di DB. **Test:** Goose lifecycle + constraint tests. | M / P0 |
| **`E4-T02`** | RFC 8785 Plan-Hash Engine & Approval State Machine + PG Queue | Canonical JSON SHA-256 hasher, atomic auto-invalidation on target/scope/plan/test-case edit, 24h TTL sweeper, `FOR UPDATE SKIP LOCKED`, dan zero-contact `/retry`. | `E4-T01`, `E3-T03` | Edit scope/target/test-case langsung meng-invalidate approval aktif dalam 1 TX; `/execute` tanpa `Approved` ditolak `409`; `/retry` cek `target_contacted=false`. **Test:** Concurrency race & TX tests. | L / P0 |

### Phase 5 (Docker Worker Infra, Controlled Egress Proxy, Live Relay, & Core Evidence Ingestor)
| Task ID | Nama Task | Tujuan & Scope | Dependencies | Acceptance Criteria & Testing | Est / Prio |
|---|---|---|---|---|---|
| **`E5-T01`** | Controlled Egress Proxy (`workers/egress-proxy/`) | Forward/CONNECT proxy di Go: per-job token, allowlist host/path, DNS guard + `net.Dialer.Control`, lab pinning `sentriq-lab-targets`, blokir `:8090/:5432/:11434`/`169.254.169.254`, tracker `target_contacted=true`. | `E4-T02` | Koneksi ke `sentriq-lab-targets` sukses & set `target_contacted=true`; koneksi ke `127.0.0.1`, `169.254.169.254`, & DNS rebinding `302` terblokir. **Test:** Mock DNS rebinding & isolation suite. | L / P0 |
| **`E5-T02`** | Go Execution Manager & Hardened Docker Lifecycle (`internal/execution/`) | Docker SDK runner (`--cap-drop=ALL`, non-root, `--read-only`, `--pids-limit`, memory/CPU cap, semaphore 1 heavy/2 light), ephemeral secrets `0400`, hard timeout `docker kill`, cancel, & crash recovery. | `E5-T01` | Container mati otomatis pada timeout & cancel; secret dir terhapus pasca-exit. **Test:** Docker integration + OOM/timeout recovery tests. | L / P0 |
| **`E5-T03`** | Live Monitoring Broker (SSE + Pre-Masked Browser Screencast Relay) | Upgrade SSE `/executions/{id}/events` dan tambah `/executions/{id}/live` (WS/SSE) untuk frame browser, step progress, durasi, & logs secara real-time. | `E5-T02` | Browser UI menerima step progress & frame live tanpa polling & tanpa membuka port CDP. **Test:** WS/SSE reconnect (`Last-Event-ID`) & authorization tests. | M / P1 |
| **`E5-T04`** | Core Evidence Ingestor, Redactor, & Download API (`internal/evidence/`) | Migrasi `execution_results` & `evidence` (termasuk `playwright_trace`), `O_NOFOLLOW`, SHA-256 verification, secret/HAR/log redactor, & `GET /evidence/{id}/download` + `/trace`. | `E5-T02` | Symlink ditolak; token `Authorization`/`Cookie`/secret ter-redact; SHA-256 diverifikasi saat simpan & unduh. **Test:** Symlink attack & redaction unit/integration tests. | M / P0 |

### Phase 6 (Real Playwright Automation, Website Exploration, Test Case Spreadsheet, & Autonomous Registration)
| Task ID | Nama Task | Tujuan & Scope | Dependencies | Acceptance Criteria & Testing | Est / Prio |
|---|---|---|---|---|---|
| **`E6-T01`** | Dummy Vulnerable & Multi-Flow Web App Fixture (`tests/fixtures/dummy-web-app/`) | Aplikasi web lokal di network `sentriq-lab-targets` berisi halaman Register, Login, Form Validation, Checkout, halaman ber-CAPTCHA mock, & kerentanan DAST terukur. | `E0-T04` (**PASS**) | Berjalan stabil di `sentriq-lab-targets` untuk uji E2E deterministik tanpa menyentuh situs eksternal. | S / P0 |
| **`E6-T02`** | Playwright Worker Mode `explore` & `execute_cases` (`workers/automation-playwright/`) | Node 24 + Playwright container (`--shm-size=1g`, `HTTP_PROXY`, `page.route` scope filter):<br>- Explorer (routes, forms, locators, screenshots, deteksi CAPTCHA/auth)<br>- Executor + Deterministic Assertion Engine + in-process DOM-masked Screencast + `trace.zip` + step results. | `E5-T04`, `E6-T01` | Explorer mengobservasi DOM nyata dummy app; Executor menjalankan step & menghasilkan `PASS/FAIL/BLOCKED` + `trace.zip` + screenshot + video/HAR. **Test:** Worker contract & dummy app E2E. | L / P0 |
| **`E6-T03`** | Playwright Mode `register_account` + Vault Storage & OTP/CAPTCHA Guard | Otomasi pengisian registrasi data sintetis unik, integrasi `test_email_providers` (bila dikonfigurasi), verifikasi login ulang, simpan terenkripsi ke `target_accounts`, atau status `BLOCKED` saat menghadapi CAPTCHA/OTP missing. | `E6-T02`, `E3-T03` | Akun sintetis sukses dibuat & diverifikasi login di dummy app tanpa bocor password di trace/screenshot/log; halaman CAPTCHA langsung `BLOCKED` tanpa bypass. **Test:** E2E register + negative CAPTCHA `BLOCKED` test. | L / P1 |
| **`E6-T04`** | Backend Test Case Management, Execution History, & CSV/XLSX Exporter | Implementasi `test_case_executions`, `execution_step_results`, `defects` ingestion, CRUD/review/approve/re-run Test Cases, dual summary calculation, dan eksport CSV/XLSX 12-kolom tanpa secret. | `E6-T02` | Re-run menciptakan record baru tanpa menimpa history; CSV/XLSX memiliki tepat 12 kolom urut QA spreadsheet dengan secret ter-redact. **Test:** Export snapshot & DB history tests. | M / P0 |
| **`E6-T05`** | Frontend QA Spreadsheet (12-Col), Live Browser Viewer, & Trace/Evidence Viewer | Menghubungkan `AutomationPage`, `ProjectDetailPage`, `ApprovalsPage`, `ExecutionsPage`, `ExecutionDetailPage`, dan `FindingsPage` (Defects) ke live API + SSE/WS. | `E6-T04`, `E5-T03` | **MVP E2E:** QA melihat observasi eksplorasi → kelola spreadsheet 12 kolom → approve → tekan `Run Test` → lihat browser bergerak live + log + durasi → buka screenshot & `trace.zip` → export CSV/XLSX. **Test:** Playwright E2E UI test. | L / P0 |

### Phase 7 (Hybrid AI Integration — Exploration Analyzer, Grounded Test Case Generator, & Failure Triage)
| Task ID | Nama Task | Tujuan & Scope | Dependencies | Acceptance Criteria & Testing | Est / Prio |
|---|---|---|---|---|---|
| **`E7-T01`** | Migrasi `ai_model_configs`, `ai_sessions`, `ai_messages` & `LLMProvider` Adapters | Gemini API adapter, OpenAI-compat adapter, Ollama adapter (`127.0.0.1:11434`, semaphore=1, `num_ctx<=8192`) + Settings API Models. | `E3-T02` | Test koneksi sukses ke Ollama lokal dan mock/live Gemini API; key tersimpan AES-256-GCM dan dimask. | M / P0 |
| **`E7-T02`** | Model Router, Fail-Closed Privacy Gate, Secret Sanitizer, & `degraded_unavailable` | Blokir payload `confidential`/secret ke Cloud AI; fallback Ollama hanya untuk tugas <=8k token; return `503` tanpa mengarang hasil saat tidak memenuhi syarat. | `E7-T01` | NFR-014 terverifikasi (0 kebocoran confidential ke mock cloud endpoint); cloud down pada planning kompleks return `503`. | L / P0 |
| **`E7-T03`** | Grounded `QA Agent`, `Automation Agent`, & Synthetic Test Data Generator | `QA Agent` mengonversi `exploration_observations` menjadi kandidat Test Cases (`Positive/Negative/Boundary`) dengan `observation_id` valid; `Automation Agent` menganalisis `FAIL` berbasis `evidence_ids` tanpa mengubah status. | `E7-T02`, `E6-T04` | Hallucinated selector/evidence ditolak programmatic validator; skenario tanpa observasi langsung ditandai `ai_recommended` (bukan `observed`). **Test:** Golden AI eval suite (`tests/ai-eval/`). | L / P0 |
| **`E7-T04`** | Frontend AI Assistant & Settings AI Models Live Wiring | Hubungkan `AIAssistantPage` dan tab `Settings -> AI Models` ke live API (dengan tombol "Explore & Generate Draft Cases", routing badge, dan tanpa bypass Approval Center). | `E7-T03` | QA dapat chat & generate test cases dari hasil eksplorasi lalu review di Spreadsheet & Approval Center. | M / P1 |

### Phase 8 & Phase 9 *(Dapat Dikerjakan Paralel Setelah Phase 5 + Phase 7)*
| Task ID | Nama Task | Tujuan & Scope | Dependencies | Acceptance Criteria & Testing | Est / Prio |
|---|---|---|---|---|---|
| **`E8-T01`** | OWASP ZAP Worker (`3.5 GiB`, serial semaphore=1) & Nuclei Worker (`1 GiB`, `-rl`, `-duc`) | Container wrappers dengan scope enforcement (`allow_active_scan`, exclude paths, rate limit) via Egress Proxy. | `E5-T04`, `E6-T01` | Passive scan sukses; active scan diblokir `422` jika `allow_active_scan=false`. | L / P1 |
| **`E8-T02`** | Security Findings Ingestion (`security_findings`), `Security Agent`, & Live UI | Deduplikasi fingerprint, severity `Critical`–`Informational`, raw scanner ref, `first_detected`/`last_detected`, & UI `SecurityPage` + `Findings`. | `E8-T01`, `E7-T02` | Temuan hanya dibuat jika ada raw alert ZAP/Nuclei; terpisah dari `defects`. | M / P1 |
| **`E9-T01`** | Source Audit Worker (Read-Only GitHub Fetcher + `Gitleaks` + `Semgrep`) | Tarball/shallow clone via Egress Proxy, batas `100MB/250MB/15k file/2MB`, anti-symlink, exclude globs, zero target code execution. | `E5-T04` | Repo >100MB / >15k file ditolak; secret & risky code terdeteksi dengan `file_path:line_start`. | L / P1 |
| **`E9-T02`** | `Source Audit Agent` (Cloudflare 6-Fase) + `source_audit_findings` & Live UI | Programmatic file/line verifier (`needs_validation` wajib `severity=NULL`), redaksi snippet secret, & UI `SourceAuditPage` + `Findings`. | `E9-T01`, `E7-T02` | Hallucinated file/line ditolak; confidential repo dipaksa ke Ollama lokal. | M / P1 |

### Phase 10 & Phase 11 (Reporting, Retention, Hardening, & Acceptance)
| Task ID | Nama Task | Tujuan & Scope | Dependencies | Acceptance Criteria & Testing | Est / Prio |
|---|---|---|---|---|---|
| **`E10-T01`** | Evidence 30d Retention Sweeper + Consolidated Reports + Isolated Chromium PDF (`--network=none`) | Hapus evidence >30 hari + audit log; `reports` + `Reporting Agent` (memisahkan 3 kategori temuan); export MD/JSON/HTML/PDF via container Chromium tanpa jaringan; wiring UI `Reports`. | `E6-T05`, `E8-T02`, `E9-T02` | PDF ter-render tanpa network egress; laporan memisahkan Defects, DAST, dan SAST. | L / P1 |
| **`E11-T01`** | Full Security, Isolation, Prompt-Injection, Stress (`14 GiB` RAM), & 18 PRD AC Verification | Automated negative SSRF/DNS-rebinding/approval-bypass/CAPTCHA-guard tests, memory profiling pada 14 GiB RAM, & verifikasi penuh E2E ketiga modul + `AC-001`–`AC-018`. | `E10-T01` | 0 bypass SSRF/approval/auth; 0 OOM (`exit 137`); 18/18 AC PRD v5 lulus. | L / P0 |

---

## 12. Recommended Development Sequence (Section L & 10)

Mengingat kondisi aktual repository sudah menyelesaikan **`Phase 0`, `Phase 1`, dan `E2-T01`–`E2-T03`**, urutan pengerjaan paling aman, bebas *rework*, dan tercepat menuju platform QA nyata adalah:

1. **Tutup Phase 2 (`E2-T04` → `E2-T05`):** Selesaikan invitation provisioning, `GET /audit-logs`, ownership middleware `created_by`, dan halaman `/login` + `AuthContext` frontend agar sesi login nyata dan isolasi multi-akun terkunci terlebih dahulu.
2. **Bangun Foundation Data & Vault + Formalisasi ADR-014 (`E3-T01`–`E3-T04`):** Sahkan penambahan tabel `explorations`, `exploration_observations`, `features`, `test_cases`, `test_case_executions`, `execution_step_results`, `target_accounts`, `test_email_providers`, dan `browser_sessions` secara forward-only (`00006+`), implementasikan AES-256-GCM Vault, dan hidupkan CRUD Projects/Targets/Scopes di frontend.
3. **Kunci Governance & Safety Plane (`E4-T01`–`E4-T02` → `E5-T01`–`E5-T04`):** Implementasikan `plan_hash` RFC 8785, Approval State Machine + PG Queue, **Controlled Egress Proxy**, Docker Execution Manager, **Live Browser Frame Relay**, dan Core Evidence Ingestor (`O_NOFOLLOW` + SHA-256 + redactor). *Jangan menjalankan browser automation nyata sebelum Control Egress Proxy & Docker isolation teruji.*
4. **Capai MVP Real Automation End-to-End (`E6-T01`–`E6-T05`):** Bangun dummy lab app → Playwright Explorer & Executor (dengan screencast & `trace.zip`) → Autonomous Target Registration (dengan guard CAPTCHA/OTP `BLOCKED`) → **QA Spreadsheet 12-kolom + Export CSV/XLSX + Live Browser & Trace Viewer**. Pada titik ini SENTRIQ sudah menjalankan automation testing nyata yang dapat dipantau langsung dan diverifikasi.
5. **Hubungkan Hybrid AI yang Grounded (`E7-T01`–`E7-T04`):** Integrasikan `QA Agent` di atas `exploration_observations` dan `Automation Agent` di atas `evidence_ids` untuk mempercepat pembuatan kandidat Positive/Negative/Boundary test cases dan analisis kegagalan tanpa bisa mengarang hasil.
6. **Ekspansi Security Testing & Consolidated Reporting (`E8` + `E9` paralel → `E10` → `E11`):** Tambahkan ZAP/Nuclei, GitHub RO + Gitleaks/Semgrep, PDF renderer (`--network=none`), dan lakukan hardening/profiling penuh pada host `14 GiB` RAM.
