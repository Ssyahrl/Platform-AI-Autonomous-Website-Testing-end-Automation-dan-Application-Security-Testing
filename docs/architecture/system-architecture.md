# SENTRIQ — System Architecture (v1.4)

**Status:** Reconciled Pre-Implementation Baseline — System Design v1.4 *(Memperbarui baseline v1.3 dengan persetujuan formal **ADR-015–017**, **WC-01**, **API-01**, serta hasil Final Architecture Consistency Review)*  
**Acuan Utama:** PRD v5 (*AI Testing & Security Platform*, ringkasan traceability `FR-001`–`FR-054` + ekstensi otonom `FR-055`–`FR-062`), Technical Feasibility Audit (8 Des 2026), Decision Finalization v1.1, ADR-014 v1.2, & Audit Alignment + Persetujuan Arsitektur (18 Des 2026)  
**Role Tunggal:** `qa_engineer` (Supervisor & Approver)

---

## 1. Tujuan & Prinsip Arsitektur

SENTRIQ mengintegrasikan tiga modul pengujian dalam satu platform terkontrol:
1. **Automation Testing** (Playwright via Node.js Worker).
2. **Dynamic Security Testing** (OWASP ZAP & Nuclei via Security Workers).
3. **Source-Code Audit** (GitHub Read-Only Retrieval + Static Scanner + AI Audit mengacu Cloudflare Security Audit Skill).

### Prinsip Non-Negotiable
- **Pemisahan Control Plane & Execution Plane:** Go Control Plane tidak pernah menjalankan browser, scanner keamanan, atau mengeksekusi kode repository secara *in-process*. Seluruh eksekusi terjadi di **ephemeral isolated Docker Workers**.
- **Governance-First Execution:** Tidak ada worker maupun AI Agent yang dapat menjalankan pengujian tanpa `Approval` berstatus `Approved` yang terikat pada `plan_hash` (SHA-256 canonical execution plan).
- **Zero-Trust Target & Network Isolation:** Target web dan source code diperlakukan sebagai *untrusted input*. Worker berjalan pada Docker network `--internal` dan hanya keluar melalui **Controlled Egress Proxy**.
- **Hybrid AI dengan Privacy Gate:** Data sensitif/credential tidak dikirim ke Cloud AI tanpa kebijakan dan redaksi. AI tidak dapat memicu eksekusi di luar Execution Manager.

---

## 2. C4 Model Diagrams

### 2.1 Level 1 — System Context Diagram

```mermaid
flowchart LR
    QA["QA Engineer\n(Single Role)"]
    SENTRIQ["SENTRIQ Platform\n(AI Testing & Security Platform)"]
    TargetWeb["Target Web Application\n(Staging / Production / Authorized Lab)"]
    GitHub["GitHub\n(REST API & Read-Only Git)"]
    CloudAI["Cloud AI Provider\n(Gemini / OpenAI-Compat / Claude)"]
    LocalAI["Local AI Runtime\n(Ollama 0.40.3 on Host GPU)"]

    QA -->|"Kelola proyek, scope, review AI plan,\napprove eksekusi, lihat laporan"| SENTRIQ
    SENTRIQ -->|"Browser automation & DAST scan\n(via Controlled Egress Proxy)"| TargetWeb
    SENTRIQ -->|"Read-only tarball / shallow clone\n(HTTPS)"| GitHub
    SENTRIQ -->|"Complex planning, reasoning,\nreporting (via Privacy Gate)"| CloudAI
    SENTRIQ -->|"Classification, triage,\nsensitive code pre-screening"| LocalAI
```

---

### 2.2 Level 2 — Container Diagram

```mermaid
flowchart TB
    QA["QA Engineer Browser\n(Modern Web Browser)"]

    subgraph Host["SENTRIQ Host / Control Plane Boundary"]
        WebUI["Web Frontend\nReact 18 + TS + Semi Design\n(Port 5173 dev / HTTPS 443 prod)"]
        GoAPI["Go Control Plane API\n(Port 8090, HTTP + SSE)"]
        AIOrch["AI Orchestrator & Router\n(Internal Go Service/Package)"]
        ExecMgr["Execution Manager\n(Job Queue Consumer + Docker SDK)"]
        DB[("PostgreSQL 16/18\n(127.0.0.1:5432 / dev :5433)\n26+ Domain Tables + v1.4 (00014+)")]
        Vault["Encrypted Secret Store\n(AES-256-GCM Keys in DB)"]
        EvStore[("Local Evidence Storage\n(/var/lib/sentriq/evidence)")]
        Ollama["Ollama Runtime\n(127.0.0.1:11434)\nqwen3:4b, qwen2.5-coder:3b"]
    end

    subgraph EgressNet["Network Boundary"]
        EgressProxy["Controlled Egress Proxy\n(SSRF & DNS-Rebinding Guard,\nScope Allowlist)"]
    end

    subgraph WorkerNet["Docker Internal Network: sentriq-worker-internal (internal=true)"]
        PW["Playwright Worker\nNode.js 24 + Chromium\n(Ephemeral Container)"]
        ZAP["OWASP ZAP Worker\nzaproxy:stable\n(Ephemeral Container)"]
        Nuclei["Nuclei Worker\nprojectdiscovery/nuclei\n(Ephemeral Container)"]
        AuditW["Source Audit Worker\nRepo Fetcher + Semgrep/Gitleaks\n(Ephemeral Container)"]
        PDFW["PDF Report Renderer\nIsolated Chromium (--network=none)\n(Ephemeral Container)"]
    end

    subgraph LabNet["Docker Network: sentriq-lab-targets (Isolated Local Lab)"]
        LabApps["Dummy / Staging Target Apps\n(Opt-in is_private_lab=true)"]
    end

    CloudAI["Cloud AI API\n(HTTPS)"]
    GitHub["GitHub API / Git HTTPS"]
    TargetWeb["Authorized Target Web"]

    QA -->|"HTTPS / SSE"| WebUI
    WebUI -->|"REST API + SSE\n(/api/v1/*)"| GoAPI
    GoAPI -->|"SQL (pgx)"| DB
    GoAPI -->|"Encrypt/Decrypt"| Vault
    GoAPI -->|"Orchestrate"| AIOrch
    GoAPI -->|"Enqueue & Cancel Jobs"| ExecMgr
    GoAPI -->|"Read Evidence"| EvStore

    AIOrch -->|"Local Inference"| Ollama
    AIOrch -->|"HTTPS (Privacy-Gated)"| CloudAI
    AIOrch -->|"Read Metadata & Findings"| DB

    ExecMgr -->|"Poll & Verify Approval Hash"| DB
    ExecMgr -->|"Docker Engine API\n(Spawn/Kill Containers)"| WorkerNet
    ExecMgr -->|"Write/Verify SHA-256"| EvStore

    PW -->|"HTTP/HTTPS Proxy"| EgressProxy
    ZAP -->|"HTTP/HTTPS Proxy"| EgressProxy
    Nuclei -->|"HTTP/HTTPS Proxy"| EgressProxy
    AuditW -->|"Controlled HTTPS"| EgressProxy

    EgressProxy -->|"Validated Public IP"| TargetWeb
    EgressProxy -->|"Explicit Host+IP+Port Pinning"| LabApps
    EgressProxy -->|"HTTPS Read-Only"| GitHub
```

> **Catatan Pemisahan Jaringan:** `sentriq-worker-internal` bersifat `--internal` (tanpa default gateway ke internet maupun akses ke `127.0.0.1` host). Satu-satunya jalur keluar worker adalah `EgressProxy`. Docker socket (`/var/run/docker.sock`) hanya diakses oleh `ExecMgr` di Control Plane dan **tidak pernah** di-mount ke dalam container worker.

---

### 2.3 Level 3 — Component Diagram (Go Control Plane & AI Layer)

```mermaid
flowchart LR
    subgraph APIGateway["HTTP / SSE Layer (Go chi/gin)"]
        AuthMW["JWT Auth & CSRF Middleware"]
        RestHandlers["REST Resource Handlers"]
        SSEHub["SSE Stream Broker\n(/executions/:id/events)"]
    end

    subgraph DomainCore["Domain & Governance Services"]
        ProjSvc["Project & Target Service"]
        ScopeVal["Scope & URL Canonicalizer"]
        PlanSvc["Test Plan & Test Case Service"]
        ApprovalEngine["Approval & Plan-Hash Engine\n(RFC 8785 + SHA-256)"]
        FindingSvc["Finding & Defect Service\n(Strict 3-Entity Separation)"]
        ReportSvc["Consolidated Report & Export Service"]
        AuditSvc["Append-Only Audit Logger"]
    end

    subgraph AILayer["AI Orchestration Layer"]
        Orchestrator["AI Orchestrator"]
        Router["Model Router + Privacy Gate"]
        Agents["5 Internal Agents\n(QA, Automation, Security,\nSourceAudit, Reporting)"]
        Adapters["Cloud Adapter + Ollama Adapter"]
    end

    subgraph ExecPlane["Execution Control"]
        JobQueue["PG Job Dispatcher\n(FOR UPDATE SKIP LOCKED)"]
        DockerRunner["Docker Lifecycle Manager\n(Concurrency Semaphore, Timeout, Kill)"]
        ProxyCfg["Per-Job Egress Policy Generator"]
        EvIngestor["Evidence Ingestor & SHA-256 Verifier"]
    end

    AuthMW --> RestHandlers
    AuthMW --> SSEHub
    RestHandlers --> ProjSvc
    RestHandlers --> PlanSvc
    RestHandlers --> ApprovalEngine
    RestHandlers --> FindingSvc
    RestHandlers --> ReportSvc
    RestHandlers --> Orchestrator

    ProjSvc --> ScopeVal
    ProjSvc -->|"Invalidate on Edit"| ApprovalEngine
    PlanSvc -->|"Invalidate on Edit"| ApprovalEngine

    Orchestrator --> Agents
    Agents --> Router
    Router --> Adapters
    Orchestrator -->|"Save Draft Plan Only"| PlanSvc

    ApprovalEngine -->|"Authorized Job Only"| JobQueue
    JobQueue --> DockerRunner
    DockerRunner --> ProxyCfg
    DockerRunner --> EvIngestor
    DockerRunner -->|"Publish Progress"| SSEHub
    EvIngestor --> FindingSvc

    ApprovalEngine --> AuditSvc
    DockerRunner --> AuditSvc
    ProjSvc --> AuditSvc
```

---

### 2.4 Deployment Diagram (Baseline KP — Single-Node Host)

Sesuai hasil **Technical Feasibility Audit** & koreksi inventori hardware (v1.3):
- Host: Ubuntu 26.04.1 LTS, Ryzen 5 7640HS (12 threads), **`16 GB` physical RAM**, RTX 3050 6GB (**`~5.6 GiB` usable VRAM**), `219 GB` disk bebas.
- Port `127.0.0.1:8080` sudah terpakai di host → Go API menggunakan `:8090`; PostgreSQL dev pada `:5433`.
- Konkurensi worker dibatasi (`MAX_CONCURRENT_HEAVY_WORKERS = 1` untuk ZAP; `MAX_CONCURRENT_WORKERS = 2` untuk Playwright/Nuclei/SourceAudit) agar tidak memicu OOM pada host `16 GB` RAM.

```mermaid
flowchart TB
    subgraph HostOS["Ubuntu 26.04.1 Host (16 GB Physical RAM, ~5.6 GiB Usable VRAM)"]
        subgraph NativeOrCompose["Control Plane Services"]
            GoProc["Go Backend Process / Container\n(127.0.0.1:8090)"]
            WebProc["Frontend Vite/Nginx\n(127.0.0.1:5173 dev / :443 prod)"]
            PG[("PostgreSQL 18.6 / 16-alpine\n(127.0.0.1:5432)")]
            OllamaSvc["Ollama 0.40.3 Systemd Service\n(127.0.0.1:11434 + CUDA RTX 3050)"]
            DiskEv[("Host Volume\n/var/lib/sentriq/evidence")]
        end

        subgraph DockerEngine["Docker Engine 29.9.0"]
            EgressC["sentriq-egress-proxy\n(Bridge + Internal Net)"]
            subgraph IsolatedWorkers["Ephemeral Containers (Spawned On-Demand)"]
                PWC["Playwright Worker\nLimit: 2 GiB RAM, 2 CPU, shm 1 GiB"]
                ZAPC["OWASP ZAP Worker\nLimit: 3.5 GiB RAM, 2 CPU"]
                NucC["Nuclei Worker\nLimit: 1 GiB RAM, 2 CPU"]
                SrcC["Source Audit Worker\nLimit: 1.5 GiB RAM, 2 CPU"]
            end
        end
    end

    WebProc --> GoProc
    GoProc --> PG
    GoProc --> OllamaSvc
    GoProc --> DiskEv
    GoProc -->|"Docker API"| DockerEngine
    IsolatedWorkers -->|"Mount /evidence/<job_id>"| DiskEv
    IsolatedWorkers --> EgressC
```

---

## 3. Tanggung Jawab Komponen & Alur Komunikasi

| Komponen | Tanggung Jawab Inti | Batasan Tegas |
|---|---|---|
| **Web Frontend** | UI 11 menu & 9 tab proyek, render diff plan, approval modal, live status via SSE, viewer evidence & report. | Tidak pernah memegang API key Cloud AI atau credential target plaintext. |
| **Go Control Plane API** | Autentikasi, manajemen proyek/target/scope, CRUD test plan, enforcement governance, REST & SSE endpoint. | Tidak menjalankan browser/scanner atau kode repo secara langsung. |
| **Approval & Plan-Hash Engine** | Menghitung hash kanonikal (RFC 8785 + SHA-256), mengelola state machine approval, membatalkan approval bila plan/scope/target berubah. | Satu-satunya gerbang otorisasi menuju `execution_jobs`. |
| **AI Orchestrator & Model Router** | Mengoordinasi `Observe → Think → Act → Verify → Replan`, 5 internal agent (`QA Agent` & `Automation Agent` prioritas utama), memilih Cloud vs Local AI berdasarkan policy + Privacy Gate, memetakan 100% elemen `ACTIVE & IN_SCOPE` (`HAS_TEST_CASE`/`BLOCKED`/`INACCESSIBLE`/`SKIPPED_WITH_REASON`) via `test_case_element_links`, serta menerbitkan perintah tool tervalidasi ke worker lewat IPC staging (`ADR-017`). | Tidak punya akses Docker Engine API, tidak bisa menyetujui/memperluas `autonomous_envelope` atau `plan_hash`, dan tidak pernah menentukan/mengubah verdict `PASS/FAIL`. |
| **Execution Manager** | Mengambil job dari PostgreSQL (`SKIP LOCKED`), memverifikasi ulang `approval.plan_hash` (`1.2` static / `1.3` autonomous) & `autonomous_envelope`, menyediakan mount `/work/spec.json` (`:ro`, `WC-01`), `/work/control/` (`:ro` `0555`/`0444`), `/work/out/` (`:rw` `/ipc` `0750`/`0640`), mengelola container lifecycle, crash recovery `autonomous_turns`, & timeout. | Menolak eksekusi jika `plan_hash` tidak cocok, expired, IPC melanggar monotonic `seq`/`os.Root`/`S_ISREG`/quota, atau tool-call keluar dari `autonomous_envelope` (`ADR-016`). |
| **Controlled Egress Proxy** | Menerima trafik HTTP/CONNECT dari worker, mengecek allowlist domain/path/method, meresolusi DNS, memblokir IP internal (anti-SSRF & DNS rebinding, IPv4/IPv6/NAT64). | Memblokir permanen metadata IP (`169.254.169.254`) dan port Control Plane (`5432`, `11434`, `8090`). |
| **Ephemeral Docker Workers** | Menjalankan Playwright (explore/register/functional/autonomous step), ZAP / Nuclei / Source Audit / PDF Report Rendering secara terisolasi; menulis `obs_<seq>.json`, `result.json`, dan artefak ke `/work/out` lalu exit. | Tanpa akses root, tanpa `docker.sock`, tanpa jaringan internet langsung, tanpa API key AI; PDF renderer memakai `--network=none`. |

### Alur Komunikasi Antar Komponen
1. **Synchronous REST (JSON):** Frontend ↔ Go API untuk CRUD, approval, coverage inventory, AI sessions, unduh laporan, dan ekspor.
2. **Server-Sent Events (SSE) & Live WebSocket:** Go API → Frontend (`GET /api/v1/executions/{id}/events` & `/live`) untuk status antrean, progres turn/langkah, viewport frame pre-masked, dan log real-time (**NFR-007**).
3. **Internal Go Calls:** REST Handler / Execution Manager → AI Orchestrator → Model Router → HTTP REST ke Cloud AI / Ollama (`127.0.0.1:11434`).
4. **PostgreSQL Persistent Queue:** Approval Engine menulis `execution_jobs` (`Queued`) → Execution Manager mem-poll via `FOR UPDATE SKIP LOCKED` (ditambah notifikasi internal Go untuk latensi nol saat single-instance).
5. **File-Mounted & Bidirectional Staged IPC Contract (Control Plane ↔ Worker, `ADR-017`, `WC-01`):** Execution Manager menulis `/var/lib/sentriq/jobs/<execution_id>/spec.json` (`:ro`, `v1.0`/`v1.1`), menyiapkan `/work/control/` (`:ro` `0555`/`0444` command turns dari Orchestrator via atomic temp+`fsync`+rename) dan `/var/lib/sentriq/evidence/<project_id>/<execution_id>/staging/` (`:rw` `/work/out` untuk `ipc/obs_<seq>.json`, live JPEG/step telemetry, dan `result.json`), lalu memverifikasi dengan `os.Root` + `O_NOFOLLOW | O_NONBLOCK` + `S_ISREG` + SHA-256 seluruh artefak & `seq` monotonic pasca-write/exit.

---

## 4. Requirement Traceability Matrix (PRD v5 + Autonomous Alignment v1.3)

### 4.1 Functional Requirements (FR-001 – FR-062)

| Range / ID | Deskripsi Singkat | Komponen Desain & Implementasi Terkait | Dokumen Acuan | Status Desain / Catatan Audit |
|---|---|---|---|---|
| **FR-001 – FR-006** | Auth, CRUD Project, Archive, Riwayat, Target & Scope per proyek | `users`, `projects`, `project_targets`, `target_scopes`, Go Auth & Project Svc | `database-design.md`, `api-specification.md` | **COVERED (Implemented & Verified E2–E3)** |
| **FR-007 – FR-012** | Target URL web, GitHub repo URL, kombinasi dalam 1 proyek, scope config, validasi, otorisasi | `project_targets`, `target_scopes`, Scope & URL Canonicalizer + SSRF Proxy | `database-design.md`, `security-architecture.md` | **COVERED (Implemented & Verified E3/E5)** |
| **FR-013 – FR-019** | AI Orchestrator, Auto Test Plan, Agent routing, Cloud+Local AI, Model Router, Analisis hasil & rekomendasi | `AIOrch`, `ModelRouter`, 5 Agents, `ai_sessions`, `ai_model_configs` | `hybrid-ai-architecture.md` | **COVERED IN DESIGN** *(Audit Gap: baru `E7-T01`/`E7-T02` BYOAI + Router terimplementasi; Engine & 5 Agents pending di `E7-T03`+)* |
| **FR-020 – FR-026** | Playwright integration, skenario, browser run, failure detection, screenshot/trace/log, hasil & riwayat | `Automation Worker`, `features`, `test_cases`, `execution_jobs`, `test_case_executions`, `execution_results`, `defects`, `evidence` | `execution-workflow.md`, `database-design.md` | **COVERED (Implemented for Static Functional Playwright E6-T01–T04; E6-T05 live E2E closing)** |
| **FR-027 – FR-033** | OWASP ZAP, Nuclei, passive & approved active scan, severity, evidence, security report | `ZAP Worker`, `Nuclei Worker`, `security_findings`, `evidence`, `reports` | `execution-workflow.md`, `security-architecture.md` | **COVERED IN DESIGN** *(Audit Gap: workers & parsers belum ada; RO/triage UI tab & DB ready)* |
| **FR-034 – FR-040** | GitHub URL, read-only retrieval, analisis struktur, pola berisiko, secrets, lokasi file/baris, rekomendasi | `Source Audit Worker`, Cloudflare Security Audit Skill workflow, `source_audit_findings` | `execution-workflow.md`, `hybrid-ai-architecture.md` | **COVERED IN DESIGN** *(Audit Gap: worker & `Source Audit Agent` belum ada; RO/triage & DB ready)* |
| **FR-041 – FR-047** | Halaman Approval, Approve/Reject, gate eksekusi, invalidasi perubahan plan, riwayat approval & aktivitas | `approvals`, `ApprovalEngine`, `audit_logs`, Approval Center UI | `execution-workflow.md`, `ui-information-architecture.md` | **COVERED (Implemented & Verified E4)** |
| **FR-048 – FR-054** | Penyimpanan screenshot, log, security & audit hasil, consolidated report, pemisahan defect vs vulnerability, export | `evidence`, `defects`, `security_findings`, `source_audit_findings`, `reports`, Export API | `database-design.md`, `api-specification.md` | **PARTIAL IN IMPL** *(Backend reports MD/HTML/JSON PASS; 30d retention, PDF renderer, & Reports UI pending)* |
| **FR-055** *(v1.3)* | **Recursive Multi-Pass Discovery (DOM + Accessibility Tree + Safe UI Interaction)** tanpa batas 60 kontrol | `discovered_pages`, `interactive_elements`, Playwright `explorer.ts` & `inspector.ts` | `ADR-015`, `implementation-backlog.md` (`E6-T02b`) | **ADDED v1.3 (Planned — Pending `E6-T02b`)** |
| **FR-056** *(v1.4)* | **Interactive Element Inventory, Scope Tracking, & 100% Disposition Accounting** (`discovery_status`, `scope_status`, `disposition_status`: `PENDING\|HAS_TEST_CASE\|BLOCKED\|INACCESSIBLE\|SKIPPED_WITH_REASON`, `execution_status`, + M:N `test_case_element_links`) | `discovered_pages`, `interactive_elements`, `test_case_element_links`, Coverage Calculator, UI Inventory | `ADR-015`, `database-design.md` | **ADDED v1.4 (Planned — Pending `E6-T02b`, `E7-T04`)** |
| **FR-057** *(v1.4)* | **Authenticated Exploration Mandiri** memakai `target_accounts` terenkripsi tanpa ketergantungan pada OTP provider | `explorer.ts` + `auth_secret_file`, decoupled dari `E6-T03b` | `ADR-015`, `implementation-backlog.md` (`E6-T02c`) | **ADDED v1.4 (Planned — Pending `E6-T02c`)** |
| **FR-058** *(v1.4)* | **OTP Provider Integration Opsional** untuk `register_account` via Control Plane | `targetaccount`, `registration-executor.ts`, `test_email_providers` | `implementation-backlog.md` (`E6-T03b`) | **ADDED v1.4 (Planned — Pending `E6-T03b`)** |
| **FR-059** *(v1.4)* | **Autonomous Grounded Test Design (`QA Agent` & `API-01`)** untuk `Positive`, `Negative`, `Boundary`, dan `Edge Case` tertaut M:N `test_case_element_links` | `QA Agent`, `test_cases`, `test_case_element_links`, `/explorations/{id}/generate-test-cases`, `/projects/{id}/ai/generate-plan` | `hybrid-ai-architecture.md`, `api-specification.md`, `ADR-015` | **ADDED v1.4 (Planned — Pending `E7-T03`)** |
| **FR-060** *(v1.4)* | **Dual-Version Autonomous Session Envelope (`1.2` Static / `1.3` Autonomous)** dalam canonical `plan_hash` (anti-ekspansi & delta `ai_suggested` menjaga `trg_tc_exec_require_approved`) | `planhash`, `approvals`, `execution_jobs`, `execution.Manager` | `ADR-016`, `execution-workflow.md` | **ADDED v1.4 (Planned — Pending `E4-T02b`)** |
| **FR-061** *(v1.4)* | **Reasoning Loop (`Observe → Think → Act → Verify → Replan`)** melalui Hardened Staged Turn IPC (13 invarian keamanan & crash recovery `autonomous_turns`) | `services/ai-orchestrator/orchestrator/`, `execution/turn_ipc.go`, `workers/automation-playwright/` | `ADR-017`, `hybrid-ai-architecture.md` | **ADDED v1.4 (Planned — Pending `E5-T03b`, `E7-T03`)** |
| **FR-062** *(v1.4)* | **Page Coverage, Element Accounting (`ACTIVE & IN_SCOPE`), & Deterministic Execution Coverage Reporting** terpisah pada consolidated report | `apps/api/internal/report/`, `Reporting Agent`, `ReportsPage.tsx` | `ADR-015`, `database-design.md` | **ADDED v1.4 (Planned — Pending `E10-T02`/`E10-T03`)** |

### 4.2 Non-Functional Requirements (NFR-001 – NFR-016)

| ID | Kategori | Pemenuhan di System Design | Status |
|---|---|---|---|
| **NFR-001** | HTTPS Produksi | Reverse proxy TLS termination (Nginx/Caddy) di depan Frontend & Go API pada deployment produksi. | **COVERED** |
| **NFR-002** | Password Hashing | `Argon2id` (atau `bcrypt` cost ≥12) pada `users.password_hash`. | **COVERED** |
| **NFR-003** | Enkripsi Credential | AES-256-GCM encrypted columns untuk API keys (`ai_model_configs`) & target credentials/PAT (`project_targets`, `target_accounts`, `test_email_providers`). | **COVERED** |
| **NFR-004** | Isolated Worker | Ephemeral Docker containers (`--internal` net, `--cap-drop=ALL`, non-root, `--read-only`). | **COVERED** |
| **NFR-005** | Scope & Target Validation | Validasi saat input + Egress Proxy runtime + `plan_hash` / `autonomous_envelope` lock. | **COVERED** |
| **NFR-006** | Audit Log | Tabel `audit_logs` append-only untuk seluruh event auth, CRUD sensitif, approval, eksekusi, & replanning turns. | **COVERED** |
| **NFR-007** | Dashboard Real-Time | Endpoint SSE `GET /api/v1/executions/{id}/events`, WS `/live`, & project activity stream. | **COVERED** |
| **NFR-008** | Worker Fault Isolation | Kegagalan/OOM worker hanya menandai `execution_jobs.status = 'Failed'/'TimedOut'` tanpa merusak DB/proyek. | **COVERED** |
| **NFR-009** | Timeout & Status Jelas | Hard `timeout_seconds` per job di Go + status state machine `execution_jobs`. | **COVERED** |
| **NFR-010** | Engine Adapter Terpisah | Interface `WorkerAdapter` (Playwright, ZAP, Nuclei, SourceAudit) & `LLMProvider` terpisah. | **COVERED** |
| **NFR-011** | Worker Scalability | Worker stateless per job + antrean PostgreSQL `SKIP LOCKED` siap di-scale bila Redis/multi-node diaktifkan. | **COVERED** |
| **NFR-012** | Browser Modern | React 18 + TypeScript + Semi Design mendukung Chrome/Edge/Firefox modern. | **COVERED** |
| **NFR-013** | AI Traceability | Setiap temuan AI & skenario ter-observasi menyimpan `ai_session_id` & `evidence_ids` / `observation_id` / `file_path:line` pendukung. | **COVERED** |
| **NFR-014** | AI Privacy | Privacy Policy Gate di Model Router memblokir payload sensitif/secret ke Cloud AI. | **COVERED** |
| **NFR-015** *(v1.3)* | **Autonomous Bounded Termination** | Loop `Observe → Think → Act → Verify → Replan` wajib terikat batas `max_reasoning_steps`, `max_replans`, `repeat_state_limit`, dan `timeout_seconds` untuk mencegah infinite loop/infinite crawl. | **ADDED v1.3 (`ADR-016`, `ADR-017`)** |
| **NFR-016** *(v1.3)* | **Hardware Envelope Alignment** | Profil eksekusi lokal dikalibrasi untuk host **`16 GB physical RAM`** dan **`~5.6 GiB usable VRAM`** (serial heavy queue ZAP/Ollama semaphore=1). | **ADDED v1.3 (Audit Revision)** |
