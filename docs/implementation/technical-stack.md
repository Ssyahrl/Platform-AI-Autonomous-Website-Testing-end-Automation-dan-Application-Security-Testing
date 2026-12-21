# SENTRIQ — Technical Stack Specification (v1.4)

Dokumen ini mengunci pilihan library, tooling, versi, lisensi, dan strategi container untuk implementasi SENTRIQ berdasarkan System Design v1.4, Technical Feasibility Audit, dan persetujuan arsitektur (`ADR-015–017`, `WC-01`, `API-01`).

---

## 1. Backend Control Plane (Go)

| Komponen | Pilihan Terkunci | Versi / Baseline | Lisensi | Alasan Pemilihan |
|---|---|---|---|---|
| **Bahasa & Runtime** | **Go** | **`1.27.4`** (atau patch terbaru di release line `1.27`) | BSD-3-Clause | Dikunci sesuai keputusan proyek; rilis 1.27.4 menutup 12 CVE (termasuk race `net/http` `MaxBytesReader`), mendukung `encoding/json/v2` (menolak duplicate JSON keys & invalid UTF-8 secara default—kritis untuk canonical plan hashing & validasi API), serta `uuid` v7 di stdlib. |
| **HTTP Router** | **`go-chi/chi/v5`** | `v5.x` | MIT | Berbasis 100% `net/http` standar tanpa custom context lock-in; sangat bersih untuk SSE streaming (`http.Flusher`), composable middleware (JWT, rate limit, request ID), dan mudah diuji. |
| **PostgreSQL Driver & SQL** | **`jackc/pgx/v5` + `sqlc`** | `pgx v5.x` | MIT | Performa native PostgreSQL terbaik di Go, mendukung `JSONB`, `INET`, `BYTEA`, dan transaksi `FOR UPDATE SKIP LOCKED` secara eksplisit tanpa overhead refleksi ORM. |
| **Database Migration** | **`pressly/goose`** | `v3.x` | MIT | Mendukung SQL migration berpasangan (`-- +goose Up` / `-- +goose Down`), transaksi atomik per migrasi, dan embedding langsung ke binary Go via `embed.FS` dengan dependensi jauh lebih ringan daripada `golang-migrate`. |
| **Docker Orchestration** | **Official Docker Engine SDK (`github.com/docker/docker/client`)** | Kompatibel Docker `29.9.0` | Apache 2.0 | Mengelola container lifecycle (`Create`, `Start`, `Wait`, `Kill`, `Remove`) secara terprogram tanpa `exec.Command("docker", ...)` yang rawan shell injection. |
| **Password Hashing** | `golang.org/x/crypto/argon2` (`Argon2id`) | Standard `x/crypto` | BSD-3-Clause | Memenuhi NFR-002 dengan proteksi GPU/ASIC cracking lebih kuat dibanding bcrypt. |
| **JSON Schema Validator** | `santhosh-tekuri/jsonschema/v6` | `v6.x` | Apache 2.0 | Validasi ketat output JSON 5 AI agents (`qa_plan_output.v1`, `turn_tool_call.v1`), kontrak `job-spec` & `worker-result` (`1.0`/`1.1`), serta `obs_<seq>`/`cmd_<seq>` IPC (`ADR-017`). |

---

## 2. Frontend Presentation Layer

| Komponen | Pilihan Terkunci | Versi / Baseline | Lisensi | Alasan Pemilihan |
|---|---|---|---|---|
| **Runtime & Package Manager** | **Node.js + `npm`** | Node `v24.21.0`, `npm 11.19.0` (terpasang di host) | MIT | Sudah tersedia dan terverifikasi pada host; `npm` memiliki kompatibilitas penuh dengan SASS/CSS loader Semi Design tanpa isu symlink workspace tambahan. |
| **Build Tool & Framework** | **Vite + React 18 LTS + TypeScript** | React `18.3.x`, TS `5.x`, Vite `6.x` | MIT | React 18 LTS dipilih untuk kompatibilitas native langsung dengan `@douyinfe/semi-ui` tanpa memerlukan adapter ekstra; siap di-upgrade bila diperlukan. |
| **UI Component Library** | **Semi Design (`@douyinfe/semi-ui`)** | `v2.x` terbaru | MIT | Ditetapkan PRD v5; kaya komponen enterprise (Table, SideSheet, Timeline, Steps, Descriptions, Banner) dan mendukung dark/light theming. |
| **Data Fetching & State** | `@tanstack/react-query` + `EventSource` (SSE) | `v5.x` | MIT | Caching API terstruktur, invalidasi otomatis setelah mutasi approval/scope, dan integrasi mulus dengan SSE status real-time. |

---

## 3. Database & Runtime Host

| Komponen | Pilihan Terkunci | Status Host Audit | Alasan Pemilihan |
|---|---|---|---|
| **Database** | **PostgreSQL 16 / 18** | PostgreSQL `18.6` aktif di host (dev compose `:5433` / `:5432`) & image `postgres:16-alpine` cached | Mendukung 26+ tabel domain (`00001`–`00013`) dan ekstensi forward-only `00014+` (`discovered_pages`, `interactive_elements`, `test_case_element_links`, `autonomous_turns`) + antrean `SKIP LOCKED`. |
| **Local AI Runtime** | **Ollama** | `0.40.3` aktif di `127.0.0.1:11434` (`5.6 GiB` VRAM RTX 3050) | Sudah terpasang; menjalankan `qwen2.5-coder:3b` (1.9 GB) dan `qwen3:4b` (2.5 GB) secara penuh di VRAM pada `num_ctx <= 8192`. |

---

## 4. Workers, Security Tools, & Static Analyzers

| Komponen | Image / Paket | Lisensi | Peran & Batasan Konfigurasi |
|---|---|---|---|
| **Playwright Automation Worker** | `mcr.microsoft.com/playwright` (Node.js 24) | Apache 2.0 | Menjalankan skenario UI/navigasi/form/API. Wajib `--shm-size=1g`, limit `2 GiB` RAM / `2 CPU`, `HTTP_PROXY` ke Controlled Egress Proxy. |
| **OWASP ZAP Worker** | `ghcr.io/zaproxy/zaproxy:stable` | Apache 2.0 | DAST passive & approved active scan via Automation Framework YAML. Limit `3.5 GiB` RAM / `2 CPU`, `-Xmx2560m`, dijalankan **serial** (`semaphore=1`). |
| **Nuclei Worker** | `ghcr.io/projectdiscovery/nuclei` | MIT | Vulnerability probe berbasis template ter-pin; limit `1 GiB` RAM / `2 CPU`, wajib `-rl` (rate limit) sesuai `target_scopes`, `-duc` (disable update check karena network internal). |
| **Gitleaks (Secret Scanner)** | `ghcr.io/gitleaks/gitleaks` | MIT | Deteksi hardcoded secret deterministik pada repo target (tidak termasuk `gitleaks-action` komersial). |
| **Semgrep (SAST Engine)** | `semgrep/semgrep` (CLI OSS) | Engine **LGPL-2.1** *(Rules Registry: Semgrep Rules License v1.0)* | Analisis pola kode berisiko berbasis AST. **Catatan Lisensi:** Gunakan rule open-source (MIT/Apache/custom) atau patuhi batasan non-SaaS-kompetitor pada Semgrep Rules License v1.0; jalankan offline (`--no-git-ignore` terkontrol, `--metrics=off`). |
| **PDF Report Renderer** | Container berbasis Chromium (`mcr.microsoft.com/playwright` / headless Chromium minimal) | Apache 2.0 | Menjalankan rendering HTML → PDF dengan **`--network=none`**, `--read-only`, `1 GiB` RAM / `1 CPU` (ADR-013). |

---

## 5. Strategi Docker Image & Version Pinning

1. **Larangan Tag `:latest` di Runtime Worker:** Seluruh definisi worker di `deploy/` dan Go Execution Manager **wajib** memakai tag versi spesifik + **immutable SHA-256 digest** (`<image>:<tag>@sha256:<digest>`) yang diverifikasi saat Phase 0.
2. **Offline / Air-Gapped Worker Readiness:** Karena worker berjalan di `sentriq-worker-internal` (`--internal`), image worker **tidak boleh** mengunduh browser, rule Semgrep, atau template Nuclei dari internet saat runtime job:
   - Template Nuclei & rule Semgrep dibundel/di-mount secara **read-only (`:ro`)** dari volume lokal yang diperbarui secara terpisah oleh administrator host saat maintenance.
   - Flag update otomatis (`-duc` pada Nuclei, `--metrics=off` / `SEMGREP_SEND_METRICS=off` pada Semgrep) dimatikan permanen.
3. **Alokasi Memori & Konkurensi untuk Host `16 GB` Physical RAM (`~5.6 GiB` Usable VRAM):**
   - Control Plane (Go + PG + Frontend): ~1.5 GiB
   - Ollama (`qwen3:4b` atau `qwen2.5-coder:3b`): ~2.5–3.0 GiB (sebagian besar di VRAM, plus buffer RAM)
   - Sisa headroom aman untuk worker: ~7–8 GiB → **Konkurensi worker dibatasi:** maksimal `1` heavy worker (`ZAP`) atau `2` lightweight workers (`Playwright` / `Nuclei` / `SourceAudit` / `PDFRenderer`).

---

## 6. Item yang Membutuhkan Proof of Concept (PoC) di Phase 0 / Awal Phase

1. **PoC Driver & VRAM Ollama (`Phase 0`):** Memastikan sinkronisasi driver NVIDIA (`595.112`) dan mengukur waktu inferensi & peak RAM/VRAM `qwen3:4b` vs `qwen2.5-coder:3b` saat Docker container aktif.
2. **PoC Egress Proxy + Playwright + ZAP (`Phase 5 / Phase 8`):** Verifikasi bahwa Chromium Playwright dan ZAP Java client menghormati `HTTP_PROXY`/`HTTPS_PROXY` secara penuh untuk WebSocket/HTTPS CONNECT tanpa bypass DNS lokal.
3. **PoC Semgrep Rules Set (`Phase 9`):** Memilih paket rule MIT/Apache/custom agar bebas konflik lisensi dan memiliki waktu eksekusi <60 detik pada repo uji 15.000 file.
