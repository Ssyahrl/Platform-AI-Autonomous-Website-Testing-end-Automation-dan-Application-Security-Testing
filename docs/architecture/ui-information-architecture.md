# SENTRIQ — UI/UX Information Architecture (v1.4)

**Status:** Reconciled Pre-Implementation Baseline — System Design v1.4 *(Diperbarui dari v1.1 untuk menyelaraskan `ADR-014`–`017`, `API-01`, `E6-T05`, dan `E7-T04`)*  
**Tech Stack Frontend:** React 18 LTS + TypeScript + Semi Design (`@douyinfe/semi-ui`)  
**Target Pengguna Tunggal:** `QA Engineer` (tanpa menu manajemen role/admin terpisah)

---

## 1. Peta Navigasi Utama (11 Menu — PRD Bagian 10.1)

```mermaid
flowchart LR
    Sidebar["Global Sidebar Navigation (11 Menu)"]
    Sidebar --> M1["1. Dashboard (/dashboard)"]
    Sidebar --> M2["2. Projects (/projects)"]
    Sidebar --> M3["3. Automation Testing (/automation)"]
    Sidebar --> M4["4. Security Testing (/security)"]
    Sidebar --> M5["5. Source Code Audit (/source-audit)"]
    Sidebar --> M6["6. AI Assistant (/ai-assistant)"]
    Sidebar --> M7["7. Approvals (/approvals)"]
    Sidebar --> M8["8. Test Executions (/executions)"]
    Sidebar --> M9["9. Findings (/findings)"]
    Sidebar --> M10["10. Reports (/reports)"]
    Sidebar --> M11["11. Settings (/settings)"]

    M2 --> PD["Project Detail (/projects/:projectId)"]
    PD --> T1["Tab 1: Overview"]
    PD --> T2["Tab 2: Targets"]
    PD --> T3["Tab 3: Automation"]
    PD --> T4["Tab 4: Security"]
    PD --> T5["Tab 5: Source Audit"]
    PD --> T6["Tab 6: Test Plans"]
    PD --> T7["Tab 7: Executions"]
    PD --> T8["Tab 8: Findings"]
    PD --> T9["Tab 9: Reports"]
```

---

## 2. Detail 9 Tab pada Project Detail (`/projects/:projectId`) — PRD Bagian 10.3

| Tab | Fungsi & Data Ditampilkan | Aksi Utama QA Engineer |
|---|---|---|
| **1. Overview** | Ringkasan proyek, status target, metrik Pass/Fail, grafik ringkas severity & defect, aktivitas terbaru | Akses cepat ke "Generate AI Plan" atau "Create Report" |
| **2. Targets** | Daftar `project_targets` (`web_url` & `github_repo`), status validasi, status otorisasi, badge `Private Lab` + daftar `private_lab_endpoints` (`host`, `ip`, `port`), `target_scopes` (termasuk `allow_auto_register`, `consent_policy`), **`target_accounts`** (ter-mask), & **`test_email_providers`** (opsional OTP sandbox) | Tambah target, daftar/cabut Authorized Lab Target, atur scope & `target_accounts`/`test_email_providers`, jalankan `Launch Discovery` (`public` atau `target_account_id` independen dari OTP) |
| **3. Automation & Inventory** | **QA Test Case Spreadsheet 12-kolom** (`Positive`/`Negative`/`Boundary`/`Edge Case`, `source_type`, `review_status`, export CSV/XLSX ter-redact), serta **Interactive Element Inventory & Accounting Matrix** (`ACTIVE & IN_SCOPE`: `PENDING`, `HAS_TEST_CASE`, `BLOCKED`, `INACCESSIBLE`, `SKIPPED_WITH_REASON`, tanpa `TESTED`/`DISCOVERED`, serta daftar `OUT_OF_SCOPE` terpisah) | Trigger "Generate Test Cases from Exploration", triage manual disposition elemen (`disposition_reason` wajib), review/approve/edit `test_cases`, bundel ke Test Plan, submit ke Approval |
| **4. Security** | Daftar plan ZAP & Nuclei, mode (`Passive` vs `Active`), ringkasan alert per severity | Buat security plan, konfirmasi batasan active scan, submit ke Approval |
| **5. Source Audit** | Daftar plan audit GitHub repo, branch/commit ter-pin, daftar file prioritas & verdict (`confirmed`/`needs_validation`/`rejected`) | Pin commit SHA, pilih analyzer (`Gitleaks`/`Semgrep`/Hybrid AI), submit ke Approval |
| **6. Test Plans** | Konsolidasi seluruh `test_plans` lintas 3 modul beserta `version`, `plan_hash`, dan status approval terakhir | Bandingkan revisi plan, ajukan approval, duplikasi plan |
| **7. Executions** | Riwayat `execution_jobs` proyek dengan indikator status real-time SSE | Jalankan eksekusi dari plan `Approved`, pantau log live, cancel job berjalan, buka evidence |
| **8. Findings** | 3 sub-tab terpisah ketat: **Functional Defects**, **Security Vulnerabilities**, dan **Source Audit Findings** | Filter status/severity/priority, triage (`open` → `mitigated`/`false_positive`), lihat bukti tertaut |
| **9. Reports** | Daftar consolidated reports proyek | Generate report baru dari 1–3 modul, buka Report Detail, ekspor Markdown/JSON/HTML/PDF |

---

## 3. Spesifikasi Halaman Kunci

### 3.1 Dashboard (`/dashboard`) — PRD Bagian 10.2
- **Komponen Semi Design:** `Card`, `Descriptions`, `Statistic` / custom KPI cards, `Tag`, `Table`, `Timeline`.
- **Data Ditampilkan (tepat sesuai PRD 10.2):**
  1. **Total Projects** (aktif & arsip).
  2. **Total Test Executions** (serta badge job yang sedang `Running`/`Queued`).
  3. **Passed Tests** & **Failed Tests** (termasuk `Skipped`/`Error` pada sub-info).
  4. **Total Vulnerabilities** (gabungan `security_findings` + `source_audit_findings` confirmed).
  5. **Critical Findings** (highlight merah jika > 0).
  6. **Recent Activities** (feed dari `audit_logs` & status approval).
  7. **Latest Test Results** (tabel eksekusi terbaru dengan link ke Execution Detail & Evidence).
- **Interaksi Real-Time:** Status job yang sedang aktif diperbarui otomatis lewat koneksi SSE tanpa manual reload (**NFR-007**).

### 3.2 AI Assistant (`/ai-assistant`) — PRD Bagian 10.4 (`API-01`, `E7-T04`)
- **Komponen Semi Design:** `Layout` (2 kolom: daftar sesi & panel chat), `Select` (pilih proyek, target, **`exploration_id`**, & opsional **`target_account_id`**), `Tag` (indikator model & `Privacy Gate: Local Only / Hybrid`), `Chat`/message bubbles, `CodeHighlight`, `Button` ("Explore & Generate Test Cases" & "Save Draft Plan").
- **Fungsi & Data:**
  - Berinteraksi dengan AI Orchestrator: memicu `POST /explorations/{explorationId}/generate-test-cases` untuk grounded test design (`HAS_TEST_CASE` via `test_case_element_links`) atau `POST /projects/{projectId}/ai/generate-plan` (memakai `exploration_id` valid untuk `automation`), menganalisis error eksekusi, dan meninjau temuan security/source audit.
  - Menampilkan **Routing Badge** pada tiap respons AI (`Cloud` vs `Local Ollama` + `degraded_mode`), daftar `evidence_ids`, dan ringkasan **Element Accounting (`PENDING == 0` check)** (**NFR-013**).
- **Guardrail UI:** Tidak ada tombol "Run Scan Directly" dan tidak ada eksekusi tanpa approval; hasil AI selalu berstatus `Draft` / `ai_suggested` menuju **Approval Center** *(catatan jalur kerja: tidak bergantung pada PDF Renderer `workers/pdf-renderer` maupun Dashboard polish `E10`)*.

### 3.3 Approval Center (`/approvals`)
- **Komponen Semi Design:** `Tabs` (`Pending Approval`, `Approved`, `Invalidated`, `Rejected`, `Expired`), `Table`, `SideSheet` / `Modal` review detail, `Banner` peringatan untuk `active scan`, `is_private_lab = true`, atau batas **`autonomous_envelope` (`schema_version: "1.3"`)**.
- **Data Ditampilkan:**
  - `project_name`, `target_url/repo`, `module`, `scan_mode`, `tools`, ringkasan `target_scopes`, **`plan_hash` (SHA-256)** (`"1.2"` static vs `"1.3"` autonomous_envelope), `expires_at` (**tetap 24 jam** setelah `Approved`), dan kuota `executions_used / 1` (Single-Use).
  - Untuk mode otonom (`1.3`), menampilkan rincian `autonomous_envelope` (`mode`, `allowed_hosts`, `include_paths`, `exclude_paths`, `allowed_methods`, `mutation_policy`, `max_pages`, `max_reasoning_steps`, `max_replans`, `repeat_state_limit`, `authorized_account_ids`).
  - Jika berstatus `Invalidated`, tampilkan alasan perubahan (mis. *"Target scope updated at 10:42"*).
- **Interaksi:** QA Engineer membaca snapshot plan secara utuh, mengisi `decision_note`, lalu menekan **Approve** (mengirim `expected_plan_hash`) atau **Reject**. Setelah `Approved`, tombol **"Execute Now"** muncul bila belum terpakai.

### 3.4 Execution History & Detail (`/executions` & `/executions/:id`)
- **Komponen Semi Design:** `Table`, `Steps` (state pipeline: `Queued → Validating → Running → Collecting → Analyzing → Completed`), `Progress`, **Live Browser Viewer** (`/live` frame stream pre-masked + `/steps`), **Autonomous Turn Timeline** (`GET /executions/{id}/turns` — menampilkan `turn_seq`, `turn_state`, `action_name`, `envelope_check_passed`), terminal log viewer (SSE `/events`), `Image` preview gallery, HTML5 `<video>` player, dan **Playwright Trace Viewer (`trace.zip`)**.
- **Data Ditampilkan:**
  - `execution_id`, `attempt_number`, `parent_execution_id` (jika retry), status `target_contacted` (`Pre-Target` vs `Target Contacted`), `verified_plan_hash`, `worker_type`, durasi, resource limits, outcome (`Passed`/`Failed`/`Skipped`/`Error`/`Blocked` pada `WC-01 v1.1`), live SSE log stream, dan tab **Evidence Artifacts** (dengan label `Redacted` & SHA-256).
- **Interaksi:** Tombol **Cancel Job** saat `Queued`/`Running`, tombol **Retry Attempt** (hanya muncul jika `Failed` dengan `target_contacted == false` dan `attempt_number == 1`; jika `target_contacted == true`, tampilkan arahan mengajukan approval baru), tombol **Analyze with AI**, serta tautan ke temuan.

### 3.5 Findings (`/findings`)
- **Pemisahan Ketat (AC-016):** Halaman menggunakan **3 tab utama terpisah** agar defect fungsional tidak pernah tercampur dengan kerentanan keamanan:
  1. **Functional Defects (`defects`)**: Kolom `defect_type`, `priority` (`Blocker`–`Low`), `expected_behavior` vs `actual_behavior`, screenshot bukti.
  2. **Dynamic Security Findings (`security_findings`)**: Kolom `tool_source` (`ZAP`/`Nuclei`), `severity` (`Critical`–`Informational`), `confidence`, `CWE/OWASP`, `affected_url`, `evidence_snippet` ter-redact.
  3. **Source-Code Audit Findings (`source_audit_findings`)**: Kolom `verdict` (`confirmed`/`needs_validation`/`rejected`), `severity` (kosong jika `needs_validation`), `file_path:line_start`, `commit_sha`, `code_snippet_redacted`.
- **Interaksi:** Filter multi-kriteria, ubah status triage (`open` → `mitigated`/`resolved`/`false_positive`), dan buka drawer bukti/rekomendasi AI.

### 3.6 Report Detail (`/reports/:id`)
- **Komponen Semi Design:** `Card`, `Descriptions`, `Table`, `Collapse`, `Dropdown` tombol Export (`Markdown`, `JSON`, `HTML`, `PDF`).
- **Struktur Tampilan:**
  1. Header Metadata (Proyek, rentang eksekusi, daftar `execution_ids`, tanggal generasi).
  2. **Executive Summary** (dari `Reporting Agent`).
  3. **Seksi Coverage (`ADR-015` / `FR-062`):** **Page Coverage (%)**, **Element Accounting Completeness (%)** (hanya `ACTIVE & IN_SCOPE`; catatan terpisah `OUT_OF_SCOPE`), dan **Deterministic Execution Coverage (%)** (berbasis `test_case_executions` aktual, terpisah dari disposition).
  4. **Seksi 1 — Functional Quality Summary & Defects** (terpisah).
  5. **Seksi 2 — Dynamic Security Posture & Vulnerabilities** (terpisah).
  6. **Seksi 3 — Source-Code Audit Summary** (terpisah, membedakan `confirmed` vs `needs_validation`).
  7. **Prioritized Remediation Roadmap**.

### 3.7 Halaman Modul & Settings Lainnya (Ringkas)
- **3. Automation Testing (`/automation`):** Workspace lintas-proyek khusus skenario Playwright, status eksekusi UI/form/API, dan shortcut pembuatan test plan Playwright.
- **4. Security Testing (`/security`):** Workspace lintas-proyek khusus scan OWASP ZAP & Nuclei, status passive/active policy, dan ringkasan alert.
- **5. Source Code Audit (`/source-audit`):** Workspace lintas-proyek untuk GitHub repo audit, status static analyzer, dan inspeksi temuan per file/baris.
- **11. Settings (`/settings`):** Konfigurasi `ai_model_configs` (API key Gemini/OpenAI-compat terenkripsi + test koneksi Ollama/Cloud), **User Provisioning & Invitations** (menerbitkan invitation token sekali pakai untuk akun `qa_engineer` tambahan — tanpa self-registration publik), parameter governance final (TTL approval 24j, retensi evidence 30h, batas repo 100 MB / 15.000 file, batas konkurensi worker), serta penampil `audit_logs`.
