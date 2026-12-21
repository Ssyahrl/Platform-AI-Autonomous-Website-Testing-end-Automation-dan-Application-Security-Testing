# SENTRIQ — REST API, SSE & WebSocket Specification (v1.4 Planned Alignment)

**Status:** Reconciled Pre-Implementation Baseline — System Design v1.4 *(Memperluas v1.2 dengan kontrak **`ADR-015`–`017`**, **`WC-01`**, dan **`API-01`**. Catatan: file `packages/contracts/openapi/sentriq-v1.yaml` belum diubah selama fase revisi dokumentasi ini dan baru disinkronkan saat memasuki implementasi `E6-T02b`/`E7-T03`.)*  
**Base URL:** `/api/v1` (Default dev: `http://127.0.0.1:8090/api/v1`)  
**Content-Type:** `application/json` (kecuali download file evidence/trace/export CSV/XLSX/PDF, SSE `text/event-stream`, & WebSocket live browser stream)  
**Role Tunggal:** `qa_engineer` (seluruh endpoint terproteksi mewajibkan JWT valid dengan claim `role == "qa_engineer"` dan kepemilikan proyek `projects.created_by == user_id` melalui `RequireResourceOwner`).

---

## 1. Standar Autentikasi, Validasi & Error Response

### 1.1 Mekanisme Autentikasi
- **Access Token:** Short-lived JWT (15 menit) via `HttpOnly; SameSite=Lax; Secure` cookie (atau `Authorization: Bearer <token>` untuk klien API).
- **Refresh Token:** Rotating opaque token (7 hari) via `HttpOnly` cookie pada `/api/v1/auth/refresh`.
- **SSE Auth:** Menggunakan `HttpOnly` cookie (menghindari token di query string agar tidak tercatat di server access log).

### 1.2 Format Error Standar
```json
{
  "error": {
    "code": "APPROVAL_PLAN_HASH_MISMATCH",
    "message": "Execution plan has changed since approval; re-approval is required.",
    "details": {
      "approval_id": "uuid",
      "expected_hash": "sha256...",
      "current_hash": "sha256..."
    },
    "request_id": "req_01J..."
  }
}
```

| HTTP Status | Kapan Digunakan |
|---|---|
| `400 Bad Request` | JSON invalid, tipe field salah, skema URL tidak valid |
| `401 Unauthorized` | Token tidak ada, kedaluwarsa, atau kredensial login salah |
| `403 Forbidden` | Akses proyek milik user lain, atau target belum memiliki `declared_authorized` |
| `404 Not Found` | Resource UUID tidak ditemukan |
| `409 Conflict` | Duplikat nama proyek, approval sudah `Invalidated`/`Rejected`/`Expired`, kuota eksekusi habis |
| `422 Unprocessable Entity` | Validasi domain gagal (SSRF terdeteksi, active scan dilarang di scope, plan kosong) |
| `429 Too Many Requests` | Rate limit login / AI endpoint terlampaui |
| `503 Service Unavailable` | Provider AI yang diminta tidak tersedia & fallback tidak diizinkan oleh policy privasi |

---

## 2. Daftar Endpoint per Domain

### 2.1 Authentication & User Provisioning (`/auth`)

> **Aturan Provisioning:** Akun QA Engineer pertama dibuat melalui **CLI seed** (`sentriq-cli seed-user`). **Public self-registration dilarang** (tidak ada endpoint `POST /auth/register`). Akun tambahan hanya dibuat via CLI provisioning atau invitation token sekali pakai. Seluruh akun menggunakan role `qa_engineer`.

| Method | Path | Fungsi | Auth |
|---|---|---|---|
| `POST` | `/auth/login` | Login QA Engineer | Public |
| `POST` | `/auth/refresh` | Rotasi access & refresh token | Refresh Cookie |
| `POST` | `/auth/logout` | Revoke session & clear cookie | `qa_engineer` |
| `GET` | `/auth/me` | Profil user saat ini | `qa_engineer` |
| `POST` | `/auth/invitations` | Membuat invitation token (TTL 24 jam) untuk akun `qa_engineer` tambahan | `qa_engineer` |
| `POST` | `/auth/accept-invitation` | Aktivasi akun dari invitation token sekali pakai & set password | Invitation Token |

- **`POST /auth/login`**
  - Request: `{"email": "qa@sentriq.local", "password": "string"}`
  - Response `200`: `{"user": {"id": "uuid", "email": "...", "full_name": "...", "role": "qa_engineer"}, "expires_in": 900}`
  - Validasi & Error: `email` format valid, `password` min 8 char; `401` kredensial salah, `429` brute-force throttle.

---

### 2.2 Dashboard & Projects (`/dashboard`, `/projects`)

| Method | Path | Fungsi | Auth |
|---|---|---|---|
| `GET` | `/dashboard/summary` | Metrik total project, executions, passed/failed, vulnerabilities, critical findings, recent activities | `qa_engineer` |
| `GET` | `/projects` | Daftar proyek (`?status=active\|archived&page=1&limit=20`) | `qa_engineer` |
| `POST` | `/projects` | Membuat proyek baru (FR-002) | `qa_engineer` |
| `GET` | `/projects/{projectId}` | Detail proyek + ringkasan target & statistik | `qa_engineer` |
| `PATCH` | `/projects/{projectId}` | Mengubah info proyek (FR-003) | `qa_engineer` |
| `POST` | `/projects/{projectId}/archive` | Mengarsipkan proyek (FR-004) | `qa_engineer` |

- **`POST /projects`**
  - Request: `{"name": "E-Commerce Staging", "description": "Pengujian checkout dan API"}`
  - Response `201`: `{"id": "uuid", "name": "...", "status": "active", "created_at": "..."}`
  - Validasi & Error: `name` 3–150 char unik per user (`409` jika duplikat).

---

### 2.3 Targets & Scope Management (`/projects/{projectId}/targets`, `/targets/{targetId}/scope`)

| Method | Path | Fungsi | Auth |
|---|---|---|---|
| `GET` | `/projects/{projectId}/targets` | Daftar target website & GitHub repo dalam proyek | `qa_engineer` |
| `POST` | `/projects/{projectId}/targets` | Menambah target `web_url` atau `github_repo` (FR-007–012) | `qa_engineer` |
| `PATCH` | `/targets/{targetId}` | Edit target (otomatis **invalidate** approval aktif terkait) | `qa_engineer` |
| `POST` | `/targets/{targetId}/validate` | Validasi target URL (DNS/HTTP reachability via egress guard) atau GitHub repo metadata read-only (FR-011) | `qa_engineer` |
| `DELETE` | `/targets/{targetId}` | Hapus target (jika tidak ada job `Running`) | `qa_engineer` |
| `GET` | `/targets/{targetId}/scope` | Ambil konfigurasi `target_scopes` | `qa_engineer` |
| `PUT` | `/targets/{targetId}/scope` | Perbarui scope (otomatis **invalidate** approval aktif terkait) | `qa_engineer` |

- **`POST /projects/{projectId}/targets`**
  - Request (`web_url`):
    ```json
    {
      "target_type": "web_url",
      "name": "Staging Web",
      "web_url": "https://staging.example.test",
      "authorization_status": "declared_authorized",
      "authorization_note": "Ticket KP-102",
      "is_private_lab": false,
      "private_lab_endpoints": [],
      "auth_config": { "type": "bearer", "token": "secret-value" }
    }
    ```
  - Request (`web_url` dengan `is_private_lab: true`): wajib menyertakan `"private_lab_endpoints": [{"host": "dummy-shop.lab", "ip": "172.28.0.10", "port": 3000}]` (IP berasal dari Docker network khusus `sentriq-lab-targets`, bukan localhost/host/LAN bebas).
  - Request (`github_repo`):
    ```json
    {
      "target_type": "github_repo",
      "name": "Shop Backend Repo",
      "repo_url": "https://github.com/org/repo",
      "default_branch": "main",
      "authorization_status": "declared_authorized",
      "authorization_note": "Internal repo audit",
      "auth_config": { "type": "github_pat_ro", "token": "github_pat_..." }
    }
    ```
  - Response `201`: Objek target **tanpa mengembalikan** `auth_config` plaintext (hanya `has_auth_config: true`).
  - Validasi & Error: `422` jika skema bukan `http`/`https`, mengandung `userinfo@`, IP metadata `169.254.169.254`, `is_private_lab=true` tanpa `private_lab_endpoints` eksplisit, atau `repo_url` bukan `https://github.com/<owner>/<repo>`.

- **`PUT /targets/{targetId}/scope`**
  - Request:
    ```json
    {
      "allowed_hosts": ["staging.example.test"],
      "include_paths": ["/api/*", "/checkout/*"],
      "exclude_paths": ["/logout", "/admin/reset"],
      "allowed_methods": ["GET", "POST"],
      "allow_active_scan": false,
      "max_requests_per_sec": 10,
      "max_crawl_depth": 3,
      "repo_max_size_mb": 100,
      "repo_max_extracted_mb": 250,
      "repo_max_file_count": 15000,
      "repo_max_single_file_kb": 2048,
      "repo_exclude_globs": ["node_modules/**", "vendor/**", ".venv/**", "dist/**", "build/**", ".git/**"],
      "privacy_level": "standard",
      "allow_auto_register": false,
      "consent_policy": "reject_all"
    }
    ```
  - Response `200`: Scope terbaru + `invalidated_approval_ids: ["uuid", ...]`.

---

### 2.3A Target Accounts & Test Email Providers *(Domain v1.2 — ADR-014)*

Seluruh akun uji target disimpan di `target_accounts` (terpisah dari `users`), terenkripsi AES-256-GCM + AAD, dan tidak pernah mengembalikan password plaintext pada response API.

| Method | Path | Fungsi | Auth |
|---|---|---|---|
| `GET` | `/projects/{projectId}/target-accounts` | Daftar akun target per proyek (`?target_id=...`, password ter-mask permanen) | `qa_engineer` (Project Owner) |
| `POST` | `/targets/{targetId}/accounts` | Menambah akun target manual ke vault AES-256-GCM (`target_accounts:<id>:<project_id>`) | `qa_engineer` (Target Owner) |
| `POST` | `/targets/{targetId}/accounts/register-auto` | Memvalidasi `allow_auto_register` (`422` jika `false`; `409 APPROVAL_ENGINE_REQUIRED` hingga Phase 4 Approval Engine aktif) | `qa_engineer` (Target Owner) |
| `PATCH` | `/target-accounts/{accountId}` | Memperbarui label, username, email, profile data, atau password (password kosong mempertahankan secret lama) | `qa_engineer` (Account Owner) |
| `POST` | `/target-accounts/{accountId}/test` | Memverifikasi integritas AAD Vault & keterjangkauan HTTP target melalui SSRF SafeHTTPClient | `qa_engineer` (Account Owner) |
| `POST` | `/target-accounts/{accountId}/revoke` | Mencabut (`registration_status = 'revoked'`) akun uji target tanpa menghapus jejak audit | `qa_engineer` (Account Owner) |
| `DELETE` | `/target-accounts/{accountId}` | Menghapus akun uji target secara permanen dan mencatat ke `audit_logs` | `qa_engineer` (Account Owner) |
| `GET` | `/projects/{projectId}/test-email-provider` | Membaca konfigurasi provider email/OTP sandbox terotorisasi (secret dimask) | `qa_engineer` (Project Owner) |
| `PUT` | `/projects/{projectId}/test-email-provider` | Menyimpan/memperbarui konfigurasi `mailpit` / `mailhog` / `sandbox_webhook` (secret kosong mempertahankan token lama) | `qa_engineer` (Project Owner) |
| `POST` | `/projects/{projectId}/test-email-provider/test` | Menjalankan uji koneksi HTTP nyata terproteksi SSRF (`/api/v1/info` Mailpit, `/api/v2/messages` Mailhog, atau HTTPS webhook) | `qa_engineer` (Project Owner) |
| `DELETE` | `/projects/{projectId}/test-email-provider` | Menghapus konfigurasi provider email sandbox proyek | `qa_engineer` (Project Owner) |

- **Guardrail `POST /targets/{targetId}/accounts/register-auto`:**
  - Ditolak `422` jika `target_scopes.allow_auto_register == false`.
  - Tidak pernah menjalankan container Playwright langsung; endpoint hanya membuat `test_plan` + `Pending Approval` (`plan_hash` terkunci).
  - Saat eksekusi berjalan pasca-`Approved`, deteksi CAPTCHA atau consent di luar `consent_policy` wajib langsung menghentikan langkah dan menandai status `blocked` tanpa bypass.

---

### 2.4 Website Explorations, Unified QA Test Cases & Test Plans *(Diperbarui ADR-014)*

Ketiga modul pengujian + Website Exploration berbagi fondasi governance `test_plans` & `approvals` (`plan_hash` seragam). Entitas `test_scenarios` pada v1.1 resmi digantikan oleh `features` + `test_cases`.

#### A. Website Explorations (`/explorations`)

| Method | Path | Fungsi | Auth |
|---|---|---|---|
| `GET` | `/projects/{projectId}/explorations` | Riwayat sesi eksplorasi target | `qa_engineer` |
| `POST` | `/projects/{projectId}/explorations` | Membuat rencana eksplorasi (`module: exploration`, opsional `target_account_id` tanpa bergantung pada OTP) & `Pending Approval` | `qa_engineer` |
| `GET` | `/explorations/{explorationId}` | Detail eksplorasi, statistik halaman/form, status (`QUEUED`/`RUNNING`/`COMPLETED`/`BLOCKED`/`FAILED`) | `qa_engineer` |
| `GET` | `/explorations/{explorationId}/observations` | Daftar `exploration_observations` (URL, DOM selector candidates, form fields, ref screenshot) | `qa_engineer` |
| `POST` | `/explorations/{explorationId}/generate-test-cases` | *(Planned `E7-T03` — `API-01`)* Meminta `QA Agent` menyusun kandidat `test_cases` (`Positive`/`Negative`/`Boundary`/`Edge Case`) dari `discovered_pages` + `interactive_elements` (`ACTIVE & IN_SCOPE`), mengisi `test_case_element_links`, & memperbarui `interactive_elements.disposition_status` (`HAS_TEST_CASE`/`BLOCKED`/`INACCESSIBLE`/`SKIPPED_WITH_REASON`) sebagai draft (`ai_suggested`) | `qa_engineer` |
| `GET` | `/targets/{targetId}/discovered-pages` | *(Planned v1.4 — `ADR-015`)* Daftar halaman/state kanonikal (`scope_status`, `out_of_scope_reason`, `discovery_status`) | `qa_engineer` |
| `GET` | `/targets/{targetId}/interactive-elements` | *(Planned v1.4 — `ADR-015`)* Inventaris elemen interaktif lengkap (`discovery_status`, `scope_status`, `disposition_status`, `execution_status`, linked `test_case_ids` via `test_case_element_links`, tanpa `TESTED`/`DISCOVERED`) + ringkasan metrik Element Accounting khusus `ACTIVE & IN_SCOPE` dan jumlah terpisah `OUT_OF_SCOPE` | `qa_engineer` |
| `PATCH` | `/interactive-elements/{elementId}/disposition` | *(Planned v1.4 — `ADR-015`)* Pembaruan manual disposition (`HAS_TEST_CASE`/`SKIPPED_WITH_REASON`/`BLOCKED`/`INACCESSIBLE`, melarang `TESTED`/`DISCOVERED`) beserta `disposition_reason` wajib (non-empty) & opsional `test_case_ids[]` | `qa_engineer` |

#### B. Features & QA Test Case Management (`/features`, `/test-cases`)

| Method | Path | Fungsi | Auth |
|---|---|---|---|
| `GET` | `/projects/{projectId}/features` | Daftar fitur/modul target | `qa_engineer` |
| `POST` | `/projects/{projectId}/features` | Tambah fitur/modul secara manual | `qa_engineer` |
| `GET` | `/projects/{projectId}/test-cases` | QA Spreadsheet + metrik dinamis (`classification_summary` vs `execution_summary`), filter `feature_id`, `classification`, `latest_execution_status`, `source_type` | `qa_engineer` |
| `POST` | `/projects/{projectId}/test-cases` | Tambah manual test case (`source_type: manual`) | `qa_engineer` |
| `PATCH` | `/test-cases/{testCaseId}` | Edit step, expected result, test data, assignee, atau notes (otomatis **invalidate** approval terkait bila sudah masuk plan) | `qa_engineer` |
| `DELETE` | `/test-cases/{testCaseId}` | Hapus test case (invalidate approval plan terkait) | `qa_engineer` |
| `POST` | `/test-cases/{testCaseId}/review` | Approve atau reject kandidat test case (`review_status: approved \| rejected`) | `qa_engineer` |
| `POST` | `/test-cases/{testCaseId}/execute` | Membundel/memvalidasi approval dan menyiapkan eksekusi ulang test case berstatus `approved` (mewajibkan `approval_id` valid; **tidak boleh** bypass approval!) | `qa_engineer` |
| `GET` | `/test-cases/{testCaseId}/executions` | Riwayat eksekusi immutable (`test_case_executions`) beserta link evidence & step results | `qa_engineer` |
| `GET` | `/projects/{projectId}/test-cases/export` | Ekspor QA Spreadsheet 12-kolom (`?format=csv\|xlsx`); nilai secret otomatis diganti `[REDACTED_SECRET]` | `qa_engineer` |

#### C. Test Plans (`/test-plans`)

| Method | Path | Fungsi | Auth |
|---|---|---|---|
| `GET` | `/projects/{projectId}/test-plans` | Daftar test plan (`?module=exploration\|automation\|security\|source_audit`) | `qa_engineer` |
| `POST` | `/projects/{projectId}/automation/plans` | Buat plan Automation Testing (Playwright) dari daftar `test_case_ids` yang berstatus `approved` | `qa_engineer` |
| `POST` | `/projects/{projectId}/security/plans` | Buat plan Dynamic Security Testing (ZAP/Nuclei) | `qa_engineer` |
| `POST` | `/projects/{projectId}/source-audit/plans` | Buat plan Source-Code Audit (GitHub read-only) | `qa_engineer` |
| `GET` | `/test-plans/{planId}` | Detail test plan, daftar `test_cases`, & `plan_hash` saat ini | `qa_engineer` |
| `PATCH` | `/test-plans/{planId}` | Edit plan (memperbarui `version` & `plan_hash`, **invalidate** approval aktif) | `qa_engineer` |
| `PUT` | `/test-plans/{planId}/test-cases` | Replace/update daftar `test_cases` dalam plan (memperbarui `plan_hash`, **invalidate** approval aktif) | `qa_engineer` |

- **`POST /projects/{projectId}/automation/plans`**
  - Request: `{"target_id": "uuid", "title": "Login & Checkout E2E", "parameters": {"timeout_seconds": 600, "record_video": true, "record_trace": true, "viewport": "1280x720"}, "test_case_ids": ["uuid", ...]}`
  - Response `201`: `{"id": "uuid", "module": "automation", "scan_mode": "functional", "plan_hash": "sha256...", "version": 1}`
  - Validasi: `target_type` wajib `web_url` (`422` jika `github_repo`); seluruh `test_case_ids` wajib berstatus `review_status == "approved"`.

- **`POST /projects/{projectId}/security/plans`**
  - Request: `{"target_id": "uuid", "title": "Staging Passive + Nuclei", "scan_mode": "passive", "tools": ["zap","nuclei"], "parameters": {"zap_policy": "baseline", "nuclei_severities": ["medium","high","critical"], "timeout_seconds": 900}}`
  - Validasi: `422` jika `scan_mode == "active"` sementara `target_scopes.allow_active_scan == false`.

- **`POST /projects/{projectId}/source-audit/plans`**
  - Request: `{"target_id": "uuid", "title": "Main Branch Audit", "parameters": {"commit_sha": "abc123...", "analyzers": ["gitleaks","semgrep","ai_audit_hybrid"], "audit_profile": "standard"}}`
  - Validasi: `target_type` wajib `github_repo` (`422` jika `web_url`).

---

### 2.5 AI Assistant & Orchestrator (`/ai`, `/explorations/{id}/generate-test-cases` — `API-01`)

| Method | Path | Fungsi | Auth |
|---|---|---|---|
| `GET` | `/ai/sessions` | Daftar sesi AI (`?project_id=...`) | `qa_engineer` |
| `POST` | `/ai/sessions` | Buat sesi AI baru (chat atau task-scoped) | `qa_engineer` |
| `GET` | `/ai/sessions/{sessionId}` | Detail sesi & riwayat `ai_messages` | `qa_engineer` |
| `POST` | `/ai/sessions/{sessionId}/messages` | Kirim prompt ke AI Orchestrator (QA/Automation/Security/SourceAudit/Reporting) | `qa_engineer` |
| `POST` | `/explorations/{explorationId}/generate-test-cases` | **Grounded Test Case Generation:** Menghasilkan draft `test_cases` + `test_case_element_links` + `disposition_status` dari elemen teramati | `qa_engineer` |
| `POST` | `/projects/{projectId}/ai/generate-plan` | **Project-Level Plan Workflow:** Menyusun **draft** `test_plans` (`automation` wajib merujuk `exploration_id` valid; `exploration`/`security`/`source_audit`) | `qa_engineer` |
| `POST` | `/executions/{executionId}/ai/analyze` | Minta `Automation`/`Security Agent` menganalisis hasil eksekusi berbasis `evidence_ids` (tidak pernah mengubah `outcome` / `PASS`/`FAIL`) | `qa_engineer` |

#### Pemisahan Kontrak Dua Endpoint Planning (`API-01` — Tanpa Duplikasi Logika)
Kedua endpoint di bawah memanggil service internal **`QA Agent` / `TestCaseGenerationService` yang sama** di Go AI Orchestrator, tetapi memiliki batas tanggung jawab yang tegas:

1. **`POST /api/v1/explorations/{explorationId}/generate-test-cases`** *(Grounded Element-Level Test Design)*
   - **Tanggung Jawab:** Membaca `discovered_pages` & `interactive_elements` (`discovery_status == 'ACTIVE'`, `scope_status == 'IN_SCOPE'`), menghasilkan skenario `Positive`, `Negative`, `Boundary`, & `Edge Case` berbasis locator terobservasi, menulis `test_case_element_links` N:M, dan memperbarui `interactive_elements.disposition_status` (`HAS_TEST_CASE` atau `BLOCKED`/`INACCESSIBLE`/`SKIPPED_WITH_REASON`) berstatus draft `review_status = 'ai_suggested'`. **Tidak pernah mengeksekusi test case.**
   - **Ownership & Preconditions:** `RequireResourceOwner` (`projects.created_by == caller.ID`), proyek bukan `archived` (`409`), `explorations.status == 'COMPLETED'` (`409 EXPLORATION_NOT_READY` bila belum selesai), minimal 1 elemen `ACTIVE & IN_SCOPE` (`422 EMPTY_DISCOVERY_INVENTORY` bila kosong).
   - **Request:** `{"target_account_id": "uuid-optional", "focus_feature_ids": ["uuid"], "classifications": ["Positive","Negative","Boundary","Edge Case"], "objective": "optional string", "preferred_privacy": "standard | local_only"}`
   - **Response `201`:** `{"session_id": "uuid", "exploration_id": "uuid", "generated_test_cases": [...], "accounting_summary": {"active_in_scope": 42, "has_test_case": 38, "blocked": 2, "inaccessible": 0, "skipped_with_reason": 2, "pending": 0, "out_of_scope_observed": 5}, "routing_info": {"provider": "...", "model": "...", "degraded_mode": false}}`
   - **Error Mapping:** `400` JSON invalid/unknown field; `401`/`403`/`404`; `409 EXPLORATION_NOT_READY` / `PROJECT_ARCHIVED`; `422 EMPTY_DISCOVERY_INVENTORY` / `SCHEMA_GROUNDING_REJECTED` (jika AI mengusulkan locator fiktif yang tidak ada di inventori); `503 AI_PROVIDER_UNAVAILABLE`.

2. **`POST /api/v1/projects/{projectId}/ai/generate-plan`** *(Project-Level Workflow & Draft Plan Orchestration)*
   - **Tanggung Jawab:** Menyusun **draft** `test_plans` (`status = 'draft'`, tidak pernah `Approved` atau membuat `execution_jobs`), menentukan modul/tools/parameter (`exploration`, `automation`, `security`, `source_audit`), dan menghitung canonical `plan_hash` (`"1.2"` static atau `"1.3"` bila `autonomous_envelope` disertakan).
   - **Aturan Wajib Modul `automation`:** Jika `module == "automation"` (baik `functional` maupun `autonomous_testing` / `autonomous_hybrid`), request **wajib** merujuk `exploration_id` valid (atau backend memakai eksplorasi `COMPLETED` terbaru milik `target_id` bila diizinkan). Jika belum ada eksplorasi `COMPLETED` ber-inventori valid, endpoint menolak **`422 EXPLORATION_REQUIRED_FOR_AUTOMATION`** dan **dilarang mengarang elemen fiktif**. Generasi kasus uji di dalamnya mendelegasikan ke `TestCaseGenerationService` yang sama dengan endpoint `/explorations/{id}/generate-test-cases` (zero duplication).
   - **Ownership & Validation:** `RequireResourceOwner(projectId)`, target milik proyek yang sama (`404`), `target.authorization_status == 'declared_authorized'` (`403 FORBIDDEN_TARGET_UNAUTH`), `autonomous_envelope` wajib subset `target_scopes` (`422 SSRF_OR_SCOPE_VIOLATION` / `409 ENVELOPE_EXPANSION_REQUIRES_APPROVAL`).
   - **Request:** `{"target_id": "uuid", "module": "exploration | automation | security | source_audit", "scan_mode": "optional", "exploration_id": "uuid-required-for-automation", "objective": "string", "autonomous_envelope": {...}, "preferred_privacy": "standard | local_only"}`
   - **Response `201`:** `{"session_id": "uuid", "exploration_id": "uuid-or-null", "draft_test_plan": {...}, "draft_test_cases_count": 12, "approval_status": "Draft", "routing_info": {"provider": "...", "model": "...", "degraded_mode": false}}`
   - **Error Mapping:** `400`, `401`, `403`, `404`, `409`, `422 EXPLORATION_REQUIRED_FOR_AUTOMATION | SSRF_OR_SCOPE_VIOLATION`, `503 AI_PROVIDER_UNAVAILABLE`.

---

### 2.6 Approvals (`/approvals`)

| Method | Path | Fungsi | Auth |
|---|---|---|---|
| `GET` | `/approvals` | Daftar approval center (`?status=Pending Approval&project_id=...`) | `qa_engineer` |
| `POST` | `/test-plans/{planId}/approvals` | Mengajukan plan menjadi `Pending Approval` dengan `plan_hash` terkunci | `qa_engineer` |
| `GET` | `/approvals/{approvalId}` | Detail approval + `plan_snapshot` + riwayat perubahan | `qa_engineer` |
| `POST` | `/approvals/{approvalId}/approve` | Menyetujui rencana uji (FR-042) | `qa_engineer` |
| `POST` | `/approvals/{approvalId}/reject` | Menolak rencana uji (FR-043) | `qa_engineer` |

- **`POST /approvals/{approvalId}/approve`**
  - Request: `{"expected_plan_hash": "sha256...", "decision_note": "Scope dan rate limit sesuai otorisasi"}`
  - Response `200`: `{"id": "uuid", "status": "Approved", "plan_hash": "sha256...", "max_executions": 1, "expires_at": "<decided_at + 24h>"}`
  - Validasi: `409 Conflict` jika `expected_plan_hash != current_plan_hash` (mencegah race condition saat plan baru saja diedit) atau status bukan `Pending Approval`. TTL tetap **24 jam** dan kuota tetap **1 eksekusi**.

---

### 2.7 Executions & Real-Time SSE (`/executions`)

| Method | Path | Fungsi | Auth |
|---|---|---|---|
| `GET` | `/executions` | Riwayat pekerjaan eksekusi (`?project_id=...&module=...&status=...`) | `qa_engineer` |
| `POST` | `/approvals/{approvalId}/execute` | Memasukkan job ke antrean `execution_jobs` (hanya jika `Approved` & hash cocok) | `qa_engineer` |
| `POST` | `/executions/{executionId}/retry` | Membuat **attempt job baru** hanya jika job sebelumnya gagal infra **sebelum** menyentuh target (`target_contacted=false`) | `qa_engineer` |
| `GET` | `/executions/{executionId}` | Detail job (`attempt_number`, `target_contacted`, `parent_execution_id`) + `execution_results` | `qa_engineer` |
| `POST` | `/executions/{executionId}/cancel` | Membatalkan job `Queued` atau menghentikan paksa (`docker kill`) job `Running` | `qa_engineer` |
| `GET` | `/executions/{executionId}/events` | **SSE stream** status & progres real-time (NFR-007; route khusus tanpa `chimw.Timeout(30s)` global) | `qa_engineer` |
| `GET` | `/executions/{executionId}/live` | **WebSocket / SSE Live Browser Monitoring** (pre-masked JPEG frame `2–4 FPS`, step aktif, durasi, console logs) | `qa_engineer` |
| `GET` | `/executions/{executionId}/steps` | Daftar detail `test_case_executions` & `execution_step_results` | `qa_engineer` |
| `GET` | `/executions/{executionId}/turns` | *(Planned v1.4 — `ADR-017`)* Riwayat `autonomous_turns` (`turn_seq`, `turn_state`, `action_name`, `envelope_check_passed`, `observed_state_hash`) untuk audit loop otonom | `qa_engineer` |
| `GET` | `/executions/{executionId}/trace` | Stream/unduh arsip Playwright `trace.zip` terverifikasi SHA-256 & bebas symlink (`ADR-014`) | `qa_engineer` |

- **`POST /approvals/{approvalId}/execute`**
  - Request: `{}` (atau `{"idempotency_key": "uuid"}`)
  - Response `202 Accepted`: `{"execution_id": "uuid", "attempt_number": 1, "status": "Queued", "verified_plan_hash": "sha256..."}`
  - Validasi & Error: `403`/`409` jika `status != 'Approved'`, `expires_at <= now()`, `executions_used >= max_executions` (1), atau `plan_hash` berubah (`Invalidated`). Seluruh penolakan dicatat di `audit_logs`.

- **`POST /executions/{executionId}/retry`**
  - Request: `{"reason": "Container startup infra failure"}`
  - Response `202 Accepted`: `{"execution_id": "<new-uuid>", "parent_execution_id": "<old-uuid>", "attempt_number": 2, "status": "Queued"}`
  - Validasi & Error: `409 Conflict` (`TARGET_ALREADY_CONTACTED`) jika `target_contacted == true` (wajib approval baru), atau jika `status != 'Failed'`, `attempt_number >= 2`, atau approval sudah `Expired`/`Invalidated`. Setiap attempt dicatat di `audit_logs` dengan `execution_id` masing-masing.

#### Spesifikasi SSE (`GET /api/v1/executions/{executionId}/events`)
- Headers: `Content-Type: text/event-stream`, `Cache-Control: no-cache`, `Connection: keep-alive`.
- Mendukung `Last-Event-ID` untuk replay event terbaru saat browser reconnect.
- Jenis Event:
  - `event: status` → `data: {"execution_id":"...","status":"Running","phase":"playwright_exec","progress_pct":45,"timestamp":"..."}`
  - `event: log` → `data: {"line":"[SCN-001] Passed in 1420ms","level":"info","timestamp":"..."}`
  - `event: metric` → `data: {"passed":3,"failed":1,"findings_count":2}`
  - `event: completed` → `data: {"execution_id":"...","status":"Completed","outcome":"Failed","result_id":"..."}`
  - `event: heartbeat` → dikirim tiap 15 detik (`: keep-alive`).

---

### 2.8 Findings (`/projects/{projectId}/findings`, `/findings`)

| Method | Path | Fungsi | Auth |
|---|---|---|---|
| `GET` | `/projects/{projectId}/defects` | Daftar functional `defects` (`?status=...&priority=...`) | `qa_engineer` |
| `PATCH` | `/defects/{defectId}` | Update status triage defect | `qa_engineer` |
| `GET` | `/projects/{projectId}/security-findings` | Daftar dynamic `security_findings` (`?severity=...&tool_source=...`) | `qa_engineer` |
| `PATCH` | `/security-findings/{findingId}` | Update status/confidence (mis. `false_positive`, `mitigated`) | `qa_engineer` |
| `GET` | `/projects/{projectId}/source-audit-findings` | Daftar `source_audit_findings` (`?verdict=...&severity=...`) | `qa_engineer` |
| `PATCH` | `/source-audit-findings/{findingId}` | Update status triage temuan source code | `qa_engineer` |

---

### 2.9 Evidence (`/executions/{executionId}/evidence`, `/evidence/{evidenceId}`)

| Method | Path | Fungsi | Auth |
|---|---|---|---|
| `GET` | `/executions/{executionId}/evidence` | Daftar metadata artefak bukti (screenshot, video, log, report) | `qa_engineer` |
| `GET` | `/evidence/{evidenceId}/download` | Unduh/preview file bukti setelah verifikasi integritas SHA-256 | `qa_engineer` |

---

### 2.10 Reports (`/projects/{projectId}/reports`, `/reports`)

| Method | Path | Fungsi | Auth |
|---|---|---|---|
| `GET` | `/projects/{projectId}/reports` | Daftar consolidated reports | `qa_engineer` |
| `POST` | `/projects/{projectId}/reports` | Generate consolidated report menggabungkan hasil 1–3 modul (FR-052) | `qa_engineer` |
| `GET` | `/reports/{reportId}` | Detail report (defects & security findings tetap dalam seksi terpisah, FR-053) | `qa_engineer` |
| `GET` | `/reports/{reportId}/export` | Ekspor laporan (`?format=markdown\|json\|html\|pdf`) (FR-054); format `pdf` dirender oleh isolated Chromium container (`--network=none`) | `qa_engineer` |

---

### 2.11 Settings & Audit Logs (`/settings`, `/audit-logs`)

| Method | Path | Fungsi | Auth |
|---|---|---|---|
| `GET` | `/settings/ai-models` | Daftar `ai_model_configs` milik pemanggil (`owner_user_id == caller.ID`, API key dimask `****abcd`) | `qa_engineer` |
| `POST` | `/settings/ai-models` | Tambah provider Cloud AI pribadi (`openai`, `gemini`, `anthropic`, `deepseek`, `nvidia_build`, `openai_compat`) atau Local AI khusus Owner (`ollama`, `lmstudio`, `vllm`; ditolak `403` bagi non-Owner) | `qa_engineer` (`is_owner=true` untuk Local AI) |
| `PATCH` | `/settings/ai-models/{configId}` | Ubah model/endpoint/default/status/API key milik sendiri (`api_key` kosong mempertahankan key terenkripsi yang ada) | `qa_engineer` (Config Owner) |
| `DELETE` | `/settings/ai-models/{configId}` | Hapus konfigurasi AI provider milik sendiri (`204 No Content`) | `qa_engineer` (Config Owner) |
| `POST` | `/settings/ai-models/{configId}/test` | Uji autentikasi, model discovery, dan completion nyata terhadap provider milik sendiri serta simpan status tersanitasi | `qa_engineer` (Config Owner) |
| `GET` | `/settings/governance` | Baca policy global (TTL approval 24j, retensi evidence 30h, batas repo 100MB/15000 file, max concurrent workers) | `qa_engineer` |
| `PUT` | `/settings/governance` | Ubah konfigurasi batas operasional yang diizinkan (tanpa menurunkan guardrail wajib) | `qa_engineer` |
| `GET` | `/audit-logs` | Query riwayat `audit_logs` (`?project_id=...&event_type=...&from=...&to=...`) | `qa_engineer` |
