# SENTRIQ — Database Design (v1.4)

**Status:** Reconciled Pre-Implementation Baseline — System Design v1.4 *(Memperluas `ADR-014` dengan **`ADR-015`–`017`** dan **`WC-01`** secara forward-only mulai `00014+`; migrasi terpasang `00001`–`00013` tetap terkunci)*  
**Database Engine:** PostgreSQL 16 / 18 (kompatibel penuh dengan PostgreSQL 18.6 pada host dev dan `postgres:16-alpine`)  
**Cakupan Entitas:** `26+` tabel baseline (`00001`–`00013`) + rencana tabel v1.4 (`discovered_pages`, `interactive_elements`, `test_case_element_links`, `autonomous_turns`) pada migrasi forward-only `00014+`.

---

## 1. Entity Relationship Diagram (ERD)

```mermaid
erDiagram
    users ||--o{ projects : "creates (created_by)"
    users ||--o{ approvals : "decides"
    users ||--o{ ai_sessions : "initiates"
    users ||--o{ audit_logs : "performs (ON DELETE RESTRICT)"
    users ||--o{ test_cases : "authors_or_reviews"
    users ||--o{ test_case_executions : "triggers"

    projects ||--o{ project_targets : "has"
    projects ||--o{ test_email_providers : "configures"
    projects ||--o{ target_accounts : "stores_vault"
    projects ||--o{ explorations : "explores"
    projects ||--o{ features : "organizes"
    projects ||--o{ test_cases : "manages"
    projects ||--o{ test_plans : "bundles"
    projects ||--o{ execution_jobs : "owns"
    projects ||--o{ reports : "generates"
    projects ||--o{ ai_sessions : "scoped_to"

    project_targets ||--|| target_scopes : "governed_by"
    project_targets ||--o{ target_accounts : "authenticates_on"
    project_targets ||--o{ explorations : "explored_in"
    project_targets ||--o{ test_cases : "targeted_by"
    project_targets ||--o{ test_plans : "targeted_by"

    test_email_providers ||--o{ target_accounts : "verifies_otp_for"

    test_plans ||--o{ test_cases : "includes"
    test_plans ||--o{ approvals : "locked_by_plan_hash"
    test_plans ||--o{ execution_jobs : "executed_as"

    approvals ||--o{ execution_jobs : "authorizes (single-use)"

    execution_jobs ||--|| execution_results : "summarizes"
    execution_jobs ||--o| browser_sessions : "streams_live"
    execution_jobs ||--o| explorations : "executes_discovery"
    execution_jobs ||--o{ test_case_executions : "records_per_case"

    explorations ||--o{ exploration_observations : "captures"
    explorations ||--o{ features : "identifies"
    exploration_observations ||--o{ test_cases : "grounds_provenance"
    features ||--o{ test_cases : "categorizes"

    test_cases ||--o{ test_case_executions : "executed_many_times"
    test_case_executions ||--o{ execution_step_results : "logs_steps"

    execution_results ||--o{ evidence : "collects_sha256"
    execution_results ||--o{ defects : "logs_functional"
    execution_results ||--o{ security_findings : "logs_dast"
    execution_results ||--o{ source_audit_findings : "logs_sast"

    evidence ||--o{ exploration_observations : "supports_screenshot_or_dom"
    evidence ||--o{ execution_step_results : "supports_step_screenshot"

    ai_sessions ||--o{ ai_messages : "contains"
    ai_model_configs ||--o{ ai_sessions : "used_by"
```

### 1.2 Penjelasan Hubungan Antar Domain (Domain Relationship Architecture)

1. **Identitas Platform (`users`) vs. Identitas Target Pengujian (`target_accounts`):**
   - `users` hanya menyimpan akun pengguna platform SENTRIQ (`role = 'qa_engineer'`) dengan kebijakan isolasi `projects.created_by == current_user.id` dan `audit_logs.actor_id` (`ON DELETE RESTRICT`).
   - `target_accounts` dan `test_email_providers` sepenuhnya terpisah di bawah kepemilikan `projects` + `project_targets`, berisi akun uji sintetis maupun manual untuk aplikasi target yang dienkripsi AES-256-GCM + AAD. Tidak ada relasi login silang antara `target_accounts` dan `users`.
2. **Alur Grounded Discovery (`explorations` → `exploration_observations` → `features` → `test_cases`):**
   - Website exploration dijalankan oleh worker Playwright **setelah** melewati `test_plans` (`module = 'exploration'`) + `approvals` (`Approved`), menghasilkan baris `explorations` yang menaut ke `execution_jobs`.
   - Setiap elemen nyata yang diamati browser disimpan sebagai `exploration_observations` dengan referensi screenshot/DOM pada `evidence`.
   - `features` dan `test_cases` menaut ke `observation_id` (`source_type = 'observed'`). Jika AI mengusulkan skenario tambahan berbasis standar QA tanpa bukti DOM langsung, baris wajib ditandai `source_type = 'ai_recommended'` dan `review_status = 'ai_suggested'` sampai QA Engineer menyetujuinya (`approved`).
3. **Governance Lock (`test_plans` → `approvals` → `execution_jobs`):**
   - Seluruh eksekusi worker (`exploration`, `automation`, `auto_registration`, `security`, `source_audit`) hanya dapat masuk antrean `execution_jobs` melalui `approvals` berstatus `Approved`, TTL 24 jam, kuota `max_executions = 1`, dan `plan_hash` RFC 8785 yang mencakup `test_cases` terkait. Edit pada target, scope, plan, atau approved test case dalam plan meng-invalidate approval aktif secara atomik.
4. **Immutable Execution History & Deterministic Verdict (`execution_jobs` → `test_case_executions` → `execution_step_results` → `evidence`):**
   - `execution_jobs` melacak siklus runtime container (`attempt_number`, `target_contacted`) dan sesi streaming `browser_sessions`.
   - Setiap test case yang dijalankan menulis baris baru pada `test_case_executions` dan `execution_step_results` tanpa pernah menimpa eksekusi terdahulu. Status `PASS`/`FAIL`/`BLOCKED`/`SKIPPED`/`ERROR` ditetapkan mutlak oleh assertion engine deterministik, bukan AI.
   - `defects`, `security_findings`, dan `source_audit_findings` tetap terpisah ketat berdasarkan domain bukti.

---

## 2. Definisi Enum & Konvensi Global

- **Primary Key:** `UUID` (`gen_random_uuid()` / UUIDv7 aplikasi) untuk menghindari enumerasi ID pada API.
- **Timestamp:** `TIMESTAMPTZ NOT NULL DEFAULT NOW()`.
- **Soft Delete / Archive:** `projects` menggunakan `status` (`active`, `archived`) dan `archived_at` sesuai FR-004.
- **Pemisahan Ketat Temuan (PRD Bagian 9 & AC-016):** `defects`, `security_findings`, dan `source_audit_findings` berdiri sebagai 3 tabel terpisah karena perbedaan skema bukti, klasifikasi (`functional category` vs `CVSS/CWE/OWASP` vs `file_path/line/verdict`), dan alur tindak lanjut.

---

## 3. Spesifikasi Detail Tabel (26 Tabel Domain — ADR-014)

### 3.1 `users` (Core #1)
Menyimpan akun pengguna tunggal (`qa_engineer`).

| Kolom | Tipe Data | Constraint | Keterangan |
|---|---|---|---|
| `id` | `UUID` | `PK` | Identifier unik pengguna |
| `email` | `VARCHAR(255)` | `NOT NULL, UNIQUE` | Email login (case-insensitive via index) |
| `full_name` | `VARCHAR(150)` | `NOT NULL` | Nama lengkap |
| `password_hash` | `TEXT` | `NULL` | Argon2id hash (NFR-002); `NULL` saat status masih `invited` |
| `role` | `VARCHAR(32)` | `NOT NULL, CHECK (role = 'qa_engineer')` | Single role sesuai PRD v5 |
| `account_status` | `VARCHAR(20)` | `NOT NULL DEFAULT 'active', CHECK (account_status IN ('invited','active','disabled'))` | Mendukung CLI seed & invitation provisioning |
| `invited_by` | `UUID` | `FK -> users(id) ON DELETE SET NULL, NULL` | Pelaku provisioning akun tambahan |
| `invitation_token_hash` | `CHAR(64)` | `NULL` | SHA-256 token undangan sekali pakai |
| `invitation_expires_at` | `TIMESTAMPTZ` | `NULL` | TTL token undangan |
| `refresh_token_hash` | `CHAR(64)` | `NULL, CHECK (^[0-9a-f]{64}$)` | SHA-256 opaque refresh token yang sedang aktif |
| `refresh_token_expires_at` | `TIMESTAMPTZ` | `NULL` | Batas masa berlaku server-side refresh token (7 hari) |
| `token_version` | `INTEGER` | `NOT NULL DEFAULT 1` | Versi sesi untuk revokasi seketika access JWT saat logout/disable |
| `is_active` | `BOOLEAN` | `NOT NULL DEFAULT TRUE` | Status aktif akun |
| `last_login_at` | `TIMESTAMPTZ` | `NULL` | Waktu login terakhir |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |
| `updated_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |

- **Index:** `UNIQUE INDEX uq_users_email_lower ON users (LOWER(email))`, partial `uq_users_invitation_token_hash`, dan partial `uq_users_refresh_token_hash`.

---

### 3.2 `projects` (Core #2)
Menyimpan proyek pengujian QA Engineer.

| Kolom | Tipe Data | Constraint | Keterangan |
|---|---|---|---|
| `id` | `UUID` | `PK` | |
| `created_by` | `UUID` | `FK -> users(id) ON DELETE RESTRICT, NOT NULL` | Pemilik proyek |
| `name` | `VARCHAR(150)` | `NOT NULL` | Nama proyek |
| `description` | `TEXT` | `NOT NULL DEFAULT ''` | Deskripsi proyek |
| `status` | `VARCHAR(20)` | `NOT NULL, CHECK (status IN ('active','archived'))` | FR-004 |
| `archived_at` | `TIMESTAMPTZ` | `NULL` | |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |
| `updated_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |

- **Unique Constraint:** `UNIQUE (created_by, name)`.
- **Index:** `idx_projects_created_by_status (created_by, status)`.

---

### 3.3 `project_targets` (Core #3)
Menyimpan target website dan/atau GitHub repository dalam suatu proyek (FR-007 s.d. FR-012).

| Kolom | Tipe Data | Constraint | Keterangan |
|---|---|---|---|
| `id` | `UUID` | `PK` | |
| `project_id` | `UUID` | `FK -> projects(id) ON DELETE CASCADE, NOT NULL` | |
| `target_type` | `VARCHAR(20)` | `NOT NULL, CHECK (target_type IN ('web_url','github_repo'))` | Jenis target |
| `name` | `VARCHAR(150)` | `NOT NULL` | Label target |
| `web_url` | `TEXT` | `NULL` | URL terkanonisasi jika `web_url` |
| `repo_url` | `TEXT` | `NULL` | URL `https://github.com/owner/repo` jika `github_repo` |
| `default_branch` | `VARCHAR(120)` | `NULL` | Branch acuan (mis. `main`) |
| `authorization_status` | `VARCHAR(30)` | `NOT NULL, CHECK (authorization_status IN ('declared_authorized','pending_verification','revoked'))` | Pernyataan otorisasi target (FR-012) |
| `authorization_note` | `TEXT` | `NOT NULL DEFAULT ''` | Nomor surat/tiket/dasar otorisasi |
| `auth_config_encrypted` | `BYTEA` | `NULL` | Credential uji terenkripsi AES-256-GCM (login form/bearer/GitHub PAT read-only) |
| `auth_config_nonce` | `BYTEA` | `NULL` | Nonce GCM |
| `is_private_lab` | `BOOLEAN` | `NOT NULL DEFAULT FALSE` | Opt-in eksplisit untuk target Docker network khusus (`sentriq-lab-targets`) |
| `private_lab_endpoints` | `JSONB` | `NOT NULL DEFAULT '[]'` | Daftar eksplisit `[{"host":"...","ip":"...","port":3000}]` wajib jika `is_private_lab=true` |
| `validation_status` | `VARCHAR(20)` | `NOT NULL DEFAULT 'pending', CHECK (validation_status IN ('pending','valid','invalid'))` | Hasil validasi FR-011 |
| `last_validated_at` | `TIMESTAMPTZ` | `NULL` | |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |
| `updated_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |

- **Check Constraint:** `(target_type = 'web_url' AND web_url IS NOT NULL AND repo_url IS NULL) OR (target_type = 'github_repo' AND repo_url IS NOT NULL AND web_url IS NULL)`.
- **Index:** `idx_targets_project_id (project_id)`.

---

### 3.4 `target_scopes` (Core #4)
Batasan pengujian ketat per target (1-to-1 dengan `project_targets`). Perubahan pada tabel ini memicu invalidasi approval terkait.

| Kolom | Tipe Data | Constraint | Keterangan |
|---|---|---|---|
| `id` | `UUID` | `PK` | |
| `target_id` | `UUID` | `FK -> project_targets(id) ON DELETE CASCADE, NOT NULL, UNIQUE` | |
| `allowed_hosts` | `JSONB` | `NOT NULL DEFAULT '[]'` | Daftar host/port diizinkan |
| `include_paths` | `JSONB` | `NOT NULL DEFAULT '["/*"]'` | Prefix/regex path yang boleh diuji |
| `exclude_paths` | `JSONB` | `NOT NULL DEFAULT '[]'` | Endpoint terlarang (mis. `/logout`, `/delete`) |
| `allowed_methods` | `JSONB` | `NOT NULL DEFAULT '["GET","POST"]'` | Metode HTTP yang diizinkan |
| `allow_active_scan` | `BOOLEAN` | `NOT NULL DEFAULT FALSE` | Izin eksplisit active scan ZAP/Nuclei |
| `max_requests_per_sec` | `INTEGER` | `NOT NULL DEFAULT 10, CHECK (max_requests_per_sec BETWEEN 1 AND 100)` | Rate limit scanner |
| `max_crawl_depth` | `INTEGER` | `NOT NULL DEFAULT 3, CHECK (max_crawl_depth BETWEEN 1 AND 10)` | Batas kedalaman crawler |
| `repo_max_size_mb` | `INTEGER` | `NOT NULL DEFAULT 100, CHECK (repo_max_size_mb BETWEEN 1 AND 100)` | Batas ukuran archive repo maks 100 MB |
| `repo_max_extracted_mb` | `INTEGER` | `NOT NULL DEFAULT 250, CHECK (repo_max_extracted_mb BETWEEN 1 AND 250)` | Batas total hasil ekstraksi maks 250 MB (anti zip-bomb) |
| `repo_max_file_count` | `INTEGER` | `NOT NULL DEFAULT 15000, CHECK (repo_max_file_count BETWEEN 1 AND 15000)` | Batas jumlah file maks 15.000 |
| `repo_max_single_file_kb` | `INTEGER` | `NOT NULL DEFAULT 2048` | Batas ukuran per file individual (default 2 MB) |
| `repo_exclude_globs` | `JSONB` | `NOT NULL DEFAULT '["node_modules/**","vendor/**",".venv/**","dist/**","build/**",".git/**"]'` | Abaikan dependency, generated artifacts, binary besar, direktori tidak relevan |
| `privacy_level` | `VARCHAR(20)` | `NOT NULL DEFAULT 'standard', CHECK (privacy_level IN ('standard','confidential'))` | `confidential` memaksa Local AI only (NFR-014) |
| `allow_auto_register` | `BOOLEAN` | `NOT NULL DEFAULT FALSE` | Opt-in eksplisit sebelum worker boleh mengisi & mengirim form registrasi target (ADR-014) |
| `consent_policy` | `VARCHAR(30)` | `NOT NULL DEFAULT 'reject_all', CHECK (consent_policy IN ('reject_all','explicit_required_only'))` | Aturan penanganan checkbox consent / Terms of Service target |
| `updated_by` | `UUID` | `FK -> users(id) ON DELETE RESTRICT, NOT NULL` | |
| `updated_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |

---

### 3.5 `test_plans` (Core #5)
Rencana pengujian yang disusun AI atau QA Engineer untuk satu modul dan target tertentu.

| Kolom | Tipe Data | Constraint | Keterangan |
|---|---|---|---|
| `id` | `UUID` | `PK` | |
| `project_id` | `UUID` | `FK -> projects(id) ON DELETE CASCADE, NOT NULL` | |
| `target_id` | `UUID` | `FK -> project_targets(id) ON DELETE CASCADE, NOT NULL` | |
| `ai_session_id` | `UUID` | `FK -> ai_sessions(id) ON DELETE SET NULL, NULL` | Traceability AI (NFR-013) |
| `title` | `VARCHAR(200)` | `NOT NULL` | Judul rencana |
| `module` | `VARCHAR(20)` | `NOT NULL, CHECK (module IN ('exploration','automation','security','source_audit'))` | 4 modul eksekusi ber-approval (ADR-014 menambahkan `exploration`) |
| `scan_mode` | `VARCHAR(30)` | `NOT NULL, CHECK (scan_mode IN ('exploration','functional','auto_registration','passive','active','static_ai'))` *(direncanakan diperluas forward-only di `00014+` dengan `'autonomous_discovery','autonomous_testing','autonomous_hybrid'` sesuai `ADR-016`)* | Mode eksekusi terikat scope (`chk_test_plans_module_scan_mode`) |
| `tools` | `JSONB` | `NOT NULL` | Contoh: `["playwright"]`, `["zap","nuclei"]`, `["git_ro","semgrep","gitleaks","ai_audit"]` |
| `parameters` | `JSONB` | `NOT NULL DEFAULT '{}'` | Timeout, viewport, worker mode (`explore`/`execute_cases`/`register_account`), commit SHA pin, serta konfigurasi `autonomous_envelope` pada mode `autonomous_*` |
| `plan_hash` | `CHAR(64)` | `NOT NULL` | SHA-256 RFC 8785 (`schema_version = "1.2"` untuk static execution; `"1.3"` termasuk `autonomous_envelope` untuk autonomous execution) |
| `version` | `INTEGER` | `NOT NULL DEFAULT 1` | Bertambah tiap perubahan plan |
| `status` | `VARCHAR(20)` | `NOT NULL DEFAULT 'draft', CHECK (status IN ('draft','ready','archived'))` | Status dokumen rencana |
| `created_by` | `UUID` | `FK -> users(id) ON DELETE RESTRICT, NOT NULL` | |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |
| `updated_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |

- **Index:** `idx_test_plans_project_module (project_id, module)`, `idx_test_plans_plan_hash (plan_hash)`.

---

### 3.6 `test_cases` *(Menggantikan `test_scenarios` v1.1 — ADR-014)*
Menyatukan skenario pengujian QA Spreadsheet 12-kolom, langkah Playwright terstruktur, klasifikasi, provenance observasi, dan status review.

| Kolom | Tipe Data | Constraint | Keterangan |
|---|---|---|---|
| `id` | `UUID` | `PK` | |
| `project_id` | `UUID` | `FK -> projects(id) ON DELETE CASCADE, NOT NULL` | |
| `target_id` | `UUID` | `FK -> project_targets(id) ON DELETE CASCADE, NOT NULL` | |
| `feature_id` | `UUID` | `FK -> features(id) ON DELETE SET NULL, NULL` | Kolom *Feature (Scenario Name)* |
| `test_plan_id` | `UUID` | `FK -> test_plans(id) ON DELETE SET NULL, NULL` | Plan tempat test case dibundel untuk approval |
| `observation_id` | `UUID` | `FK -> exploration_observations(id) ON DELETE SET NULL, NULL` | Provenance observasi DOM/URL (wajib ada bila `source_type = 'observed'`) |
| `test_case_code` | `VARCHAR(40)` | `NOT NULL` | Identifier unik per proyek, mis. `TC-AUTH-001` |
| `classification` | `VARCHAR(20)` | `NOT NULL, CHECK (classification IN ('Positive','Negative','Boundary'))` *(direncanakan diperluas forward-only ke `'Edge Case'` di `00014+` sesuai `ADR-015`)* | Klasifikasi terpisah dari status eksekusi; dapat ditautkan ke banyak elemen via `test_case_element_links` |
| `title` | `VARCHAR(250)` | `NOT NULL` | Format `[Positive/Negative/Boundary/Edge Case] Deskripsi skenario` |
| `objective` | `TEXT` | `NOT NULL DEFAULT ''` | Tujuan skenario |
| `source_type` | `VARCHAR(24)` | `NOT NULL, CHECK (source_type IN ('observed','ai_recommended','manual'))` | Membedakan fakta observasi vs usulan AI vs input manual QA |
| `review_status` | `VARCHAR(20)` | `NOT NULL DEFAULT 'ai_suggested', CHECK (review_status IN ('ai_suggested','approved','rejected'))` | Wajib `approved` sebelum dapat dieksekusi |
| `priority` | `VARCHAR(20)` | `NOT NULL DEFAULT 'Medium', CHECK (priority IN ('Critical','High','Medium','Low'))` | Prioritas test case |
| `preconditions` | `TEXT` | `NOT NULL DEFAULT ''` | |
| `test_data` | `JSONB` | `NOT NULL DEFAULT '{}'` | Data uji non-secret atau referensi `target_account_id` |
| `steps` | `JSONB` | `NOT NULL DEFAULT '[]'` | Array langkah terstruktur (`action`, `target_locator`, `value_ref`, `expected`) |
| `expected_result` | `TEXT` | `NOT NULL` | Hasil yang diharapkan |
| `assertions` | `JSONB` | `NOT NULL DEFAULT '[]'` | Aturan assertion deterministik Playwright |
| `dependencies` | `JSONB` | `NOT NULL DEFAULT '[]'` | Daftar `test_case_code` prasyarat |
| `assignee_1` | `VARCHAR(120)` | `NOT NULL DEFAULT ''` | Kolom *Assignee 1* QA Spreadsheet |
| `assignee_2` | `VARCHAR(120)` | `NOT NULL DEFAULT ''` | Kolom *Assignee 2* QA Spreadsheet |
| `notes` | `TEXT` | `NOT NULL DEFAULT ''` | Kolom *NOTES* (referensi bug/catatan QA) |
| `is_enabled` | `BOOLEAN` | `NOT NULL DEFAULT TRUE` | |
| `order_index` | `INTEGER` | `NOT NULL DEFAULT 0` | |
| `latest_execution_status` | `VARCHAR(20)` | `NOT NULL DEFAULT 'NOT EXECUTED', CHECK (latest_execution_status IN ('NOT EXECUTED','QUEUED','RUNNING','PASS','FAIL','BLOCKED','SKIPPED','ERROR'))` | Status eksekusi terakhir (dihitung dari `test_case_executions`) |
| `latest_execution_case_id` | `UUID` | `NULL` | Ref `test_case_executions.id` terakhir untuk shortcut UI |
| `created_by` | `UUID` | `FK -> users(id) ON DELETE RESTRICT, NOT NULL` | |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |
| `updated_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |

- **Unique & Check Constraint:** `UNIQUE (project_id, test_case_code)`, `CHECK (source_type <> 'observed' OR observation_id IS NOT NULL)`.
- **Index:** `idx_test_cases_project_cls_status (project_id, classification, latest_execution_status)`, `idx_test_cases_plan_order (test_plan_id, order_index)`.

---

### 3.7 `approvals` (Core #7)
Gerbang persetujuan manusia sebelum eksekusi, terikat `plan_hash` (PRD 4.3 & 7.2).

| Kolom | Tipe Data | Constraint | Keterangan |
|---|---|---|---|
| `id` | `UUID` | `PK` | |
| `test_plan_id` | `UUID` | `FK -> test_plans(id) ON DELETE CASCADE, NOT NULL` | |
| `plan_version` | `INTEGER` | `NOT NULL` | Versi plan saat diajukan |
| `plan_hash` | `CHAR(64)` | `NOT NULL` | Hash kanonikal yang disetujui |
| `plan_snapshot` | `JSONB` | `NOT NULL` | Snapshot lengkap target + scope + tools + params saat approval |
| `status` | `VARCHAR(24)` | `NOT NULL, CHECK (status IN ('Draft','Pending Approval','Approved','Rejected','Invalidated','Expired'))` | Tepat sesuai PRD 7.2 |
| `requested_by` | `UUID` | `FK -> users(id) ON DELETE RESTRICT, NOT NULL` | |
| `decided_by` | `UUID` | `FK -> users(id) ON DELETE RESTRICT, NULL` | |
| `decision_note` | `TEXT` | `NOT NULL DEFAULT ''` | Alasan approve/reject/invalidation |
| `max_executions` | `INTEGER` | `NOT NULL DEFAULT 1, CHECK (max_executions = 1)` | Single-use: 1 approval berlaku untuk 1 eksekusi |
| `executions_used` | `INTEGER` | `NOT NULL DEFAULT 0` | Jumlah eksekusi terpakai (infra retry sebelum target disentuh memakai attempt baru yang tetap menaut ke approval ini jika kuota belum hangus) |
| `requested_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |
| `decided_at` | `TIMESTAMPTZ` | `NULL` | |
| `expires_at` | `TIMESTAMPTZ` | `NULL` | Tetap 24 jam setelah `Approved` (`decided_at + INTERVAL '24 hours'`) |
| `invalidated_at` | `TIMESTAMPTZ` | `NULL` | Diisi bila target/scope/plan berubah |

- **Index:** `idx_approvals_plan_status (test_plan_id, status)`, `idx_approvals_expires (status, expires_at)`.

---

### 3.8 `execution_jobs` (Core #8)
Antrean dan status runtime setiap pekerjaan pengujian di isolated Docker Worker.

| Kolom | Tipe Data | Constraint | Keterangan |
|---|---|---|---|
| `id` | `UUID` | `PK` | Sekaligus `execution_id` unik untuk setiap attempt |
| `parent_execution_id` | `UUID` | `FK -> execution_jobs(id) ON DELETE SET NULL, NULL` | Diisi jika job merupakan infra-error retry attempt dari job sebelumnya |
| `attempt_number` | `INTEGER` | `NOT NULL DEFAULT 1` | Nomor urut attempt (`1`, `2` hanya untuk zero-contact infra retry) |
| `project_id` | `UUID` | `FK -> projects(id) ON DELETE CASCADE, NOT NULL` | |
| `test_plan_id` | `UUID` | `FK -> test_plans(id) ON DELETE RESTRICT, NOT NULL` | |
| `approval_id` | `UUID` | `FK -> approvals(id) ON DELETE RESTRICT, NOT NULL` | Wajib ada (FR-044 / AC-013) |
| `verified_plan_hash` | `CHAR(64)` | `NOT NULL` | Hash hasil re-verifikasi Execution Manager sebelum spawn |
| `target_contacted` | `BOOLEAN` | `NOT NULL DEFAULT FALSE` | Dicatat `TRUE` oleh Egress Proxy begitu request pertama diteruskan ke target; penentu boleh/tidaknya infra-error retry |
| `module` | `VARCHAR(20)` | `NOT NULL, CHECK (module IN ('exploration','automation','security','source_audit'))` | |
| `worker_type` | `VARCHAR(30)` | `NOT NULL, CHECK (worker_type IN ('playwright','zap','nuclei','source_audit'))` | |
| `status` | `VARCHAR(20)` | `NOT NULL, CHECK (status IN ('Queued','Validating','Running','Collecting','Analyzing','Completed','Failed','TimedOut','Cancelled'))` | |
| `container_id` | `VARCHAR(128)` | `NULL` | Docker container ID sementara |
| `timeout_seconds` | `INTEGER` | `NOT NULL DEFAULT 600` | Batas waktu eksekusi |
| `resource_limits` | `JSONB` | `NOT NULL` | CPU, memory MB, PIDs limit *(tambahan `00011`: `frozen_test_cases`, `worker_id`, `last_heartbeat_at`, `failure_classification`; rencana `00014`: `autonomous_envelope JSONB NULL`)* |
| `error_message` | `TEXT` | `NULL` | Ringkasan error jika `Failed`/`TimedOut` |
| `triggered_by` | `UUID` | `FK -> users(id) ON DELETE RESTRICT, NOT NULL` | |
| `queued_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |
| `started_at` | `TIMESTAMPTZ` | `NULL` | |
| `finished_at` | `TIMESTAMPTZ` | `NULL` | |

- **Index:** `idx_exec_jobs_queue (status, queued_at)` untuk `SKIP LOCKED`, `idx_exec_jobs_project (project_id, queued_at DESC)`.

---

### 3.9 `execution_results` (Core #9)
Ringkasan hasil eksekusi dan analisis AI per `execution_job`.

| Kolom | Tipe Data | Constraint | Keterangan |
|---|---|---|---|
| `id` | `UUID` | `PK` | |
| `execution_job_id` | `UUID` | `FK -> execution_jobs(id) ON DELETE CASCADE, NOT NULL, UNIQUE` | 1-to-1 |
| `outcome` | `VARCHAR(20)` | `NOT NULL, CHECK (outcome IN ('Passed','Failed','Skipped','Error'))` *(rencana `00014` memperluas ke `'Blocked'` sesuai `WC-01` v1.1)* | Kategori hasil PRD 2.1 + job-level `Blocked` |
| `summary_metrics` | `JSONB` | `NOT NULL DEFAULT '{}'` | `passed`, `failed`, `skipped`, `error`, `findings_by_severity` |
| `raw_output_ref` | `TEXT` | `NULL` | Path relative output JSON mentah worker |
| `ai_analysis_session_id` | `UUID` | `FK -> ai_sessions(id) ON DELETE SET NULL, NULL` | Sesi AI yang menganalisis hasil |
| `ai_summary` | `TEXT` | `NOT NULL DEFAULT ''` | Ringkasan analisis AI berbasis evidence |
| `duration_ms` | `BIGINT` | `NOT NULL DEFAULT 0` | |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |

---

### 3.10 `defects` (Core #10)
Temuan masalah **fungsional** dari Automation Testing (terpisah dari vulnerability).

| Kolom | Tipe Data | Constraint | Keterangan |
|---|---|---|---|
| `id` | `UUID` | `PK` | |
| `project_id` | `UUID` | `FK -> projects(id) ON DELETE CASCADE, NOT NULL` | |
| `execution_result_id` | `UUID` | `FK -> execution_results(id) ON DELETE CASCADE, NOT NULL` | |
| `test_case_id` | `UUID` | `FK -> test_cases(id) ON DELETE SET NULL, NULL` | Tautan ke QA test case yang gagal |
| `test_case_execution_id` | `UUID` | `FK -> test_case_executions(id) ON DELETE SET NULL, NULL` | Riwayat eksekusi spesifik pemicu defect |
| `execution_step_result_id` | `UUID` | `FK -> execution_step_results(id) ON DELETE SET NULL, NULL` | Langkah spesifik yang gagal |
| `title` | `VARCHAR(250)` | `NOT NULL` | |
| `description` | `TEXT` | `NOT NULL` | |
| `defect_type` | `VARCHAR(30)` | `NOT NULL, CHECK (defect_type IN ('ui','navigation','form','validation','api','assertion','runtime_error'))` | |
| `priority` | `VARCHAR(20)` | `NOT NULL, CHECK (priority IN ('Blocker','High','Medium','Low'))` | Klasifikasi defect (berbeda dari security severity) |
| `expected_behavior` | `TEXT` | `NOT NULL DEFAULT ''` | |
| `actual_behavior` | `TEXT` | `NOT NULL DEFAULT ''` | |
| `step_index` | `INTEGER` | `NULL` | Nomor langkah yang gagal |
| `status` | `VARCHAR(20)` | `NOT NULL DEFAULT 'open', CHECK (status IN ('open','triaged','resolved','false_positive'))` | |
| `ai_recommendation` | `TEXT` | `NOT NULL DEFAULT ''` | Rekomendasi perbaikan AI |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |
| `updated_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |

- **Index:** `idx_defects_project_status (project_id, status)`.

---

### 3.11 `security_findings` (Core #11)
Temuan potensi **vulnerability keamanan dinamis** dari OWASP ZAP dan Nuclei.

| Kolom | Tipe Data | Constraint | Keterangan |
|---|---|---|---|
| `id` | `UUID` | `PK` | |
| `project_id` | `UUID` | `FK -> projects(id) ON DELETE CASCADE, NOT NULL` | |
| `execution_result_id` | `UUID` | `FK -> execution_results(id) ON DELETE CASCADE, NOT NULL` | |
| `tool_source` | `VARCHAR(20)` | `NOT NULL, CHECK (tool_source IN ('zap','nuclei'))` | |
| `rule_or_template_id` | `VARCHAR(150)` | `NOT NULL` | ZAP Plugin ID / Nuclei Template ID |
| `title` | `VARCHAR(250)` | `NOT NULL` | |
| `description` | `TEXT` | `NOT NULL` | |
| `severity` | `VARCHAR(20)` | `NOT NULL, CHECK (severity IN ('Critical','High','Medium','Low','Informational'))` | Tepat sesuai PRD 2.2 |
| `confidence` | `VARCHAR(20)` | `NOT NULL, CHECK (confidence IN ('Confirmed','High','Medium','Low','FalsePositive'))` | Mitigasi false positive |
| `cwe_id` | `VARCHAR(30)` | `NULL` | Mis. `CWE-79` |
| `owasp_category` | `VARCHAR(60)` | `NULL` | Mis. `A03:2021-Injection` |
| `affected_url` | `TEXT` | `NOT NULL` | Endpoint terdampak |
| `http_method` | `VARCHAR(16)` | `NULL` | |
| `affected_parameter` | `VARCHAR(150)` | `NULL` | |
| `evidence_snippet` | `TEXT` | `NOT NULL DEFAULT ''` | Potongan respons/payload ter-redact |
| `remediation` | `TEXT` | `NOT NULL DEFAULT ''` | Rekomendasi mitigasi |
| `fingerprint` | `CHAR(64)` | `NOT NULL` | Deduplikasi temuan berulang |
| `status` | `VARCHAR(24)` | `NOT NULL DEFAULT 'open', CHECK (status IN ('open','confirmed','mitigated','accepted_risk','false_positive'))` | |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |
| `updated_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |

- **Index:** `idx_sec_findings_project_sev (project_id, severity)`, `idx_sec_findings_fingerprint (project_id, fingerprint)`.

---

### 3.12 `source_audit_findings` (Core #12)
Temuan audit **source code** dari GitHub repository (mengadopsi disiplin bukti & `verdict` Cloudflare Security Audit Skill).

| Kolom | Tipe Data | Constraint | Keterangan |
|---|---|---|---|
| `id` | `UUID` | `PK` | |
| `project_id` | `UUID` | `FK -> projects(id) ON DELETE CASCADE, NOT NULL` | |
| `execution_result_id` | `UUID` | `FK -> execution_results(id) ON DELETE CASCADE, NOT NULL` | |
| `commit_sha` | `CHAR(40)` | `NOT NULL` | Commit yang diaudit |
| `analyzer_source` | `VARCHAR(40)` | `NOT NULL` | Mis. `semgrep`, `gitleaks`, `ai_audit_hybrid` |
| `finding_category` | `VARCHAR(40)` | `NOT NULL, CHECK (finding_category IN ('risky_pattern','security_config','hardcoded_secret','dependency_risk','boundary_violation'))` | PRD 2.3 |
| `verdict` | `VARCHAR(24)` | `NOT NULL, CHECK (verdict IN ('confirmed','needs_validation','rejected'))` | PRD 2.3: AI dilarang klaim confirmed tanpa bukti |
| `severity` | `VARCHAR(20)` | `NULL, CHECK (severity IS NULL OR severity IN ('Critical','High','Medium','Low','Informational'))` | `NULL` wajib untuk `needs_validation` |
| `title` | `VARCHAR(250)` | `NOT NULL` | |
| `rationale` | `TEXT` | `NOT NULL` | Alasan & trust boundary yang dilanggar |
| `file_path` | `TEXT` | `NOT NULL` | Path relatif dari root repo (FR-039) |
| `line_start` | `INTEGER` | `NULL` | Baris awal jika tersedia |
| `line_end` | `INTEGER` | `NULL` | Baris akhir |
| `code_snippet_redacted` | `TEXT` | `NOT NULL DEFAULT ''` | Cuplikan kode (secret wajib di-mask!) |
| `remediation` | `TEXT` | `NOT NULL DEFAULT ''` | Rekomendasi perbaikan spesifik |
| `fingerprint` | `VARCHAR(255)` | `NOT NULL` | Fingerprint stabil berbasis sumber |
| `status` | `VARCHAR(24)` | `NOT NULL DEFAULT 'open', CHECK (status IN ('open','triaged','resolved','false_positive'))` | |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |
| `updated_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |

- **Index:** `idx_src_findings_project_verdict (project_id, verdict, severity)`.

---

### 3.13 `evidence` (Core #13)
Metadata seluruh artefak bukti (screenshot, video, log, ZAP/Nuclei output, static scan report) dengan integritas SHA-256.

| Kolom | Tipe Data | Constraint | Keterangan |
|---|---|---|---|
| `id` | `UUID` | `PK` | |
| `execution_result_id` | `UUID` | `FK -> execution_results(id) ON DELETE CASCADE, NOT NULL` | |
| `evidence_type` | `VARCHAR(30)` | `NOT NULL, CHECK (evidence_type IN ('screenshot','video','console_log','network_har','execution_log','playwright_trace','dom_snapshot','exploration_log','zap_report','nuclei_jsonl','static_scan_json','audit_ledger'))` | Diperluas ADR-014 (`playwright_trace`, `dom_snapshot`, `exploration_log`) |
| `file_name` | `VARCHAR(255)` | `NOT NULL` | Nama file bersih tanpa path traversal |
| `storage_path` | `TEXT` | `NOT NULL` | Path relatif dari root Evidence Storage |
| `mime_type` | `VARCHAR(120)` | `NOT NULL` | |
| `size_bytes` | `BIGINT` | `NOT NULL` | |
| `sha256_digest` | `CHAR(64)` | `NOT NULL` | Hash integritas file |
| `related_finding_type` | `VARCHAR(30)` | `NULL, CHECK (related_finding_type IN ('defect','security_finding','source_audit_finding'))` | Tautan opsional ke temuan spesifik |
| `related_finding_id` | `UUID` | `NULL` | Polymorphic ref terverifikasi di app layer |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |

- **Index:** `idx_evidence_result (execution_result_id)`, `idx_evidence_finding (related_finding_type, related_finding_id)`.

---

### 3.14 `ai_sessions` (Core #14) + `ai_messages` (Supporting #1)
Menyimpan riwayat interaksi QA Engineer / pipeline dengan AI Orchestrator.

**`ai_sessions`:**

| Kolom | Tipe Data | Constraint | Keterangan |
|---|---|---|---|
| `id` | `UUID` | `PK` | |
| `project_id` | `UUID` | `FK -> projects(id) ON DELETE CASCADE, NULL` | Nullable untuk sesi umum |
| `user_id` | `UUID` | `FK -> users(id) ON DELETE RESTRICT, NOT NULL` | |
| `model_config_id` | `UUID` | `FK (model_config_id, user_id) -> ai_model_configs(id, owner_user_id) ON DELETE SET NULL (model_config_id), NULL` | Config default sesi (dijamin milik user yang sama oleh composite FK `fk_ai_sessions_model_same_owner`) |
| `session_purpose` | `VARCHAR(40)` | `NOT NULL, CHECK (session_purpose IN ('assistant_chat','test_planning','result_analysis','source_audit','report_generation'))` | |
| `title` | `VARCHAR(200)` | `NOT NULL` | |
| `privacy_mode` | `VARCHAR(20)` | `NOT NULL DEFAULT 'standard', CHECK (privacy_mode IN ('standard','local_only'))` | |
| `total_tokens_in` | `BIGINT` | `NOT NULL DEFAULT 0` | |
| `total_tokens_out` | `BIGINT` | `NOT NULL DEFAULT 0` | |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |
| `updated_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |

**`ai_messages` (Supporting #1):**

| Kolom | Tipe Data | Constraint | Keterangan |
|---|---|---|---|
| `id` | `UUID` | `PK` | |
| `session_id` | `UUID` | `FK -> ai_sessions(id) ON DELETE CASCADE, NOT NULL` | |
| `role` | `VARCHAR(20)` | `NOT NULL, CHECK (role IN ('user','assistant','system','agent'))` | |
| `agent_name` | `VARCHAR(40)` | `NULL` | `orchestrator`, `qa_agent`, `automation_agent`, `security_agent`, `source_audit_agent`, `reporting_agent` |
| `provider_used` | `VARCHAR(40)` | `NULL` | `cloud_gemini`, `cloud_openai`, `local_ollama`, dll. |
| `model_used` | `VARCHAR(100)` | `NULL` | Contoh: `qwen3:4b`, `gemini-2.5-pro` |
| `content` | `TEXT` | `NOT NULL` | Isi pesan (sudah ter-redact dari secret) |
| `structured_payload` | `JSONB` | `NULL` | JSON output agent jika ada |
| `referenced_evidence_ids` | `JSONB` | `NOT NULL DEFAULT '[]'` | NFR-013 traceability |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |

- **Index:** `idx_ai_messages_session_time (session_id, created_at)`.

---

### 3.15 `ai_model_configs` (Core #15 — BYOAI Per-User & Owner-Only Local AI)
Konfigurasi provider Cloud AI per pengguna dan Local AI khusus Deployment Owner (`users.is_owner = TRUE`), terenkripsi AES-256-GCM dengan AAD `ai_model_configs:<id>:<owner_user_id>` (migrasi `00008`).

| Kolom | Tipe Data | Constraint | Keterangan |
|---|---|---|---|
| `id` | `UUID` | `PK` | |
| `owner_user_id` | `UUID` | `FK -> users(id) ON DELETE RESTRICT, NOT NULL` | Pemilik konfigurasi (tidak pernah diekspos di response API) |
| `name` | `VARCHAR(100)` | `NOT NULL, UNIQUE (owner_user_id, name)` | Nama profil unik per user (`uq_ai_model_configs_owner_name`) |
| `provider_type` | `VARCHAR(20)` | `NOT NULL, CHECK (provider_type IN ('cloud','local'))` | Trigger `trg_ai_model_configs_local_owner_only` menolak `'local'` bila pemilik bukan `is_owner = TRUE` |
| `adapter_kind` | `VARCHAR(40)` | `NOT NULL, CHECK (adapter_kind IN ('gemini','openai','anthropic','deepseek','nvidia_build','openai_compat','ollama','lmstudio','vllm'))` | Konsistensi kategori dijaga `chk_ai_model_configs_kind_type` |
| `base_url` | `TEXT` | `NOT NULL` | Cloud: wajib HTTPS publik; Local: wajib dalam `SENTRIQ_LOCAL_AI_ALLOWED_ENDPOINTS` |
| `model_id` | `VARCHAR(120)` | `NOT NULL` | Mis. `qwen2.5-coder:3b`, `gpt-4o-mini`, `meta/llama-3.3-70b-instruct` |
| `api_key_encrypted` | `BYTEA` | `NULL` | Terenkripsi AES-256-GCM + AAD `ai_model_configs:<id>:<owner_user_id>` |
| `api_key_nonce` | `BYTEA` | `NULL` | Nonce acak 12 byte (`chk_ai_model_configs_key_triplet`) |
| `api_key_masked` | `VARCHAR(32)` | `NULL` | Mask non-reversibel (`****abcd`) |
| `max_context_tokens` | `INTEGER` | `NOT NULL DEFAULT 8192, CHECK (BETWEEN 512 AND 2000000)` | |
| `temperature` | `NUMERIC(3,2)` | `NULL, CHECK (temperature BETWEEN 0 AND 2)` | |
| `routing_tasks` | `JSONB` | `NOT NULL DEFAULT '[]'` | Tugas yang diizinkan memakai model ini |
| `connection_status` | `VARCHAR(30)` | `NOT NULL DEFAULT 'not_tested'` | `not_tested`, `connected`, `auth_failed`, `invalid_model`, `timeout`, `unavailable`, `config_invalid` |
| `last_latency_ms` | `INTEGER` | `NULL, CHECK (last_latency_ms >= 0)` | Latensi uji koneksi terakhir |
| `last_error` | `TEXT` | `NULL` | Pesan diagnostik yang sudah disanitasi dari secret |
| `last_tested_at` | `TIMESTAMPTZ` | `NULL` | Timestamp uji koneksi terakhir |
| `is_default` | `BOOLEAN` | `NOT NULL DEFAULT FALSE` | Maksimal satu default per user (`uq_ai_model_configs_owner_default`) |
| `is_enabled` | `BOOLEAN` | `NOT NULL DEFAULT TRUE` | |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |
| `updated_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |

---

### 3.16 `audit_logs` (Core #16)
Catatan aktivitas sistem yang tidak boleh diubah (*append-only*, NFR-006 & FR-047).

| Kolom | Tipe Data | Constraint | Keterangan |
|---|---|---|---|
| `id` | `BIGSERIAL` | `PK` | Urutan sekuensial ketat |
| `actor_id` | `UUID` | `FK -> users(id) ON DELETE RESTRICT, NULL` | `NULL` untuk background system action; `ON DELETE RESTRICT` mencegah mutasi implisit `SET NULL` pada baris append-only & menjaga integritas `entry_hash` (akun dinonaktifkan via `account_status = 'disabled'`) |
| `actor_ip` | `INET` | `NULL` | IP klien |
| `event_type` | `VARCHAR(80)` | `NOT NULL` | Mis. `auth.login`, `approval.approved`, `approval.invalidated`, `execution.started`, `execution.blocked_no_approval` |
| `entity_type` | `VARCHAR(40)` | `NOT NULL` | Nama tabel/resource |
| `entity_id` | `VARCHAR(64)` | `NOT NULL` | UUID/ID resource |
| `project_id` | `UUID` | `NULL` | Filter audit per proyek |
| `metadata` | `JSONB` | `NOT NULL DEFAULT '{}'` | Detail non-secret (e.g., `plan_hash`, `reason`) |
| `prev_hash` | `CHAR(64)` | `NULL` | Opsional hash-chain integritas log |
| `entry_hash` | `CHAR(64)` | `NOT NULL` | SHA-256 record + `prev_hash` |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |

- **Proteksi DB:** Role aplikasi PostgreSQL hanya diberi `INSERT` dan `SELECT` pada `audit_logs` (tanpa `UPDATE` / `DELETE`).
- **Index:** `idx_audit_project_time (project_id, created_at DESC)`, `idx_audit_event_time (event_type, created_at DESC)`.

---

### 3.17 `reports` (Supporting #2 — PRD Bagian 9 & FR-052/054)
Menyimpan consolidated report snapshot hasil gabungan dari ketiga modul.

| Kolom | Tipe Data | Constraint | Keterangan |
|---|---|---|---|
| `id` | `UUID` | `PK` | |
| `project_id` | `UUID` | `FK -> projects(id) ON DELETE CASCADE, NOT NULL` | |
| `title` | `VARCHAR(200)` | `NOT NULL` | |
| `included_execution_ids` | `JSONB` | `NOT NULL` | Daftar `execution_jobs.id` yang digabungkan |
| `summary_stats` | `JSONB` | `NOT NULL` | Total passed/failed, total defects, total security findings, total source findings |
| `executive_summary` | `TEXT` | `NOT NULL DEFAULT ''` | Dihasilkan `Reporting Agent` |
| `report_body_markdown` | `TEXT` | `NOT NULL` | Konten terstruktur lengkap |
| `ai_session_id` | `UUID` | `FK -> ai_sessions(id) ON DELETE SET NULL, NULL` | |
| `generated_by` | `UUID` | `FK -> users(id) ON DELETE RESTRICT, NOT NULL` | |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |

- **Index:** `idx_reports_project_time (project_id, created_at DESC)`.

---

### 3.18 `test_email_providers` *(Domain v1.2 — ADR-014)*
Konfigurasi provider email/OTP testing terotorisasi per proyek (mis. Mailpit/Mailhog lab atau webhook sandbox).

| Kolom | Tipe Data | Constraint | Keterangan |
|---|---|---|---|
| `id` | `UUID` | `PK` | |
| `project_id` | `UUID` | `FK -> projects(id) ON DELETE CASCADE, NOT NULL` | |
| `name` | `VARCHAR(120)` | `NOT NULL` | Label provider sandbox |
| `provider_kind` | `VARCHAR(30)` | `NOT NULL, CHECK (provider_kind IN ('mailpit','mailhog','sandbox_webhook'))` | Hanya provider testing resmi (dilarang inbox umum arbitrer) |
| `endpoint_url` | `TEXT` | `NOT NULL` | URL tervalidasi anti-SSRF / `sentriq-lab-targets` |
| `credentials_encrypted` | `BYTEA` | `NULL` | API key / bearer token terenkripsi AES-256-GCM + AAD (`test_email_providers:<id>:<project_id>`) |
| `credentials_nonce` | `BYTEA` | `NULL` | Nonce 96-bit |
| `credentials_masked` | `VARCHAR(32)` | `NULL` | Mask non-reversibel (`****abcd`, migrasi `00007`) |
| `is_private_lab` | `BOOLEAN` | `NOT NULL DEFAULT FALSE` | Opt-in endpoint sandbox di `sentriq-lab-targets` (`00007`) |
| `private_lab_endpoints` | `JSONB` | `NOT NULL DEFAULT '[]'` | Pinning eksplisit `host/ip/port` saat `is_private_lab=true` (`00007`) |
| `is_enabled` | `BOOLEAN` | `NOT NULL DEFAULT TRUE` | |
| `connection_status` | `VARCHAR(24)` | `NOT NULL DEFAULT 'untested'` | `untested`, `connected`, `auth_failed`, `timeout`, `unreachable`, `invalid_response` (`00007`) |
| `last_latency_ms` | `INTEGER` | `NULL` | Latensi uji koneksi nyata (`00007`) |
| `last_error` | `TEXT` | `NULL` | Pesan error tersanitasi (`00007`) |
| `last_tested_at` | `TIMESTAMPTZ` | `NULL` | Waktu uji koneksi terakhir (`00007`) |
| `created_by` | `UUID` | `FK -> users(id) ON DELETE RESTRICT, NOT NULL` | |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |
| `updated_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |

---

### 3.19 `target_accounts` *(Domain v1.2 — ADR-014)*
Akun uji khusus untuk **target website**, terisolasi total dari tabel `users` platform SENTRIQ.

| Kolom | Tipe Data | Constraint | Keterangan |
|---|---|---|---|
| `id` | `UUID` | `PK` | |
| `project_id` | `UUID` | `FK -> projects(id) ON DELETE CASCADE, NOT NULL` | |
| `target_id` | `UUID` | `FK -> project_targets(id) ON DELETE CASCADE, NOT NULL` | |
| `email_provider_id` | `UUID` | `FK -> test_email_providers(id) ON DELETE SET NULL, NULL` | Provider OTP jika registrasi butuh verifikasi email |
| `created_by_execution_id` | `UUID` | `NULL` | Ref opsional ke `execution_jobs.id` pemicu auto-register (FK ditambahkan di migrasi `00008`) |
| `account_label` | `VARCHAR(120)` | `NOT NULL` | Mis. `checkout_buyer_01` |
| `username` | `VARCHAR(150)` | `NULL` | |
| `email` | `VARCHAR(255)` | `NOT NULL` | Email akun uji target |
| `password_encrypted` | `BYTEA` | `NOT NULL` | Enkripsi AES-256-GCM + AAD (`target_accounts:<id>:<project_id>`) |
| `password_nonce` | `BYTEA` | `NOT NULL` | Nonce 96-bit |
| `profile_data_encrypted` | `BYTEA` | `NULL` | Atribut profil sintetis terenkripsi |
| `profile_data_nonce` | `BYTEA` | `NULL` | Nonce 96-bit |
| `account_origin` | `VARCHAR(24)` | `NOT NULL, CHECK (account_origin IN ('manual','auto_registered'))` | |
| `registration_status` | `VARCHAR(24)` | `NOT NULL DEFAULT 'pending', CHECK (registration_status IN ('pending','verified','login_verified','blocked','revoked'))` | Akun gagal/CAPTCHA tidak pernah dianggap terverifikasi |
| `blocked_reason` | `TEXT` | `NULL` | Diisi bila form terhalang CAPTCHA, OTP tidak tersedia, atau consent ditolak |
| `created_by` | `UUID` | `FK -> users(id) ON DELETE RESTRICT, NOT NULL` | |
| `revoked_at` | `TIMESTAMPTZ` | `NULL` | |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |
| `updated_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |

- **Index:** `idx_target_accounts_target_status (target_id, registration_status)`.

---

### 3.20 `explorations` *(Domain v1.2 — ADR-014)*
Menyimpan sesi eksplorasi website nyata oleh Playwright Explorer di bawah `execution_jobs` ber-approval.

| Kolom | Tipe Data | Constraint | Keterangan |
|---|---|---|---|
| `id` | `UUID` | `PK` | |
| `project_id` | `UUID` | `FK -> projects(id) ON DELETE CASCADE, NOT NULL` | |
| `target_id` | `UUID` | `FK -> project_targets(id) ON DELETE CASCADE, NOT NULL` | |
| `execution_job_id` | `UUID` | `FK -> execution_jobs(id) ON DELETE CASCADE, NOT NULL, UNIQUE` | Mengikat eksplorasi ke `approvals` |
| `status` | `VARCHAR(20)` | `NOT NULL, CHECK (status IN ('QUEUED','RUNNING','COMPLETED','BLOCKED','FAILED'))` | |
| `pages_visited` | `INTEGER` | `NOT NULL DEFAULT 0` | |
| `forms_detected` | `INTEGER` | `NOT NULL DEFAULT 0` | |
| `summary` | `TEXT` | `NOT NULL DEFAULT ''` | Ringkasan faktual hasil eksplorasi |
| `blocked_reason` | `TEXT` | `NULL` | Alasan jika target unreachable/CAPTCHA/auth barrier |
| `created_by` | `UUID` | `FK -> users(id) ON DELETE RESTRICT, NOT NULL` | |
| `started_at` | `TIMESTAMPTZ` | `NULL` | |
| `finished_at` | `TIMESTAMPTZ` | `NULL` | |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |

---

### 3.21 `exploration_observations` *(Domain v1.2 — ADR-014)*
Bukti observasi aktual DOM/route/form hasil Playwright Explorer sebagai *grounding* AI test case generation.

| Kolom | Tipe Data | Constraint | Keterangan |
|---|---|---|---|
| `id` | `UUID` | `PK` | |
| `exploration_id` | `UUID` | `FK -> explorations(id) ON DELETE CASCADE, NOT NULL` | |
| `observation_type` | `VARCHAR(30)` | `NOT NULL, CHECK (observation_type IN ('route','nav','form','auth_flow','register_flow','validation','interactive_element','barrier'))` | |
| `observed_url` | `TEXT` | `NOT NULL` | URL faktual saat observasi |
| `page_title` | `VARCHAR(250)` | `NOT NULL DEFAULT ''` | |
| `dom_selector_candidates` | `JSONB` | `NOT NULL DEFAULT '[]'` | Locator terverifikasi (`data-testid`, role, CSS) |
| `form_fields` | `JSONB` | `NOT NULL DEFAULT '[]'` | Tipe input, required/validation attributes |
| `observation_notes` | `TEXT` | `NOT NULL DEFAULT ''` | Fakta error message/redirect/loading state |
| `screenshot_evidence_id` | `UUID` | `FK -> evidence(id) ON DELETE SET NULL, NULL` | Bukti visual observasi |
| `dom_snapshot_evidence_id` | `UUID` | `FK -> evidence(id) ON DELETE SET NULL, NULL` | Referensi DOM snapshot ter-redact |
| `observed_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |

- **Index:** `idx_observations_exploration_type (exploration_id, observation_type)`.

---

### 3.22 `features` *(Domain v1.2 — ADR-014)*
Pengelompokan modul/fitur target untuk kolom *Feature (Scenario Name)* pada QA Spreadsheet.

| Kolom | Tipe Data | Constraint | Keterangan |
|---|---|---|---|
| `id` | `UUID` | `PK` | |
| `project_id` | `UUID` | `FK -> projects(id) ON DELETE CASCADE, NOT NULL` | |
| `exploration_id` | `UUID` | `FK -> explorations(id) ON DELETE SET NULL, NULL` | |
| `source_observation_id` | `UUID` | `FK -> exploration_observations(id) ON DELETE SET NULL, NULL` | |
| `name` | `VARCHAR(150)` | `NOT NULL` | Mis. `Authentication`, `Checkout Cart` |
| `description` | `TEXT` | `NOT NULL DEFAULT ''` | |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |
| `updated_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |

- **Unique Constraint:** `UNIQUE (project_id, name)`.

---

### 3.23 `test_case_executions` *(Domain v1.2 — ADR-014)*
Riwayat eksekusi **immutable** per test case (`execution_job_id` × `test_case_id`). Re-run selalu menambah baris baru tanpa menimpa riwayat terdahulu.

| Kolom | Tipe Data | Constraint | Keterangan |
|---|---|---|---|
| `id` | `UUID` | `PK` | |
| `execution_job_id` | `UUID` | `FK -> execution_jobs(id) ON DELETE CASCADE, NOT NULL` | |
| `test_case_id` | `UUID` | `FK -> test_cases(id) ON DELETE CASCADE, NOT NULL` | |
| `status` | `VARCHAR(20)` | `NOT NULL, CHECK (status IN ('QUEUED','RUNNING','PASS','FAIL','BLOCKED','SKIPPED','ERROR'))` | Ditetapkan deterministik oleh Playwright assertion engine |
| `actual_result` | `TEXT` | `NOT NULL DEFAULT ''` | Hasil aktual observasi runtime (kolom *Actual Result*) |
| `expected_result` | `TEXT` | `NOT NULL` | Snapshot expected result saat eksekusi |
| `assertion_summary` | `JSONB` | `NOT NULL DEFAULT '{}'` | Ringkasan passed/failed assertions deterministik |
| `browser_version` | `VARCHAR(120)` | `NOT NULL DEFAULT ''` | |
| `os_environment` | `VARCHAR(120)` | `NOT NULL DEFAULT ''` | |
| `duration_ms` | `BIGINT` | `NOT NULL DEFAULT 0` | |
| `triggered_by` | `UUID` | `FK -> users(id) ON DELETE RESTRICT, NOT NULL` | |
| `started_at` | `TIMESTAMPTZ` | `NULL` | |
| `finished_at` | `TIMESTAMPTZ` | `NULL` | |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |

- **Index:** `idx_tc_exec_case_time (test_case_id, created_at DESC)`, `idx_tc_exec_job (execution_job_id)`.

---

### 3.24 `execution_step_results` *(Domain v1.2 — ADR-014)*
Rekaman langkah demi langkah di dalam setiap `test_case_executions`.

| Kolom | Tipe Data | Constraint | Keterangan |
|---|---|---|---|
| `id` | `UUID` | `PK` | |
| `test_case_execution_id` | `UUID` | `FK -> test_case_executions(id) ON DELETE CASCADE, NOT NULL` | |
| `step_index` | `INTEGER` | `NOT NULL` | Urutan langkah (`1..N`) |
| `action` | `VARCHAR(40)` | `NOT NULL` | `goto`, `click`, `fill`, `assert_visible`, dll. |
| `target_locator` | `TEXT` | `NOT NULL DEFAULT ''` | Locator/URL langkah |
| `status` | `VARCHAR(20)` | `NOT NULL, CHECK (status IN ('PASS','FAIL','BLOCKED','SKIPPED','ERROR'))` | |
| `actual_output` | `TEXT` | `NOT NULL DEFAULT ''` | Nilai/kondisi aktual ter-redact |
| `error_message` | `TEXT` | `NULL` | Detail error assertion/timeout bila gagal |
| `screenshot_evidence_id` | `UUID` | `FK -> evidence(id) ON DELETE SET NULL, NULL` | Bukti screenshot per langkah |
| `duration_ms` | `BIGINT` | `NOT NULL DEFAULT 0` | |
| `executed_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |

- **Unique & Index:** `UNIQUE (test_case_execution_id, step_index)`.

---

### 3.25 `browser_sessions` *(Domain v1.2 — ADR-014)*
Metadata sesi live browser monitoring per `execution_job_id` tanpa membuka port CDP jaringan pada container worker.

| Kolom | Tipe Data | Constraint | Keterangan |
|---|---|---|---|
| `id` | `UUID` | `PK` | |
| `execution_job_id` | `UUID` | `FK -> execution_jobs(id) ON DELETE CASCADE, NOT NULL, UNIQUE` | |
| `browser_name` | `VARCHAR(40)` | `NOT NULL DEFAULT 'chromium'` | |
| `browser_version` | `VARCHAR(80)` | `NOT NULL DEFAULT ''` | |
| `viewport` | `VARCHAR(32)` | `NOT NULL DEFAULT '1280x720'` | |
| `stream_status` | `VARCHAR(20)` | `NOT NULL DEFAULT 'inactive', CHECK (stream_status IN ('inactive','streaming','closed'))` | |
| `frames_emitted` | `BIGINT` | `NOT NULL DEFAULT 0` | |
| `last_frame_at` | `TIMESTAMPTZ` | `NULL` | |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |
| `closed_at` | `TIMESTAMPTZ` | `NULL` | |

---

### 3.26 `discovered_pages` *(Planned v1.4 — `ADR-015`, Migrasi `00014+`)*
Inventaris kanonikal halaman dan UI state terdeduplikasi per `(project_id, target_id, state_hash, auth_context)` di atas log sesi `explorations`, termasuk pencatatan eksplisit halaman out-of-scope agar audit trail lengkap tanpa mencemari denominator coverage.

| Kolom | Tipe Data | Constraint | Keterangan |
|---|---|---|---|
| `id` | `UUID` | `PK` | |
| `project_id` | `UUID` | `FK -> projects(id) ON DELETE CASCADE, NOT NULL` | |
| `target_id` | `UUID` | `FK -> project_targets(id) ON DELETE CASCADE, NOT NULL` | |
| `last_exploration_id` | `UUID` | `FK -> explorations(id) ON DELETE SET NULL, NULL` | |
| `canonical_url` | `TEXT` | `NOT NULL` | URL kanonikal halaman teramati (`IN_SCOPE` maupun `OUT_OF_SCOPE`) |
| `state_hash` | `CHAR(64)` | `NOT NULL` | Digest route + active modal/tab/auth role state |
| `auth_context` | `VARCHAR(80)` | `NOT NULL DEFAULT 'public'` | `public` atau `target_account:<label/role>` |
| `scope_status` | `VARCHAR(20)` | `NOT NULL DEFAULT 'IN_SCOPE', CHECK (scope_status IN ('IN_SCOPE','OUT_OF_SCOPE'))` | Penentu apakah halaman masuk denominator Page Coverage |
| `out_of_scope_reason` | `TEXT` | `NOT NULL DEFAULT ''` | Alasan wajib non-empty bila `scope_status = 'OUT_OF_SCOPE'` (`external_origin`, `excluded_path`, dll.) |
| `discovery_status` | `VARCHAR(20)` | `NOT NULL DEFAULT 'ACTIVE', CHECK (discovery_status IN ('ACTIVE','STALE','ARCHIVED'))` | Status keberadaan route state |
| `page_title` | `VARCHAR(250)` | `NOT NULL DEFAULT ''` | |
| `first_discovered_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |
| `last_discovered_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |

- **Constraint (`00014`):** `UNIQUE (target_id, state_hash, auth_context)`, `uq_discovered_pages_id_project UNIQUE (id, project_id)`, serta `CHECK (scope_status <> 'OUT_OF_SCOPE' OR BTRIM(out_of_scope_reason) <> '')`.

---

### 3.27 `interactive_elements` *(Planned v1.4 — `ADR-015`, Migrasi `00014+`)*
Inventaris terstruktur seluruh kontrol interaktif dari DOM + Accessibility Tree + safe interaction reveal, dengan pemisahan ortogonal `discovery_status`, `scope_status`, `disposition_status` (tanpa `TESTED`/`DISCOVERED`), dan `execution_status`.

| Kolom | Tipe Data | Constraint | Keterangan |
|---|---|---|---|
| `id` | `UUID` | `PK` | |
| `project_id` | `UUID` | `FK -> projects(id) ON DELETE CASCADE, NOT NULL` | |
| `target_id` | `UUID` | `FK -> project_targets(id) ON DELETE CASCADE, NOT NULL` | |
| `discovered_page_id` | `UUID` | `FK -> discovered_pages(id) ON DELETE CASCADE, NOT NULL` | Halaman tempat elemen ditemukan |
| `last_exploration_id` | `UUID` | `FK -> explorations(id) ON DELETE SET NULL, NULL` | |
| `element_uid` | `CHAR(64)` | `NOT NULL` | Hash stabil `(target_id, state_hash, element_type, accessible_name, locator_strategy)` |
| `element_type` | `VARCHAR(40)` | `NOT NULL` | `button`, `link`, `nav`, `form`, `input`, `password`, `select`, `combobox`, `checkbox`, `radio`, `search`, `modal`, `tab`, `accordion`, `pagination`, `file_upload`, `date_picker`, `tooltip`, `custom_interactive` |
| `accessible_name` | `VARCHAR(250)` | `NOT NULL DEFAULT ''` | Label / ARIA name |
| `locator_strategy` | `JSONB` | `NOT NULL` | Primary (`data-testid` / ARIA role) + fallbacks |
| `parent_component` | `VARCHAR(160)` | `NOT NULL DEFAULT ''` | Kontainer / section / landmark ARIA induk |
| `associated_journey` | `VARCHAR(160)` | `NOT NULL DEFAULT ''` | Alur terkait (mis. `login`, `checkout`, `navigation`) |
| `is_visible` | `BOOLEAN` | `NOT NULL DEFAULT TRUE` | State visibilitas saat diobservasi |
| `is_enabled` | `BOOLEAN` | `NOT NULL DEFAULT TRUE` | State enabled/disabled |
| `auth_context` | `VARCHAR(80)` | `NOT NULL DEFAULT 'public'` | Konteks autentikasi penemuan |
| `scope_status` | `VARCHAR(20)` | `NOT NULL DEFAULT 'IN_SCOPE', CHECK (scope_status IN ('IN_SCOPE','OUT_OF_SCOPE'))` | Elemen `OUT_OF_SCOPE` tetap dicatat di audit trail, tetapi dikecualikan dari denominator coverage |
| `out_of_scope_reason` | `TEXT` | `NOT NULL DEFAULT ''` | Alasan wajib non-empty bila `scope_status = 'OUT_OF_SCOPE'` |
| `discovery_status` | `VARCHAR(20)` | `NOT NULL DEFAULT 'ACTIVE', CHECK (discovery_status IN ('ACTIVE','STALE','ARCHIVED'))` | Hanya melacak keberadaan di DOM (`DISCOVERED` direpresentasikan oleh eksistensi `ACTIVE`, **bukan** disposition) |
| `disposition_status` | `VARCHAR(24)` | `NOT NULL DEFAULT 'PENDING', CHECK (disposition_status IN ('PENDING','HAS_TEST_CASE','BLOCKED','INACCESSIBLE','SKIPPED_WITH_REASON'))` | **`TESTED` & `DISCOVERED` dilarang**; elemen `ACTIVE & IN_SCOPE` harus memiliki disposition non-`PENDING` sebelum full-scope sign-off |
| `disposition_reason` | `TEXT` | `NOT NULL DEFAULT ''` | Alasan wajib non-empty bila `BLOCKED`, `INACCESSIBLE`, atau `SKIPPED_WITH_REASON` |
| `execution_status` | `VARCHAR(20)` | `NULL, CHECK (execution_status IS NULL OR execution_status IN ('NOT EXECUTED','QUEUED','RUNNING','PASS','FAIL','BLOCKED','SKIPPED','ERROR'))` | Outcome deterministik dari worker & `test_case_executions` (tidak pernah disimpulkan dari `disposition_status`) |
| `evidence_id` | `UUID` | `FK -> evidence(id) ON DELETE SET NULL, NULL` | Bukti observasi/eksekusi |
| `discovered_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |
| `updated_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |

- **Invarian Integritas (`00014`):**
  - `chk_interactive_elements_disposition_reason`: Jika `disposition_status IN ('BLOCKED','INACCESSIBLE','SKIPPED_WITH_REASON')`, `BTRIM(disposition_reason) <> ''`.
  - `chk_interactive_elements_out_of_scope_reason`: Jika `scope_status = 'OUT_OF_SCOPE'`, `BTRIM(out_of_scope_reason) <> ''`.
  - `uq_interactive_elements_target_uid`: `UNIQUE (target_id, element_uid)`, `uq_interactive_elements_id_project`: `UNIQUE (id, project_id)`.

---

### 3.27A `test_case_element_links` *(Planned v1.4 — `ADR-015`, Migrasi `00014+`)*
Tabel penghubung many-to-many antara `test_cases` dan `interactive_elements` sehingga satu elemen interaktif dapat diuji oleh banyak skenario (`Positive`, `Negative`, `Boundary`, `Edge Case`) dan satu skenario multi-langkah dapat menguji banyak elemen.

| Kolom | Tipe Data | Constraint | Keterangan |
|---|---|---|---|
| `id` | `UUID` | `PK` | |
| `project_id` | `UUID` | `FK -> projects(id) ON DELETE CASCADE, NOT NULL` | Menjamin isolasi lintas proyek via composite FK |
| `test_case_id` | `UUID` | `NOT NULL` | `FK (test_case_id, project_id) -> test_cases(id, project_id) ON DELETE CASCADE` |
| `interactive_element_id` | `UUID` | `NOT NULL` | `FK (interactive_element_id, project_id) -> interactive_elements(id, project_id) ON DELETE CASCADE` |
| `link_role` | `VARCHAR(30)` | `NOT NULL DEFAULT 'target', CHECK (link_role IN ('target','trigger','assertion','precondition'))` | Peran elemen dalam test case |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |

- **Unique Constraint:** `UNIQUE (test_case_id, interactive_element_id)`.

---

### 3.28 `autonomous_turns` *(Planned v1.4 — `ADR-017`, Migrasi `00014+`)*
Jejak audit terstruktur dan state machine rekonsiliasi crash-recovery untuk setiap putaran `Observe → Think → Act → Verify → Replan` pada eksekusi ber-`autonomous_envelope` (`schema_version = "1.3"`).

| Kolom | Tipe Data | Constraint | Keterangan |
|---|---|---|---|
| `id` | `UUID` | `PK` | |
| `execution_job_id` | `UUID` | `FK -> execution_jobs(id) ON DELETE CASCADE, NOT NULL` | |
| `attempt_number` | `INTEGER` | `NOT NULL DEFAULT 1, CHECK (attempt_number BETWEEN 1 AND 2)` | Terikat pada `(execution_job_id, attempt_number)` |
| `turn_seq` | `INTEGER` | `NOT NULL, CHECK (turn_seq >= 1)` | Monotonic strict (`UNIQUE (execution_job_id, attempt_number, turn_seq)`) |
| `ai_session_id` | `UUID` | `FK -> ai_sessions(id) ON DELETE SET NULL, NULL` | |
| `observed_state_hash` | `CHAR(64)` | `NOT NULL` | Pendeteksi loop siklik (`repeat_state_limit`) |
| `turn_state` | `VARCHAR(24)` | `NOT NULL, CHECK (turn_state IN ('OBSERVED','CMD_ISSUED','APPLIED','BLOCKED','ENVELOPE_STOP','FAILED','INCOMPLETE_TURN'))` | State rekonsiliasi crash recovery (anti-replay pasca-restart bila `CMD_ISSUED`) |
| `action_name` | `VARCHAR(40)` | `NOT NULL` | Tool call tervalidasi envelope (`goto`..`stop`) |
| `action_payload` | `JSONB` | `NOT NULL DEFAULT '{}'` | Parameter ter-redact |
| `envelope_check_passed` | `BOOLEAN` | `NOT NULL DEFAULT TRUE` | Hasil validasi batas envelope |
| `obs_received_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Waktu `obs_<seq>.json` valid diterima |
| `cmd_issued_at` | `TIMESTAMPTZ` | `NULL` | Waktu `cmd_<seq>.json` ditulis atomik ke `:ro` `/work/control/` |
| `completed_at` | `TIMESTAMPTZ` | `NULL` | Waktu turn selesai / gagal |

---

## 4. Lifecycle Entitas Utama

```mermaid
stateDiagram-v2
    [*] --> Draft : Create Test Plan
    Draft --> PendingApproval : Submit for Approval
    PendingApproval --> Approved : QA Engineer Approves (binds plan_hash)
    PendingApproval --> Rejected : QA Engineer Rejects
    Approved --> Invalidated : Target / Scope / Plan / Test Case Edited
    PendingApproval --> Invalidated : Target / Scope / Plan / Test Case Edited
    Approved --> Expired : expires_at Reached
    Approved --> Approved : Execution Dispatched (executions_used < max_executions)
```

```mermaid
stateDiagram-v2
    [*] --> Queued : Dispatched after Approved check
    Queued --> Validating : Worker Slot Acquired + Re-verify plan_hash
    Validating --> Running : Docker Container Started
    Validating --> Failed : Approval Invalid / Expired / Scope Error
    Running --> Collecting : Worker Container Exited 0
    Running --> TimedOut : Deadline Exceeded (docker kill)
    Running --> Failed : Non-zero Exit / OOM 137
    Running --> Cancelled : User Cancelled
    Collecting --> Analyzing : Evidence Stored & SHA-256 Verified
    Analyzing --> Completed : Findings Stored & AI Summary Ready
```

---

## 5. Strategi Penyimpanan Evidence

- **Lokasi Root:** `/var/lib/sentriq/evidence/` (dikonfigurasi via `EVIDENCE_ROOT_DIR`).
- **Struktur Direktori Deterministik:**
  `<EVIDENCE_ROOT_DIR>/<project_id>/<execution_job_id>/<evidence_type>/<sanitized_filename>`
- **Kontrol Keamanan:**
  - Worker hanya me-mount direktori spesifik `<execution_job_id>/out` sebagai `:rw`, bukan root `evidence/`.
  - Go Control Plane membaca file dari direktori staging worker, memvalidasi tipe/ekstensi/ukuran maksimal, menolak symlink (`O_NOFOLLOW`), menghitung `SHA-256`, memindahkannya ke path final terverifikasi, lalu menulis record ke tabel `evidence`.
  - Unduhan via API melakukan validasi UUID + lookup `storage_path` di DB + verifikasi checksum opsional sebelum streaming file dengan `Content-Disposition: attachment` dan `X-Content-Type-Options: nosniff`.
  - **Retensi Evidence (Final):** Default retensi video, HAR, log mentah, dan artefak evidence lain adalah **30 hari** (dikonfigurasi via Settings); sweeper harian menghapus file kadaluarsa dan mencatat event ke `audit_logs`, sedangkan metadata temuan dan ringkasan laporan tetap dipertahankan.
  - **Redaction Sebelum Simpan:** Seluruh video, HAR, HTTP logs, Playwright trace, dan console logs melewati pipeline redaksi (masking credential uji, header `Authorization`/`Cookie`, dan token secret) sebelum dipromosikan ke storage permanen.

---

## 6. Kebijakan Siklus Hidup Data & Retensi (Data Lifecycle & Retention Policy)

| Kelas Data | Penyimpanan | Retensi Default | Mekanisme Pembersihan / Perlindungan |
|---|---|---|---|
| **Artefak Filesystem (`evidence`: screenshot, video, HAR, `playwright_trace`, `dom_snapshot`, log mentah)** | `/var/lib/sentriq/evidence/` + metadata `evidence` | **30 hari** (`ADR-006`) | Background retention sweeper harian menghapus file > 30 hari secara aman (`O_NOFOLLOW`) dan mencatat event retensi ke `audit_logs`; metadata temuan (`defects`, `security_findings`, `source_audit_findings`), `test_case_executions`, dan `reports` tetap disimpan. |
| **Live Browser Frames (`browser_sessions`)** | In-memory relay / staging sementara | **Ephemeral (durasi eksekusi)** | Frame JPEG screencast (`2–4 FPS`, DOM password ter-mask) tidak disimpan permanen kecuali screenshot step yang dipromosikan ke `evidence`. Direktori staging dihapus segera pasca-eksekusi. |
| **Kredensial Eksekusi Worker (`/jobs/<id>/secrets`)** | `tmpfs` per job (`0400`, `:ro`) | **Ephemeral (durasi container)** | Didekripsi hanya saat job berstatus `Validating` dan segera di-wipe ketika container worker berhenti, timeout, atau dibatalkan. |
| **Akun Target Pengujian (`target_accounts`)** | PostgreSQL (AES-256-GCM + AAD) | **Mengikuti siklus hidup target/proyek** | QA Engineer dapat mencabut (`revoked`) atau menghapus akun uji target kapan saja lewat API/UI (dicatat ke `audit_logs`). Tidak ada auto-cleanup destruktif pada target tanpa persetujuan kebijakan eksplisit. |
| **Riwayat Eksekusi (`execution_jobs`, `execution_results`, `test_case_executions`, `execution_step_results`)** | PostgreSQL | **Permanen selama proyek aktif/arsip** | Append-only per execution run (`re-run` selalu menambah record baru); penghapusan hanya terjadi lewat cascade penghapusan proyek eksplisit oleh pemilik (`created_by`). |
| **Audit Trail (`audit_logs`)** | PostgreSQL (`sentriq.audit.v1`) | **Immutable (permanen)** | Trigger DB menolak `UPDATE`/`DELETE`/`TRUNCATE`; `ON DELETE RESTRICT` melindungi `users` yang menjadi aktor audit; verifikasi rantai hash SHA-256 dijalankan berkala. |
