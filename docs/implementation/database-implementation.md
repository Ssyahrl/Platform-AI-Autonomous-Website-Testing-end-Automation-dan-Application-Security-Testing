# SENTRIQ — Database Implementation Plan (v1.4)

**Engine:** PostgreSQL 16 / 18  
**Migration Tool:** `pressly/goose` (`db/migrations/`)  
**Cakupan Tabel:** Baseline `00001`–`00013` terpasang & terkunci + ekstensi v1.4 (`ADR-015`, `ADR-016`, `ADR-017`, `WC-01`) pada migrasi forward-only `00014+`.

---

## 1. Urutan Migration (`db/migrations/`) — Rencana Dependensi `00001`–`00014+`

Migrasi `00001`–`00013` **sudah diterapkan dan dikunci (tidak boleh diubah)**. Ekstensi autonomous discovery & reasoning loop ditambahkan secara forward-only mulai `00014+`:

| File Migration | Fase | Tabel / Objek | Dependensi FK |
|---|---|---|---|
| `00001_enable_extensions.sql` | P1 *(Applied)* | `pgcrypto` (`gen_random_uuid()`) | - |
| `00002_create_users.sql` | P1–P2 *(Applied)* | `users` (`account_status`, `invited_by`, `invitation_token_hash`, `refresh_token_hash`, `token_version`) | Self (`invited_by`) |
| `00003_create_audit_logs.sql` | P2 *(Applied)* | `audit_logs` + triggers anti-`UPDATE`/`DELETE`/`TRUNCATE` + `uq_users_invitation_token_hash` | `users` |
| `00004_restrict_audit_logs_actor_fk.sql` | P2 *(Applied)* | Penguatan FK `audit_logs.actor_id -> users(id) ON DELETE RESTRICT` | `users`, `audit_logs` |
| `00005_add_users_refresh_token_expiry.sql` | P2 *(Applied)* | `users.refresh_token_expires_at`, 64-hex check, partial unique index `uq_users_refresh_token_hash` | `users` |
| `00006_create_projects_targets_scopes_accounts.sql` | **P3 (`E3-T01`, Applied & Locked)** | `projects`, `project_targets` (`is_private_lab`, `private_lab_endpoints`), `target_scopes` (`allow_auto_register`, `consent_policy`, batas repo 100MB/250MB/15k/2MB), `test_email_providers`, `target_accounts` | `users`, `projects`, `project_targets`, `test_email_providers` |
| `00007_extend_test_email_providers_status.sql` | **P3 (`E3-T04`, Applied)** | Kolom status koneksi, latensi, error tersanitasi, `credentials_masked`, dan dukungan `is_private_lab` pada `test_email_providers` | `test_email_providers` |
| `00008_create_ai_configs_and_sessions.sql` | **BYOAI *(Applied)*** | `users.is_owner` + `uq_users_single_owner`, `ai_model_configs` (per-user `owner_user_id` + trigger `trg_ai_model_configs_local_owner_only`), `ai_sessions` (`fk_ai_sessions_model_same_owner`), `ai_messages` | `projects`, `users`, `ai_model_configs` |
| `00009_create_plans_approvals_executions.sql` | **P4 (`E4-T01`, Applied)** | `test_plans` (`module` termasuk `exploration`), `approvals` (`max_executions=1`, 24h TTL), `execution_jobs` (`attempt_number`, `idempotency_key`, `target_contacted`, trigger `trg_exec_jobs_approval_gate` & `trg_exec_jobs_target_contacted_monotonic`), `browser_sessions`, `execution_results`, `evidence` (`playwright_trace`, `dom_snapshot`, `exploration_log`) + FK `target_accounts.created_by_execution_id` | `projects`, `project_targets`, `ai_sessions`, `users`, `test_plans`, `approvals`, `execution_jobs` |
| `00010_create_explorations_features_test_cases.sql` | **P4 (`E4-T01`, Applied)** | `explorations`, `exploration_observations`, `features`, `test_cases` *(menggantikan `test_scenarios`)*, `test_case_executions` (trigger `trg_tc_exec_require_approved`), `execution_step_results` | `projects`, `project_targets`, `execution_jobs`, `evidence`, `explorations`, `exploration_observations`, `features`, `test_plans`, `test_cases`, `users` |
| `00011_extend_execution_jobs_runtime_metadata.sql` | **P5–P6 *(Applied)*** | `execution_jobs.{frozen_test_cases,worker_id,last_heartbeat_at,failure_classification}` | `execution_jobs` |
| `00012_create_findings_tables.sql` | **P6 / P8 / P9 *(Applied)*** | `defects` (`source_type`, FK ke `test_cases`/`test_case_executions`), `security_findings`, `source_audit_findings` | `projects`, `execution_results`, `test_cases`, `test_case_executions`, `project_targets`, `users` |
| `00013_create_reports_table.sql` | **P10 (`E10-T02`, Applied)** | `reports` | `projects`, `ai_sessions`, `users` |
| `00014_create_element_inventory_and_autonomous_turns.sql` | **v1.4 (`ADR-015`–`017`, `WC-01`, Planned Forward-Only)** | `discovered_pages` & `interactive_elements` (`scope_status` `IN_SCOPE\|OUT_OF_SCOPE` + `out_of_scope_reason`, `discovery_status`, `disposition_status`: `PENDING\|HAS_TEST_CASE\|BLOCKED\|INACCESSIBLE\|SKIPPED_WITH_REASON` tanpa `TESTED`/`DISCOVERED`, `execution_status`), `test_case_element_links` (N:M), `autonomous_turns` (`attempt_number`, `turn_seq`, `turn_state` crash recovery), perluasan forward-only `test_cases.classification` (`'Edge Case'`), `test_plans.scan_mode` (`'autonomous_discovery'`, `'autonomous_testing'`, `'autonomous_hybrid'`), `execution_jobs.autonomous_envelope`, dan `execution_results.outcome` (`'Blocked'`) | `projects`, `project_targets`, `explorations`, `test_cases`, `evidence`, `execution_jobs`, `ai_sessions` |

> **Penyelarasan ADR-014 s.d. ADR-017 (Migrasi `00001`–`00013` Immutable):**
> - Migrasi terpasang `00001`–`00013` maupun trigger governance (`trg_exec_jobs_approval_gate` di `00009` dan `trg_tc_exec_require_approved` di `00010`) **dilarang diubah atau dilonggarkan**. Skenario delta hasil replanning AI hanya dicatat sebagai `autonomous_turns`, `evidence`, dan draft `test_cases (review_status = 'ai_suggested')`.
> - Tidak ada lagi tabel `test_scenarios` yang duplikatif; seluruh skenario automation, provenance observasi, dan QA Spreadsheet 12-kolom dipusatkan di `test_cases` + `features` serta terhubung N:M ke `interactive_elements` lewat `test_case_element_links`.
> - Enkripsi Credential Vault (`SENTRIQ_MASTER_KEY` AES-256-GCM + AAD `<table>:<record_id>:<project_id>`) diterapkan konsisten pada 4 tabel: `project_targets.auth_config_encrypted`, `target_accounts.{password,profile_data}_encrypted`, `test_email_providers.credentials_encrypted`, dan `ai_model_configs.api_key_encrypted`.
> - Seluruh migrasi `00006`–`00011` strictly acyclic: setiap FK hanya menunjuk ke tabel pada migrasi sebelumnya atau tabel yang lebih dulu dibuat dalam file yang sama.

---

## 2. Constraint, Foreign Key, & Index Kritis

1. **Isolasi Multi-User (`created_by`):**
   - Setiap query pada `projects` dan seluruh entitas turunannya wajib memiliki klausa `WHERE projects.created_by = $currentUserID`.
   - Index komposit `idx_projects_created_by_status (created_by, status)` mempercepat listing dashboard.
2. **Integritas Single-Use & 24h TTL (`approvals`):**
   - `CHECK (max_executions = 1)`
   - `CHECK (executions_used >= 0 AND executions_used <= 1)`
   - Index `idx_approvals_expires (status, expires_at) WHERE status = 'Approved'` untuk background expiration sweeper.
3. **Zero-Contact Retry Tracking (`execution_jobs`):**
   - `CHECK (attempt_number >= 1 AND attempt_number <= 2)`
   - `UNIQUE (parent_execution_id) WHERE parent_execution_id IS NOT NULL` (mencegah lebih dari 1 retry attempt dari job gagal yang sama).
   - Partial index antrean: `CREATE INDEX idx_exec_jobs_queued ON execution_jobs (queued_at ASC) WHERE status = 'Queued';`
4. **Pemisahan Ketat 3 Jenis Temuan:**
   - `defects` (`priority`, `defect_type`) terpisah dari `security_findings` (`severity`, `confidence`, `cwe_id`) dan `source_audit_findings` (`verdict`, `file_path`, `line_start`, constraint `CHECK (verdict != 'needs_validation' OR severity IS NULL)`).
5. **Immutability & Serialized Hash Chain `audit_logs` (`sentriq.audit.v1`):**
   - Database triggers `trg_audit_logs_no_row_mutation` (`BEFORE UPDATE OR DELETE FOR EACH ROW`) dan `trg_audit_logs_no_stmt_mutation` (`BEFORE UPDATE OR DELETE OR TRUNCATE FOR EACH STATEMENT`) melempar exception `SQLSTATE 55000` (`audit_logs is append-only`).
   - Setiap operasi penulisan melalui `apps/api/internal/auditlog` wajib berjalan di dalam transaksi PostgreSQL (`RecordTx` / `Record`) dan mengakuisisi `pg_advisory_xact_lock(0x53454e5452495101)` sebelum membaca `prev_hash` (`SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1`). Urutan rantai ditentukan secara ketat oleh `id` (`BIGSERIAL`), bukan timestamp.
   - `metadata` dikanonisasi menggunakan aturan RFC 8785 / JCS (key terurut UTF-16, angka ternormalisasi, tanpa HTML escaping, tanpa spasi tidak signifikan), dan `created_at` dinormalisasi ke UTC presisi mikrodetik (`2006-01-02T15:04:05.000000Z`).
   - Foreign key `audit_logs.actor_id -> users(id)` menggunakan `ON DELETE RESTRICT` (melalui migrasi forward-fix `00004_restrict_audit_logs_actor_fk.sql`) agar penghapusan akun yang sudah tercatat di `audit_logs` dicegah di level relasional tanpa pernah memicu mutasi implisit `SET NULL` yang merusak immutability dan `entry_hash`. Akun dinonaktifkan menggunakan soft-disable (`account_status = 'disabled', is_active = FALSE`).
   - Preimage SHA-256 adalah array JSON kanonik:
     `["sentriq.audit.v1", prev_hash|null, actor_id|null, actor_ip|null, event_type, entity_type, entity_id, project_id|null, canonical_metadata, created_at_utc_micro]`.

---

## 3. Transaction Boundaries (Batas Transaksi Atomik)

| Operasi | Boundary Transaksi PostgreSQL |
|---|---|
| **Edit Target / Scope / Plan / Test Case** | **1 TX:** Update entitas terkait → Recompute canonical `plan_hash` untuk semua `test_plans` terdampak → `UPDATE test_plans SET plan_hash = $new, version = version + 1` → `UPDATE approvals SET status = 'Invalidated', invalidated_at = NOW() WHERE status IN ('Pending Approval','Approved') AND test_plan_id = ANY($ids)` → `INSERT INTO audit_logs`. |
| **Approve Plan** | **1 TX:** `SELECT ... FOR UPDATE` pada `approvals` + `test_plans` → Verifikasi `approvals.status = 'Pending Approval'` dan `approvals.plan_hash = $expected_plan_hash = test_plans.plan_hash` → Update `Approved`, `decided_at = NOW()`, `expires_at = NOW() + INTERVAL '24 hours'` → `INSERT INTO audit_logs`. |
| **Dispatch Eksekusi (`POST /approvals/{id}/execute`)** | **1 TX:** `SELECT ... FOR UPDATE` pada `approvals` → Cek `status = 'Approved'`, `expires_at > NOW()`, `executions_used = 0`, dan recomputed `plan_hash == approvals.plan_hash` → `UPDATE approvals SET executions_used = 1` → `INSERT INTO execution_jobs (status='Queued', attempt_number=1, target_contacted=false)` → `INSERT INTO audit_logs`. |
| **Zero-Contact Retry (`POST /executions/{id}/retry`)** | **1 TX:** `SELECT ... FOR UPDATE` pada `execution_jobs` lama (`J1`) dan `approvals` → Cek `J1.status = 'Failed'`, `J1.target_contacted = false`, `J1.attempt_number = 1`, belum ada child retry, `approvals.status = 'Approved'`, `approvals.expires_at > NOW()`, dan `plan_hash` masih cocok → `INSERT INTO execution_jobs` baru (`J2`, `parent_execution_id=J1.id`, `attempt_number=2`, `status='Queued'`) → `INSERT INTO audit_logs`. |
| **Mark Target Contacted (oleh Egress Proxy)** | **1 TX segera saat request pertama keluar:** `UPDATE execution_jobs SET target_contacted = true WHERE id = $jobID AND target_contacted = false` sebelum packet TCP pertama dikirim ke target. |
| **Ingest Hasil Automation / Exploration / Findings** | **1 TX:** `INSERT INTO execution_results` → `INSERT INTO evidence` (`O_NOFOLLOW` + SHA-256) → `INSERT INTO explorations`/`exploration_observations` atau `INSERT INTO test_case_executions` + `execution_step_results` + `UPDATE test_cases.latest_execution_*` → `INSERT INTO defects`/`security_findings`/`source_audit_findings` → `UPDATE execution_jobs SET status='Completed', finished_at=NOW()` → `INSERT INTO audit_logs`. |
| **Target Account Provision / Revoke** | **1 TX:** Enkripsi AES-256-GCM + AAD (`target_accounts:<id>:<project_id>`) → `INSERT`/`UPDATE target_accounts` (`registration_status`, `revoked_at`) → `INSERT INTO audit_logs` (`target_account.created` / `target_account.revoked`). |

---

## 4. Strategi Antrean PostgreSQL (`FOR UPDATE SKIP LOCKED`)

- **Dequeue Query:**
  ```sql
  WITH next_job AS (
      SELECT id FROM execution_jobs
      WHERE status = 'Queued'
      ORDER BY queued_at ASC
      FOR UPDATE SKIP LOCKED
      LIMIT 1
  )
  UPDATE execution_jobs j
  SET status = 'Validating', started_at = NOW()
  FROM next_job
  WHERE j.id = next_job.id
  RETURNING j.*;
  ```
- **Lease / Crash Recovery Saat Startup Control Plane:** Jika Go API restart mendadak ketika ada job berstatus `Validating` atau `Running`, startup recovery memeriksa container Docker dengan label `sentriq.execution_id`; jika container sudah mati/hilang, job ditandai `Failed` (dengan memeriksa apakah `target_contacted` sudah `true` atau masih `false`) dan dicatat ke `audit_logs`.
- **Concurrency Semaphore:** Worker dispatcher Go menjaga slot aktif (maks `1` untuk `zap`, maks `2` total lintas worker lain) sebelum melakukan dequeue `zap` agar tidak memicu OOM pada host `16 GB` physical RAM.

---

## 5. Strategi Rollback Migration

1. Setiap file `db/migrations/NNNNN_*.sql` **wajib** memiliki blok `-- +goose Up` dan `-- +goose Down` yang diuji dengan siklus `goose up → goose down → goose up` pada database uji bersih sebelum merge.
2. Pada environment staging/produksi, **rollback destruktif (`DROP TABLE` pada data live) dilarang tanpa snapshot `pg_dump` terlebih dahulu**; perubahan skema saat produksi mengikuti strategi **forward-fix migration** (menambah migrasi korektif baru), kecuali saat kegagalan deployment awal sebelum trafik masuk.
