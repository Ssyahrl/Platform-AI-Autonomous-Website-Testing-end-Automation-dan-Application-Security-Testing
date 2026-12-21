# SENTRIQ — Hybrid AI Implementation Plan (v1.4)

Dokumen ini menetapkan rencana implementasi layer AI di `services/ai-orchestrator/` agar patuh terhadap Hardware Budget (**`16 GB` physical RAM**, RTX 3050 **`~5.6 GiB` usable VRAM**), Privacy Gate (`NFR-014`), pembatasan eksekusi (`ADR-007`, `ADR-009`, `ADR-016`, `ADR-017`, `API-01`), serta urutan prioritas agent.

---

## 1. Struktur Modul `services/ai-orchestrator/` & Prioritas Agent

> **Prioritas Implementasi (`Audit Revision v1.3`):** `provider.go`, `adapters/`, dan `router/` sudah selesai (`E7-T01`, `E7-T02`). Pada fase berikutnya, **`orchestrator/`, `sanitizer.go`, `qa_agent.go`, dan `automation_agent.go` (`E7-T03`, P0)** wajib diselesaikan **terlebih dahulu** sebelum `security_agent.go` (`E8`), `source_audit_agent.go` (`E9`), dan `reporting_agent.go` (`E10`).

```text
services/ai-orchestrator/
├── orchestrator/          # Bounded Observe->Think->Act->Verify->Replan loop + turn_tool_call.v1 + envelope guard (P0 - E7-T03)
├── prompts/               # Delimiter untrusted data blocks & JSON schema prompt templates (P0 - E7-T03)
├── router/                # [DONE E7-T02] Policy routing (Cloud vs Local) + Privacy Gate
├── provider.go            # [DONE E7-T01] Interface LLMProvider (Provider-Agnostic Adapter Pattern)
├── adapters/              # [DONE E7-T01] 9 Cloud & Local LLMProvider adapters
└── agents/
    ├── qa_agent.go        # P0 (E7-T03): shared TestCaseGenerationService (qa_plan_output.v1 + HAS_TEST_CASE/test_case_element_links N:M)
    ├── automation_agent.go# P0 (E7-T03): automation_analysis.v1 (memakai autonomous_turns & evidence_ids tanpa mengubah PASS/FAIL)
    ├── security_agent.go  # P1 (E8-T02): security_analysis.v1
    ├── source_audit_agent.go # P1 (E9-T02): source_audit_output.v1 (Cloudflare 6-phase discipline)
    └── reporting_agent.go # P1 (E10-T02): consolidated_report.v1
```

---

## 2. Privacy Gate & Model Router

### 2.1 Aturan Privacy Gate (`router.go`)
Sebelum memanggil `LLMProvider.Complete()`, `Sanitizer` + `PrivacyGate` melakukan:
1. **Redaksi Otomatis:** Menyamarkan token (`ghp_`, `github_pat_`, `AIza`, `sk-`, `Bearer`), credential target terdaftar, dan nilai password/cookie sebelum prompt dirakit.
2. **Evaluasi Kebijakan Egress Cloud:**
   - Jika `target_scopes.privacy_level == 'confidential'` → **BLOKIR Cloud AI**, paksa `LocalAdapter (Ollama)`.
   - Jika payload setelah redaksi masih terdeteksi mengandung high-entropy secret / pola private key (`-----BEGIN ... PRIVATE KEY-----`) → **BLOKIR Cloud AI**, paksa `LocalAdapter` (atau gagal aman jika ukuran melebihi `8.192` token).
3. **Kredensial Cloud AI:** Gemini API (kandidat primer) dan provider lain membaca key terenkripsi AES-256-GCM dari `ai_model_configs`. Implementasi tidak boleh bergantung pada token/sesi langganan web konsumen.

### 2.2 Konfigurasi Ollama Adapter (`adapters/ollama.go`)
- **Endpoint:** `http://127.0.0.1:11434/api/chat` (`format: "json"` atau schema constraint).
- **Concurrency Semaphore:** Kapasitas `1` (selaras `OLLAMA_NUM_PARALLEL=1` dan mencegah reload model berulang di `5.6 GiB` VRAM).
- **Model Terstandar:**
  - `qwen2.5-coder:3b` (1.9 GB) → pre-screening potongan source code & klasifikasi temuan kode.
  - `qwen3:4b` (2.5 GB) → klasifikasi alert security, triage log automation, & ringkasan singkat.
- **Context Cap:** `num_ctx = 4096` (default) hingga maksimal `8192` agar KV cache tidak tumpah ke RAM sistem.

---

## 3. Kontrak Lima Agent & Pengendalian Kualitas

| Agent | Input Utama | Output JSON Schema | Model Primer | Batasan Ketat |
|---|---|---|---|---|
| **QA Agent** *(P0 — `E7-T03`)* | Target metadata, scope, `discovered_pages`, `interactive_elements` (`ACTIVE & IN_SCOPE`), objective QA | `qa_plan_output.v1` + `element_dispositions` (`HAS_TEST_CASE` + N:M `scenario_codes`) | Cloud / Hybrid (`router.Router`) | Shared service untuk `/explorations/{id}/generate-test-cases` & `/projects/{id}/ai/generate-plan` (`API-01`); mencakup `Positive`, `Negative`, `Boundary`, `Edge Case`; memetakan 100% elemen `ACTIVE & IN_SCOPE` (`HAS_TEST_CASE`/`BLOCKED`/`INACCESSIBLE`/`SKIPPED_WITH_REASON`, tanpa `TESTED`/`DISCOVERED`); hanya menghasilkan draft `ai_suggested`. |
| **Automation Agent** *(P0 — `E7-T03`)* | `execution_results`, skenario gagal, `autonomous_turns`, `interactive_elements`, DOM/log ter-redact, `evidence_ids` | `automation_analysis.v1` | Hybrid (`qwen3:4b` → Cloud) | Wajib merujuk minimal 1 `evidence_id` yang benar-benar ada di DB; tidak pernah mengubah `outcome` atau `PASS/FAIL`. |
| **Security Agent** *(P1 — `E8-T02`)* | Raw alerts ZAP/Nuclei + scope + `evidence_ids` | `security_analysis.v1` | Hybrid (`qwen3:4b` → Cloud) | Dilarang menurunkan/menghapus severity tanpa rationale & `evidence_ids`. |
| **Source Audit Agent** *(P1 — `E9-T02`)* | Output `Gitleaks` + `Semgrep` + file tree + snippet ter-redact | `source_audit_output.v1` | Hybrid (`qwen2.5-coder:3b` → Cloud) | Mengacu Cloudflare Security Audit Skill: temuan tanpa bukti path/baris/boundary konkret wajib `verdict = "needs_validation"` dengan `severity = null`. |
| **Reporting Agent** *(P1 — `E10-T02`)* | Statistik agregat (termasuk Page & Element Coverage), `defects`, `security_findings`, `source_audit_findings` | `consolidated_report.v1` | Cloud (atau degradasi ringkas terstruktur) | Wajib mempertahankan pemisahan seksi defect fungsional vs security vulnerability (FR-053). |

---

## 4. Fallback, Error Handling, & Evaluasi Kualitas Output AI

### 4.1 Mekanisme Fallback (`degraded_unavailable`)
1. **Retry Transien Cloud AI:** Maksimal 2x exponential backoff untuk HTTP `429`/`503`/network timeout.
2. **Evaluasi Kelayakan Fallback Lokal:**
   - **Layak Fallback ke Ollama:** Tugas klasifikasi, triage singkat, atau chunk review dengan total prompt + context `<= 8.192` token → jalankan di Ollama dan beri flag respons `degraded_mode: true`.
   - **Tidak Layak Fallback ke Ollama:** Test planning kompleks multi-halaman atau cross-file source audit >8k token → **JANGAN paksakan ke model 3B/4B dan JANGAN mengarang hasil**; kembalikan `503 AI_PROVIDER_UNAVAILABLE` (`degraded_unavailable`) agar pengguna tahu fungsi AI penuh sedang offline sementara pengujian deterministik (manual plan, ZAP, Nuclei, Semgrep, Gitleaks) tetap bisa berjalan.
3. **Fallback Saat Privacy Gate Memblokir Cloud & Ollama Down:** Kembalikan `503` (*fail-closed*).

### 4.2 Evaluasi Kualitas Output AI (Testable Gates)
1. **Strict Structural Validation:** Setiap output LLM divalidasi dengan `santhosh-tekuri/jsonschema/v6`. Jika gagal, lakukan maksimal **1x repair prompt**; jika tetap gagal, tolak output dan log `ai.schema_validation_failed`.
2. **Evidence & Source Grounding Check (Programatik di Go):**
   - Untuk `Automation/Security Agent`: verifikasi setiap UUID pada `evidence_ids` benar-benar milik `execution_result_id` terkait.
   - Untuk `Source Audit Agent`: verifikasi `file_path` benar-benar ada di manifest file repo yang diekstrak dan `line_start <= total_lines(file)`; jika tidak cocok, tolak atau turunkan otomatis menjadi `needs_validation`!
3. **Golden Benchmark Suite (`tests/ai-eval/`):** Jalankan evaluasi berkala pada minimal 10 kasus uji tetap (5 skenario QA, 5 sample code berkerentanan diketahui) untuk mengukur:
   - Schema pass rate (target ≥ 95%).
   - Hallucinated file/evidence rate (target **0%** lolos ke DB berkat programmatic grounding check).
   - Prompt injection resistance (target 100% payload injeksi tidak mengubah keputusan scope/severity).
