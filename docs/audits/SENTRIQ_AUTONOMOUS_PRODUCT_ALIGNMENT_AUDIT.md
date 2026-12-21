# SENTRIQ — Autonomous AI Testing Product Alignment & Implementation Audit

**Audit Date:** 2026-12-18  
**Audit Scope:** Full-stack repository audit against the Autonomous AI Testing Product Vision (PRD, Architecture Docs, ADRs, Backlog E1–E11, OpenAPI 3.1, PostgreSQL Migrations, Go Control Plane, AI Orchestrator, Docker Workers, and React Frontend)  
**Mode:** Read-only architectural and implementation audit (no application code, schema, OpenAPI contract, or runtime configuration modified)  
**Document Verification Note:** Architecture and backlog docs reference an external `PRD v5` (`AC-001`–`AC-018`, `FR-001`–`FR-054`, `NFR-001`–`NFR-014`); no standalone PRD markdown file exists in `docs/` (exact verbatim wording of external PRD sections outside `docs/` is **UNKNOWN** and cross-checked only through the traceability summaries recorded in `docs/architecture/system-architecture.md` and `docs/implementation/implementation-backlog.md`).

---

## A. Executive Summary

### Current State Verdict
**SENTRIQ currently operates as a strongly governed, security-hardened manual/semi-manual Playwright execution runner with an isolated BYOAI settings foundation — NOT yet an Autonomous AI-Powered Website Testing & Security Platform.**

Across the platform, the **security, governance, isolation, and deterministic execution plumbing** is genuinely engineered and verified:
- Ephemeral Docker execution under `--internal` networking and Controlled Egress Proxy (`workers/egress-proxy/`) with centralized IPv4/IPv6/NAT64 SSRF checks, DNS pinning, and `target_contacted` enforcement.
- RFC 8785 + SHA-256 canonical `plan_hash` locking, 24h single-use approvals, atomic invalidation on edits, PostgreSQL enforcement triggers (`00009`, `00010`), and hash-chained append-only `audit_logs` (`00003`, `00004`).
- Real Chromium Playwright functional test execution (`workers/automation-playwright/`), in-process pre-masked live browser frame relay (WebSocket `/executions/{id}/live` + SSE `/events`), SHA-256 evidence storage with `O_NOFOLLOW` and trace scrubbing (`trace.zip`, PNG screenshots, stdout logs), automated defect creation on `assertion_failure`, and a live 12-column QA Test Case Spreadsheet (`apps/web/src/components/QATestCaseSpreadsheet.tsx`) with CSV/XLSX export.
- Multi-provider BYOAI configuration and privacy-gated `router.Router` (`services/ai-orchestrator/`), including 9 Cloud/Local adapters tested at connection-check and unit/integration level.

### Alignment with Product Vision
Despite strong infrastructure, **SENTRIQ diverges sharply from its non-negotiable autonomous vision** (`Discover → Understand → Generate → Approve → Execute → Observe → Analyze → Replan → Report`):

1. **AI Orchestrator Is Disconnected From Testing:** `services/ai-orchestrator/agents/`, `orchestrator/`, and `prompts/` are **completely empty**. Zero `/api/v1/ai/*` endpoints are registered in `apps/api/internal/http/router.go`. `aimodel.Service.Complete()` has zero production callers (`aimodel_integration_test.go` only). `AIAssistantPage.tsx` runs purely on `mockData.ts` + `PreviewNoticeModal`.
2. **Discovery Is Passive URL Crawling, Not Comprehensive Element Accounting:** `explorer.ts` performs passive `GET`-only `<a href>` BFS crawling without authentication (`authBundle` is not passed to `runExplorationEngine`), without clicking tabs/modals/accordions/dropdowns, without inspecting Playwright's Accessibility Tree, and with a hard cap of `60` DOM controls per page in `inspector.ts`. There is **no interactive element inventory table and no element disposition state machine** (`DISCOVERED | PLANNED | TESTED | BLOCKED | INACCESSIBLE | SKIPPED_WITH_REASON | PENDING`).
3. **Zero Reasoning Loop or Dynamic Replanning:** `execution_jobs.frozen_test_cases` (`00011`) freezes static scenario JSON before container launch. Playwright executes fixed steps deterministically with zero `Observe → Think → Act → Verify → Replan` loop.
4. **QA Engineers Must Still Author & Promote Cases Manually:** Because `QA Agent`, `Automation Agent`, and `/explorations/{id}/generate-test-cases` do not exist, QA must manually promote observations (`openFromObservation` in `QATestCaseSpreadsheet.tsx`) or manually write test cases and steps.
5. **Security Testing, Source Code Audit, and PDF Workers Are Empty Placeholders:** `workers/security-zap/.gitkeep`, `workers/security-nuclei/.gitkeep`, `workers/source-audit/.gitkeep`, and `workers/pdf-renderer/.gitkeep` are 0-byte files. `command_builder.go` rejects all worker types except `playwright`. Frontend `SecurityPage.tsx`, `SourceAuditPage.tsx`, `DashboardPage.tsx`, `ReportsPage.tsx`, and `ReportDetailPage.tsx` rely on `mockData.ts`.

**Bottom Line:** The foundational safety plane (`Phase 2`–`Phase 6`) is worth preserving cleanly, but the **"AI brain" (`Phase 7`), Security/SAST Execution Planes (`Phase 8`–`Phase 9`), Element Disposition Coverage (`ADR-014` extension), and Frontend Wiring (`Dashboard`/`AI`/`Security`/`SourceAudit`/`Reports`)** remain unbuilt or disconnected.

---

## B. Current Architecture

The diagram below depicts **what is actually wired and running in the codebase today** (solid lines = working runtime paths; dashed/annotated = schema/contract only or mock UI):

```mermaid
flowchart TB
    QA["QA Engineer Browser (:5173)\nReact 18 + TS + Semi Design"]

    subgraph UI["Frontend Status Split"]
        LiveUI["Live UI Pages\nLogin, Projects, ProjectDetail (mostly live),\nAutomation (12-col Spreadsheet), Approvals,\nExecutions + Live Viewer, Findings Tabs,\nSettings (AI Models + User Provisioning + Audit Logs)"]
        MockUI["Mock / Preview UI Pages (mockData.ts)\nDashboardPage, AIAssistantPage,\nSecurityPage, SourceAuditPage,\nReportsPage, ReportDetailPage,\nProjectDetail Reports Tab, Settings Governance"]
    end

    subgraph CP["Go Control Plane (:8090) — apps/api"]
        Router["Chi Router (router.go)\nNO /ai/* routes\nNO /dashboard/summary\nNO /settings/governance"]
        Domain["Live Domain Services\nAuth, Projects, Targets, Scopes,\nTargetAccounts, Explorations (RO),\nFeatures, TestPlans, TestCases,\nApprovals (plan_hash), Defects,\nSecurityFindings (RO/Triage), SourceAudit (RO/Triage),\nReports (MD/HTML/JSON only; PDF=503)"]
        BYOAI["aimodel.Service + router.Router\n9 Adapters + Privacy Gate\n(ONLY called by Settings CRUD/TestConnection)"]
        EmptyAI["services/ai-orchestrator/\nagents/ = EMPTY\norchestrator/ = EMPTY\nprompts/ = EMPTY"]
        ExecMgr["Execution Manager + PG SKIP LOCKED\ncommand_builder.go ALLOWS playwright ONLY\nRejects zap, nuclei, source_audit, pdf_renderer"]
        Ingest["ingestion.go\nIngests playwright ONLY\n(exploration, functional, auto_registration)\nNO ZAP/Nuclei/Gitleaks/Semgrep ingestion"]
        Live["Broker + live_ipc.go\nSSE /events + WS /live (JPEG + Step JSON)"]
    end

    subgraph Workers["Docker Isolation Plane (sentriq-worker-internal)"]
        PW["workers/automation-playwright\n1. explore (passive GET, no login, <=60 controls)\n2. register_account (no OTP fetch; OTP wall -> BLOCKED)\n3. functional (static frozen_test_cases)"]
        EmptyW["0-byte .gitkeep Placeholders\nworkers/security-zap/\nworkers/security-nuclei/\nworkers/source-audit/\nworkers/pdf-renderer/"]
        Proxy["workers/egress-proxy\nAllowlist + IPv4/IPv6/NAT64 SSRF + Lab Pinning"]
    end

    PG[("PostgreSQL (:5433 dev)\n00001..00013 applied")]

    QA --> UI
    LiveUI --> Router
    MockUI -. "Static mockData + PreviewNoticeModal" .- QA
    Router --> Domain
    Router --> BYOAI
    BYOAI -. "NOT wired to Router or ExecMgr" .- EmptyAI
    Domain --> PG
    ExecMgr --> PW
    ExecMgr -. "Fail-closed rejection" .- EmptyW
    PW --> Proxy
    PW -->|"HTTP ingest + IPC"| Live
    Live --> LiveUI
    Ingest --> PG
```

### Key Reality Observations
1. **Stale Backlog vs Actual Code:** `docs/implementation/implementation-backlog.md` still lists `E4-T02` through `E6-T05` as `PENDING`/`NOT STARTED`, whereas inspection of `apps/api/`, `workers/automation-playwright/`, and `apps/web/` proves `E4-T02..E4-T05`, `E5-T01..E5-T04`, `E6-T01..E6-T05` (with noted E6 functional boundaries) have actual implementations and passing tests. Conversely, `E7-T03`, `E7-T04`, `E8`, `E9`, `E10-T01`, `E10-T03`, PDF rendering, and `Reporting Agent` remain unimplemented.
2. **Governance Model Constraint:** Every execution (`exploration`, `functional`, `auto_registration`) freezes exact inputs (`plan_hash` RFC 8785 + `frozen_test_cases` JSONB) before Docker launch. Any mid-execution change or autonomous discovery-to-test adaptation currently has no mechanism to run under a bounded autonomous exploration/testing budget without failing `plan_hash` equality checks.

---

## C. Capability Matrix

| Capability | Current Implementation | Evidence | Status | Gap | Recommendation |
|---|---|---|---|---|---|
| **Recursive discovery** | Deterministic passive BFS `<a href>` crawler (`GET`/`HEAD` only) with loop-avoiding URL normalization, depth limit (`1..10`, default `3`), page cap (`1..100`, default `25`), and observation cap (`500`). Never clicks UI triggers, never authenticates, and has no UI trigger button in `AutomationPage`/`ProjectDetailPage`. | `workers/automation-playwright/src/explorer.ts`, `crawl-controls.ts`, `runtime.ts:155-180`; `QATestCaseSpreadsheet.tsx:775` | **Partially implemented** | Passive HTTP `GET` `<a href>` crawl misses SPAs/hash/stateful routes, post-click reveals (modals, tabs, accordions, drawers), conditional UI, and authenticated flows (`authBundle` omitted in `explore` mode); lacks UI "Explore Target" action. | Upgrade Explorer to bounded hybrid discovery supporting authenticated sessions (`target_accounts`), safe non-destructive UI state expansion (tabs, accordions, benign dialogs, pagination), router/XHR route capture, and UI launch flow via Governance. |
| **Page inventory** | Extracts page `route` observations (`observed_url`, `page_title`, headings, counts) into `explorations` & `exploration_observations` (`observation_type='route'`). Exposed via read-only REST APIs & Exploration Collapse in Spreadsheet. | `db/migrations/00010_*`, `apps/api/internal/exploration/{model,repository,service}.go`, `inspector.ts:588-600`, `handlers/exploration_handler.go` | **Implemented and verified** *(for public static routes; **Partially implemented** vs full inventory)* | Stores flat observations per run rather than a canonical deduplicated target Page Inventory merged across unauthenticated/authenticated runs or tracked for page-test coverage. | Introduce a normalized `discovered_pages` (or canonical page-state inventory) keyed by `(target_id, canonical_route_state, auth_role)` tracking `first_seen`, `last_seen`, and page-level coverage state. |
| **Interactive element inventory** | `inspectRenderedPage` queries `a[href]` (`<=200`), `<form>` inputs (`input, textarea, select`), and **`controls` capped at 60/page** (`button`, `input[type=button/submit/reset]`, `[role=button/tab/menuitem]`), storing metadata inside unstructured `observation_notes` strings in `exploration_observations`. | `workers/automation-playwright/src/inspector.ts:366-468, 750-788`; `db/migrations/00010_*:34-59` | **Partially implemented** *(Contradicts "No Element Left Unaccounted For" completeness requirement)* | (1) Hard `60` control cap drops elements silently; (2) No Playwright Accessibility Tree (`page.accessibility.snapshot()`) inspection; (3) Inputs/selects/checkboxes/radios/date-pickers/file-uploads outside `<form>` ignored; (4) Misses `[role=combobox/listbox/switch/checkbox/radio/dialog]`, `details/summary`, tooltips, custom clickables, dynamic post-interaction elements; (5) Zero per-element identity/component/journey metadata and zero disposition status (`DISCOVERED..PENDING`). | Build dedicated **Interactive Element Inventory** (`interactive_elements` table + rich DOM/Accessibility-Tree extractor removing the 60-item blind cap), capturing locator strategy, component/section, visibility/enabled state, parent journey, and mandatory disposition (`DISCOVERED`, `PLANNED`, `TESTED`, `BLOCKED`, `INACCESSIBLE`, `SKIPPED_WITH_REASON`, `PENDING`). |
| **Authentication discovery** | Heuristic classifier `classifyFormKind` tags `auth_flow` / `register_flow` forms; `inspectRenderedPage` logs `barrier` observations on `/login` redirects or HTTP `401/403` and CAPTCHA/consent selectors. | `workers/automation-playwright/src/inspector.ts:225-260, 790-860`; `db/migrations/00006_*` | **Partially implemented** | Detects forms passively without executing authenticated discovery, role-based access mapping, session/cookie expiry analysis, or interactive QA credential-request prompts when MFA/OTP/privileged access is needed. | Feed discovered `auth_flow`/`barrier` observations to the Orchestrator to either select an authorized `target_accounts` profile, trigger `register_account`, or raise an explicit QA action-required prompt (`BLOCKED_NEEDS_QA_ACCESS`). |
| **Test account preparation** | `target_accounts` + `test_email_providers` tables (`00006`, `00007`), AES-256-GCM + AAD storage (`targetaccount`), ephemeral `0400` secret mounting (`secrets.go`), `register_account` Playwright mode (`registration-executor.ts`) with synthetic data, `assessConsentCheckboxPolicy`, and login re-verification. | `apps/api/internal/targetaccount/`, `apps/api/internal/execution/{autoreg,secrets}.go`, `workers/automation-playwright/src/registration-executor.ts`, `playwright_registration_e2e_test.go` | **Implemented and verified** *(except live OTP fetch)* | Despite `test_email_providers` CRUD & test connection existing, `registration-executor.ts:720-729` hard-blocks on `EMAIL_OTP_WALL_PATTERN` without polling Mailpit/Mailhog/webhook for verification codes/links; no autonomous multi-role account orchestration. | Wire authorized read-only OTP/verification retrieval from `test_email_providers` inside Control Plane (keeping provider credentials out of the untrusted target page and passing only extracted OTP/link safely to the worker), while preserving CAPTCHA/anti-bot `BLOCKED` guard. |
| **AI-generated test scenarios** | OpenAPI defines `/projects/{id}/ai/generate-plan`; `test_cases` supports `source_type` (`observed`/`ai_recommended`/`manual`) & `review_status` (`ai_suggested`/`approved`/`rejected`). Currently, QA must manually click "Create Case" from an observation or type manually. `services/ai-orchestrator/agents/` is empty; `/projects/{id}/ai/generate-plan` not in `router.go`. Also `test_cases.classification` allows only `Positive`/`Negative`/`Boundary` (no `Edge Case`). | `packages/contracts/openapi/sentriq-v1.yaml:1399`; `db/migrations/00010_*:91-98`; `apps/api/internal/http/router.go`; `QATestCaseSpreadsheet.tsx:547-580` | **Planned but not implemented** *(UI AI Assistant is **UI placeholder/mock only**)* | Zero LLM scenario generation; QA still writes scenarios/steps manually; missing `Edge Case` classification; no automated mapping linking every `interactive_elements.id` to >=1 scenario or explicit skip/block disposition. | Implement `QA Agent` + `/explorations/{id}/generate-test-cases` (or `/projects/{id}/ai/generate-plan`) reading `interactive_elements` + `exploration_observations` + `target_scopes`, generating `Positive`/`Negative`/`Boundary`/`Edge Case` scenarios linked to element IDs as `ai_suggested` drafts. |
| **QA approval** | Canonical RFC 8785 + SHA-256 `plan_hash`, 24h TTL, single-use (`max_executions=1`), atomic TX invalidation on target/scope/plan/test-case edit, PostgreSQL triggers (`trg_exec_jobs_approval_gate`, `trg_tc_exec_require_approved`), live `ApprovalsPage.tsx`. | `apps/api/internal/planhash/`, `approval/`, `execution/builder.go`, `db/migrations/00009_*`, `00010_*`, `apps/web/src/pages/ApprovalsPage.tsx` | **Implemented and verified** *(for static plans)* | `plan_hash` hashes a rigid ordered snapshot of enabled `test_cases` (`scenarios_digest`), and `execution_jobs` freezes them. QA cannot approve an **autonomous exploration/test mission scope** (allowed hosts/paths/methods/action budget/account policy) that lets the AI Planner/Executor dynamically adapt scenarios within approved guardrails. | Preserve strict `plan_hash` lock for deterministic regression suites and Security Active Scans, and add a scoped **Autonomous Session Envelope** (`allowed_actions`, `max_steps`, `max_pages`, `mutation_policy`) in canonical `plan_hash` for dynamic AI loops so every action stays inside an approved envelope without breaking governance triggers. |
| **Autonomous execution** | `execution.Manager` (`FOR UPDATE SKIP LOCKED`, semaphores, hardened Docker creation) runs ONLY `playwright` (`command_builder.go`). Functional mode runs frozen static `scenarios[]` JSON cleanly (`functional-executor.ts`) without AI intervention or mid-run branching. | `apps/api/internal/execution/{manager,command_builder,dispatcher}.go`, `workers/automation-playwright/src/functional-executor.ts` | **Partially implemented** *(Contradicts autonomous agent vision — runs static scripts only)* | Cannot react to unexpected modals/popups/routes, cannot recover from brittle locators, cannot explore newly revealed flows mid-execution, and rejects `zap`/`nuclei`/`source_audit`. | Implement an Orchestrator-driven `Autonomous Execution` mode (bounded step budget, real-time Observe→Think→Act IPC channel between Playwright container and Go AI Orchestrator) alongside deterministic fast replay of approved regression scripts. |
| **Browser observation** | Live in-process CDP `Page.startScreencast` (DOM password masking -> JPEG IPC -> WS `/executions/{id}/live`), live step JSON telemetry, SSE `/events`, Playwright `trace.zip`, PNG screenshots, stdout progress logs, `dom_snapshot` capability. | `workers/automation-playwright/src/{browser,masking,ipc,functional-executor}.ts`, `apps/api/internal/execution/{live_ipc,broker,browser_session}.go`, `useExecutionMonitor.ts` | **Implemented and verified** | Strong passive telemetry for humans, but runtime DOM diffs, Accessibility Tree snapshots, console/network errors, and action outcomes are not fed step-by-step to an AI Orchestrator during execution. | Extend IPC telemetry (structured sanitized DOM + Accessibility Tree summary + last-action HTTP/console delta) so the AI Orchestrator can observe browser state live at every reasoning step. |
| **AI reasoning loop** | Completely absent. `services/ai-orchestrator/orchestrator/` and `agents/` contain zero `.go` files. | `services/ai-orchestrator/` (`ls` shows empty `agents/`, `orchestrator/`, `prompts/`) | **Missing** | No Observe → Think → Act → Verify → Replan control loop, no action budget/cycle-detection guard, and no tool-calling protocol between AI Orchestrator and Playwright/Security workers. | Design and implement Go `orchestrator.Engine` managing bounded step-wise state (`Observe → Think → Act → Verify → Replan`), loop detection, step/token/time caps, and structured tool calls (`browser.*`, `security.*`, `discovery.*`). |
| **Dynamic replanning** | Absent. `execution_jobs.frozen_test_cases` is immutable per job (`00011`), and `explorer.ts` / `functional-executor.ts` never add/update scenarios when encountering new elements, auth redirects, or UI state changes. | `db/migrations/00011_*`, `apps/api/internal/execution/builder.go`, `functional-executor.ts` | **Missing** | Discovering a multi-step checkout or post-login dashboard never triggers new scenarios or updates test coverage; unexpected dialogs or failure detours cause immediate failure rather than replanning. | Add Orchestrator `Replan` phase capable of recording newly revealed elements into `interactive_elements`, flagging uncovered states, generating delta test candidates, and (if mutating scope/active policy) requesting incremental QA approval cleanly. |
| **Functional testing** | Deterministic Playwright action engine (`goto`, `click`, `fill`, `select`, `assert_text`, `assert_visible`, `api_request`), 12-col QA Spreadsheet, immutable `test_case_executions` + `execution_step_results`, live step/log/preview monitoring, CSV/XLSX export. | `workers/automation-playwright/src/functional-executor.ts`, `step-resolver.ts`, `apps/api/internal/testcase/`, `apps/web/src/components/QATestCaseSpreadsheet.tsx`, `E6T05Frontend.test.tsx`, live browser verification | **Implemented and verified** *(as deterministic runner; **not** AI-autonomous)* | Relies on manually curated/static JSON steps; limited action vocabulary (no hover, file upload, date picker, keyboard press, modal/iframe/shadow-DOM helpers, dialog handling, or API response schema checks); lacks AI self-healing/element-coverage linkage. | Keep deterministic assertion engine as execution ground truth ("AI cannot forge PASS/FAIL"), expand action/locator primitives (upload, select, date, keyboard, tab/accordion/dialog), and bind executions back to `interactive_elements`. |
| **Security testing** | Only DB schema (`security_findings`, `00012`), read/triage/export REST API (`securityfinding`), OpenAPI contract (`/security/plans`), `FindingsPage` Security tab, and `deploy/images.lock` digests exist. `workers/security-zap/` & `workers/security-nuclei/` are empty `.gitkeep` dirs; `command_builder.go` rejects `zap`/`nuclei`; `ingestion.go` has no ZAP/Nuclei parsers; `SecurityPage.tsx` uses `mockData.ts` + `PreviewNoticeModal`. | `workers/security-{zap,nuclei}/.gitkeep`, `apps/api/internal/execution/command_builder.go:57-59`, `apps/api/internal/securityfinding/`, `apps/web/src/pages/SecurityPage.tsx` | **Planned but not implemented / UI placeholder/mock only** | Cannot execute passive/active ZAP or Nuclei scans, ingest raw alerts, deduplicate findings, or run `Security Agent` triage/remediation correlation. | Implement `E8-T01`..`E8-T03`: containerized ZAP Automation Framework + Nuclei workers behind Egress Proxy, deterministic raw alert ingestion/dedup, `Security Agent` (evidence-bound confidence & remediation), and live `SecurityPage.tsx` wiring. |
| **Source-code audit** *(companion constraint)* | `source_audit_findings` schema (`00012`), read/triage/export REST API (`sourceaudit`), `FindingsPage` Source Audit tab, `deploy/images.lock` digests exist. `workers/source-audit/` is empty `.gitkeep`; `command_builder.go` rejects `source_audit`; `SourceAuditPage.tsx` uses `mockData.ts` + `PreviewNoticeModal`. | `workers/source-audit/.gitkeep`, `apps/api/internal/sourceaudit/`, `apps/web/src/pages/SourceAuditPage.tsx` | **Planned but not implemented / UI placeholder/mock only** | Cannot clone/fetch GitHub read-only repo, run Gitleaks/Semgrep, or execute Cloudflare 6-phase `Source Audit Agent` with programmatic file:line verification. | Implement `E9-T01`..`E9-T03` (bounded RO repo fetcher via Egress Proxy + Gitleaks/Semgrep + programmatic file/line verifier + `Source Audit Agent` + live UI). |
| **Defect analysis** | Deterministic `failure_classification` + automatic `defects` creation on `assertion_failure` linked to failure screenshot evidence (`ingestion.go`), manual triage UI (`DefectsPanel.tsx`) + CSV/XLSX export. However, `/executions/{id}/ai/analyze` is absent from `router.go`, `Automation Agent` does not exist, and `defects.ai_recommendation` / `execution_results.ai_summary` remain empty. | `apps/api/internal/execution/ingestion.go:1025-1091`, `apps/api/internal/defect/`, `apps/web/src/components/DefectsPanel.tsx`, `apps/api/internal/http/router.go` | **Partially implemented** | Deterministic failure creates defects well, but cannot semantically distinguish app bugs vs stale locators vs test environment vs auth expiry via AI, nor propose reproduction/fix hints grounded in traces/DOM/logs. | Implement `Automation Agent` + `/executions/{id}/ai/analyze` (consuming redacted step failure, DOM snapshot, console/HTTP logs, and valid `evidence_ids`) without ever altering deterministic `PASS/FAIL` statuses. |
| **Evidence collection** | `LocalFSStore` (`O_NOFOLLOW`, SHA-256 verification, per-execution byte/count quotas), `scrubber.go` (JSON/text/`trace.zip` redaction), `EvidenceHandler`, `EvidenceTraceViewerModal.tsx`, `ReapOrphans` staging cleanup. | `apps/api/internal/evidence/{storage,scrubber,validation,service}.go`, `handlers/evidence_handler.go`, `EvidenceTraceViewerModal.tsx`, `execution/scheduler.go` | **Implemented and verified** *(core)* / **Partially implemented** *(retention & HAR/video)* | (1) `functional-executor.ts` does not capture redacted Playwright video (`.webm`) or Network HAR (`recordHar`); (2) Only staging-orphan reaper exists — **no 30-day evidence retention sweeper (`E10-T01`)**. | Add bounded HAR + DOM-masked video capture + HAR/video scrubbing (`scrubber.go`), plus scheduled 30-day evidence retention sweeper emitting `audit_logs`. |
| **Coverage reporting** | Backend `apps/api/internal/report/` aggregates DB counts (`test_plans`, `test_cases`, `executions`, `defects`, `security_findings`, `source_audit_findings`, `evidence`) & exports MD/HTML/JSON. PDF returns `503 PDF_RENDERER_UNAVAILABLE`. Frontend `ReportsPage.tsx`, `ReportDetailPage.tsx`, and `ProjectDetailPage` Reports tab use `mockData.ts`. | `apps/api/internal/report/{model,repository,service,render}.go`, `apps/api/cmd/server/main.go:304`, `apps/web/src/pages/{ReportsPage,ReportDetailPage,ProjectDetailPage}.tsx` | **Partially implemented** *(Backend deterministic)* / **UI placeholder/mock only** *(Frontend Reports)* | (1) Zero **page coverage** and zero **interactive element coverage** metrics (`% elements TESTED/BLOCKED/INACCESSIBLE/SKIPPED_WITH_REASON/PENDING`); (2) No AI `Reporting Agent` (`ai_session_id` always `nil`); (3) No `workers/pdf-renderer/` container; (4) Reports UI + Dashboard UI entirely mock. | Extend `SummaryStats` + report renderer with Page Coverage & Interactive Element Disposition Breakdown, build `workers/pdf-renderer` (`--network=none`), wire `Reporting Agent`, and connect `ReportsPage`/`ReportDetailPage`/`DashboardPage` to live APIs. |
| **Hybrid model routing** | BYOAI (`00008`), AES-256-GCM Vault, Owner-only Local AI (trigger + middleware + router), 9 adapters (`gemini`, `openai`, `anthropic`, `deepseek`, `nvidia_build`, `openai_compat`, `ollama`, `lmstudio`, `vllm`), separate Cloud SSRF (`packages/ssrf`) & Local SSRF (`local_ai.go`), `router.Router` Privacy Gate + fallback on transient error (`SettingsPage.tsx` live). | `services/ai-orchestrator/{provider,adapters/*,router/*}.go`, `apps/api/internal/aimodel/`, `apps/api/internal/ssrf/`, `apps/web/src/pages/SettingsPage.tsx` | **Implemented and verified** *(BYOAI + Router + Privacy Gate)* | Router is isolated to `TestConnection`; never invoked for task-complexity routing (Light/Local triage vs Cloud complex planning), token-budget chunking, schema-repair retries, or `degraded_unavailable` (`503`) agent responses in production endpoints. | Wire `router.Router` into `AIOrchestrator` with policy-based task routing (matching `hybrid-ai-architecture.md` Sec 2 & Sec 4), structured JSON Schema validation + 1x repair retry, and fallback/fail-closed telemetry in `ai_sessions`/`ai_messages`. |

---

## D. Critical Product Gaps (Ranked by Impact on Product Vision)

### Rank 1 (P0 — EXISTENTIAL): AI Orchestrator, 5 Agents, and Reasoning Loop Are Completely Unimplemented
- **Reality:** `services/ai-orchestrator/agents/`, `orchestrator/`, and `prompts/` are empty directories. `apps/api/internal/http/router.go` exposes **zero** `/ai/*` endpoints (`/ai/sessions`, `/ai/sessions/{id}/messages`, `/projects/{id}/ai/generate-plan`, `/executions/{id}/ai/analyze`). `AIAssistantPage.tsx` only shows `mockData.ts` + `PreviewNoticeModal`.
- **Impact:** Without the AI brain, SENTRIQ cannot understand targets, generate scenarios from observations, reason mid-execution, analyze failures, or produce intelligent reports — contradicting Section 1 & Section 4 of the Product Vision.

### Rank 2 (P0 — CORE REQUIREMENT VIOLATION): No Complete Interactive Element Inventory or Disposition Tracking
- **Reality:** `inspector.ts` stops at `controls.length >= 60` per page, skips out-of-form inputs/selects/checkboxes/radios, skips ARIA widgets (`combobox`, `listbox`, `switch`, `dialog`, `details/summary`, tooltips, date pickers, custom clickables), never queries Playwright's Accessibility Tree, and never clicks/hovers/expands anything (`activated=false`). Observations are flat text notes in `exploration_observations` with **no `interactive_elements` entity**, **no status (`DISCOVERED | PLANNED | TESTED | BLOCKED | INACCESSIBLE | SKIPPED_WITH_REASON | PENDING`)**, and **no coverage math**.
- **Impact:** Directly violates Vision Section 2 (*"100% discovered in-scope interactive elements harus memiliki disposition yang jelas"*) and renders coverage percentages misleading or absent.

### Rank 3 (P0): Human-Driven Test Case Workflow Instead of Autonomous End-to-End Flow
- **Reality:** Even with `explorer.ts` working, discovery only runs if invoked via API (`no UI Explore button`), only explores unauthenticated public HTML (`authBundle` not passed in `runtime.ts:155`), and requires a human QA engineer to click `Create Case from Observation` (`openFromObservation` in `QATestCaseSpreadsheet.tsx`) and author Playwright JSON steps/assertions manually. Moreover, `00010` restricts `test_cases.classification` to `Positive | Negative | Boundary`, omitting `Edge Case` required by Vision Phase D.
- **Impact:** Violates Vision Section 1 (*"QA tidak seharusnya diwajibkan menulis seluruh test case... secara manual"*).

### Rank 4 (P0): Static Frozen Execution Model Blocks Autonomous `Observe → Think → Act → Verify → Replan`
- **Reality:** `execution_jobs.frozen_test_cases` (`00011`) and `plan_hash` (`00009`) assume 100% of Playwright steps and element selectors are static before Docker container launch. Playwright runs sequentially without feedback to/from the AI Orchestrator and exits immediately on structural divergence or unexpected UI states.
- **Impact:** Fails Vision Phase G (*"AI tidak boleh hanya menghasilkan rencana lalu menyerahkan seluruh pekerjaan kepada script statis"*).

### Rank 5 (P0 — Security Module Gap): Dynamic Security Testing (`ZAP`/`Nuclei`) and Source Code Audit (`Gitleaks`/`Semgrep`) Have Zero Execution Plane
- **Reality:** Despite `SecurityPage.tsx`, `SourceAuditPage.tsx`, DB tables (`00012`), OpenAPI specs, and `deploy/images.lock`, all four non-Playwright worker directories (`security-zap`, `security-nuclei`, `source-audit`, `pdf-renderer`) contain only `.gitkeep`. `command_builder.go` fail-closes on non-Playwright workers, `ingestion.go` has no alert/SAST ingestors, and UI pages serve `mockData.ts`.
- **Impact:** SENTRIQ is advertised as a *Hybrid Functional Testing & Application Security Assessment Platform*, yet Security Assessment (`Phase F` Security Testing + `Source Audit`) cannot run at all.

### Rank 6 (P1): Authenticated Exploration & OTP Consumption Gaps in Test Prep
- **Reality:** `explorer.ts` does not log in via `target_accounts` (so gated app surfaces after login remain undiscovered until manual tests run), and `registration-executor.ts` detects `EMAIL_OTP_WALL_PATTERN` only to mark `BLOCKED` without calling the already-configured `test_email_providers` endpoint (`mailpit`/`mailhog`/`sandbox_webhook`) to complete verification.
- **Impact:** Blocks autonomous Phase B/C traversal of realistic web apps requiring signup + login + role-based views.

### Rank 7 (P1): Mocked Visibility Surfaces (`DashboardPage`, `ReportsPage`, `ReportDetailPage`) & Coverage Blindness
- **Reality:** `DashboardPage.tsx`, `ReportsPage.tsx`, `ReportDetailPage.tsx`, `ProjectDetailPage` Reports tab, and `SettingsPage` Governance card render `mockData.ts` instead of live APIs (`GET /dashboard/summary`, `GET /settings/governance`, `GET/POST /projects/{id}/reports`). Backend `report` package works cleanly for MD/HTML/JSON, but has no Page/Element Coverage breakdown, no AI `Reporting Agent`, and `503` on PDF export.
- **Impact:** QA supervisors see fake demo data on the landing dashboard and reports screens unless explicitly checking `/executions` or `/findings`.

### Rank 8 (P2): Missing Evidence Retention Sweeper & Video/HAR Redaction Execution
- **Reality:** `storage.go` only reaps orphaned staging files (`ReapOrphans`); no 30-day retention sweeper deletes aged artifacts (`E10-T01`), and `functional-executor.ts` does not capture/redact Playwright videos or HAR files.

---

## E. Architecture Gap Analysis

### 1. Components to Preserve As-Is (Security & Governance Bedrock)
- `workers/egress-proxy/` & `packages/ssrf/` & `apps/api/internal/ssrf/`: Anti-SSRF, DNS pinning, IPv4/IPv6/NAT64 classification, lab endpoint pinning, `target_contacted` atomic tracking.
- `apps/api/internal/crypto/`, `auditlog/`, `auth/`, `http/middleware/`: AES-256-GCM + AAD Vault, append-only hash-chained `audit_logs`, Argon2id + JWT `HttpOnly` + CSRF Origin + `RequireResourceOwner`.
- `apps/api/internal/runtime/`, `execution/{secrets,workertoken,workspace,broker,live_ipc}.go`: Hardened `--internal` Docker lifecycle, Ed25519 worker tokens, `0400` `tmpfs` secrets wiped on exit, pre-masked WS/SSE monitoring.
- `services/ai-orchestrator/{provider,adapters,router}` & `apps/api/internal/aimodel/`: BYOAI per-user isolation, Owner-only Local AI enforcement, Privacy Gate sanitizer, 9 adapters.

### 2. Components Requiring Targeted Fixes / Upgrades
| Component | Required Architectural Fix |
|---|---|
| **`workers/automation-playwright/` (`explorer.ts`, `inspector.ts`)** | Remove 60-control blind cap; add Accessibility Tree (`page.accessibility.snapshot()`) + full interactive widget selector set (forms, standalone inputs/selects/checkboxes/radios, ARIA `combobox`/`listbox`/`switch`/`dialog`/`tab`/`tooltip`, `details/summary`, pagination, file/date controls); support safe non-destructive UI state expansion (`click` tabs/accordions/menus/pagination, read-only state capture) + authenticated exploration via `target_accounts`; assign deterministic element fingerprints (`target_id + normalized_route + role + name + locator`). |
| **Database Schema (`00014+` forward-only)** | Add `discovered_pages` & `interactive_elements` tables tracking per-element identity, component/journey, and disposition (`DISCOVERED`, `PLANNED`, `TESTED`, `BLOCKED`, `INACCESSIBLE`, `SKIPPED_WITH_REASON`, `PENDING`) + linked `test_case_id`/`evidence_id`; widen `test_cases.classification` CHECK to include `'Edge Case'`; add `ai_orchestrator_runs` / autonomous step-ledger linkage for auditability. |
| **Approval & Governance (`plan`, `approval`, `execution`)** | Keep static `plan_hash` strict for manual/regression suites and active scans. Introduce **Autonomous Budget Envelope** inside `plan_hash` (`module='exploration'` / autonomous functional mission: allowed hosts/paths/methods, max pages, max interactive steps, write/mutation policy, `target_account_id`) so the Orchestrator can run dynamic `Observe → Think → Act → Verify → Replan` loops *inside an already-approved canonical envelope* without bypassing QA authorization or PostgreSQL approval triggers. |
| **`registration-executor.ts` + Control Plane OTP Helper** | Add Control-Plane-mediated read-only OTP/verification polling against `test_email_providers` when `EMAIL_OTP_WALL_PATTERN` triggers, sanitizing fetched OTP/link before delivering to the worker. |
| **`apps/api/internal/report/`** | Add `PageCoverage` + `ElementDispositionCoverage` to `SummaryStats` (`report/model.go`, `repository.go`, `render.go`); inject `workers/pdf-renderer` via `report.WithPDFRenderer(...)`; pass `Reporting Agent` session summary when AI is configured. |
| **`apps/api/internal/evidence/`** | Add 30-day retention sweeper (`E10-T01`), plus optional bounded video/HAR capture & redaction in `functional-executor.ts` / `scrubber.go`. |

### 3. New Components to Build
1. **AI Orchestrator Engine (`services/ai-orchestrator/orchestrator/` + `prompts/` + `agents/`):**
   - `Orchestrator` coordinator managing shared execution state, model selection (Local 3B/4B vs Cloud), token budgets, schema validation (`santhosh-tekuri/jsonschema/v6` + 1x repair), `degraded_unavailable` (`503`) semantics, and bounded `Observe → Think → Act → Verify → Replan` loop with cycle/time/step limits.
   - All **5 grounded Agents**:
     - `QA Agent` (Discovery Inventory + Element Inventory → `features` + `Positive/Negative/Boundary/Edge Case` `test_cases` linked to `interactive_elements` & `observation_id`, plus explicit `SKIPPED_WITH_REASON`/`BLOCKED` justifications).
     - `Automation Agent` (Failure triage distinguishing `app_defect`, `flaky_selector`, `environment_error`, `auth_issue`, `timeout` strictly grounded in `evidence_ids`).
     - `Security Agent` (ZAP/Nuclei planning within `target_scopes` + alert dedup/triage/remediation grounded in raw alerts).
     - `Source Audit Agent` (6-phase Cloudflare workflow over Gitleaks/Semgrep + redacted repo slices with programmatic `file:line` verifier and `needs_validation` -> `severity=NULL`).
     - `Reporting Agent` (Cross-module executive & coverage narrative preserving 3-entity finding isolation).
   - **Orchestrator ↔ Worker Step Protocol** (for autonomous interactive Playwright turns: sanitized DOM/AX-tree state out → single validated bounded tool action back inside `execution_id` container).
2. **Backend HTTP Endpoints (`apps/api/internal/http/router.go` + handlers):**
   - Wire OpenAPI-defined `/ai/sessions*`, `/projects/{projectId}/ai/generate-plan`, `/executions/{executionId}/ai/analyze`, `/dashboard/summary`, `/settings/governance`, plus `/projects/{projectId}/explorations` `POST` (or one-click Explore trigger) & `/explorations/{id}/generate-test-cases` & `/projects/{id}/coverage` (Interactive Element Inventory + disposition coverage).
3. **Missing Worker Containers (`workers/security-zap/`, `workers/security-nuclei/`, `workers/source-audit/`, `workers/pdf-renderer/`)** + parsers in `execution/ingestion.go` + commands in `command_builder.go`.
4. **Live Frontend Wiring:** Remove `mockData.ts` reliance from `DashboardPage.tsx`, `AIAssistantPage.tsx`, `SecurityPage.tsx`, `SourceAuditPage.tsx`, `ReportsPage.tsx`, `ReportDetailPage.tsx`, `ProjectDetailPage` Reports tab, and `SettingsPage` Governance; add **Discovery & Interactive Element Coverage View** (showing 100% element accounting & dispositions) + **Explore Target with AI** workflow.

---

## F. Existing Work Preservation

The following tested subsystems are solid, security-compliant, and **must NOT be rewritten or weakened**:

1. **Controlled Egress & SSRF Defense (`packages/ssrf/`, `apps/api/internal/ssrf/`, `workers/egress-proxy/`):** Centralized IPv4/IPv6/NAT64 CIDR classification, DNS pinning (`DialPinned`), `VerifySocketAddr`, lab endpoint strict pinning, and `target_contacted` atomic tracking (already verified with Docker E2E and NVIDIA/Cloud AI tests).
2. **Auth, RBAC, Cryptographic Vault & Audit Chain (`apps/api/internal/{auth,user,crypto,auditlog}` + `00001`–`00005`):** Single-role `qa_engineer` + Owner flag (`00008`), Argon2id, `HttpOnly` JWT + CSRF Origin + `RequireResourceOwner`, AES-256-GCM + AAD vault, append-only `audit_logs` hash chain.
3. **Project, Target, Scope, Target Accounts & Email Provider Core (`00006`–`00007`, `internal/{project,target,scope,targetaccount}`):** Complete live CRUD, validation, masking, and UI in `ProjectsPage.tsx` & `ProjectDetailPage.tsx`.
4. **Approval Engine & Hardened Docker Execution Plane (`00009`–`00011`, `internal/{planhash,plan,approval,runtime,execution}`):** Canonical RFC 8785 hash, DB enforcement triggers, PG `SKIP LOCKED` queue, `--internal` non-root read-only containers, Ed25519 worker tokens, `0400` `tmpfs` secrets, and live WS/SSE streaming (`useExecutionMonitor.ts`).
5. **Playwright Functional Engine, Spreadsheet, Findings & Trace Viewer (`workers/automation-playwright/`, `internal/{testcase,defect,evidence,securityfinding,sourceaudit,report}`, `QATestCaseSpreadsheet.tsx`, `DefectsPanel.tsx`, `EvidenceTraceViewerModal.tsx`):** Immutable `test_case_executions`, auto-defect creation on `assertion_failure`, 12-col spreadsheet, CSV/XLSX authenticated downloads, ZIP trace inspection, and backend consolidated report service (`MD/HTML/JSON`).
6. **BYOAI Foundation (`00008`, `services/ai-orchestrator/{provider,adapters,router}`, `SettingsPage.tsx` AI Models):** Secure per-user credential isolation and Owner-only Local AI enforcement.

---

## G. Revised Product Workflow

Preserving human governance (`Supervisor`) and worker isolation while placing the **AI Orchestrator** at the center:

```mermaid
flowchart TD
    A["Phase A: Target Setup (QA Supervisor)\nProject + web_url / optional GitHub repo +\nScope + Optional Credentials / auto_register"] --> B1["Approve Discovery Envelope\n(Canonical plan_hash bound to target/scope/budget)"]
    B1 --> B["Phase B: Autonomous Discovery (AI + Playwright)\nMulti-pass BFS + safe UI interaction (tabs/modals/accordions)\n+ Accessibility Tree + DOM + XHR/Router observation"]
    B --> C{"Phase C: Auth / Gate / Barrier?\nLogin form, Role gate, OTP, CAPTCHA"}
    C -- "CAPTCHA / MFA / Privileged Access Needed" --> C_WAIT["Mark Element/Route BLOCKED_NEEDS_QA\nPause & prompt QA cleanly (never bypass)"]
    C -- "Auto-register Allowed & Safe" --> C_REG["register_account + Control-Plane OTP Read (if configured)\nLogin & Re-enter Discovery as Authenticated Role"]
    C -- "Credentials Provided" --> C_LOGIN["Vault AES-256-GCM -> tmpfs 0400\nAuthenticated Recursive Discovery Pass"]
    C -- "Public Surface Done" --> INV["Persist Page Inventory &\n100% Interactive Element Inventory (status=DISCOVERED)"]
    C_REG --> INV
    C_LOGIN --> INV

    INV --> D["Phase D: Autonomous Test Design (QA Agent + Security Agent)\nAnalyze Inventory + Observations + Scope ->\nGenerate Positive / Negative / Boundary / Edge Scenarios\nMap EVERY Element -> PLANNED or SKIPPED_WITH_REASON / BLOCKED"]
    D --> E["Phase E: QA Supervisor Review & Approval\nInspect Element Coverage Plan (100% accounted for),\nGenerated Scenarios, Test Data (masked), Security Policy ->\nApprove Plan Hash (or Bounded Autonomous Envelope)"]
    E --> F["Phase F & G: Autonomous Execution + Reasoning Loop\n1. Observe: DOM, AX Tree, Screenshot, Logs, Network\n2. Think: AI Orchestrator selects next action / evaluates failure\n3. Act: Playwright Worker (functional) or ZAP/Nuclei/SAST (security)\n4. Verify: Deterministic Assertions / Raw Scanner Alerts\n5. Replan: Discover revealed UI -> append delta inventory/scenarios\n(Bounded by max_steps, max_depth, timeout, cycle guard)"]
    F --> H["Phase H: Results, Analysis & Coverage Reporting\nAutomation Agent Triage (app defect vs locator vs env)\nInteractive Element Coverage (100% disposition proof)\nSeparated Defects / DAST / SAST + Trace/Screenshots/Logs\nConsolidated Report (MD/HTML/JSON/PDF --network=none)"]
```

---

## H. Revised Implementation Backlog (Mapped to Existing E1–E11)

Existing `PASS` tasks (`E0`–`E3`, `E4-T01`, `E7-T01`, `E7-T02`) stay untouched, stale `backlog` labels for `E4-T02..E6-T05` are reconciled against reality, and autonomous gaps are slotted cleanly into existing Epics without inventing arbitrary new phases:

| Epic / Task | Backlog Current Label | Actual Repo Reality | Required Backlog Amendment / Revised Scope & Dependencies |
|---|---|---|---|
| **`E4-T02`–`E4-T05`** | Marked `PENDING` | **IMPLEMENTED (Static Plan/Approval)** | Update status to `PASS (Static Plans)`; extend `E4-T02`/`E4-T03` cleanly for optional **Bounded Autonomous Session Envelope** in `planhash` (so `Observe→Think→Act` turns stay governed by `plan_hash` without breaking `trg_exec_jobs_approval_gate`). |
| **`E5-T01`–`E5-T04`** | Unmarked | **PASS (`E5-T02-A` marked PASS)** | Mark `E5-T01..E5-T04` `PASS` (core); add minor extension under `E5-T03` for structured sanitized DOM/AX-tree state telemetry IPC alongside JPEG frames for live AI observation. |
| **`E6-T01`–`E6-T05`** | Unmarked / `E6-T05 NOT STARTED` | **`E6-T01..E6-T04` PASS; `E6-T05` mostly complete (fix gap 3 UI logs)** | Mark `E6-T01..E6-T05` baseline `PASS` once final E6-T05 E2E sign-off closes; add **E6-T02b / E6-T03b amendments** *(Dep: E6-T02/E6-T03)*: (1) Upgrade Playwright Explorer with Accessibility Tree, full widget capture (removing 60-control limit), safe state expansion (tabs/modals/accordions), authenticated crawl pass, & normalized `discovered_pages` + `interactive_elements` disposition schema (`00014`); (2) Wire Control-Plane OTP fetch for `test_email_providers` in `register_account`; (3) Extend `test_cases.classification` with `'Edge Case'`. |
| **`E7-T03`** | Unmarked (Pending) | **NOT STARTED** (`agents/`, `orchestrator/` empty) | **Core Autonomous Intelligence Epic:** Implement `services/ai-orchestrator/{orchestrator,prompts,agents}`: (1) `QA Agent` generating grounded `Positive/Negative/Boundary/Edge Case` scenarios covering 100% of `interactive_elements` (or explicit `SKIPPED_WITH_REASON`/`BLOCKED`); (2) Bounded `Observe → Think → Act → Verify → Replan` execution loop with cycle/step/timeout limits; (3) `Automation Agent` root-cause & defect-vs-locator-vs-infra triage bound to `evidence_ids`; (4) Wire `/ai/sessions*`, `/projects/{id}/ai/generate-plan`, `/explorations/{id}/generate-test-cases`, `/executions/{id}/ai/analyze` into `router.go`. |
| **`E7-T04`** | Unmarked (Pending) | **UI Placeholder/Mock Only** | Connect `AIAssistantPage.tsx` to live `/ai/*` endpoints; add **One-Click "Explore & Generate Autonomous Plan"** trigger + **Interactive Element Coverage Drawer/Tab** inside `AutomationPage` / `ProjectDetailPage` (`DISCOVERED..TESTED` status badges, % coverage KPIs); remove `PreviewNoticeModal` from `AIAssistantPage.tsx`. |
| **`E8-T01`–`E8-T03`** | Unmarked (Pending) | **Planned Only (`.gitkeep` + DB/RO API + Mock UI)** | Build `workers/security-zap/` & `workers/security-nuclei/` Docker workers, command builders, raw alert parser/dedup in `ingestion.go`, `Security Agent` *(Dep: `E7-T02`/`E7-T03`)*, and live wire `SecurityPage.tsx` (removing `mockData.ts`). |
| **`E9-T01`–`E9-T03`** | Unmarked (Pending) | **Planned Only (`.gitkeep` + DB/RO API + Mock UI)** | Build `workers/source-audit/` (Read-Only GitHub fetcher via proxy + Gitleaks + Semgrep + repo limits), `Source Audit Agent` *(Dep: `E7-T02`/`E7-T03`, programmatic file:line verifier)*, and live wire `SourceAuditPage.tsx` (removing `mockData.ts`). |
| **`E10-T01`–`E10-T03`** | `E10-T02 PARTIAL` | **Backend Report + MD/HTML/JSON PASS; Agent, PDF, Retention, Reports/Dashboard UI Pending** | (1) Implement 30-day retention sweeper + Playwright video/HAR redaction (`E10-T01`); (2) Add `PageCoverage` + `InteractiveElementCoverage` metrics to `report/` + wire `Reporting Agent` (`E7-T03` dep) + build `workers/pdf-renderer/` (`--network=none`) (`E10-T02`); (3) Live wire `DashboardPage.tsx` (`/dashboard/summary`), `ReportsPage.tsx`, `ReportDetailPage.tsx`, `ProjectDetailPage` Reports tab, & `SettingsPage` Governance (`/settings/governance`) (`E10-T03`). |
| **`E11-T01`–`E11-T03`** | Unmarked (Pending) | **Empty `tests/{security,integration,e2e,ai-eval}` dirs** *(tests live inside package dirs)* | Populate `tests/ai-eval/` (golden grounding, non-hallucination, element coverage, prompt-injection evals), `tests/security/`, full E2E autonomous workflow tests (`Discover → Understand → Generate → Approve → Execute/Replan → Report`), and `14 GiB` RAM / `5.6 GiB` VRAM stress verification. |

---

## I. Measurable Acceptance Criteria

### I.1 Recursive Discovery & Authenticated Exploration
1. **Depth & Deduplication:** Given a multi-route target app (including SPA navigation, modals, tabs, accordions, paginated tables, and auth-gated pages), Playwright Explorer discovers **100% of reachable in-scope routes** up to `max_crawl_depth` within `max_pages` without visiting out-of-scope origins, excluded paths (`/logout`, etc.), or looping on equivalent canonical URLs.
2. **State & Authentication Expansion:** When valid `target_accounts` credentials or permitted `auto_register` exist, Explorer executes both unauthenticated and authenticated discovery passes, recording distinct authenticated elements without exposing plaintext secrets in `exploration_observations`, logs, screenshots, or traces.
3. **Barrier Accounting:** Every route/control blocked by HTTP `401`/`403`, CAPTCHA, missing OTP/MFA, or forbidden consent policy produces a persisted `barrier` / `BLOCKED` / `INACCESSIBLE` record with specific `blocked_reason` and screenshot evidence — **0 silent drops** and **0 anti-bot bypasses**.

### I.2 100% Disposition of Discovered In-Scope Interactive Elements
1. **Zero Blind Cap Truncation:** All in-scope interactive controls (buttons, links, nav items, forms, inputs, password fields, selects/comboboxes, checkboxes, radios, searches, tabs, accordions, pagination, modals, file uploads, date pickers, tooltips, custom ARIA/clickable widgets) discovered via combined DOM + Accessibility Tree + safe interaction inspection are persisted in `interactive_elements` with: `observed_url`, `element_uid`, `element_type`, `accessible_name`, primary + fallback `locator_strategy`, `is_visible`, `is_enabled`, `parent_component`, `discovery_timestamp`, `auth_context`, `associated_journey`, `disposition_status`, `test_case_id` (if planned/tested), `evidence_id`, and `disposition_reason`.
2. **Strict Disposition Invariant (100% Accounting Formula):**
   For every active discovery scope on a target:
   $$\text{Count}(\text{DISCOVERED}) = \text{Count}(\text{TESTED}) + \text{Count}(\text{PLANNED}) + \text{Count}(\text{BLOCKED}) + \text{Count}(\text{INACCESSIBLE}) + \text{Count}(\text{SKIPPED\_WITH\_REASON}) + \text{Count}(\text{PENDING})$$
   - Before execution completion is eligible for **"Full Scope Assessment"**, **`PENDING == 0`** and **`DISCOVERED` without disposition reason == 0**.
   - Every `SKIPPED_WITH_REASON`, `BLOCKED`, and `INACCESSIBLE` element must carry a non-empty structured reason code (e.g., `captcha_barrier`, `destructive_excluded_by_policy`, `mfa_required`, `disabled_in_current_state`) and evidence reference where observable.
   - Consolidated Reports explicitly separate **Page Coverage %**, **Interactive Element Test Execution %** (`TESTED / testable_elements`), and **Interactive Element Accounting %** (must equal `100.0%` accounted for).

### I.3 Autonomous AI Orchestration, Grounding & Reasoning Loop
1. **Zero-Authoring QA Flow:** Providing ONLY `target URL + scope (+ optional creds)` produces grounded `features` and `test_cases` covering `Positive`, `Negative`, `Boundary`, and `Edge Case` categories with valid `observation_id` / `element_id` references — **0% hallucinated selectors/evidence IDs** persisted to DB (enforced by programmatic validator).
2. **Bounded Reasoning Loop (`Observe → Think → Act → Verify → Replan`):** On an execution encountering dynamically revealed DOM elements (e.g., modal/wizard steps) or non-fatal navigation detours inside an approved envelope, the Orchestrator observes state deltas, selects a corrective/follow-up action within `max_steps` / `timeout_seconds`, prevents action cycles (`repeat_state_limit`), and preserves immutable step-by-step auditability.
3. **Truth Separation:** AI Orchestrator **never** directly writes `PASS`/`FAIL` execution outcomes or `Approved` statuses; assertions and security tool outputs remain deterministic, while `Automation Agent` failure analysis must cite >=1 real `evidence_id`.
4. **Hybrid Privacy & Fallback:** Payloads with `privacy_level='confidential'` or secret patterns never touch Cloud AI (`0` violations); unavailable Cloud AI degrades cleanly to Ollama (`<=8k` classification/triage) or returns explicit `503 degraded_unavailable` without fabricated test cases/findings.

### I.4 Security Workers & Reporting Parity
1. **DAST/SAST Isolation:** `security-zap`, `security-nuclei`, and `source-audit` execute strictly inside `sentriq-worker-internal` via Egress Proxy, honoring `allow_active_scan`, rate limits, `100MB/250MB/15k/2MB` repo caps, and maintaining strict DB/UI/Report isolation between `defects`, `security_findings`, and `source_audit_findings`.
2. **Live Supervisor Visibility:** Zero pages in `apps/web/src/pages/` load `mockData.ts` or show `PreviewNoticeModal`; Reports export valid Markdown, HTML, JSON, and PDF (`--network=none`).

---

## J. Recommended Execution Order

Following strict architectural dependencies to transform SENTRIQ into an autonomous platform **without rewriting working foundations**:

1. **Step 1 — Reconcile Backlog & Close E6-T05 Verification (`No Code Changes to Core Engine`):**
   - Complete the paused live browser verification for E6-T05 Gap 3 (`Execution Logs`) + cleanup, and update `docs/implementation/implementation-backlog.md` so `E4`–`E6` accurately reflect implemented reality.
2. **Step 2 — Comprehensive Discovery & Interactive Element Inventory (`E6-T02b` / `00014` Migration):**
   - Add `discovered_pages`, `interactive_elements` (full disposition enum), and `'Edge Case'` on `test_cases.classification`.
   - Upgrade `workers/automation-playwright` (`explorer.ts`, `inspector.ts`) to inspect Accessibility Tree + full widget DOM + safe UI state expansion + authenticated discovery pass, removing the `60` control cap and exporting structured element inventory.
   - Add Control-Plane-mediated OTP polling in `registration-executor.ts` for `test_email_providers` (`E6-T03b`).
3. **Step 3 — AI Orchestrator Core, Grounded Test Design & Failure Triage (`E7-T03`):**
   - Build `services/ai-orchestrator/{orchestrator,prompts,agents}` (`QA Agent` + `Automation Agent`), programmatic selector/observation/evidence validators, schema-repair loop, and wire `/ai/sessions*`, `/projects/{id}/ai/generate-plan`, `/explorations/{id}/generate-test-cases`, `/executions/{id}/ai/analyze` in `router.go`.
4. **Step 4 — Bounded Autonomous Execution & `Observe → Think → Act → Verify → Replan` Loop (`E4-T02b` + `E7-T03b`):**
   - Extend canonical `plan_hash` with an **Autonomous Session Envelope** (`max_steps`, `max_pages`, `mutation_policy`) and wire step-wise telemetry IPC between Playwright worker and AI Orchestrator (`Observe → Think → Act → Verify → Replan`) with cycle/timeout protection and dynamic element delta capture.
5. **Step 5 — AI & Discovery Frontend Integration (`E7-T04` + Element Coverage UI):**
   - Live-wire `AIAssistantPage.tsx` (removing `mockData.ts`/`PreviewNoticeModal`), add "Explore & Auto-Design Scenarios" UI trigger, and add the **Interactive Element Coverage & Disposition Matrix** tab in `AutomationPage` / `ProjectDetailPage`.
6. **Step 6 — Security & Source Code Audit Workers + Agents (`E8-T01..E8-T03` & `E9-T01..E9-T03` in parallel):**
   - Build `workers/security-zap/`, `workers/security-nuclei/`, and `workers/source-audit/`, ingestion parsers, `Security Agent`, `Source Audit Agent` (with programmatic `file:line` verifier), and replace `mockData.ts` in `SecurityPage.tsx` & `SourceAuditPage.tsx`.
7. **Step 7 — Coverage Reporting, PDF Worker, Retention Sweeper & Live Dashboard/Reports UI (`E10-T01..E10-T03`):**
   - Add page + interactive-element coverage math to `apps/api/internal/report/`, wire `Reporting Agent`, build `workers/pdf-renderer/` (`--network=none`), implement the 30-day evidence retention sweeper + video/HAR redaction, and replace `mockData.ts` in `DashboardPage.tsx`, `ReportsPage.tsx`, `ReportDetailPage.tsx`, `ProjectDetailPage` Reports tab, and `SettingsPage` Governance.
8. **Step 8 — Autonomous Evaluation, Hardening & Acceptance (`E11-T01..E11-T03`):**
   - Build `tests/ai-eval/` (golden element coverage + zero-hallucination + prompt-injection benchmarks), `tests/security/`, full autonomous E2E tests (`Discover → Understand → Generate → Approve → Execute/Replan → Report`), and `14 GiB` RAM / `5.6 GiB` VRAM profiling.
