export type WorkerModule = 'exploration' | 'automation';
export type SupportedScanMode = 'exploration' | 'functional' | 'auto_registration';

export interface ResolvedExecutionMode {
  module: WorkerModule;
  scanMode: SupportedScanMode;
}

export type ContractVersion = '1.0' | '1.1' | '1.2';

export interface DiscoveryContext {
  project_id: string;
  target_id: string;
  exploration_id: string;
  inventory_generation: number;
  auth_context: string;
}

export interface DiscoveryBudgetSpec {
  max_pages?: number;
  max_elements_per_page?: number;
  max_total_elements?: number;
  max_ui_expansions_per_page?: number;
  max_dom_snapshot_bytes?: number;
  max_ax_tree_bytes?: number;
  page_nav_timeout_seconds?: number;
  exploration_timeout_seconds?: number;
}

export interface DiscoveryBudgetStatsPayload {
  pages_visited: number;
  pages_partial: number;
  elements_discovered: number;
  elements_out_of_scope: number;
  ui_expansions_performed: number;
  duration_ms: number;
  limits_hit: string[];
}

export interface DiscoveryMetadata {
  project_id: string;
  target_id: string;
  exploration_id: string;
  inventory_generation: number;
  discovery_mode: 'comprehensive_dom_ax';
  auth_context: string;
  budget_stats: DiscoveryBudgetStatsPayload;
}

export interface InventoryArtifactManifestPayload {
  schema_version: '1.2';
  evidence_type: 'exploration_log';
  relative_path: string;
  sha256_digest: string;
  size_bytes: number;
  mime_type: 'application/x-ndjson';
  pages_count: number;
  elements_count: number;
}

export type EnvelopeMode = 'autonomous_discovery' | 'autonomous_testing' | 'autonomous_hybrid';
export type MutationPolicy = 'read_only' | 'form_test_bounded';
export type DiscoveryMode = 'passive_bfs' | 'comprehensive_dom_ax';

export interface AutonomousEnvelope {
  mode: EnvelopeMode;
  allowed_hosts: string[];
  include_paths: string[];
  exclude_paths: string[];
  allowed_methods: string[];
  mutation_policy: MutationPolicy;
  max_pages: number;
  max_reasoning_steps: number;
  max_replans: number;
  repeat_state_limit: number;
  authorized_account_ids: string[];
}

export interface JobSpecRuntime {
  proxy_url?: string;
  proxy_token_file?: string;
  heartbeat_path?: string;
  result_path?: string;
  output_dir?: string;
  control_dir?: string;
  ipc_dir?: string;
}

export interface JobSpecLabEndpoint {
  host: string;
  ip: string;
  port: number;
}

export interface JobSpecTarget {
  url: string;
  commit_sha?: string;
  is_private_lab: boolean;
  private_lab_endpoints: JobSpecLabEndpoint[];
  auth_secret_file?: string;
}

export interface JobSpecScope {
  allowed_hosts: string[];
  include_paths: string[];
  exclude_paths: string[];
  allowed_methods: string[];
  allow_active_scan: boolean;
  max_requests_per_sec?: number;
  max_crawl_depth?: number;
}

export interface JobSpecStep {
  step_index?: number;
  action: string;
  target: string;
  value?: string | number | boolean;
  value_ref?: string;
  expected: string;
}

export interface JobSpecScenario {
  test_case_id?: string;
  code: string;
  title: string;
  objective?: string;
  preconditions?: string;
  expected_result?: string;
  assertions?: unknown[];
  classification?: 'Positive' | 'Negative' | 'Boundary' | 'Edge Case';
  test_data?: Record<string, unknown>;
  category: string;
  steps: JobSpecStep[];
}

export interface JobSpec {
  schema_version: ContractVersion;
  execution_id: string;
  plan_hash: string;
  worker_type: string;
  attempt_number?: number;
  worker_id?: string;
  module: string;
  heartbeat_interval_seconds?: number;
  runtime?: JobSpecRuntime;
  target: JobSpecTarget;
  scope: JobSpecScope;
  autonomous_envelope?: AutonomousEnvelope;
  discovery_mode?: DiscoveryMode;
  discovery_context?: DiscoveryContext;
  discovery_budget?: DiscoveryBudgetSpec;
  timeout_seconds: number;
  parameters: Record<string, unknown>;
  scenarios?: JobSpecScenario[];
}

export interface ProxyCredentials {
  server: string;
  username: string;
  password: string;
  bypass: string;
}

export interface StagedRegistrationAccount {
  account_id: string;
  account_label?: string;
  email: string;
  username?: string;
  password: string;
  profile_data?: Record<string, unknown>;
}

export interface AuthSecretBundle {
  target_auth?: unknown;
  target_accounts?: Record<string, unknown>;
  value_refs?: Record<string, unknown>;
  registration_account?: StagedRegistrationAccount;
}

export interface AutoRegistrationDiscoverySpec {
  exploration_id?: string;
  observed_url: string;
  login_url?: string | null;
  page_title?: string;
  dom_selector_candidates?: unknown[];
  form_fields?: unknown[];
}

export interface WorkerHeartbeat {
  timestamp: string;
  execution_id: string;
  worker_id: string;
  attempt_number: number;
  phase: string;
  message: string;
}

export interface WorkerStepTelemetryPayload {
  execution_id: string;
  worker_id: string;
  attempt_number: number;
  sequence: number;
  test_case_id: string;
  step_index: number;
  action: string;
  target_locator: string;
  status: 'PASS' | 'FAIL' | 'BLOCKED' | 'SKIPPED' | 'ERROR';
  actual_output: string;
  error_message?: string | null;
  duration_ms: number;
  timestamp: string;
}

export type WorkerOutcome = 'Passed' | 'Failed' | 'Skipped' | 'Error' | 'Blocked';

export type TurnCommandAction =
  | 'goto'
  | 'click'
  | 'fill'
  | 'select'
  | 'press'
  | 'expand_ui'
  | 'assert'
  | 'capture_state'
  | 'authenticate'
  | 'stop';

export interface TurnObservationPayload {
  schema_version: '1.0';
  execution_id: string;
  attempt_number: number;
  seq: number;
  observed_url: string;
  page_title: string;
  turn_state_hash: string;
  observation_type: 'ready' | 'action_result' | 'barrier' | 'completed' | 'error';
  summary?: string;
  dom_summary?: Record<string, unknown>;
  ax_summary?: unknown[];
  last_action_status?: string;
  pages_visited?: number;
  replan_count?: number;
  repeat_state_count?: number;
  observed_at: string;
}

export interface TurnCommandPayload {
  schema_version: '1.0';
  execution_id: string;
  attempt_number: number;
  seq: number;
  expected_obs_seq: number;
  action: TurnCommandAction;
  target?: string;
  target_url?: string;
  method?: string;
  is_mutating?: boolean;
  value_ref?: string;
  value?: string | number | boolean;
  account_id?: string;
  stop_reason?: string;
  max_action_time_seconds?: number;
  issued_at: string;
}

export interface DiscoveredPage {
  canonical_url: string;
  state_hash: string;
  page_title?: string;
  scope_status: 'IN_SCOPE' | 'OUT_OF_SCOPE';
  out_of_scope_reason?: string | null;
  auth_context?: string;
}

export interface InteractiveElement {
  element_uid: string;
  page_url: string;
  element_type: string;
  accessible_name?: string;
  locator_strategy: string;
  parent_component?: string;
  associated_journey?: string;
  is_visible?: boolean;
  is_enabled?: boolean;
  scope_status: 'IN_SCOPE' | 'OUT_OF_SCOPE';
  out_of_scope_reason?: string | null;
  disposition_status: 'PENDING' | 'HAS_TEST_CASE' | 'BLOCKED' | 'INACCESSIBLE' | 'SKIPPED_WITH_REASON';
  disposition_reason?: string | null;
}

export type FailureClassification =
  | 'infra_startup_failure'
  | 'scope_violation'
  | 'timeout'
  | 'assertion_failure'
  | 'target_unreachable'
  | 'cancelled'
  | 'worker_crash';

export interface WorkerArtifactSpec {
  evidence_type:
    | 'screenshot'
    | 'video'
    | 'console_log'
    | 'network_har'
    | 'execution_log'
    | 'playwright_trace'
    | 'dom_snapshot'
    | 'exploration_log';
  relative_path: string;
  mime_type: string;
}

export interface ExplorationObservation {
  observation_type:
    | 'route'
    | 'nav'
    | 'form'
    | 'auth_flow'
    | 'register_flow'
    | 'validation'
    | 'interactive_element'
    | 'barrier';
  observed_url: string;
  page_title: string;
  dom_selector_candidates: unknown[];
  form_fields: unknown[];
  observation_notes: string;
  observed_at: string;
  screenshot_relative_path?: string | null;
  dom_snapshot_relative_path?: string | null;
}

export interface ExplorationResultItem {
  status: 'COMPLETED' | 'BLOCKED' | 'FAILED';
  pages_visited: number;
  forms_detected: number;
  summary: string;
  blocked_reason: string | null;
  observations: ExplorationObservation[];
  discovered_pages?: DiscoveredPage[];
  interactive_elements?: InteractiveElement[];
}

export interface AutomationStepResult {
  step_index: number;
  action: string;
  target_locator: string;
  status: 'PASS' | 'FAIL' | 'BLOCKED' | 'SKIPPED' | 'ERROR';
  actual_output: string;
  error_message: string | null;
  screenshot_relative_path: string | null;
  duration_ms: number;
}

export interface AutomationTestCaseResult {
  test_case_id: string;
  scenario_code: string;
  status: 'PASS' | 'FAIL' | 'BLOCKED' | 'SKIPPED' | 'ERROR';
  actual_result: string;
  expected_result: string;
  assertion_summary: Record<string, unknown>;
  browser_version?: string;
  os_environment?: string;
  duration_ms: number;
  steps: AutomationStepResult[];
}

export interface AutoRegistrationResultItem {
  status: 'COMPLETED' | 'BLOCKED' | 'FAILED';
  target_account_id: string;
  registration_status: 'pending' | 'verified' | 'login_verified' | 'blocked' | 'revoked';
  registered_url: string;
  login_url?: string | null;
  login_verified: boolean;
  blocked_reason: string | null;
  consent_checked: boolean;
  summary: string;
  screenshot_relative_path?: string | null;
  steps: AutomationStepResult[];
}

export interface WorkerResultPayload {
  schema_version: ContractVersion;
  execution_id: string;
  outcome: WorkerOutcome;
  blocked_reason?: string | null;
  duration_ms: number;
  metrics: Record<string, unknown>;
  items: Array<ExplorationResultItem | AutomationTestCaseResult | AutoRegistrationResultItem>;
  artifacts: WorkerArtifactSpec[];
  failure_classification?: FailureClassification | null;
  error_detail?: string | null;
  discovery_metadata?: DiscoveryMetadata;
  inventory_artifact?: InventoryArtifactManifestPayload;
  is_partial?: boolean;
  partial_reason_code?: string | null;
  partial_reason_detail?: string | null;
  warnings?: string[];
}
