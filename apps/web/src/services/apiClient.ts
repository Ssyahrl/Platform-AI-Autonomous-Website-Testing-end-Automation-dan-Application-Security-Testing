import type {
  AcceptInvitationRequest,
  AIModelConfig,
  AISession,
  AISessionDetail,
  Approval,
  ApprovalStatus,
  ApproveRequest,
  CreateAIModelConfigRequest,
  CreateAutomationPlanRequest,
  CreateDefectRequest,
  CreateFeatureRequest,
  CreateInvitationRequest,
  CreateInvitationResponse,
  CreateProjectRequest,
  CreateTargetAccountRequest,
  CreateTargetRequest,
  CreateTestCaseRequest,
  DashboardSummary,
  DefectDetail,
  DefectPriority,
  DefectType,
  ErrorResponse,
  EvidenceItem,
  ExecutionDetail,
  ExecutionJob,
  ExecutionJobStatus,
  ExecutionQueuedResponse,
  ExecutionStepsResponse,
  ExplorationDetail,
  Feature,
  GovernanceSettings,
  HealthzStatus,
  LoginRequest,
  LoginResponse,
  PaginatedApprovals,
  PaginatedAuditLogs,
  PaginatedDefects,
  PaginatedExecutions,
  PaginatedExplorationObservations,
  PaginatedExplorations,
  PaginatedFeatures,
  PaginatedProjects,
  PaginatedTestCases,
  PaginatedTestPlans,
  Project,
  ProjectDetail,
  ProjectTarget,
  RejectRequest,
  Report,
  RetryQueuedResponse,
  ReviewTestCaseRequest,
  SecurityFinding,
  SourceAuditFinding,
  TargetAccount,
  TargetAccountTestResponse,
  TargetScope,
  TargetUpdateResponse,
  TargetValidationResponse,
  TestCaseDetail,
  TestEmailProvider,
  TestEmailProviderTestResponse,
  TestAIModelResponse,
  TestPlanDetail,
  TriageStatus,
  UpdateAIModelConfigRequest,
  UpdateDefectRequest,
  UpdateProjectRequest,
  UpdateScopeRequest,
  UpdateScopeResponse,
  UpdateTargetAccountRequest,
  UpdateTargetRequest,
  UpdateTestCaseRequest,
  UpsertTestEmailProviderRequest,
  UserProfile,
} from '../types/api';

const API_BASE = import.meta.env.VITE_API_BASE_URL ?? '/api/v1';

export class ApiClientError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId: string;
  readonly details?: Record<string, unknown>;

  constructor(status: number, code: string, message: string, requestId = '', details?: Record<string, unknown>) {
    super(message);
    this.name = 'ApiClientError';
    this.status = status;
    this.code = code;
    this.requestId = requestId;
    this.details = details;
  }
}

export interface ApiAuthHooks {
  onSessionRefreshed?: (user: UserProfile) => void;
  onSessionExpired?: () => void;
  onForbidden?: (err: ApiClientError) => void;
}

export interface AuditLogQueryParams {
  project_id?: string;
  event_type?: string;
  from?: string;
  to?: string;
  page?: number;
  limit?: number;
}

export interface ExecutionQueryParams {
  project_id?: string;
  status?: ExecutionJobStatus;
  module?: string;
  page?: number;
  limit?: number;
}

export interface ApprovalQueryParams {
  project_id?: string;
  test_plan_id?: string;
  status?: ApprovalStatus;
  page?: number;
  limit?: number;
}

export interface TestCaseQueryParams {
  feature_id?: string;
  test_plan_id?: string;
  target_id?: string;
  classification?: 'Positive' | 'Negative' | 'Boundary';
  source_type?: 'observed' | 'ai_recommended' | 'manual';
  review_status?: 'ai_suggested' | 'approved' | 'rejected';
  latest_execution_status?:
    | 'NOT EXECUTED'
    | 'QUEUED'
    | 'RUNNING'
    | 'PASS'
    | 'FAIL'
    | 'BLOCKED'
    | 'SKIPPED'
    | 'ERROR';
  is_enabled?: boolean;
  search?: string;
  page?: number;
  limit?: number;
}

export interface DefectQueryParams {
  status?: TriageStatus;
  priority?: DefectPriority;
  defect_type?: DefectType;
  source_type?: 'automated' | 'manual';
  test_case_id?: string;
  execution_result_id?: string;
  search?: string;
  page?: number;
  limit?: number;
}

interface ExtendedRequestInit extends RequestInit {
  skipAuthRefresh?: boolean;
  _retryAfterRefresh?: boolean;
}

const AUTH_NO_REFRESH_PATHS = new Set([
  '/auth/login',
  '/auth/refresh',
  '/auth/logout',
  '/auth/accept-invitation',
]);

let authHooks: ApiAuthHooks = {};
let inflightRefreshPromise: Promise<LoginResponse> | null = null;

export function registerApiAuthHooks(hooks: ApiAuthHooks): () => void {
  authHooks = hooks;
  return () => {
    authHooks = {};
  };
}

export function resetApiClientInternalState(): void {
  inflightRefreshPromise = null;
  authHooks = {};
}

async function parseErrorResponse(res: Response): Promise<ApiClientError> {
  let parsed: ErrorResponse | null = null;
  try {
    parsed = (await res.json()) as ErrorResponse;
  } catch {
    parsed = null;
  }
  if (parsed?.error) {
    return new ApiClientError(
      res.status,
      parsed.error.code,
      parsed.error.message,
      parsed.error.request_id,
      parsed.error.details,
    );
  }
  return new ApiClientError(res.status, 'HTTP_ERROR', `HTTP ${res.status} ${res.statusText}`);
}

export async function refreshSessionSingleFlight(): Promise<LoginResponse> {
  if (!inflightRefreshPromise) {
    inflightRefreshPromise = (async () => {
      const res = await fetch(`${API_BASE}/auth/refresh`, {
        method: 'POST',
        credentials: 'include',
        headers: {
          Accept: 'application/json',
        },
      });
      if (!res.ok) {
        throw await parseErrorResponse(res);
      }
      const data = (await res.json()) as LoginResponse;
      authHooks.onSessionRefreshed?.(data.user);
      return data;
    })().finally(() => {
      inflightRefreshPromise = null;
    });
  }
  return inflightRefreshPromise;
}

async function fetchWithAuthRetry(path: string, init: ExtendedRequestInit | undefined, defaultAccept: string): Promise<Response> {
  const { skipAuthRefresh, _retryAfterRefresh, headers, ...fetchInit } = init ?? {};

  const requestHeaders: Record<string, string> = {
    Accept: defaultAccept,
    ...(fetchInit.body !== undefined ? { 'Content-Type': 'application/json' } : {}),
  };
  if (headers && typeof headers === 'object' && !Array.isArray(headers) && !(headers instanceof Headers)) {
    Object.assign(requestHeaders, headers as Record<string, string>);
  }

  const res = await fetch(`${API_BASE}${path}`, {
    credentials: 'include',
    ...fetchInit,
    headers: requestHeaders,
  });

  if (res.status === 401 && !skipAuthRefresh && !_retryAfterRefresh && !AUTH_NO_REFRESH_PATHS.has(path)) {
    try {
      await refreshSessionSingleFlight();
      return await fetchWithAuthRetry(
        path,
        {
          ...init,
          _retryAfterRefresh: true,
        },
        defaultAccept,
      );
    } catch (refreshErr) {
      authHooks.onSessionExpired?.();
      if (refreshErr instanceof ApiClientError) {
        throw refreshErr;
      }
      throw new ApiClientError(401, 'UNAUTHENTICATED', 'Session expired. Please sign in again.');
    }
  }

  if (!res.ok) {
    const apiErr = await parseErrorResponse(res);
    if (apiErr.status === 401 && _retryAfterRefresh) {
      authHooks.onSessionExpired?.();
    } else if (apiErr.status === 403) {
      authHooks.onForbidden?.(apiErr);
    }
    throw apiErr;
  }

  return res;
}

async function requestJSON<T>(path: string, init?: ExtendedRequestInit): Promise<T> {
  const res = await fetchWithAuthRetry(path, init, 'application/json');
  if (res.status === 204 || res.headers.get('content-length') === '0') {
    return undefined as T;
  }
  return (await res.json()) as T;
}

async function requestBinary(path: string, init?: ExtendedRequestInit): Promise<{ buffer: ArrayBuffer; contentType: string }> {
  const res = await fetchWithAuthRetry(path, init, '*/*');
  const buffer = await res.arrayBuffer();
  return {
    buffer,
    contentType: res.headers.get('content-type') ?? 'application/octet-stream',
  };
}

function parseDownloadFilename(contentDisposition: string | null, fallbackName: string): string {
  if (contentDisposition) {
    const match = /filename\*?=(?:UTF-8''|"?)([^";\r\n]+)"?/i.exec(contentDisposition);
    if (match?.[1]) {
      const cleaned = match[1].replace(/[\\/]/g, '_').trim();
      if (cleaned) {
        return cleaned;
      }
    }
  }
  return fallbackName;
}

async function downloadAuthenticatedFile(path: string, fallbackFileName: string): Promise<string> {
  const res = await fetchWithAuthRetry(path, { method: 'GET' }, '*/*');
  const blob = await res.blob();
  const filename = parseDownloadFilename(res.headers.get('content-disposition'), fallbackFileName);
  const objectUrl = URL.createObjectURL(blob);
  try {
    const anchor = document.createElement('a');
    anchor.href = objectUrl;
    anchor.download = filename;
    anchor.style.display = 'none';
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
  } finally {
    window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
  }
  return filename;
}

function buildTestCasesQuery(params?: TestCaseQueryParams): string {
  if (!params) return '';
  const q = new URLSearchParams();
  if (params.feature_id) q.set('feature_id', params.feature_id);
  if (params.test_plan_id) q.set('test_plan_id', params.test_plan_id);
  if (params.target_id) q.set('target_id', params.target_id);
  if (params.classification) q.set('classification', params.classification);
  if (params.source_type) q.set('source_type', params.source_type);
  if (params.review_status) q.set('review_status', params.review_status);
  if (params.latest_execution_status) q.set('latest_execution_status', params.latest_execution_status);
  if (params.is_enabled !== undefined) q.set('is_enabled', String(params.is_enabled));
  if (params.search) q.set('search', params.search);
  if (params.page !== undefined) q.set('page', String(params.page));
  if (params.limit !== undefined) q.set('limit', String(params.limit));
  const encoded = q.toString();
  return encoded ? `?${encoded}` : '';
}

function buildDefectsQuery(params?: DefectQueryParams): string {
  if (!params) return '';
  const q = new URLSearchParams();
  if (params.status) q.set('status', params.status);
  if (params.priority) q.set('priority', params.priority);
  if (params.defect_type) q.set('defect_type', params.defect_type);
  if (params.source_type) q.set('source_type', params.source_type);
  if (params.test_case_id) q.set('test_case_id', params.test_case_id);
  if (params.execution_result_id) q.set('execution_result_id', params.execution_result_id);
  if (params.search) q.set('search', params.search);
  if (params.page !== undefined) q.set('page', String(params.page));
  if (params.limit !== undefined) q.set('limit', String(params.limit));
  const encoded = q.toString();
  return encoded ? `?${encoded}` : '';
}

function buildAuditLogsQuery(params?: AuditLogQueryParams): string {
  if (!params) return '';
  const q = new URLSearchParams();
  if (params.project_id) q.set('project_id', params.project_id);
  if (params.event_type) q.set('event_type', params.event_type);
  if (params.from) q.set('from', params.from);
  if (params.to) q.set('to', params.to);
  if (params.page !== undefined) q.set('page', String(params.page));
  if (params.limit !== undefined) q.set('limit', String(params.limit));
  const encoded = q.toString();
  return encoded ? `?${encoded}` : '';
}

// Live Control Plane API client aligned 1:1 with packages/contracts/openapi/sentriq-v1.yaml.
// Authentication and Audit Logs endpoints are live in Phase 2; Project+ modules remain queued for Phase 3+.
export const sentriqApiClient = {
  checkHealthz: async (): Promise<HealthzStatus> => {
    const res = await fetch('/healthz', { credentials: 'include' });
    if (!res.ok) {
      throw new ApiClientError(res.status, 'HEALTHZ_UNAVAILABLE', `Healthz returned ${res.status}`);
    }
    return (await res.json()) as HealthzStatus;
  },

  login: (payload: LoginRequest) =>
    requestJSON<LoginResponse>('/auth/login', {
      method: 'POST',
      body: JSON.stringify(payload),
      skipAuthRefresh: true,
    }),
  refresh: () => refreshSessionSingleFlight(),
  logout: () =>
    requestJSON<void>('/auth/logout', {
      method: 'POST',
      skipAuthRefresh: true,
    }),
  getMe: (opts?: { skipAuthRefresh?: boolean }) =>
    requestJSON<UserProfile>('/auth/me', {
      skipAuthRefresh: opts?.skipAuthRefresh,
    }),
  createInvitation: (payload: CreateInvitationRequest) =>
    requestJSON<CreateInvitationResponse>('/auth/invitations', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  acceptInvitation: (payload: AcceptInvitationRequest) =>
    requestJSON<UserProfile>('/auth/accept-invitation', {
      method: 'POST',
      body: JSON.stringify(payload),
      skipAuthRefresh: true,
    }),

  listAuditLogs: (params?: AuditLogQueryParams) =>
    requestJSON<PaginatedAuditLogs>(`/audit-logs${buildAuditLogsQuery(params)}`),

  getDashboardSummary: () => requestJSON<DashboardSummary>('/dashboard/summary'),
  listProjects: (params = '') => requestJSON<PaginatedProjects>(`/projects${params}`),
  createProject: (payload: CreateProjectRequest) =>
    requestJSON<Project>('/projects', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getProject: (projectId: string) => requestJSON<ProjectDetail>(`/projects/${projectId}`),
  updateProject: (projectId: string, payload: UpdateProjectRequest) =>
    requestJSON<Project>(`/projects/${projectId}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  archiveProject: (projectId: string) =>
    requestJSON<Project>(`/projects/${projectId}/archive`, {
      method: 'POST',
    }),

  listTargets: (projectId: string) => requestJSON<{ items: ProjectTarget[] }>(`/projects/${projectId}/targets`),
  createTarget: (projectId: string, payload: CreateTargetRequest) =>
    requestJSON<ProjectTarget>(`/projects/${projectId}/targets`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateTarget: (targetId: string, payload: UpdateTargetRequest) =>
    requestJSON<TargetUpdateResponse>(`/targets/${targetId}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  deleteTarget: (targetId: string) =>
    requestJSON<void>(`/targets/${targetId}`, {
      method: 'DELETE',
    }),
  validateTarget: (targetId: string) =>
    requestJSON<TargetValidationResponse>(`/targets/${targetId}/validate`, {
      method: 'POST',
    }),

  getScope: (targetId: string) => requestJSON<TargetScope>(`/targets/${targetId}/scope`),
  updateScope: (targetId: string, payload: UpdateScopeRequest) =>
    requestJSON<UpdateScopeResponse>(`/targets/${targetId}/scope`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  getTestEmailProvider: (projectId: string) =>
    requestJSON<TestEmailProvider>(`/projects/${projectId}/test-email-provider`),
  upsertTestEmailProvider: (projectId: string, payload: UpsertTestEmailProviderRequest) =>
    requestJSON<TestEmailProvider>(`/projects/${projectId}/test-email-provider`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  testEmailProvider: (projectId: string) =>
    requestJSON<TestEmailProviderTestResponse>(`/projects/${projectId}/test-email-provider/test`, {
      method: 'POST',
    }),
  deleteTestEmailProvider: (projectId: string) =>
    requestJSON<void>(`/projects/${projectId}/test-email-provider`, {
      method: 'DELETE',
    }),

  listTargetAccounts: (projectId: string, targetId?: string) => {
    const q = targetId ? `?target_id=${encodeURIComponent(targetId)}` : '';
    return requestJSON<{ items: TargetAccount[] }>(`/projects/${projectId}/target-accounts${q}`);
  },
  createTargetAccount: (targetId: string, payload: CreateTargetAccountRequest) =>
    requestJSON<TargetAccount>(`/targets/${targetId}/accounts`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateTargetAccount: (accountId: string, payload: UpdateTargetAccountRequest) =>
    requestJSON<TargetAccount>(`/target-accounts/${accountId}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  testTargetAccount: (accountId: string) =>
    requestJSON<TargetAccountTestResponse>(`/target-accounts/${accountId}/test`, {
      method: 'POST',
    }),
  revokeTargetAccount: (accountId: string) =>
    requestJSON<TargetAccount>(`/target-accounts/${accountId}/revoke`, {
      method: 'POST',
    }),
  deleteTargetAccount: (accountId: string) =>
    requestJSON<void>(`/target-accounts/${accountId}`, {
      method: 'DELETE',
    }),
  requestAutoRegister: (targetId: string) =>
    requestJSON<void>(`/targets/${targetId}/accounts/register-auto`, {
      method: 'POST',
    }),
  listTestPlans: (projectId: string, params?: { page?: number; limit?: number; status?: string }) => {
    const search = new URLSearchParams();
    if (params?.status) search.set('status', params.status);
    if (params?.page) search.set('page', String(params.page));
    if (params?.limit) search.set('limit', String(params.limit));
    const q = search.toString();
    return requestJSON<PaginatedTestPlans>(`/projects/${projectId}/test-plans${q ? `?${q}` : ''}`);
  },
  getTestPlan: (planId: string) => requestJSON<TestPlanDetail>(`/test-plans/${planId}`),
  createAutomationPlan: (projectId: string, payload: CreateAutomationPlanRequest) =>
    requestJSON<TestPlanDetail>(`/projects/${projectId}/automation/plans`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listFeatures: (projectId: string, limit = 100) =>
    requestJSON<PaginatedFeatures>(`/projects/${projectId}/features?limit=${limit}`),
  createFeature: (projectId: string, payload: CreateFeatureRequest) =>
    requestJSON<Feature>(`/projects/${projectId}/features`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listExplorations: (projectId: string, limit = 20) =>
    requestJSON<PaginatedExplorations>(`/projects/${projectId}/explorations?limit=${limit}`),
  getExploration: (explorationId: string) => requestJSON<ExplorationDetail>(`/explorations/${explorationId}`),
  listExplorationObservations: (explorationId: string, params?: { page?: number; limit?: number }) => {
    const search = new URLSearchParams();
    if (params?.page) search.set('page', String(params.page));
    if (params?.limit) search.set('limit', String(params.limit));
    const q = search.toString();
    return requestJSON<PaginatedExplorationObservations>(`/explorations/${explorationId}/observations${q ? `?${q}` : ''}`);
  },
  listTestCases: (projectId: string, params?: TestCaseQueryParams) =>
    requestJSON<PaginatedTestCases>(`/projects/${projectId}/test-cases${buildTestCasesQuery(params)}`),
  createTestCase: (projectId: string, payload: CreateTestCaseRequest) =>
    requestJSON<TestCaseDetail>(`/projects/${projectId}/test-cases`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getTestCase: (testCaseId: string) => requestJSON<TestCaseDetail>(`/test-cases/${testCaseId}`),
  updateTestCase: (testCaseId: string, payload: UpdateTestCaseRequest) =>
    requestJSON<TestCaseDetail>(`/test-cases/${testCaseId}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  deleteTestCase: (testCaseId: string) =>
    requestJSON<void>(`/test-cases/${testCaseId}`, {
      method: 'DELETE',
    }),
  reviewTestCase: (testCaseId: string, payload: ReviewTestCaseRequest) =>
    requestJSON<TestCaseDetail>(`/test-cases/${testCaseId}/review`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  enableTestCase: (testCaseId: string) =>
    requestJSON<TestCaseDetail>(`/test-cases/${testCaseId}/enable`, {
      method: 'POST',
    }),
  disableTestCase: (testCaseId: string) =>
    requestJSON<TestCaseDetail>(`/test-cases/${testCaseId}/disable`, {
      method: 'POST',
    }),
  getTestCasesExportURL: (projectId: string, format: 'csv' | 'xlsx', params?: TestCaseQueryParams) => {
    const q = new URLSearchParams(buildTestCasesQuery(params).replace(/^\?/, ''));
    q.set('format', format);
    return `${API_BASE}/projects/${encodeURIComponent(projectId)}/test-cases/export?${q.toString()}`;
  },
  downloadTestCasesExport: (projectId: string, format: 'csv' | 'xlsx', params?: TestCaseQueryParams) => {
    const q = new URLSearchParams(buildTestCasesQuery(params).replace(/^\?/, ''));
    q.set('format', format);
    return downloadAuthenticatedFile(
      `/projects/${encodeURIComponent(projectId)}/test-cases/export?${q.toString()}`,
      `test-cases-${projectId}.${format}`,
    );
  },
  listApprovals: (params?: ApprovalQueryParams) => {
    const search = new URLSearchParams();
    if (params?.project_id) search.set('project_id', params.project_id);
    if (params?.test_plan_id) search.set('test_plan_id', params.test_plan_id);
    if (params?.status) search.set('status', params.status);
    if (params?.page) search.set('page', String(params.page));
    if (params?.limit) search.set('limit', String(params.limit));
    const q = search.toString();
    return requestJSON<PaginatedApprovals>(`/approvals${q ? `?${q}` : ''}`);
  },
  getApproval: (approvalId: string) => requestJSON<Approval>(`/approvals/${approvalId}`),
  requestPlanApproval: (planId: string) =>
    requestJSON<Approval>(`/test-plans/${planId}/approvals`, {
      method: 'POST',
    }),
  approveApproval: (approvalId: string, payload: ApproveRequest) =>
    requestJSON<Approval>(`/approvals/${approvalId}/approve`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  rejectApproval: (approvalId: string, payload: RejectRequest) =>
    requestJSON<Approval>(`/approvals/${approvalId}/reject`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  executeApproval: (approvalId: string, idempotencyKey?: string) =>
    requestJSON<ExecutionQueuedResponse>(`/approvals/${approvalId}/execute`, {
      method: 'POST',
      body: JSON.stringify(idempotencyKey ? { idempotency_key: idempotencyKey } : {}),
    }),
  listExecutions: (params?: ExecutionQueryParams) => {
    const search = new URLSearchParams();
    if (params?.project_id) search.set('project_id', params.project_id);
    if (params?.status) search.set('status', params.status);
    if (params?.module) search.set('module', params.module);
    if (params?.page) search.set('page', String(params.page));
    if (params?.limit) search.set('limit', String(params.limit));
    const q = search.toString();
    return requestJSON<PaginatedExecutions>(`/executions${q ? `?${q}` : ''}`);
  },
  getExecution: (executionId: string) => requestJSON<ExecutionDetail>(`/executions/${encodeURIComponent(executionId)}`),
  getExecutionSteps: (executionId: string, testCaseId?: string) => {
    const q = testCaseId ? `?test_case_id=${encodeURIComponent(testCaseId)}` : '';
    return requestJSON<ExecutionStepsResponse>(`/executions/${encodeURIComponent(executionId)}/steps${q}`);
  },
  retryExecution: (executionId: string, reason?: string) =>
    requestJSON<RetryQueuedResponse>(`/executions/${encodeURIComponent(executionId)}/retry`, {
      method: 'POST',
      body: JSON.stringify(reason ? { reason } : {}),
    }),
  cancelExecution: (executionId: string, reason?: string) =>
    requestJSON<ExecutionJob>(`/executions/${encodeURIComponent(executionId)}/cancel`, {
      method: 'POST',
      body: JSON.stringify(reason ? { reason } : {}),
    }),
  listExecutionEvidence: (executionId: string) =>
    requestJSON<{ items: EvidenceItem[] }>(`/executions/${encodeURIComponent(executionId)}/evidence`),
  getExecutionEventsURL: (executionId: string) => `${API_BASE}/executions/${encodeURIComponent(executionId)}/events`,
  getExecutionLiveWebSocketURL: (executionId: string) => {
    const origin = typeof window !== 'undefined' ? window.location.origin : 'http://127.0.0.1';
    const resolved = new URL(`${API_BASE}/executions/${encodeURIComponent(executionId)}/live`, origin);
    resolved.protocol = resolved.protocol === 'https:' ? 'wss:' : 'ws:';
    return resolved.toString();
  },
  getEvidenceDownloadURL: (evidenceId: string) => `${API_BASE}/evidence/${encodeURIComponent(evidenceId)}/download`,
  fetchEvidenceBlob: (evidenceId: string) =>
    requestBinary(`/evidence/${encodeURIComponent(evidenceId)}/download`),
  listDefects: (projectId: string, params?: DefectQueryParams) =>
    requestJSON<PaginatedDefects>(`/projects/${projectId}/defects${buildDefectsQuery(params)}`),
  createDefect: (projectId: string, payload: CreateDefectRequest) =>
    requestJSON<DefectDetail>(`/projects/${projectId}/defects`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getDefect: (defectId: string) => requestJSON<DefectDetail>(`/defects/${defectId}`),
  updateDefect: (defectId: string, payload: UpdateDefectRequest) =>
    requestJSON<DefectDetail>(`/defects/${defectId}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  getDefectsExportURL: (projectId: string, format: 'csv' | 'xlsx', params?: DefectQueryParams) => {
    const q = new URLSearchParams(buildDefectsQuery(params).replace(/^\?/, ''));
    q.set('format', format);
    return `${API_BASE}/projects/${encodeURIComponent(projectId)}/defects/export?${q.toString()}`;
  },
  downloadDefectsExport: (projectId: string, format: 'csv' | 'xlsx', params?: DefectQueryParams) => {
    const q = new URLSearchParams(buildDefectsQuery(params).replace(/^\?/, ''));
    q.set('format', format);
    return downloadAuthenticatedFile(
      `/projects/${encodeURIComponent(projectId)}/defects/export?${q.toString()}`,
      `defects-${projectId}.${format}`,
    );
  },
  listSecurityFindings: (projectId: string) =>
    requestJSON<{ items: SecurityFinding[] }>(`/projects/${projectId}/security-findings`),
  listSourceAuditFindings: (projectId: string) =>
    requestJSON<{ items: SourceAuditFinding[] }>(`/projects/${projectId}/source-audit-findings`),
  listReports: (projectId: string) => requestJSON<{ items: Report[] }>(`/projects/${projectId}/reports`),
  getReport: (reportId: string) => requestJSON<Report>(`/reports/${reportId}`),
  listAISessions: () => requestJSON<{ items: AISession[] }>('/ai/sessions'),
  getAISession: (sessionId: string) => requestJSON<AISessionDetail>(`/ai/sessions/${sessionId}`),
  listAIModels: () => requestJSON<{ items: AIModelConfig[] }>('/settings/ai-models'),
  createAIModel: (payload: CreateAIModelConfigRequest) =>
    requestJSON<AIModelConfig>('/settings/ai-models', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateAIModel: (configId: string, payload: UpdateAIModelConfigRequest) =>
    requestJSON<AIModelConfig>(`/settings/ai-models/${configId}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  deleteAIModel: (configId: string) =>
    requestJSON<void>(`/settings/ai-models/${configId}`, {
      method: 'DELETE',
    }),
  testAIModel: (configId: string) =>
    requestJSON<TestAIModelResponse>(`/settings/ai-models/${configId}/test`, {
      method: 'POST',
    }),
  getGovernanceSettings: () => requestJSON<GovernanceSettings>('/settings/governance'),
};
