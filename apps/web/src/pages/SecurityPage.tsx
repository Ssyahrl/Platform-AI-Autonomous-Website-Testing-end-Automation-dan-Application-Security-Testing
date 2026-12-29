import {
  Banner,
  Button,
  Card,
  Descriptions,
  Empty,
  Form,
  Input,
  Modal,
  Pagination,
  Select,
  Space,
  Spin,
  Table,
  Tag,
  Typography,
} from '@douyinfe/semi-ui';
import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { AppShell } from '../components/AppShell';
import { SeverityTag } from '../components/StatusBadges';
import {
  sentriqApiClient as apiClient,
  type DeterministicValidatorDescriptor,
  type DeterministicValidatorOutput,
} from '../services/apiClient';
import type {
  AIVerificationStageStatus,
  ConfirmationStageStatus,
  DigestIntegrityStatus,
  EvidenceValidationStageStatus,
  ExecutionJob,
  FindingVerificationRecord,
  IdentifierProvenance,
  Project,
  ProjectTarget as Target,
  SeverityLevel,
  TestPlan,
} from '../types/api';

type UnifiedFindingItem = Awaited<ReturnType<typeof apiClient.listUnifiedSecurityFindings>>['items'][number];
type UnifiedSummary = Awaited<ReturnType<typeof apiClient.listUnifiedSecurityFindings>>['summary'];
type UnifiedSortBy = 'created_at' | 'severity' | 'tool' | 'status' | 'title' | 'verification_status';
type UnifiedSortDir = 'ASC' | 'DESC';

const DEFAULT_PAGE_SIZE = 25;
const PAGE_SIZE_OPTIONS = [10, 25, 50, 100];

const STATUS_OPTIONS = [
  'open',
  'confirmed',
  'triaged',
  'mitigated',
  'resolved',
  'accepted_risk',
  'false_positive',
];

function buildApprovalLink(projectId: string, approvalId: string): string {
  const qs = new URLSearchParams({
    project_id: projectId,
    approval_id: approvalId,
  });
  return `/approvals?${qs.toString()}`;
}

function aiStatusColor(status?: AIVerificationStageStatus | null): 'blue' | 'amber' | 'red' | 'orange' | 'grey' {
  switch (status) {
    case 'VERIFIED':
      return 'blue';
    case 'NEEDS_VALIDATION':
    case 'PENDING':
      return 'amber';
    case 'CONFLICTING':
    case 'REJECTED_HALLUCINATION':
      return 'red';
    case 'DEGRADED_FALLBACK':
    case 'SKIPPED_NO_MODEL':
      return 'orange';
    default:
      return 'grey';
  }
}

function evidenceStatusColor(status?: EvidenceValidationStageStatus | null): 'teal' | 'amber' | 'grey' {
  switch (status) {
    case 'EVIDENCE_VALIDATED':
      return 'teal';
    case 'PARTIAL_EVIDENCE':
    case 'INSUFFICIENT_EVIDENCE':
      return 'amber';
    default:
      return 'grey';
  }
}

function confirmStatusColor(status?: ConfirmationStageStatus | string | null): 'green' | 'amber' | 'red' | 'grey' {
  switch (status) {
    case 'CONFIRMED':
      return 'green';
    case 'POTENTIAL':
    case 'UNCONFIRMED':
      return 'amber';
    case 'FALSE_POSITIVE':
    case 'NOT_REPRODUCIBLE':
      return 'red';
    default:
      return 'grey';
  }
}

function integrityColor(status?: DigestIntegrityStatus | null): 'green' | 'red' | 'orange' | 'grey' {
  switch (status) {
    case 'MATCH':
      return 'green';
    case 'MISMATCH':
      return 'red';
    case 'UNKNOWN_VERSION':
      return 'orange';
    default:
      return 'grey';
  }
}

function generateIdempotencyKey(): string {
  const rand =
    typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
      ? crypto.randomUUID()
      : `${Date.now()}-${Math.random().toString(16).slice(2, 10)}`;
  return `ui-reverify-${rand}`;
}

export function SecurityPage() {
  const [projects, setProjects] = useState<Project[]>([]);
  const [selectedProjectId, setSelectedProjectId] = useState<string>('');
  const [targets, setTargets] = useState<Target[]>([]);
  const [plans, setPlans] = useState<TestPlan[]>([]);
  const [executions, setExecutions] = useState<ExecutionJob[]>([]);
  const [executionsError, setExecutionsError] = useState<string | null>(null);
  const [findings, setFindings] = useState<UnifiedFindingItem[]>([]);
  const [summary, setSummary] = useState<UnifiedSummary | null>(null);
  const [loadingMeta, setLoadingMeta] = useState<boolean>(true);
  const [loadingFindings, setLoadingFindings] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [findingsError, setFindingsError] = useState<string | null>(null);

  const [toolFilter, setToolFilter] = useState<string>('');
  const [severityFilter, setSeverityFilter] = useState<string>('');
  const [verificationFilter, setVerificationFilter] = useState<string>('');
  const [statusFilter, setStatusFilter] = useState<string>('');
  const [searchText, setSearchText] = useState<string>('');
  const [sortBy, setSortBy] = useState<UnifiedSortBy>('created_at');
  const [sortDir, setSortDir] = useState<UnifiedSortDir>('DESC');
  const [page, setPage] = useState<number>(1);
  const [pageSize, setPageSize] = useState<number>(DEFAULT_PAGE_SIZE);
  const [total, setTotal] = useState<number>(0);
  const [totalPages, setTotalPages] = useState<number>(0);

  const [selectedFinding, setSelectedFinding] = useState<UnifiedFindingItem | null>(null);
  const [modalOpen, setModalOpen] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const [latestVerification, setLatestVerification] = useState<FindingVerificationRecord | null>(null);
  const [latestDeterministicValidation, setLatestDeterministicValidation] = useState<DeterministicValidatorOutput | null>(null);
  const [validatorCatalog, setValidatorCatalog] = useState<DeterministicValidatorDescriptor[]>([]);
  const [selectedValidatorId, setSelectedValidatorId] = useState<string>('security_headers');
  const [validatorCatalogError, setValidatorCatalogError] = useState<string | null>(null);
  const [verificationHistory, setVerificationHistory] = useState<FindingVerificationRecord[]>([]);
  const [verificationLoading, setVerificationLoading] = useState(false);
  const [verificationError, setVerificationError] = useState<string | null>(null);
  const [reverifyLoading, setReverifyLoading] = useState(false);
  const [reverifyError, setReverifyError] = useState<string | null>(null);
  const [reverifyNotice, setReverifyNotice] = useState<string | null>(null);
  const [triageLoading, setTriageLoading] = useState(false);
  const [triageResult, setTriageResult] = useState<{
    triage_status: string;
    confirmation_status: string;
    rationale: string;
    model_used?: string;
    deterministic_fallback: boolean;
    fallback_reason?: string;
  } | null>(null);
  const [stageActionLoading, setStageActionLoading] = useState(false);
  const [stageActionNotice, setStageActionNotice] = useState<string | null>(null);
  const [stageActionError, setStageActionError] = useState<string | null>(null);

  const loadProjects = useCallback(async () => {
    setLoadingMeta(true);
    setError(null);
    try {
      const res = await apiClient.listProjects();
      const items = res.items ?? [];
      setProjects(items);
      if (items.length > 0 && !selectedProjectId) {
        setSelectedProjectId(items[0].id);
      } else if (items.length === 0) {
        setLoadingMeta(false);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load projects (check authentication).');
      setLoadingMeta(false);
    }
  }, [selectedProjectId]);

  const loadProjectMeta = useCallback(async () => {
    if (!selectedProjectId) return;
    setLoadingMeta(true);
    setError(null);
    setExecutionsError(null);
    try {
      const [tgtRes, planRes, execRes] = await Promise.all([
        apiClient.listTargets(selectedProjectId),
        apiClient.listTestPlans(selectedProjectId),
        apiClient.listExecutions({ project_id: selectedProjectId, module: 'security', limit: 20 }).catch((err: unknown) => {
          setExecutionsError(err instanceof Error ? err.message : 'Failed to load scan executions.');
          return { items: [] as ExecutionJob[] };
        }),
      ]);
      setTargets(tgtRes.items ?? []);
      setPlans((planRes.items ?? []).filter((p) => p.module === 'security' || p.module === 'source_audit'));
      setExecutions(execRes.items ?? []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load security assessment metadata.');
    } finally {
      setLoadingMeta(false);
    }
  }, [selectedProjectId]);

  const loadFindings = useCallback(async () => {
    if (!selectedProjectId) return;
    setLoadingFindings(true);
    setFindingsError(null);
    try {
      const findRes = await apiClient.listUnifiedSecurityFindings(selectedProjectId, {
        tool: toolFilter || undefined,
        severity: severityFilter || undefined,
        verification_status: verificationFilter || undefined,
        status: statusFilter || undefined,
        search: searchText.trim() || undefined,
        sort_by: sortBy,
        sort_dir: sortDir,
        page,
        limit: pageSize,
      });
      setFindings(findRes.items ?? []);
      setSummary(findRes.summary ?? null);
      setTotal(findRes.pagination?.total ?? 0);
      setTotalPages(findRes.pagination?.total_pages ?? 0);
    } catch (err) {
      setFindings([]);
      setSummary(null);
      setTotal(0);
      setTotalPages(0);
      setFindingsError(err instanceof Error ? err.message : 'Failed to load unified security findings.');
    } finally {
      setLoadingFindings(false);
    }
  }, [selectedProjectId, toolFilter, severityFilter, verificationFilter, statusFilter, searchText, sortBy, sortDir, page, pageSize]);

  useEffect(() => {
    void loadProjects();
    apiClient
      .listDeterministicValidators()
      .then((res) => {
        setValidatorCatalog(res.validators ?? []);
        setValidatorCatalogError(null);
      })
      .catch((err: unknown) => {
        setValidatorCatalogError(err instanceof Error ? err.message : 'Unable to load deterministic validator catalog.');
      });
  }, [loadProjects]);

  useEffect(() => {
    void loadProjectMeta();
  }, [loadProjectMeta]);

  useEffect(() => {
    void loadFindings();
  }, [loadFindings]);

  const loadFindingVerification = useCallback(async (finding: UnifiedFindingItem) => {
    setVerificationLoading(true);
    setVerificationError(null);
    try {
      const [latestRes, histRes] = await Promise.all([
        apiClient.getFindingVerification(finding.source_table, finding.id),
        apiClient.listFindingVerificationHistory(finding.source_table, finding.id, 50),
      ]);
      setLatestVerification(latestRes.latest ?? null);
      setLatestDeterministicValidation(latestRes.deterministic_validation ?? null);
      setVerificationHistory(histRes.items ?? []);
    } catch (err) {
      setLatestVerification(null);
      setLatestDeterministicValidation(null);
      setVerificationHistory([]);
      setVerificationError(err instanceof Error ? err.message : 'Failed to load verification details.');
    } finally {
      setVerificationLoading(false);
    }
  }, []);

  useEffect(() => {
    setReverifyError(null);
    setReverifyNotice(null);
    if (!selectedFinding) {
      setLatestVerification(null);
      setLatestDeterministicValidation(null);
      setVerificationHistory([]);
      setVerificationError(null);
      return;
    }
    void loadFindingVerification(selectedFinding);
  }, [selectedFinding, loadFindingVerification]);

  const handleReverify = useCallback(async () => {
    if (!selectedFinding) return;
    setReverifyLoading(true);
    setReverifyError(null);
    setReverifyNotice(null);
    try {
      const idempKey = generateIdempotencyKey();
      const res = await apiClient.verifyFindingIdentifiers(
        selectedFinding.source_table,
        selectedFinding.id,
        {},
        idempKey,
      );
      setLatestVerification(res.verification);
      if (res.idempotent) {
        setReverifyNotice(`Idempotent replay: returned existing revision #${res.verification.verification_seq} without re-running AI.`);
      } else {
        setReverifyNotice(
          `Saved verification revision #${res.verification.verification_seq} (AI status: ${res.verification.ai_verification_status}; confirmation remains ${res.verification.confirmation_status}).`,
        );
      }
      await Promise.all([loadFindingVerification(selectedFinding), loadFindings()]);
    } catch (err) {
      setReverifyError(err instanceof Error ? err.message : 'Failed to run identifier verification.');
    } finally {
      setReverifyLoading(false);
    }
  }, [selectedFinding, loadFindingVerification, loadFindings]);

  const handleRunStage3PoI = useCallback(async () => {
    if (!selectedFinding) return;
    setStageActionLoading(true);
    setStageActionError(null);
    setStageActionNotice(null);
    try {
      const selectedDesc = validatorCatalog.find((v) => v.validator_id === selectedValidatorId);
      const validationMode = selectedDesc?.requires_private_lab
        ? 'AUTHORIZED_NON_DESTRUCTIVE_LAB'
        : 'PASSIVE_EVIDENCE_REVIEW';
      const body = (await apiClient.validateFindingEvidence(
        selectedFinding.source_table,
        selectedFinding.id,
        {
          validation_mode: validationMode,
          authorized_scope_verified: true,
          approval_verified: true,
          non_destructive_only: true,
          deterministic_validator: selectedDesc
            ? {
                validator_id: selectedDesc.validator_id,
                target_url: selectedFinding.affected_asset || 'http://127.0.0.1/',
                headers: { 'Content-Type': 'text/html' },
              }
            : undefined,
        },
        generateIdempotencyKey(),
      )) as { report?: { decision?: string }; deterministic_validation?: DeterministicValidatorOutput };
      if (body?.deterministic_validation) {
        setLatestDeterministicValidation(body.deterministic_validation);
      }
      setStageActionNotice(
        `Stage 3 Proof of Impact evaluated: ${body?.report?.decision ?? 'OK'}${
          body?.deterministic_validation
            ? ` · ${body.deterministic_validation.validator_id}=${body.deterministic_validation.validation_status}`
            : ''
        }.`,
      );
      await loadFindingVerification(selectedFinding);
    } catch (err) {
      setStageActionError(err instanceof Error ? err.message : 'Stage 3 Proof of Impact failed.');
    } finally {
      setStageActionLoading(false);
    }
  }, [selectedFinding, selectedValidatorId, validatorCatalog, loadFindingVerification]);

  const handleRunTriage = useCallback(async () => {
    if (!selectedFinding || selectedFinding.source_table !== 'security_findings') return;
    setTriageLoading(true);
    setStageActionError(null);
    setTriageResult(null);
    try {
      const body = (await apiClient.triageSecurityFinding(selectedFinding.id, {})) as typeof triageResult;
      setTriageResult(body);
    } catch (err) {
      setStageActionError(err instanceof Error ? err.message : 'AI triage failed.');
    } finally {
      setTriageLoading(false);
    }
  }, [selectedFinding]);

  const webTargets = targets.filter((t) => t.target_type === 'web_url');

  const handleProjectChange = (nextProjectId: string) => {
    setSelectedProjectId(nextProjectId);
    setPage(1);
    setSelectedFinding(null);
  };

  const severityBreakdown = summary
    ? ['Critical', 'High', 'Medium', 'Low', 'Informational', 'Unassigned']
        .filter((sev) => (summary.by_severity?.[sev] ?? 0) > 0)
        .map((sev) => `${sev}: ${summary.by_severity[sev]}`)
        .join(' · ') || 'None'
    : 'None';

  return (
    <AppShell
      pageTitle="Security Testing"
      pageSubtitle="Unified passive security orchestration (OWASP ZAP, Nuclei, Gitleaks & Semgrep) behind approval governance and egress isolation."
      showDemoBanner={false}
      headerActions={
        <Space>
          <Select
            aria-label="Select Project"
            placeholder="Select Project"
            style={{ width: 220 }}
            value={selectedProjectId || undefined}
            onChange={(v) => handleProjectChange(String(v || ''))}
            optionList={projects.map((p) => ({ value: p.id, label: p.name }))}
          />
          <Button type="primary" theme="solid" disabled={!selectedProjectId} onClick={() => { setSubmitError(null); setModalOpen(true); }}>
            + Create Passive Security Plan
          </Button>
        </Space>
      }
    >
      <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
        <Banner
          type="info"
          fullMode={false}
          description="Passive OWASP ZAP & Nuclei scans run behind controlled egress proxy and approval governance. Findings remain POTENTIAL until validated with evidence and confirmed by an authorized human."
        />

        {error && <Banner type="danger" fullMode={false} description={error} />}

        {summary && (
          <Card title="Assessment Findings Summary">
            <Descriptions
              row
              data={[
                { key: 'Total Findings', value: summary.total },
                { key: 'Unverified (POTENTIAL)', value: summary.unverified_count },
                { key: 'Duplicate Groups', value: summary.duplicate_groups },
                {
                  key: 'ZAP / Nuclei / Gitleaks / Semgrep',
                  value: `${summary.by_tool?.zap ?? 0} / ${summary.by_tool?.nuclei ?? 0} / ${summary.by_tool?.gitleaks ?? 0} / ${summary.by_tool?.semgrep ?? 0}`,
                },
                { key: 'By Severity', value: severityBreakdown },
              ]}
            />
          </Card>
        )}

        <Card title="Security & Source Audit Plans" loading={loadingMeta}>
          {plans.length === 0 ? (
            <Empty description="No security assessment plans created for this project yet." />
          ) : (
            <Table
              rowKey="id"
              pagination={false}
              dataSource={plans}
              columns={[
                { title: 'Plan Title', dataIndex: 'title' },
                { title: 'Module', dataIndex: 'module', render: (m: string) => <Tag size="small">{m}</Tag> },
                {
                  title: 'Mode',
                  dataIndex: 'scan_mode',
                  render: (m: string) => <Tag color={m === 'active' ? 'orange' : 'blue'} size="small">{m}</Tag>,
                },
                { title: 'Tools', dataIndex: 'tools', render: (t: string[]) => (t ?? []).join(' + ') },
                { title: 'Status', dataIndex: 'status', render: (s: string) => <Tag size="small">{s}</Tag> },
              ]}
            />
          )}
        </Card>

        <Card
          title="Security Scan Executions"
          loading={loadingMeta}
          headerExtraContent={
            <Button size="small" disabled={!selectedProjectId} onClick={() => void loadProjectMeta()}>
              Refresh Jobs
            </Button>
          }
        >
          {executionsError && (
            <Banner type="warning" fullMode={false} description={executionsError} style={{ marginBottom: 12 }} />
          )}
          {executions.length === 0 ? (
            <Empty description="No dynamic security scan executions recorded for this project yet." />
          ) : (
            <Table
              rowKey="id"
              pagination={false}
              dataSource={executions}
              columns={[
                {
                  title: 'Scanner',
                  dataIndex: 'worker_type',
                  render: (wt: string) => <Tag size="small" color="cyan">{String(wt).toUpperCase()}</Tag>,
                },
                {
                  title: 'Status',
                  dataIndex: 'status',
                  render: (st: string) => {
                    const color =
                      st === 'Completed'
                        ? 'green'
                        : st === 'Running' || st === 'Queued'
                          ? 'blue'
                          : st === 'Cancelled'
                            ? 'grey'
                            : 'red';
                    return <Tag size="small" color={color}>{st}</Tag>;
                  },
                },
                {
                  title: 'Attempt',
                  dataIndex: 'attempt_number',
                },
                {
                  title: 'Target Contacted',
                  dataIndex: 'target_contacted',
                  render: (v: boolean) => (v ? 'Yes' : 'No'),
                },
                {
                  title: 'Failure / Error',
                  render: (_, r) => r.error_message || r.failure_classification || '-',
                },
                {
                  title: 'Queued At',
                  dataIndex: 'queued_at',
                  render: (v: string) => (v ? new Date(v).toLocaleString() : '-'),
                },
              ]}
            />
          )}
        </Card>

        <Card title="Unified Security Findings">
          <div style={{ marginBottom: 14 }}>
            <Space wrap style={{ width: '100%' }}>
              <Input
                aria-label="Search findings"
                placeholder="Search title, asset, rule..."
                showClear
                style={{ width: 210 }}
                value={searchText}
                onChange={(v) => {
                  setSearchText(v);
                  setPage(1);
                }}
              />
              <Select
                aria-label="Filter by tool"
                placeholder="All Tools"
                showClear
                style={{ width: 120 }}
                value={toolFilter || undefined}
                onChange={(v) => {
                  setToolFilter(String(v || ''));
                  setPage(1);
                }}
                optionList={[
                  { value: 'zap', label: 'ZAP' },
                  { value: 'nuclei', label: 'Nuclei' },
                  { value: 'gitleaks', label: 'Gitleaks' },
                  { value: 'semgrep', label: 'Semgrep' },
                ]}
              />
              <Select
                aria-label="Filter by severity"
                placeholder="All Severities"
                showClear
                style={{ width: 135 }}
                value={severityFilter || undefined}
                onChange={(v) => {
                  setSeverityFilter(String(v || ''));
                  setPage(1);
                }}
                optionList={['Critical', 'High', 'Medium', 'Low', 'Informational', 'Unassigned'].map((s) => ({ value: s, label: s }))}
              />
              <Select
                aria-label="Filter by verification status"
                placeholder="Verification"
                showClear
                style={{ width: 155 }}
                value={verificationFilter || undefined}
                onChange={(v) => {
                  setVerificationFilter(String(v || ''));
                  setPage(1);
                }}
                optionList={['CONFIRMED', 'POTENTIAL', 'NOT_REPRODUCIBLE', 'BLOCKED', 'NOT_TESTED'].map((s) => ({ value: s, label: s }))}
              />
              <Select
                aria-label="Filter by status"
                placeholder="All Statuses"
                showClear
                style={{ width: 135 }}
                value={statusFilter || undefined}
                onChange={(v) => {
                  setStatusFilter(String(v || ''));
                  setPage(1);
                }}
                optionList={STATUS_OPTIONS.map((s) => ({ value: s, label: s }))}
              />
              <Select
                aria-label="Sort by"
                style={{ width: 155 }}
                value={sortBy}
                onChange={(v) => {
                  setSortBy((v as UnifiedSortBy) || 'created_at');
                  setPage(1);
                }}
                optionList={[
                  { value: 'created_at', label: 'Sort: Created At' },
                  { value: 'severity', label: 'Sort: Severity' },
                  { value: 'tool', label: 'Sort: Tool' },
                  { value: 'status', label: 'Sort: Status' },
                  { value: 'title', label: 'Sort: Title' },
                  { value: 'verification_status', label: 'Sort: Verification' },
                ]}
              />
              <Select
                aria-label="Sort direction"
                style={{ width: 95 }}
                value={sortDir}
                onChange={(v) => {
                  setSortDir((v as UnifiedSortDir) || 'DESC');
                  setPage(1);
                }}
                optionList={[
                  { value: 'DESC', label: 'DESC' },
                  { value: 'ASC', label: 'ASC' },
                ]}
              />
              <Button onClick={() => void loadFindings()}>Refresh</Button>
            </Space>
          </div>
          {findingsError ? (
            <Banner
              type="danger"
              fullMode={false}
              description={findingsError}
              style={{ marginBottom: 12 }}
            />
          ) : loadingFindings ? (
            <div style={{ padding: 24, textAlign: 'center' }} data-testid="findings-loading">
              <Spin />
            </div>
          ) : findings.length === 0 ? (
            <Empty description="No findings match the current filters." />
          ) : (
            <>
              <Table
                rowKey={(r) => (r ? `${r.source_table}:${r.id}` : '')}
                pagination={false}
                dataSource={findings}
                columns={[
                  { title: 'Title', dataIndex: 'title' },
                  { title: 'Tool', dataIndex: 'tool', render: (t: string) => <Tag size="small">{t}</Tag> },
                  {
                    title: 'Severity',
                    dataIndex: 'severity',
                    render: (s: string) => <SeverityTag severity={s === 'Unassigned' ? null : (s as SeverityLevel)} />,
                  },
                  { title: 'Status', dataIndex: 'status', render: (s: string) => <Tag size="small">{s}</Tag> },
                  {
                    title: 'Verification',
                    dataIndex: 'verification_status',
                    render: (v: string, r) => (
                      <Space vertical align="start" spacing={2}>
                        <Tag color={confirmStatusColor(r.confirmation_status ?? v)} size="small">
                          {r.confirmation_status ?? v}
                        </Tag>
                        {r.ai_verification_status && (
                          <Tag color={aiStatusColor(r.ai_verification_status)} size="small" type="light">
                            AI: {r.ai_verification_status}
                          </Tag>
                        )}
                      </Space>
                    ),
                  },
                  { title: 'Asset / Location', dataIndex: 'location', render: (u: string) => <span className="sentriq-mono">{u}</span> },
                  { title: 'Dups', dataIndex: 'duplicate_count', width: 70 },
                  {
                    title: 'Links',
                    key: 'links',
                    width: 150,
                    render: (_, r) => (
                      <Space spacing="tight" wrap>
                        {r.execution_job_id && (
                          <Link
                            to={`/executions/${encodeURIComponent(r.execution_job_id)}`}
                            style={{ whiteSpace: 'nowrap' }}
                          >
                            Execution
                          </Link>
                        )}
                        {r.approval_id && selectedProjectId && (
                          <Link
                            to={buildApprovalLink(selectedProjectId, r.approval_id)}
                            style={{ whiteSpace: 'nowrap' }}
                          >
                            Approval
                          </Link>
                        )}
                      </Space>
                    ),
                  },
                  {
                    title: 'Action',
                    key: 'act',
                    render: (_, r) => <Button size="small" onClick={() => setSelectedFinding(r)}>Inspect</Button>,
                  },
                ]}
              />
              <div
                style={{
                  marginTop: 16,
                  display: 'flex',
                  flexWrap: 'wrap',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  gap: 12,
                }}
              >
                <Typography.Text type="tertiary" size="small">
                  Showing page {page} of {Math.max(1, totalPages)} ({total} total findings)
                </Typography.Text>
                <Pagination
                  total={total}
                  pageSize={pageSize}
                  currentPage={page}
                  showSizeChanger
                  pageSizeOpts={PAGE_SIZE_OPTIONS}
                  onPageChange={(nextPage) => setPage(nextPage)}
                  onPageSizeChange={(nextSize) => {
                    setPageSize(nextSize);
                    setPage(1);
                  }}
                />
              </div>
            </>
          )}
        </Card>
      </div>

      <Modal title="Create Passive Security Scan Plan" visible={modalOpen} onCancel={() => setModalOpen(false)} footer={null} width={540}>
        {submitError && <Banner type="danger" fullMode={false} description={submitError} style={{ marginBottom: 12 }} />}
        <Form
          onSubmit={async (vals: Record<string, unknown>) => {
            setSubmitError(null);
            try {
              const selectedTools = Array.isArray(vals.tools)
                ? Array.from(new Set((vals.tools as string[]).filter((t) => t === 'zap' || t === 'nuclei')))
                : ['zap'];
              if (selectedTools.length === 0) {
                setSubmitError('Select at least one passive security tool.');
                return;
              }
              const baseTitle = String(vals.title).trim();
              // Under single-worker approval governance (migration 00009), each passive tool gets its
              // own traceable plan, approval, execution job, evidence, and findings provenance.
              for (const tool of selectedTools) {
                await apiClient.createSecurityPlan(selectedProjectId, {
                  target_id: String(vals.target_id),
                  title: selectedTools.length > 1 ? `${baseTitle} [${tool.toUpperCase()}]` : baseTitle,
                  scan_mode: 'passive',
                  tools: [tool],
                  parameters: { scan_mode: 'passive' },
                });
              }
              setModalOpen(false);
              await loadProjectMeta();
              await loadFindings();
            } catch (err) {
              setSubmitError(err instanceof Error ? err.message : 'Failed to create security plan.');
            }
          }}
        >
          <Form.Select
            field="target_id"
            label="Authorized Target URL"
            rules={[{ required: true, message: 'Select a target URL' }]}
            optionList={webTargets.map((t) => ({ value: t.id, label: `${t.name} (${t.web_url ?? ''})` }))}
          />
          <Form.Input field="title" label="Plan Title" rules={[{ required: true, min: 3, message: 'Minimum 3 characters' }]} />
          <Form.CheckboxGroup field="tools" label="Passive Tools" initValue={['zap', 'nuclei']}>
            <Tag color="blue">Passive Only</Tag>
            <Form.Checkbox value="zap">OWASP ZAP (Passive)</Form.Checkbox>
            <Form.Checkbox value="nuclei">Nuclei (SAFE_PASSIVE)</Form.Checkbox>
          </Form.CheckboxGroup>
          <Space style={{ marginTop: 12, width: '100%', justifyContent: 'flex-end' }}>
            <Button onClick={() => setModalOpen(false)}>Cancel</Button>
            <Button type="primary" theme="solid" htmlType="submit">Create Plan</Button>
          </Space>
        </Form>
      </Modal>

      <Modal
        title={selectedFinding?.title ?? 'Finding Detail'}
        visible={selectedFinding !== null}
        onCancel={() => setSelectedFinding(null)}
        footer={null}
        width={820}
      >
        {selectedFinding && (
          <Space vertical align="start" style={{ width: '100%' }} spacing="medium">
            <Descriptions
              data={[
                { key: 'Tool / Source', value: `${selectedFinding.tool} (${selectedFinding.source_table})` },
                { key: 'Rule / Category', value: `${selectedFinding.rule_id} / ${selectedFinding.category}` },
                { key: 'Confirmation Status', value: selectedFinding.confirmation_status ?? selectedFinding.verification_status },
                { key: 'Status', value: selectedFinding.status },
                { key: 'Severity / Confidence', value: `${selectedFinding.severity} / ${selectedFinding.confidence}` },
                { key: 'Location', value: selectedFinding.location ?? selectedFinding.affected_asset },
                { key: 'CWE / OWASP', value: `${selectedFinding.cwe_id ?? '-'} / ${selectedFinding.owasp_category ?? '-'}` },
                ...(selectedFinding.execution_status ? [{ key: 'Execution Status', value: selectedFinding.execution_status }] : []),
                ...(selectedFinding.approval_status ? [{ key: 'Approval Status', value: selectedFinding.approval_status }] : []),
              ]}
            />
            {(selectedFinding.execution_job_id || selectedFinding.approval_id) && (
              <Space>
                {selectedFinding.execution_job_id && (
                  <Link to={`/executions/${encodeURIComponent(selectedFinding.execution_job_id)}`}>
                    View Execution
                  </Link>
                )}
                {selectedFinding.approval_id && selectedProjectId && (
                  <Link to={buildApprovalLink(selectedProjectId, selectedFinding.approval_id)}>
                    View Approval
                  </Link>
                )}
              </Space>
            )}

            <Card
              style={{ width: '100%' }}
              title="Vulnerability Intelligence & 4-Stage Verification"
              headerExtraContent={
                <Space>
                  <Button
                    size="small"
                    loading={stageActionLoading}
                    disabled={verificationLoading || stageActionLoading || !latestVerification}
                    onClick={() => void handleRunStage3PoI()}
                  >
                    Validate Evidence (Stage 3)
                  </Button>
                  {selectedFinding.source_table === 'security_findings' && (
                    <Button
                      size="small"
                      loading={triageLoading}
                      disabled={triageLoading}
                      onClick={() => void handleRunTriage()}
                    >
                      AI Triage
                    </Button>
                  )}
                  <Button
                    type="primary"
                    theme="solid"
                    size="small"
                    loading={reverifyLoading}
                    disabled={verificationLoading || reverifyLoading}
                    onClick={() => void handleReverify()}
                  >
                    Re-Verify Identifiers (AI)
                  </Button>
                  <Button
                    size="small"
                    type="warning"
                    disabled={stageActionLoading}
                    onClick={() => {
                      if (!selectedFinding) return;
                      setStageActionLoading(true);
                      setStageActionError(null);
                      setStageActionNotice(null);
                      void apiClient
                        .confirmFinding(selectedFinding.source_table, selectedFinding.id, {
                          demonstrated_impact: selectedFinding.description || selectedFinding.title,
                        })
                        .then(async () => {
                          setStageActionNotice('Stage 4 human confirmation recorded.');
                          await Promise.all([loadFindingVerification(selectedFinding), loadFindings()]);
                        })
                        .catch((err) => setStageActionError(err instanceof Error ? err.message : 'Confirmation failed.'))
                        .finally(() => setStageActionLoading(false));
                    }}
                  >
                    Confirm Finding
                  </Button>
                  <Button
                    size="small"
                    type="tertiary"
                    disabled={stageActionLoading}
                    onClick={() => {
                      if (!selectedFinding) return;
                      setStageActionLoading(true);
                      setStageActionError(null);
                      setStageActionNotice(null);
                      void apiClient
                        .overrideFindingStatus(selectedFinding.source_table, selectedFinding.id, {
                          target_status: 'FALSE_POSITIVE',
                          demonstrated_impact: 'Marked false positive during human review.',
                        })
                        .then(async () => {
                          setStageActionNotice('Status override recorded as FALSE_POSITIVE.');
                          await Promise.all([loadFindingVerification(selectedFinding), loadFindings()]);
                        })
                        .catch((err) => setStageActionError(err instanceof Error ? err.message : 'Status override failed.'))
                        .finally(() => setStageActionLoading(false));
                    }}
                  >
                    Override: FP
                  </Button>
                </Space>
              }
            >
              <Space vertical align="start" style={{ width: '100%' }} spacing="tight">
                <Banner
                  type="info"
                  fullMode={false}
                  description="AI Identifier Verification (Stage 2) checks taxonomy mapping only. A VERIFIED identifier NEVER means the vulnerability is CONFIRMED (Stage 4 requires validated evidence, demonstrated impact, and human confirmation)."
                />

                {reverifyError && <Banner type="danger" fullMode={false} description={reverifyError} />}
                {reverifyNotice && <Banner type="success" fullMode={false} description={reverifyNotice} />}
                {stageActionError && <Banner type="danger" fullMode={false} description={stageActionError} />}
                {stageActionNotice && <Banner type="success" fullMode={false} description={stageActionNotice} />}
                {triageResult && (
                  <Banner
                    type={triageResult.deterministic_fallback ? 'warning' : 'info'}
                    fullMode={false}
                    description={`AI Triage: ${triageResult.triage_status} (Stage 4 stays ${triageResult.confirmation_status})${triageResult.model_used ? ` · model=${triageResult.model_used}` : ''}${triageResult.fallback_reason ? ` · fallback=${triageResult.fallback_reason}` : ''} — ${triageResult.rationale}`}
                  />
                )}
                {verificationError && <Banner type="danger" fullMode={false} description={verificationError} />}

                {verificationLoading ? (
                  <div style={{ width: '100%', padding: 16, textAlign: 'center' }} data-testid="verification-loading">
                    <Spin />
                  </div>
                ) : !latestVerification ? (
                  <Empty
                    description="No verification record exists yet for this finding. Click Re-Verify Identifiers (AI) to run identifier verification."
                  />
                ) : (
                  <Space vertical align="start" style={{ width: '100%' }} spacing="tight">
                    <Space wrap>
                      <Tag color="grey" size="small">
                        Stage 1 · Detection: {latestVerification.detection_status}
                      </Tag>
                      <Tag color={aiStatusColor(latestVerification.ai_verification_status)} size="small">
                        Stage 2 · AI Verify: {latestVerification.ai_verification_status}
                      </Tag>
                      <Tag color={evidenceStatusColor(latestVerification.evidence_validation_status)} size="small">
                        Stage 3 · Evidence: {latestVerification.evidence_validation_status}
                      </Tag>
                      <Tag color={confirmStatusColor(latestVerification.confirmation_status)} size="small">
                        Stage 4 · Confirm: {latestVerification.confirmation_status}
                      </Tag>
                    </Space>

                    {latestVerification.raw_finding_integrity === 'MISMATCH' && (
                      <Banner
                        type="danger"
                        fullMode={false}
                        description="Raw finding integrity MISMATCH: canonical scanner fields changed since this verification record was recorded. Re-verification will fail closed (409) until investigated."
                      />
                    )}

                    {latestVerification.deterministic_fallback && (
                      <Banner
                        type="warning"
                        fullMode={false}
                        description={`Deterministic fallback active (${latestVerification.ai_verification_status}): ${latestVerification.ai_fallback_reason || 'No live AI provider was used; result reflects deterministic registry rules only.'}`}
                      />
                    )}

                    {latestVerification.taxonomy_conflicts.length > 0 && (
                      <Banner
                        type="warning"
                        fullMode={false}
                        description={`Taxonomy conflicts detected: ${latestVerification.taxonomy_conflicts.join(' | ')}`}
                      />
                    )}

                    <Descriptions
                      row
                      data={[
                        { key: 'Mapping Status', value: latestVerification.mapping_status },
                        { key: 'Registry ID', value: latestVerification.registry_vulnerability_id ?? 'UNMAPPED' },
                        {
                          key: 'Raw Finding Integrity',
                          value: (
                            <Tag color={integrityColor(latestVerification.raw_finding_integrity)} size="small">
                              {latestVerification.raw_finding_integrity ?? 'UNKNOWN'}
                            </Tag>
                          ),
                        },
                        { key: 'Revision / Kind', value: `#${latestVerification.verification_seq} (${latestVerification.record_kind})` },
                        { key: 'Verifier Actor', value: latestVerification.verification_actor },
                        { key: 'AI Provider / Model', value: latestVerification.ai_provider_used ? `${latestVerification.ai_provider_used} / ${latestVerification.ai_model_used ?? '-'}` : 'None (deterministic)' },
                        { key: 'Confirmed By', value: latestVerification.confirmed_by_identity ?? 'Not confirmed' },
                      ]}
                    />

                    {latestVerification.ai_rationale_redacted && (
                      <div style={{ width: '100%' }}>
                        <Typography.Text strong>AI Verification Rationale (Redacted)</Typography.Text>
                        <Typography.Paragraph>{latestVerification.ai_rationale_redacted}</Typography.Paragraph>
                      </div>
                    )}

                    <div style={{ width: '100%', padding: 10, border: '1px solid var(--semi-color-border)', borderRadius: 6 }}>
                      <Typography.Text strong style={{ display: 'block', marginBottom: 6 }}>
                        Deterministic Non-Destructive Validators ({validatorCatalog.length})
                      </Typography.Text>
                      {validatorCatalogError && (
                        <Banner type="warning" fullMode={false} description={validatorCatalogError} style={{ marginBottom: 8 }} />
                      )}
                      <Space wrap style={{ marginBottom: 8 }}>
                        <Select
                          size="small"
                          style={{ width: 280 }}
                          aria-label="Deterministic Validator"
                          value={selectedValidatorId}
                          onChange={(v) => setSelectedValidatorId(String(v))}
                          optionList={validatorCatalog.map((v) => ({
                            value: v.validator_id,
                            label: `${v.validator_id}${v.requires_private_lab ? ' (Lab)' : ' (Passive)'}`,
                          }))}
                        />
                        <Button
                          size="small"
                          type="primary"
                          loading={stageActionLoading}
                          disabled={verificationLoading || stageActionLoading || validatorCatalog.length === 0}
                          onClick={() => void handleRunStage3PoI()}
                        >
                          Run Deterministic Validator
                        </Button>
                      </Space>
                      {validatorCatalog.find((v) => v.validator_id === selectedValidatorId) && (
                        <Typography.Text size="small" type="tertiary" style={{ display: 'block', marginBottom: 8 }}>
                          {validatorCatalog.find((v) => v.validator_id === selectedValidatorId)?.description}
                        </Typography.Text>
                      )}
                      {latestDeterministicValidation && (
                        <Descriptions
                          row
                          data={[
                            { key: 'Validator ID', value: latestDeterministicValidation.validator_id },
                            {
                              key: 'Deterministic Status',
                              value: (
                                <Tag
                                  size="small"
                                  color={
                                    latestDeterministicValidation.validation_status === 'VALIDATED'
                                      ? 'green'
                                      : latestDeterministicValidation.validation_status === 'NOT_VALIDATED'
                                        ? 'grey'
                                        : 'amber'
                                  }
                                >
                                  {latestDeterministicValidation.validation_status}
                                </Tag>
                              ),
                            },
                            { key: 'Expected Behavior', value: latestDeterministicValidation.expected_behavior },
                            { key: 'Actual Behavior', value: latestDeterministicValidation.actual_behavior },
                            { key: 'Evidence SHA-256', value: <span className="sentriq-mono">{latestDeterministicValidation.evidence_sha256.slice(0, 16)}...</span> },
                            { key: 'Human Review Required', value: latestDeterministicValidation.requires_human_review ? 'Yes (Stage 4 required)' : 'No' },
                          ]}
                        />
                      )}
                    </div>

                    {latestVerification.invalid_identifiers.length > 0 && (
                      <div style={{ width: '100%' }}>
                        <Typography.Text strong type="danger">Rejected / Invalid Identifiers</Typography.Text>
                        <Space wrap style={{ marginTop: 4 }}>
                          {latestVerification.invalid_identifiers.map((inv: IdentifierProvenance, idx: number) => (
                            <Tag key={`${inv.framework}-${inv.identifier}-${idx}`} color="red" size="small">
                              {inv.framework}: {inv.identifier} ({inv.source})
                            </Tag>
                          ))}
                        </Space>
                      </div>
                    )}

                    <div style={{ width: '100%' }}>
                      <Typography.Text strong>Identifier Provenance ({latestVerification.mapped_identifiers.length})</Typography.Text>
                      {latestVerification.mapped_identifiers.length === 0 ? (
                        <Typography.Paragraph type="tertiary">No mapped identifiers recorded.</Typography.Paragraph>
                      ) : (
                        <Table
                          size="small"
                          pagination={false}
                          rowKey={(row) => (row ? `${row.source}:${row.framework}:${row.identifier}` : '')}
                          dataSource={latestVerification.mapped_identifiers}
                          columns={[
                            { title: 'Framework', dataIndex: 'framework' },
                            { title: 'Identifier', dataIndex: 'identifier', render: (v: string) => <span className="sentriq-mono">{v}</span> },
                            { title: 'Source', dataIndex: 'source' },
                            { title: 'Relation', dataIndex: 'relation' },
                            { title: 'Review', dataIndex: 'review_status', render: (v: string) => <Tag size="small">{v}</Tag> },
                            {
                              title: 'Registry Verified',
                              dataIndex: 'verified_by_registry',
                              render: (v: boolean) => <Tag color={v ? 'green' : 'grey'} size="small">{v ? 'Yes' : 'No'}</Tag>,
                            },
                          ]}
                        />
                      )}
                    </div>

                    <div style={{ width: '100%' }}>
                      <Typography.Text strong>Verification History ({verificationHistory.length})</Typography.Text>
                      {verificationHistory.length === 0 ? (
                        <Typography.Paragraph type="tertiary">No history records returned.</Typography.Paragraph>
                      ) : (
                        <Table
                          size="small"
                          pagination={false}
                          rowKey="id"
                          dataSource={verificationHistory}
                          columns={[
                            { title: 'Seq', dataIndex: 'verification_seq', width: 60 },
                            { title: 'Record Kind', dataIndex: 'record_kind' },
                            {
                              title: 'AI Stage',
                              dataIndex: 'ai_verification_status',
                              render: (v: AIVerificationStageStatus) => <Tag color={aiStatusColor(v)} size="small">{v}</Tag>,
                            },
                            {
                              title: 'Confirm Stage',
                              dataIndex: 'confirmation_status',
                              render: (v: ConfirmationStageStatus) => <Tag color={confirmStatusColor(v)} size="small">{v}</Tag>,
                            },
                            { title: 'Actor', dataIndex: 'verification_actor' },
                            {
                              title: 'AI Model',
                              dataIndex: 'ai_model_used',
                              render: (m?: string | null) => <span className="sentriq-mono">{m || '-'}</span>,
                            },
                            { title: 'Verified At', dataIndex: 'verified_at', render: (v: string) => v ? new Date(v).toLocaleString() : '-' },
                          ]}
                        />
                      )}
                    </div>
                  </Space>
                )}
              </Space>
            </Card>

            <Typography.Text strong>Description</Typography.Text>
            <Typography.Paragraph>{selectedFinding.description || '-'}</Typography.Paragraph>
            <Typography.Text strong>Redacted Evidence Snippet</Typography.Text>
            <pre style={{ width: '100%', padding: 10, background: '#161b22', color: '#e6edf3', borderRadius: 6, overflowX: 'auto' }}>
              {selectedFinding.evidence_snippet_redacted || '[none]'}
            </pre>
            <Typography.Text strong>Remediation Guidance</Typography.Text>
            <Typography.Paragraph>{selectedFinding.remediation || '-'}</Typography.Paragraph>
          </Space>
        )}
      </Modal>
    </AppShell>
  );
}
