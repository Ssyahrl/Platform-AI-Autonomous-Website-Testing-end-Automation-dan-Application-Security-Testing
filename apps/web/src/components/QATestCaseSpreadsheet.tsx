import {
  Banner,
  Button,
  Card,
  Collapse,
  Descriptions,
  Empty,
  Form,
  Input,
  Modal,
  Pagination,
  Select,
  SideSheet,
  Space,
  Table,
  Tag,
  Typography,
} from '@douyinfe/semi-ui';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { ApiClientError, sentriqApiClient } from '../services/apiClient';
import type {
  ExplorationObservation,
  ProjectTarget,
  TestCase,
} from '../types/api';
import { formatMaskedTestDataSummary, maskSensitiveTestData } from '../utils/testDataMasker';
import { StateView } from './StateView';
import { PriorityTag, StepStatusTag } from './StatusBadges';

interface QATestCaseSpreadsheetProps {
  projectId: string;
  targets: ProjectTarget[];
  projectArchived?: boolean;
}

type Classification = 'Positive' | 'Negative' | 'Boundary';
type Priority = 'Critical' | 'High' | 'Medium' | 'Low';
type SourceType = 'observed' | 'ai_recommended' | 'manual';

interface CreateDraftInit {
  target_id: string;
  source_type: SourceType;
  observation_id?: string | null;
  exploration_id?: string | null;
  title?: string;
  classification?: Classification;
  expected_result?: string;
  steps_json?: string;
  test_data_json?: string;
}

function formatErr(err: unknown): string {
  if (err instanceof ApiClientError) {
    return `${err.code}: ${err.message}`;
  }
  if (err instanceof Error) {
    return err.message;
  }
  return 'Request failed.';
}

function parseJSONSafe<T>(raw: string, fallback: T): { value: T; error: string | null } {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { value: fallback, error: null };
  }
  try {
    return { value: JSON.parse(trimmed) as T, error: null };
  } catch {
    return { value: fallback, error: 'Must be valid JSON.' };
  }
}

export function QATestCaseSpreadsheet({
  projectId,
  targets,
  projectArchived = false,
}: QATestCaseSpreadsheetProps) {
  const navigate = useNavigate();
  const queryClient = useQueryClient();

  const [classificationFilter, setClassificationFilter] = useState('all');
  const [reviewFilter, setReviewFilter] = useState('all');
  const [execStatusFilter, setExecStatusFilter] = useState('all');
  const [featureFilter, setFeatureFilter] = useState('all');
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);

  const [selectedRowKeys, setSelectedRowKeys] = useState<string[]>([]);
  const [selectedTestCaseId, setSelectedTestCaseId] = useState<string | null>(null);
  const [createDraft, setCreateDraft] = useState<CreateDraftInit | null>(null);
  const [featureModalOpen, setFeatureModalOpen] = useState(false);
  const [planModalOpen, setPlanModalOpen] = useState(false);
  const [selectedExplorationId, setSelectedExplorationId] = useState<string | null>(null);
  const [exportingFormat, setExportingFormat] = useState<'csv' | 'xlsx' | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);

  const handleExport = async (format: 'csv' | 'xlsx') => {
    setExportingFormat(format);
    setActionError(null);
    try {
      await sentriqApiClient.downloadTestCasesExport(projectId, format, filterParams);
    } catch (err) {
      setActionError(formatErr(err));
    } finally {
      setExportingFormat(null);
    }
  };

  const webTargets = useMemo(() => targets.filter((t) => t.target_type === 'web_url'), [targets]);

  const filterParams = useMemo(
    () => ({
      classification: classificationFilter === 'all' ? undefined : (classificationFilter as Classification),
      review_status: reviewFilter === 'all' ? undefined : (reviewFilter as 'ai_suggested' | 'approved' | 'rejected'),
      latest_execution_status:
        execStatusFilter === 'all'
          ? undefined
          : (execStatusFilter as
              | 'NOT EXECUTED'
              | 'QUEUED'
              | 'RUNNING'
              | 'PASS'
              | 'FAIL'
              | 'BLOCKED'
              | 'SKIPPED'
              | 'ERROR'),
      feature_id: featureFilter === 'all' ? undefined : featureFilter,
      search: search.trim() || undefined,
      page,
      limit: 20,
    }),
    [classificationFilter, reviewFilter, execStatusFilter, featureFilter, search, page],
  );

  const featuresQuery = useQuery({
    queryKey: ['features', projectId],
    queryFn: () => sentriqApiClient.listFeatures(projectId),
    enabled: Boolean(projectId),
  });

  const testCasesQuery = useQuery({
    queryKey: ['test-cases', projectId, filterParams],
    queryFn: () => sentriqApiClient.listTestCases(projectId, filterParams),
    enabled: Boolean(projectId),
  });

  const detailQuery = useQuery({
    queryKey: ['test-case-detail', selectedTestCaseId],
    queryFn: () => sentriqApiClient.getTestCase(selectedTestCaseId!),
    enabled: Boolean(selectedTestCaseId),
  });

  const explorationsQuery = useQuery({
    queryKey: ['explorations', projectId],
    queryFn: () => sentriqApiClient.listExplorations(projectId),
    enabled: Boolean(projectId),
  });

  const explorations = explorationsQuery.data?.items ?? [];
  const activeExplorationId = selectedExplorationId ?? explorations[0]?.id ?? null;

  useEffect(() => {
    setSelectedExplorationId(null);
    setSelectedRowKeys([]);
    setPage(1);
  }, [projectId]);

  const observationsQuery = useQuery({
    queryKey: ['exploration-observations', activeExplorationId],
    queryFn: () => sentriqApiClient.listExplorationObservations(activeExplorationId!, { limit: 20 }),
    enabled: Boolean(activeExplorationId),
  });

  const inventoryQuery = useQuery({
    queryKey: ['exploration-inventory', activeExplorationId],
    queryFn: () => sentriqApiClient.getExplorationInventory(activeExplorationId!),
    enabled: Boolean(activeExplorationId),
    retry: false,
  });

  const inventoryElementsQuery = useQuery({
    queryKey: ['exploration-inventory-elements', activeExplorationId],
    queryFn: () => sentriqApiClient.listInventoryElements(activeExplorationId!, { limit: 25 }),
    enabled: Boolean(activeExplorationId),
    retry: false,
  });

  const inventoryLinksQuery = useQuery({
    queryKey: ['exploration-inventory-links', activeExplorationId],
    queryFn: () => sentriqApiClient.listInventoryLinks(activeExplorationId!, { limit: 25 }),
    enabled: Boolean(activeExplorationId),
    retry: false,
  });

  const inventoryReceiptQuery = useQuery({
    queryKey: ['exploration-inventory-receipt', activeExplorationId],
    queryFn: () => sentriqApiClient.getInventoryReceipt(activeExplorationId!),
    enabled: Boolean(activeExplorationId),
    retry: false,
  });

  const generateCasesMutation = useMutation({
    mutationFn: (explorationId: string) =>
      sentriqApiClient.generateExplorationTestCases(explorationId, { max_test_cases: 20 }),
    onSuccess: (res) => {
      const count = typeof res.generated_count === 'number' ? res.generated_count : 0;
      setActionSuccess(`QA Agent generated ${count} draft test case(s) linked to real interactive elements.`);
      setActionError(null);
      refreshTestCases();
      void queryClient.invalidateQueries({ queryKey: ['exploration-inventory', activeExplorationId] });
      void queryClient.invalidateQueries({ queryKey: ['exploration-inventory-elements', activeExplorationId] });
    },
    onError: (err) => setActionError(formatErr(err)),
  });

  const featureNameMap = useMemo(() => {
    const m = new Map<string, string>();
    for (const f of featuresQuery.data?.items ?? []) {
      m.set(f.id, f.name);
    }
    return m;
  }, [featuresQuery.data]);

  const refreshTestCases = () => {
    void queryClient.invalidateQueries({ queryKey: ['test-cases', projectId] });
    if (selectedTestCaseId) {
      void queryClient.invalidateQueries({ queryKey: ['test-case-detail', selectedTestCaseId] });
    }
  };

  const createFeatureMutation = useMutation({
    mutationFn: (vals: { name: string; description?: string }) =>
      sentriqApiClient.createFeature(projectId, {
        name: vals.name,
        description: vals.description ?? '',
      }),
    onSuccess: () => {
      setFeatureModalOpen(false);
      setActionError(null);
      void queryClient.invalidateQueries({ queryKey: ['features', projectId] });
    },
    onError: (err) => setActionError(formatErr(err)),
  });

  const createTestCaseMutation = useMutation({
    mutationFn: async (vals: {
      target_id: string;
      feature_id?: string;
      test_case_code?: string;
      classification: Classification;
      title: string;
      priority: Priority;
      source_type: SourceType;
      expected_result: string;
      preconditions?: string;
      assignee_1?: string;
      assignee_2?: string;
      notes?: string;
      steps_json?: string;
      test_data_json?: string;
      observation_id?: string;
      exploration_id?: string;
    }) => {
      const stepsParsed = parseJSONSafe<unknown[]>(vals.steps_json ?? '[]', []);
      if (stepsParsed.error || !Array.isArray(stepsParsed.value)) {
        throw new Error(`Steps JSON: ${stepsParsed.error ?? 'must be an array'}`);
      }
      const dataParsed = parseJSONSafe<Record<string, unknown>>(vals.test_data_json ?? '{}', {});
      if (dataParsed.error || Array.isArray(dataParsed.value)) {
        throw new Error(`Test Data JSON: ${dataParsed.error ?? 'must be an object'}`);
      }
      return sentriqApiClient.createTestCase(projectId, {
        target_id: vals.target_id,
        feature_id: vals.feature_id || null,
        observation_id: vals.observation_id || null,
        exploration_id: vals.exploration_id || null,
        test_case_code: vals.test_case_code?.trim() || undefined,
        classification: vals.classification,
        title: vals.title,
        objective: '',
        source_type: vals.source_type,
        priority: vals.priority,
        preconditions: vals.preconditions ?? '',
        test_data: dataParsed.value,
        steps: stepsParsed.value,
        expected_result: vals.expected_result,
        assignee_1: vals.assignee_1 ?? '',
        assignee_2: vals.assignee_2 ?? '',
        notes: vals.notes ?? '',
        is_enabled: true,
        order_index: 0,
      });
    },
    onSuccess: (created) => {
      setCreateDraft(null);
      setActionError(null);
      setActionSuccess(`Test case ${created.test_case_code} created in ai_suggested review state.`);
      refreshTestCases();
    },
    onError: (err) => setActionError(formatErr(err)),
  });

  const updateTestCaseMutation = useMutation({
    mutationFn: (args: {
      id: string;
      title: string;
      classification: Classification;
      priority: Priority;
      expected_result: string;
      assignee_1: string;
      assignee_2: string;
      notes: string;
    }) =>
      sentriqApiClient.updateTestCase(args.id, {
        title: args.title,
        classification: args.classification,
        priority: args.priority,
        expected_result: args.expected_result,
        assignee_1: args.assignee_1,
        assignee_2: args.assignee_2,
        notes: args.notes,
      }),
    onSuccess: () => {
      setActionError(null);
      setActionSuccess('Test case updated (execution history preserved).');
      refreshTestCases();
    },
    onError: (err) => setActionError(formatErr(err)),
  });

  const reviewMutation = useMutation({
    mutationFn: (args: { id: string; decision: 'approved' | 'rejected'; review_note?: string }) =>
      sentriqApiClient.reviewTestCase(args.id, {
        decision: args.decision,
        review_note: args.review_note ?? '',
      }),
    onSuccess: (updated) => {
      setActionError(null);
      setActionSuccess(`${updated.test_case_code} marked as ${updated.review_status}.`);
      refreshTestCases();
    },
    onError: (err) => setActionError(formatErr(err)),
  });

  const toggleEnabledMutation = useMutation({
    mutationFn: (args: { id: string; enable: boolean }) =>
      args.enable ? sentriqApiClient.enableTestCase(args.id) : sentriqApiClient.disableTestCase(args.id),
    onSuccess: (updated) => {
      setActionError(null);
      setActionSuccess(`${updated.test_case_code} ${updated.is_enabled ? 'enabled' : 'disabled'}.`);
      refreshTestCases();
    },
    onError: (err) => setActionError(formatErr(err)),
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => sentriqApiClient.deleteTestCase(id),
    onSuccess: () => {
      setSelectedTestCaseId(null);
      setActionError(null);
      setActionSuccess('Test case deleted.');
      refreshTestCases();
    },
    onError: (err) => setActionError(formatErr(err)),
  });

  const createPlanAndApproveMutation = useMutation({
    mutationFn: async (vals: {
      target_id: string;
      title: string;
      timeout_seconds: number;
      request_approval: boolean;
    }) => {
      const plan = await sentriqApiClient.createAutomationPlan(projectId, {
        target_id: vals.target_id,
        title: vals.title,
        scan_mode: 'functional',
        parameters: {
          timeout_seconds: vals.timeout_seconds,
          record_video: true,
          viewport: '1280x720',
        },
        test_case_ids: selectedRowKeys,
        status: 'ready',
      });
      if (vals.request_approval) {
        await sentriqApiClient.requestPlanApproval(plan.id);
      }
      return { plan, requestedApproval: vals.request_approval };
    },
    onSuccess: ({ plan, requestedApproval }) => {
      setPlanModalOpen(false);
      setSelectedRowKeys([]);
      setActionError(null);
      void queryClient.invalidateQueries({ queryKey: ['test-plans', projectId] });
      void queryClient.invalidateQueries({ queryKey: ['approvals'] });
      if (requestedApproval) {
        navigate(`/approvals?project_id=${encodeURIComponent(projectId)}`);
      } else {
        setActionSuccess(`Automation plan "${plan.title}" created (${plan.plan_hash.slice(0, 12)}...).`);
      }
    },
    onError: (err) => setActionError(formatErr(err)),
  });

  const items = useMemo(() => testCasesQuery.data?.items ?? [], [testCasesQuery.data]);
  const summary = testCasesQuery.data?.summary;
  const pagination = testCasesQuery.data?.pagination;

  const selectedRows = useMemo(
    () => items.filter((it) => selectedRowKeys.includes(it.id)),
    [items, selectedRowKeys],
  );
  const ineligibleSelected = selectedRows.filter(
    (it) => it.review_status !== 'approved' || !it.is_enabled,
  );

  const viewMode = testCasesQuery.isPending
    ? 'loading'
    : testCasesQuery.isError
      ? 'error'
      : items.length === 0
        ? 'empty'
        : 'ready';

  const reviewMutate = reviewMutation.mutate;
  const toggleEnabledMutate = toggleEnabledMutation.mutate;

  const tableScroll = useMemo(() => ({ x: 1850 }), []);
  const tableRowSelection = useMemo(
    () => ({
      selectedRowKeys,
      onChange: (keys?: (string | number)[]) => setSelectedRowKeys((keys ?? []).map(String)),
    }),
    [selectedRowKeys],
  );
  const spreadsheetColumns = useMemo(
    () => [
      {
        title: 'No',
        key: 'no',
        width: 64,
        render: (_: unknown, r: TestCase, idx: number) => (r.order_index > 0 ? r.order_index : (page - 1) * 20 + idx + 1),
      },
      {
        title: 'Test Case ID',
        dataIndex: 'test_case_code',
        width: 155,
        render: (code: string, r: TestCase) => (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
            <Button theme="borderless" size="small" style={{ padding: 0, justifyContent: 'flex-start' }} onClick={() => setSelectedTestCaseId(r.id)}>
              <span className="sentriq-mono">{code}</span>
            </Button>
            <Space spacing={4}>
              <Tag size="small" color={r.classification === 'Positive' ? 'green' : r.classification === 'Negative' ? 'orange' : 'blue'}>
                {r.classification}
              </Tag>
              <Tag size="small">{r.source_type}</Tag>
            </Space>
          </div>
        ),
      },
      {
        title: 'Feature',
        dataIndex: 'feature_id',
        width: 140,
        render: (fid: string | null) => (fid ? featureNameMap.get(fid) ?? fid.slice(0, 8) : '-'),
      },
      {
        title: 'Test Case',
        dataIndex: 'title',
        width: 240,
        render: (t: string, r: TestCase) => (
          <div>
            <Typography.Text strong>{t}</Typography.Text>
            <Typography.Text type="tertiary" size="small" style={{ display: 'block' }}>
              {r.steps.length} step(s) · {r.review_status} · {r.is_enabled ? 'enabled' : 'disabled'}
            </Typography.Text>
          </div>
        ),
      },
      {
        title: 'Actual Result',
        dataIndex: 'latest_execution_status',
        width: 145,
        render: (st: TestCase['latest_execution_status'], r: TestCase) => (
          <Space vertical align="start" spacing={2}>
            <StepStatusTag status={st} />
            {r.latest_execution_case_id && (
              <Typography.Text size="small" type="tertiary" className="sentriq-mono">
                run #{r.latest_execution_case_id.slice(0, 8)}
              </Typography.Text>
            )}
          </Space>
        ),
      },
      {
        title: 'Expected Result',
        dataIndex: 'expected_result',
        width: 220,
        render: (v: string) => <span className="sentriq-break">{v}</span>,
      },
      {
        title: 'Evidence',
        key: 'evidence',
        width: 120,
        render: (_: unknown, r: TestCase) =>
          r.latest_execution_case_id || r.observation_id ? (
            <Button size="small" onClick={() => setSelectedTestCaseId(r.id)}>
              Inspect
            </Button>
          ) : (
            <Typography.Text type="tertiary" size="small">-</Typography.Text>
          ),
      },
      {
        title: 'Test Data',
        dataIndex: 'test_data',
        width: 185,
        render: (td: Record<string, unknown>) => (
          <span className="sentriq-mono sentriq-break" style={{ fontSize: 12 }}>
            {formatMaskedTestDataSummary(td)}
          </span>
        ),
      },
      {
        title: 'Test Date',
        key: 'test_date',
        width: 125,
        render: (_: unknown, r: TestCase) =>
          r.latest_execution_status !== 'NOT EXECUTED' ? new Date(r.updated_at).toLocaleDateString() : '-',
      },
      {
        title: 'Assignee 1',
        dataIndex: 'assignee_1',
        width: 115,
        render: (v: string) => v || '-',
      },
      {
        title: 'Assignee 2',
        dataIndex: 'assignee_2',
        width: 115,
        render: (v: string) => v || '-',
      },
      {
        title: 'NOTES',
        dataIndex: 'notes',
        width: 180,
        render: (v: string) => <span className="sentriq-break">{v || '-'}</span>,
      },
      {
        title: 'Actions',
        key: 'act',
        width: 210,
        fixed: 'right' as const,
        render: (_: unknown, r: TestCase) => (
          <Space wrap spacing={4}>
            <Button size="small" onClick={() => setSelectedTestCaseId(r.id)}>
              Detail
            </Button>
            {r.review_status !== 'approved' && (
              <Button
                size="small"
                type="primary"
                disabled={projectArchived}
                onClick={() => reviewMutate({ id: r.id, decision: 'approved' })}
              >
                Approve
              </Button>
            )}
            <Button
              size="small"
              disabled={projectArchived}
              onClick={() => toggleEnabledMutate({ id: r.id, enable: !r.is_enabled })}
            >
              {r.is_enabled ? 'Disable' : 'Enable'}
            </Button>
          </Space>
        ),
      },
    ],
    [featureNameMap, page, projectArchived, reviewMutate, toggleEnabledMutate],
  );

  const openFromObservation = (obs: ExplorationObservation, targetId: string) => {
    const firstCand = obs.dom_selector_candidates[0];
    const selector =
      firstCand && typeof firstCand === 'object' && 'selector' in firstCand
        ? String((firstCand as { selector?: unknown }).selector ?? '')
        : '';
    const draftSteps = selector
      ? [
          { action: 'goto', target: obs.observed_url },
          { action: 'wait', target: selector },
        ]
      : [{ action: 'goto', target: obs.observed_url }];

    setCreateDraft({
      target_id: targetId,
      source_type: 'observed',
      observation_id: obs.id,
      exploration_id: obs.exploration_id,
      classification: 'Positive',
      title: `${obs.observation_type}: ${obs.page_title || obs.observed_url}`.slice(0, 180),
      expected_result: `Observed route ${obs.observed_url} loads and renders verified elements`,
      steps_json: JSON.stringify(draftSteps, null, 2),
      test_data_json: JSON.stringify({ observed_url: obs.observed_url }, null, 2),
    });
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      {actionError && (
        <Banner type="danger" fullMode={false} description={actionError} onClose={() => setActionError(null)} />
      )}
      {actionSuccess && (
        <Banner type="success" fullMode={false} description={actionSuccess} onClose={() => setActionSuccess(null)} />
      )}

      {summary && (
        <div className="sentriq-kpi-grid">
          <Card bodyStyle={{ padding: 12 }}>
            <Typography.Text size="small" type="tertiary">Classification Breakdown</Typography.Text>
            <div style={{ marginTop: 6 }}>
              <Space wrap>
                <Tag color="green" size="small">Positive: {summary.classification_summary.Positive ?? 0}</Tag>
                <Tag color="orange" size="small">Negative: {summary.classification_summary.Negative ?? 0}</Tag>
                <Tag color="blue" size="small">Boundary: {summary.classification_summary.Boundary ?? 0}</Tag>
              </Space>
            </div>
          </Card>
          <Card bodyStyle={{ padding: 12 }}>
            <Typography.Text size="small" type="tertiary">Review Governance</Typography.Text>
            <div style={{ marginTop: 6 }}>
              <Space wrap>
                <Tag color="green" size="small">Approved: {summary.review_summary.approved ?? 0}</Tag>
                <Tag color="amber" size="small">AI Suggested: {summary.review_summary.ai_suggested ?? 0}</Tag>
                <Tag color="red" size="small">Rejected: {summary.review_summary.rejected ?? 0}</Tag>
              </Space>
            </div>
          </Card>
          <Card bodyStyle={{ padding: 12 }}>
            <Typography.Text size="small" type="tertiary">Latest Execution Outcomes</Typography.Text>
            <div style={{ marginTop: 6 }}>
              <Space wrap>
                <Tag color="green" size="small">PASS: {summary.execution_summary.PASS ?? 0}</Tag>
                <Tag color="red" size="small">FAIL: {summary.execution_summary.FAIL ?? 0}</Tag>
                <Tag color="orange" size="small">BLOCKED: {summary.execution_summary.BLOCKED ?? 0}</Tag>
                <Tag color="grey" size="small">NOT EXECUTED: {summary.execution_summary['NOT EXECUTED'] ?? 0}</Tag>
              </Space>
            </div>
          </Card>
        </div>
      )}

      <Card
        title="QA Test Case Spreadsheet (12 Columns)"
        headerExtraContent={
          <Space wrap>
            <Button size="small" loading={exportingFormat === 'csv'} onClick={() => void handleExport('csv')}>
              Export CSV
            </Button>
            <Button size="small" loading={exportingFormat === 'xlsx'} onClick={() => void handleExport('xlsx')}>
              Export XLSX
            </Button>
            <Button size="small" disabled={projectArchived} onClick={() => setFeatureModalOpen(true)}>
              + Feature
            </Button>
            <Button
              size="small"
              disabled={projectArchived || selectedRowKeys.length === 0 || ineligibleSelected.length > 0 || webTargets.length === 0}
              onClick={() => setPlanModalOpen(true)}
            >
              Build Plan &amp; Request Approval ({selectedRowKeys.length})
            </Button>
            <Button
              size="small"
              type="primary"
              theme="solid"
              disabled={projectArchived || webTargets.length === 0}
              onClick={() =>
                setCreateDraft({
                  target_id: webTargets[0]?.id ?? '',
                  source_type: 'manual',
                })
              }
            >
              + New Test Case
            </Button>
          </Space>
        }
      >
        {ineligibleSelected.length > 0 && (
          <Banner
            type="warning"
            fullMode={false}
            style={{ marginBottom: 12 }}
            description={`${ineligibleSelected.length} selected test case(s) are not approved & enabled. Approve and enable them before building an executable Automation Plan (ADR-010/011).`}
          />
        )}

        <Space wrap style={{ marginBottom: 14 }}>
          <Input
            aria-label="Search test cases"
            placeholder="Search code or title..."
            value={search}
            onChange={(v) => {
              setSearch(v);
              setPage(1);
            }}
            showClear
            style={{ width: 210 }}
          />
          <Select
            aria-label="Filter test cases by feature"
            value={featureFilter}
            onChange={(v) => {
              setFeatureFilter(String(v));
              setPage(1);
            }}
            style={{ width: 155 }}
            optionList={[
              { value: 'all', label: 'All Features' },
              ...(featuresQuery.data?.items ?? []).map((f) => ({ value: f.id, label: f.name })),
            ]}
          />
          <Select
            aria-label="Filter test cases by classification"
            value={classificationFilter}
            onChange={(v) => {
              setClassificationFilter(String(v));
              setPage(1);
            }}
            style={{ width: 150 }}
            optionList={[
              { value: 'all', label: 'All Classifications' },
              { value: 'Positive', label: 'Positive' },
              { value: 'Negative', label: 'Negative' },
              { value: 'Boundary', label: 'Boundary' },
            ]}
          />
          <Select
            aria-label="Filter test cases by review status"
            value={reviewFilter}
            onChange={(v) => {
              setReviewFilter(String(v));
              setPage(1);
            }}
            style={{ width: 150 }}
            optionList={[
              { value: 'all', label: 'All Reviews' },
              { value: 'approved', label: 'Approved' },
              { value: 'ai_suggested', label: 'AI Suggested' },
              { value: 'rejected', label: 'Rejected' },
            ]}
          />
          <Select
            aria-label="Filter test cases by execution status"
            value={execStatusFilter}
            onChange={(v) => {
              setExecStatusFilter(String(v));
              setPage(1);
            }}
            style={{ width: 165 }}
            optionList={[
              { value: 'all', label: 'All Run Statuses' },
              { value: 'NOT EXECUTED', label: 'NOT EXECUTED' },
              { value: 'PASS', label: 'PASS' },
              { value: 'FAIL', label: 'FAIL' },
              { value: 'BLOCKED', label: 'BLOCKED' },
              { value: 'SKIPPED', label: 'SKIPPED' },
              { value: 'ERROR', label: 'ERROR' },
            ]}
          />
        </Space>

        <StateView
          mode={viewMode}
          emptyTitle="No test cases in this project yet"
          emptyDescription="Create a manual test case or promote an Exploration Observation below into an executable test case."
          errorTitle="Failed to load test cases"
          errorDescription={formatErr(testCasesQuery.error)}
          onRetry={() => void testCasesQuery.refetch()}
        >
          <Table
            rowKey="id"
            pagination={false}
            scroll={tableScroll}
            rowSelection={tableRowSelection}
            dataSource={items}
            columns={spreadsheetColumns}
          />
          {pagination && pagination.total_items > pagination.limit && (
            <div style={{ marginTop: 12, display: 'flex', justifyContent: 'flex-end' }}>
              <Pagination
                total={pagination.total_items}
                pageSize={pagination.limit}
                currentPage={page}
                onPageChange={(next) => setPage(next)}
              />
            </div>
          )}
        </StateView>
      </Card>

      <Collapse>
        <Collapse.Panel
          header={`Website Exploration Observations (${explorations.length} session(s))`}
          itemKey="explorations"
        >
          {explorations.length === 0 ? (
            <Empty
              title="No exploration sessions recorded"
              description="Run a Playwright exploration plan to capture real DOM routes, selectors, forms, and screenshots."
            />
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <Space wrap>
                <Select
                  aria-label="Select exploration session"
                  value={activeExplorationId ?? undefined}
                  onChange={(v) => setSelectedExplorationId(String(v))}
                  style={{ width: 320 }}
                  optionList={explorations.map((ex) => ({
                    value: ex.id,
                    label: `${ex.status} · ${ex.pages_visited} pages / ${ex.forms_detected} forms (${ex.id.slice(0, 8)})`,
                  }))}
                />
                <Button
                  size="small"
                  type="primary"
                  disabled={projectArchived || !activeExplorationId}
                  loading={generateCasesMutation.isPending}
                  onClick={() => activeExplorationId && generateCasesMutation.mutate(activeExplorationId)}
                >
                  Generate Test Cases (AI)
                </Button>
              </Space>

              {inventoryQuery.data && (
                <div style={{ fontSize: 12, color: 'var(--semi-color-text-2)' }}>
                  Element Inventory: {String(inventoryQuery.data.total_elements ?? 0)} total ·{' '}
                  {String(inventoryQuery.data.active_in_scope_elements ?? 0)} active in-scope ·{' '}
                  {String(inventoryQuery.data.pending_elements ?? 0)} pending disposition
                  {inventoryLinksQuery.isLoading
                    ? ' · loading test-case links...'
                    : inventoryLinksQuery.data
                      ? ` · ${inventoryLinksQuery.data.items.length} test-case link(s)`
                      : ''}
                  {inventoryReceiptQuery.data?.sha256_digest
                    ? ` · receipt ${inventoryReceiptQuery.data.sha256_digest.slice(0, 12)}...`
                    : ''}
                </div>
              )}
              {inventoryLinksQuery.isError && (
                <Space align="center">
                  <Typography.Text size="small" type="danger">
                    {inventoryLinksQuery.error instanceof Error
                      ? `Failed to load inventory links: ${inventoryLinksQuery.error.message}`
                      : 'Failed to load inventory links.'}
                  </Typography.Text>
                  <Button size="small" onClick={() => void inventoryLinksQuery.refetch()}>
                    Retry Links
                  </Button>
                </Space>
              )}
              {inventoryReceiptQuery.isError && (
                <Space align="center">
                  <Typography.Text size="small" type="tertiary">
                    Inventory receipt unavailable yet (exploration may still be running or pre-v1.2).
                  </Typography.Text>
                  <Button size="small" onClick={() => void inventoryReceiptQuery.refetch()}>
                    Retry Receipt
                  </Button>
                </Space>
              )}

              {(inventoryElementsQuery.data?.items?.length ?? 0) > 0 && (
                <Table
                  size="small"
                  rowKey={(row) => String(row?.id ?? row?.element_uid ?? Math.random())}
                  pagination={false}
                  dataSource={inventoryElementsQuery.data?.items ?? []}
                  columns={[
                    { title: 'Type', dataIndex: 'element_type', width: 110, render: (v: string) => <Tag size="small">{v}</Tag> },
                    { title: 'Name', dataIndex: 'accessible_name' },
                    { title: 'Scope', dataIndex: 'scope_status', width: 110 },
                    { title: 'Disposition', dataIndex: 'disposition_status', width: 150, render: (v: string) => <Tag size="small" color={v === 'HAS_TEST_CASE' ? 'green' : 'blue'}>{v}</Tag> },
                  ]}
                />
              )}

              <Table
                size="small"
                rowKey="id"
                pagination={false}
                loading={observationsQuery.isFetching}
                dataSource={observationsQuery.data?.items ?? []}
                columns={[
                  { title: 'Type', dataIndex: 'observation_type', width: 130, render: (t: string) => <Tag size="small">{t}</Tag> },
                  { title: 'Observed URL', dataIndex: 'observed_url', render: (u: string) => <span className="sentriq-mono sentriq-break">{u}</span> },
                  { title: 'Page Title', dataIndex: 'page_title' },
                  {
                    title: 'Selectors',
                    dataIndex: 'dom_selector_candidates',
                    width: 110,
                    render: (c: unknown[]) => `${c.length} selector(s)`,
                  },
                  {
                    title: 'Action',
                    key: 'act',
                    width: 210,
                    render: (_: unknown, obs: ExplorationObservation) => {
                      const activeExp = explorations.find((ex) => ex.id === obs.exploration_id);
                      const fallbackTarget = webTargets[0]?.id ?? activeExp?.target_id ?? '';
                      return (
                        <Button
                          size="small"
                          disabled={projectArchived || !fallbackTarget}
                          onClick={() => openFromObservation(obs, activeExp?.target_id ?? fallbackTarget)}
                        >
                          + Test Case from Observation
                        </Button>
                      );
                    },
                  },
                ]}
              />
            </div>
          )}
        </Collapse.Panel>
      </Collapse>

      <Modal
        title="Create Feature Group"
        visible={featureModalOpen}
        onCancel={() => setFeatureModalOpen(false)}
        footer={null}
        width={440}
      >
        <Form onSubmit={(vals) => createFeatureMutation.mutate(vals as { name: string; description?: string })}>
          <Form.Input field="name" label="Feature Name" rules={[{ required: true, min: 2, message: 'Minimum 2 chars' }]} />
          <Form.TextArea field="description" label="Description" rows={2} />
          <Space style={{ marginTop: 12, width: '100%', justifyContent: 'flex-end' }}>
            <Button onClick={() => setFeatureModalOpen(false)}>Cancel</Button>
            <Button type="primary" theme="solid" htmlType="submit" loading={createFeatureMutation.isPending}>
              Create Feature
            </Button>
          </Space>
        </Form>
      </Modal>

      <Modal
        title={createDraft?.observation_id ? 'Create Grounded Test Case (from Observation)' : 'Create Test Case'}
        visible={createDraft !== null}
        onCancel={() => setCreateDraft(null)}
        footer={null}
        width={640}
      >
        {createDraft && (
          <Form
            key={createDraft.observation_id ?? 'manual'}
            initValues={{
              target_id: createDraft.target_id,
              source_type: createDraft.source_type,
              classification: createDraft.classification ?? 'Positive',
              priority: 'Medium',
              title: createDraft.title ?? '',
              expected_result: createDraft.expected_result ?? '',
              steps_json: createDraft.steps_json ?? '[]',
              test_data_json: createDraft.test_data_json ?? '{}',
              observation_id: createDraft.observation_id ?? undefined,
              exploration_id: createDraft.exploration_id ?? undefined,
            }}
            onSubmit={(vals) =>
              createTestCaseMutation.mutate(
                vals as {
                  target_id: string;
                  feature_id?: string;
                  test_case_code?: string;
                  classification: Classification;
                  title: string;
                  priority: Priority;
                  source_type: SourceType;
                  expected_result: string;
                  preconditions?: string;
                  assignee_1?: string;
                  assignee_2?: string;
                  notes?: string;
                  steps_json?: string;
                  test_data_json?: string;
                  observation_id?: string;
                  exploration_id?: string;
                },
              )
            }
          >
            <Form.Select
              field="target_id"
              label="Target Website"
              rules={[{ required: true, message: 'Select a target website' }]}
              optionList={webTargets.map((t) => ({ value: t.id, label: `${t.name} (${t.web_url})` }))}
            />
            <Form.Select
              field="feature_id"
              label="Feature (Optional)"
              showClear
              optionList={(featuresQuery.data?.items ?? []).map((f) => ({ value: f.id, label: f.name }))}
            />
            <Form.Input field="test_case_code" label="Test Case ID (Optional auto-generated)" placeholder="TC-LOGIN-001" />
            <Form.Select
              field="classification"
              label="Classification"
              optionList={[
                { value: 'Positive', label: 'Positive' },
                { value: 'Negative', label: 'Negative' },
                { value: 'Boundary', label: 'Boundary' },
              ]}
            />
            <Form.Select
              field="priority"
              label="Priority"
              optionList={[
                { value: 'Critical', label: 'Critical' },
                { value: 'High', label: 'High' },
                { value: 'Medium', label: 'Medium' },
                { value: 'Low', label: 'Low' },
              ]}
            />
            <Form.Input field="title" label="Test Case Title" rules={[{ required: true, min: 3 }]} />
            <Form.TextArea field="expected_result" label="Expected Result" rows={2} rules={[{ required: true, min: 1 }]} />
            <Form.TextArea field="steps_json" label="Steps (JSON Array)" rows={3} />
            <Form.TextArea field="test_data_json" label="Test Data (JSON Object)" rows={2} />
            <Form.Input field="assignee_1" label="Assignee 1" />
            <Form.Input field="assignee_2" label="Assignee 2" />
            <Form.TextArea field="notes" label="Notes" rows={2} />
            <Space style={{ marginTop: 12, width: '100%', justifyContent: 'flex-end' }}>
              <Button onClick={() => setCreateDraft(null)}>Cancel</Button>
              <Button type="primary" theme="solid" htmlType="submit" loading={createTestCaseMutation.isPending}>
                Save Test Case
              </Button>
            </Space>
          </Form>
        )}
      </Modal>

      <Modal
        title="Build Automation Plan & Request Approval"
        visible={planModalOpen}
        onCancel={() => setPlanModalOpen(false)}
        footer={null}
        width={520}
      >
        <Banner
          type="info"
          fullMode={false}
          style={{ marginBottom: 12 }}
          description={`Bundling ${selectedRowKeys.length} approved & enabled test case(s). Per ADR-010/011, workers execute only after explicit Approval with verified plan_hash.`}
        />
        <Form
          initValues={{
            target_id: webTargets[0]?.id ?? '',
            title: `Functional Suite (${selectedRowKeys.length} cases)`,
            timeout_seconds: 600,
            request_approval: true,
          }}
          onSubmit={(vals) =>
            createPlanAndApproveMutation.mutate(
              vals as {
                target_id: string;
                title: string;
                timeout_seconds: number;
                request_approval: boolean;
              },
            )
          }
        >
          <Form.Select
            field="target_id"
            label="Target Website"
            rules={[{ required: true }]}
            optionList={webTargets.map((t) => ({ value: t.id, label: `${t.name} (${t.web_url})` }))}
          />
          <Form.Input field="title" label="Automation Plan Title" rules={[{ required: true, min: 3 }]} />
          <Form.InputNumber field="timeout_seconds" label="Timeout (seconds)" min={30} max={3600} />
          <Form.Checkbox field="request_approval" noLabel>
            Submit to Approval Center immediately after plan creation
          </Form.Checkbox>
          <Space style={{ marginTop: 12, width: '100%', justifyContent: 'flex-end' }}>
            <Button onClick={() => setPlanModalOpen(false)}>Cancel</Button>
            <Button type="primary" theme="solid" htmlType="submit" loading={createPlanAndApproveMutation.isPending}>
              Create Automation Plan
            </Button>
          </Space>
        </Form>
      </Modal>

      <SideSheet
        title="Test Case Detail, Review & Execution History"
        visible={selectedTestCaseId !== null}
        onCancel={() => setSelectedTestCaseId(null)}
        width={680}
      >
        {detailQuery.isPending ? (
          <Typography.Text type="tertiary">Loading test case details...</Typography.Text>
        ) : detailQuery.isError ? (
          <Banner type="danger" fullMode={false} description={formatErr(detailQuery.error)} />
        ) : detailQuery.data ? (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
              <Space>
                <span className="sentriq-mono" style={{ fontWeight: 700 }}>{detailQuery.data.test_case_code}</span>
                <Tag size="small">{detailQuery.data.review_status}</Tag>
                <PriorityTag priority={detailQuery.data.priority} />
                <StepStatusTag status={detailQuery.data.latest_execution_status} />
              </Space>
              <Space>
                <Button
                  size="small"
                  type="primary"
                  disabled={projectArchived}
                  loading={reviewMutation.isPending}
                  onClick={() => reviewMutation.mutate({ id: detailQuery.data.id, decision: 'approved' })}
                >
                  Approve
                </Button>
                <Button
                  size="small"
                  type="warning"
                  disabled={projectArchived}
                  loading={reviewMutation.isPending}
                  onClick={() => reviewMutation.mutate({ id: detailQuery.data.id, decision: 'rejected' })}
                >
                  Reject
                </Button>
                <Button
                  size="small"
                  type="danger"
                  disabled={projectArchived || detailQuery.data.executions_count > 0}
                  loading={deleteMutation.isPending}
                  onClick={() => deleteMutation.mutate(detailQuery.data.id)}
                >
                  Delete
                </Button>
              </Space>
            </div>

            <Descriptions
              row
              data={[
                { key: 'Feature', value: detailQuery.data.feature_name ?? '-' },
                { key: 'Source Type', value: detailQuery.data.source_type },
                { key: 'Plan', value: detailQuery.data.test_plan_title ?? '-' },
                { key: 'Masked Test Data', value: <span className="sentriq-mono">{JSON.stringify(maskSensitiveTestData(detailQuery.data.test_data))}</span> },
              ]}
            />

            {detailQuery.data.observation && (
              <Banner
                type="info"
                fullMode={false}
                description={`Observed on ${detailQuery.data.observation.observed_url} (${detailQuery.data.observation.observation_type})`}
              />
            )}

            <Form
              key={detailQuery.data.id + detailQuery.data.updated_at}
              initValues={{
                title: detailQuery.data.title,
                classification: detailQuery.data.classification,
                priority: detailQuery.data.priority,
                expected_result: detailQuery.data.expected_result,
                assignee_1: detailQuery.data.assignee_1,
                assignee_2: detailQuery.data.assignee_2,
                notes: detailQuery.data.notes,
              }}
              onSubmit={(vals) =>
                updateTestCaseMutation.mutate({
                  id: detailQuery.data.id,
                  title: String(vals.title ?? ''),
                  classification: vals.classification as Classification,
                  priority: vals.priority as Priority,
                  expected_result: String(vals.expected_result ?? ''),
                  assignee_1: String(vals.assignee_1 ?? ''),
                  assignee_2: String(vals.assignee_2 ?? ''),
                  notes: String(vals.notes ?? ''),
                })
              }
            >
              <Form.Input field="title" label="Title" disabled={projectArchived} />
              <Form.Select
                field="classification"
                label="Classification"
                disabled={projectArchived}
                optionList={[
                  { value: 'Positive', label: 'Positive' },
                  { value: 'Negative', label: 'Negative' },
                  { value: 'Boundary', label: 'Boundary' },
                ]}
              />
              <Form.Select
                field="priority"
                label="Priority"
                disabled={projectArchived}
                optionList={[
                  { value: 'Critical', label: 'Critical' },
                  { value: 'High', label: 'High' },
                  { value: 'Medium', label: 'Medium' },
                  { value: 'Low', label: 'Low' },
                ]}
              />
              <Form.TextArea field="expected_result" label="Expected Result" rows={2} disabled={projectArchived} />
              <Form.Input field="assignee_1" label="Assignee 1" disabled={projectArchived} />
              <Form.Input field="assignee_2" label="Assignee 2" disabled={projectArchived} />
              <Form.TextArea field="notes" label="Notes" rows={2} disabled={projectArchived} />
              <Button type="primary" htmlType="submit" disabled={projectArchived} loading={updateTestCaseMutation.isPending}>
                Save Changes
              </Button>
            </Form>

            <div>
              <Typography.Title heading={6} style={{ marginBottom: 8 }}>
                Execution Run History ({detailQuery.data.executions_count})
              </Typography.Title>
              {detailQuery.data.executions.length === 0 ? (
                <Typography.Text type="tertiary" size="small">
                  This test case has not been executed yet.
                </Typography.Text>
              ) : (
                <Table
                  size="small"
                  rowKey="id"
                  pagination={false}
                  dataSource={detailQuery.data.executions}
                  columns={[
                    { title: 'Status', dataIndex: 'status', width: 95, render: (s) => <StepStatusTag status={s} /> },
                    { title: 'Actual Result', dataIndex: 'actual_result' },
                    { title: 'Duration', dataIndex: 'duration_ms', width: 95, render: (d: number) => `${d} ms` },
                    { title: 'Date', dataIndex: 'created_at', width: 120, render: (d: string) => new Date(d).toLocaleDateString() },
                    {
                      title: 'Monitor',
                      key: 'mon',
                      width: 110,
                      render: (_: unknown, ex) => (
                        <Button size="small" onClick={() => navigate(`/executions/${ex.execution_job_id}`)}>
                          Open Run
                        </Button>
                      ),
                    },
                  ]}
                />
              )}
            </div>
          </div>
        ) : null}
      </SideSheet>
    </div>
  );
}
