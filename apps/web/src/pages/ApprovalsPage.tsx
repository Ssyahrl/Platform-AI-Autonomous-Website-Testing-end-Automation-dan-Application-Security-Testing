import {
  Banner,
  Button,
  Card,
  Checkbox,
  Form,
  Modal,
  Pagination,
  SideSheet,
  Space,
  Spin,
  TabPane,
  Table,
  Tabs,
  Tag,
  Typography,
} from '@douyinfe/semi-ui';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { AppShell } from '../components/AppShell';
import { StateView } from '../components/StateView';
import { ApprovalStatusTag } from '../components/StatusBadges';
import { ApiClientError, sentriqApiClient } from '../services/apiClient';
import type { Approval, ApprovalStatus, EffectiveApprovalState } from '../types/api';
import {
  formatApprovalTimestamp,
  formatRemainingTTL,
  sanitizeSnapshotForDisplay,
} from '../utils/approvalSanitizer';

const STATUS_TABS: Array<{ key: 'all' | EffectiveApprovalState; label: string }> = [
  { key: 'all', label: 'All' },
  { key: 'Pending Approval', label: 'Pending Approval' },
  { key: 'Approved', label: 'Approved' },
  { key: 'Consumed', label: 'Consumed' },
  { key: 'Rejected', label: 'Rejected' },
  { key: 'Invalidated', label: 'Invalidated' },
  { key: 'Expired', label: 'Expired' },
  { key: 'Draft', label: 'Draft' },
];

const PAGE_LIMIT = 20;

function formatApprovalActionError(err: unknown): {
  title: string;
  description: string;
  shouldRefresh: boolean;
} {
  if (err instanceof ApiClientError) {
    const lower = err.message.toLowerCase();
    if (err.status === 401) {
      return {
        title: 'Authentication Session Expired (401)',
        description: err.message || 'Please sign in again to continue the approval action.',
        shouldRefresh: false,
      };
    }
    if (err.status === 403) {
      return {
        title: 'Access Denied (403)',
        description: err.message || 'You do not have permission to access this approval resource.',
        shouldRefresh: false,
      };
    }
    if (err.status === 404) {
      return {
        title: 'Approval Not Found (404)',
        description: err.message || 'Approval or Test Plan was not found.',
        shouldRefresh: true,
      };
    }
    if (err.status === 409) {
      if (lower.includes('expired')) {
        return {
          title: 'Approval Expired (409)',
          description: err.message || 'The 24-hour approval TTL has expired. Submit a new approval request.',
          shouldRefresh: true,
        };
      }
      if (lower.includes('invalidated')) {
        return {
          title: 'Approval Invalidated (409)',
          description: err.message || 'The target, scope, or test plan changed so this approval is no longer valid.',
          shouldRefresh: true,
        };
      }
      if (lower.includes('consumed') || lower.includes('quota')) {
        return {
          title: 'Single-Use Quota Already Consumed (409)',
          description: err.message || 'This approval has already been consumed for execution.',
          shouldRefresh: true,
        };
      }
      if (lower.includes('hash') || lower.includes('mismatch')) {
        return {
          title: 'Plan Hash Conflict — Drift Detected (409)',
          description: err.message || 'Canonical plan_hash changed before the decision was saved. Status refreshed from backend.',
          shouldRefresh: true,
        };
      }
      return {
        title: 'Approval State Conflict (409)',
        description: err.message || 'A state conflict or concurrent update occurred on this approval.',
        shouldRefresh: true,
      };
    }
    if (err.status === 422) {
      return {
        title: 'Test Plan Not Ready for Approval (422)',
        description: err.message || 'Check target authorization, scope, or test case approvals.',
        shouldRefresh: false,
      };
    }
    return {
      title: `Request Failed (${err.status})`,
      description: err.message || 'A validation error occurred.',
      shouldRefresh: false,
    };
  }
  if (err instanceof Error) {
    return { title: 'Application Error', description: err.message, shouldRefresh: false };
  }
  return { title: 'Unknown Error', description: 'Failed to contact the backend API.', shouldRefresh: false };
}

function extractSnapshotMeta(snapshot: Record<string, unknown> | undefined): {
  module?: string;
  scanMode?: string;
  targetName?: string;
  invalidationReason?: string;
} {
  if (!snapshot || typeof snapshot !== 'object') {
    return {};
  }
  const targetObj =
    snapshot.target && typeof snapshot.target === 'object'
      ? (snapshot.target as Record<string, unknown>)
      : undefined;
  return {
    module: typeof snapshot.module === 'string' ? snapshot.module : undefined,
    scanMode: typeof snapshot.scan_mode === 'string' ? snapshot.scan_mode : undefined,
    targetName:
      typeof targetObj?.name === 'string'
        ? targetObj.name
        : typeof snapshot.target === 'string'
          ? snapshot.target
          : undefined,
    invalidationReason:
      typeof snapshot.invalidation_reason === 'string' ? snapshot.invalidation_reason : undefined,
  };
}

function shortUUID(id: string): string {
  return id.length > 13 ? `${id.slice(0, 8)}...` : id;
}

export function ApprovalsPage() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();

  const initialStatus = searchParams.get('status') as 'all' | EffectiveApprovalState | null;
  const initialProject = searchParams.get('project_id') ?? searchParams.get('projectId') ?? 'all';
  const initialApprovalId = searchParams.get('approval_id') ?? searchParams.get('approvalId');

  const [statusFilter, setStatusFilter] = useState<'all' | EffectiveApprovalState>(
    initialStatus && STATUS_TABS.some((t) => t.key === initialStatus) ? initialStatus : 'all',
  );
  const [projectFilter, setProjectFilter] = useState<string>(initialProject || 'all');
  const [page, setPage] = useState<number>(1);

  const [selectedApprovalId, setSelectedApprovalId] = useState<string | null>(initialApprovalId || null);
  const [decisionModal, setDecisionModal] = useState<{ approval: Approval; mode: 'approve' | 'reject' } | null>(null);
  const [approveConfirmed, setApproveConfirmed] = useState<boolean>(false);
  const [decisionNote, setDecisionNote] = useState<string>('');
  const [modalError, setModalError] = useState<{ title: string; description: string } | null>(null);

  const [actionFeedback, setActionFeedback] = useState<{
    type: 'success' | 'warning' | 'danger' | 'info';
    title: string;
    description: string;
  } | null>(null);

  // Request Approval dialog state
  const [requestModalOpen, setRequestModalOpen] = useState<boolean>(false);
  const [reqProjectId, setReqProjectId] = useState<string>('');
  const [reqPlanId, setReqPlanId] = useState<string>('');
  const [reqModalError, setReqModalError] = useState<{ title: string; description: string } | null>(null);

  // Synchronous double-submit guards (prevent multi-click before React flushes isPending).
  const decisionInFlightRef = useRef<boolean>(false);
  const requestInFlightRef = useRef<boolean>(false);

  useEffect(() => {
    const nextParams = new URLSearchParams();
    if (statusFilter !== 'all') nextParams.set('status', statusFilter);
    if (projectFilter !== 'all') nextParams.set('project_id', projectFilter);
    if (selectedApprovalId) nextParams.set('approval_id', selectedApprovalId);
    setSearchParams(nextParams, { replace: true });
  }, [statusFilter, projectFilter, selectedApprovalId, setSearchParams]);

  const projectsQuery = useQuery({
    queryKey: ['projects', 'filter-options'],
    queryFn: () => sentriqApiClient.listProjects('?page=1&limit=100'),
  });

  const backendStatusFilter: ApprovalStatus | undefined =
    statusFilter === 'all' ? undefined : statusFilter === 'Consumed' ? 'Approved' : statusFilter;

  const approvalsQuery = useQuery({
    queryKey: ['approvals', { status: statusFilter, projectId: projectFilter, page, limit: PAGE_LIMIT }],
    queryFn: () =>
      sentriqApiClient.listApprovals({
        status: backendStatusFilter,
        project_id: projectFilter === 'all' ? undefined : projectFilter,
        page,
        limit: PAGE_LIMIT,
      }),
  });

  const approvalDetailQuery = useQuery({
    queryKey: ['approvals', 'detail', selectedApprovalId],
    queryFn: () => sentriqApiClient.getApproval(selectedApprovalId!),
    enabled: selectedApprovalId !== null,
  });

  const reqPlansQuery = useQuery({
    queryKey: ['test-plans', 'by-project', reqProjectId],
    queryFn: () => sentriqApiClient.listTestPlans(reqProjectId, { page: 1, limit: 100 }),
    enabled: requestModalOpen && reqProjectId !== '',
  });

  const reqPlanDetailQuery = useQuery({
    queryKey: ['test-plans', 'detail', reqPlanId],
    queryFn: () => sentriqApiClient.getTestPlan(reqPlanId),
    enabled: requestModalOpen && reqPlanId !== '',
  });

  const projectNameById = useMemo(() => {
    const map = new Map<string, string>();
    for (const p of projectsQuery.data?.items ?? []) {
      map.set(p.id, p.name);
    }
    return map;
  }, [projectsQuery.data]);

  const invalidateApprovalQueries = async (approvalId?: string, planId?: string) => {
    await queryClient.invalidateQueries({ queryKey: ['approvals'] });
    if (approvalId) {
      await queryClient.invalidateQueries({ queryKey: ['approvals', 'detail', approvalId] });
    }
    if (planId) {
      await queryClient.invalidateQueries({ queryKey: ['test-plans', 'detail', planId] });
    }
  };

  const approveMutation = useMutation({
    mutationFn: ({ approval, note }: { approval: Approval; note: string }) =>
      sentriqApiClient.approveApproval(approval.id, {
        expected_plan_hash: approval.plan_hash,
        decision_note: note.trim(),
      }),
    onSuccess: async (updated) => {
      setDecisionModal(null);
      setModalError(null);
      setDecisionNote('');
      setApproveConfirmed(false);
      await invalidateApprovalQueries(updated.id, updated.test_plan_id);
      setActionFeedback({
        type: 'success',
        title: 'Approval Approved',
        description: `Approval ${shortUUID(updated.id)} is now ${updated.effective_state} (24h TTL until ${formatApprovalTimestamp(updated.expires_at)}, quota ${updated.executions_used}/${updated.max_executions}).`,
      });
    },
    onError: async (err) => {
      const formatted = formatApprovalActionError(err);
      setModalError({ title: formatted.title, description: formatted.description });
      if (formatted.shouldRefresh) {
        await invalidateApprovalQueries(decisionModal?.approval.id);
      }
    },
    onSettled: () => {
      decisionInFlightRef.current = false;
    },
  });

  const rejectMutation = useMutation({
    mutationFn: ({ approval, note }: { approval: Approval; note: string }) =>
      sentriqApiClient.rejectApproval(approval.id, {
        decision_note: note.trim(),
      }),
    onSuccess: async (updated) => {
      setDecisionModal(null);
      setModalError(null);
      setDecisionNote('');
      await invalidateApprovalQueries(updated.id, updated.test_plan_id);
      setActionFeedback({
        type: 'warning',
        title: 'Approval Rejected',
        description: `Approval ${shortUUID(updated.id)} is now ${updated.effective_state}. Note: "${updated.decision_note}".`,
      });
    },
    onError: async (err) => {
      const formatted = formatApprovalActionError(err);
      setModalError({ title: formatted.title, description: formatted.description });
      if (formatted.shouldRefresh) {
        await invalidateApprovalQueries(decisionModal?.approval.id);
      }
    },
    onSettled: () => {
      decisionInFlightRef.current = false;
    },
  });

  const executeMutation = useMutation({
    mutationFn: (approvalId: string) => sentriqApiClient.executeApproval(approvalId),
    onSuccess: async (queued, approvalId) => {
      await invalidateApprovalQueries(approvalId);
      await queryClient.invalidateQueries({ queryKey: ['executions'] });
      navigate(`/executions/${encodeURIComponent(queued.execution_id)}`);
    },
    onError: async (err) => {
      const formatted = formatApprovalActionError(err);
      setActionFeedback({ type: 'danger', title: formatted.title, description: formatted.description });
      if (formatted.shouldRefresh) {
        await invalidateApprovalQueries();
      }
    },
  });

  const requestMutation = useMutation({
    mutationFn: (planId: string) => sentriqApiClient.requestPlanApproval(planId),
    onSuccess: async (created) => {
      setRequestModalOpen(false);
      setReqModalError(null);
      setReqPlanId('');
      await invalidateApprovalQueries(created.id, created.test_plan_id);
      setStatusFilter('all');
      setPage(1);
      setSelectedApprovalId(created.id);
      setActionFeedback({
        type: 'success',
        title: 'Approval Request Created',
        description: `Approval ${shortUUID(created.id)} (v${created.plan_version}) was created with status ${created.effective_state}.`,
      });
    },
    onError: async (err) => {
      const formatted = formatApprovalActionError(err);
      setReqModalError({ title: formatted.title, description: formatted.description });
      if (formatted.shouldRefresh && reqPlanId) {
        await invalidateApprovalQueries(undefined, reqPlanId);
      }
    },
    onSettled: () => {
      requestInFlightRef.current = false;
    },
  });

  const openDecisionModal = (approval: Approval, mode: 'approve' | 'reject') => {
    setModalError(null);
    setDecisionNote('');
    setApproveConfirmed(false);
    setDecisionModal({ approval, mode });
  };

  const openRequestModal = () => {
    setReqModalError(null);
    const defaultProj = projectFilter !== 'all' ? projectFilter : (projectsQuery.data?.items[0]?.id ?? '');
    setReqProjectId(defaultProj);
    setReqPlanId('');
    setRequestModalOpen(true);
  };

  const items = useMemo(() => {
    const raw = approvalsQuery.data?.items ?? [];
    return statusFilter === 'Consumed'
      ? raw.filter((a: Approval) => a.effective_state === 'Consumed')
      : raw;
  }, [approvalsQuery.data?.items, statusFilter]);
  const pagination = approvalsQuery.data?.pagination;

  const listStateMode = useMemo(() => {
    if (approvalsQuery.isLoading) return 'loading' as const;
    if (approvalsQuery.isError) return 'error' as const;
    if (items.length === 0) return 'empty' as const;
    return 'ready' as const;
  }, [approvalsQuery.isLoading, approvalsQuery.isError, items.length]);

  const listErrorInfo = approvalsQuery.isError
    ? formatApprovalActionError(approvalsQuery.error)
    : null;

  const isMutatingDecision = approveMutation.isPending || rejectMutation.isPending;

  const selectedDetail = approvalDetailQuery.data;
  const sanitizedSnapshot = useMemo(
    () => (selectedDetail ? sanitizeSnapshotForDisplay(selectedDetail.plan_snapshot) : null),
    [selectedDetail],
  );

  const selectedPlanDetail = reqPlanDetailQuery.data;
  const canSubmitRequest =
    Boolean(reqPlanId) &&
    Boolean(selectedPlanDetail?.approval_readiness.ready_for_approval) &&
    Boolean(selectedPlanDetail?.approval_readiness.plan_hash_matches_live_state) &&
    !requestMutation.isPending;

  return (
    <AppShell
      pageTitle="Approvals"
      pageSubtitle="Human approval gate bound to canonical execution plan hash (SHA-256), 24h TTL, and single-use quota (1/1)."
      showDemoBanner={false}
      headerActions={
        <Space wrap>
          <Button
            onClick={() => void approvalsQuery.refetch()}
            loading={approvalsQuery.isFetching && !approvalsQuery.isLoading}
          >
            Refresh
          </Button>
          <Button type="primary" theme="solid" onClick={openRequestModal}>
            + Request Approval
          </Button>
        </Space>
      }
    >
      <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
        {actionFeedback && (
          <Banner
            type={actionFeedback.type}
            fullMode={false}
            title={actionFeedback.title}
            description={actionFeedback.description}
            onClose={() => setActionFeedback(null)}
          />
        )}

        <Card>
          <div
            style={{
              display: 'flex',
              flexDirection: 'column',
              gap: 10,
              marginBottom: 8,
            }}
          >
            <Tabs
              className="sentriq-compact-tabs"
              activeKey={statusFilter}
              onChange={(k) => {
                setStatusFilter(k as 'all' | EffectiveApprovalState);
                setPage(1);
              }}
            >
              {STATUS_TABS.map((tab) => (
                <TabPane tab={tab.label} itemKey={tab.key} key={tab.key} />
              ))}
            </Tabs>

            <div
              style={{
                display: 'flex',
                flexWrap: 'wrap',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 10,
              }}
            >
              <select
                aria-label="Filter Project"
                value={projectFilter}
                onChange={(e) => {
                  setProjectFilter(e.target.value || 'all');
                  setPage(1);
                }}
                style={{
                  minWidth: 220,
                  maxWidth: '100%',
                  height: 32,
                  padding: '4px 10px',
                  borderRadius: 6,
                  border: '1px solid var(--semi-color-border)',
                  background: 'var(--semi-color-bg-2)',
                  color: 'var(--sentriq-text-primary)',
                  fontSize: 13,
                }}
              >
                <option value="all">All Projects</option>
                {(projectsQuery.data?.items ?? []).map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>

              {pagination && (
                <Typography.Text type="tertiary" size="small">
                  {pagination.total_items} approvals found
                </Typography.Text>
              )}
            </div>
          </div>

          <StateView
            mode={listStateMode}
            emptyTitle="No approvals yet"
            emptyDescription="Request approval from a ready Test Plan using + Request Approval or adjust filters."
            errorTitle={listErrorInfo?.title ?? 'Failed to load approval list'}
            errorDescription={listErrorInfo?.description}
            onRetry={() => void approvalsQuery.refetch()}
          >
            <div style={{ overflowX: 'auto' }}>
              <Table
                style={{ marginTop: 4 }}
                rowKey="id"
                pagination={false}
                dataSource={items}
                columns={[
                  {
                    title: 'Test Plan & Target',
                    key: 'plan',
                    width: '26%',
                    render: (_, r: Approval) => {
                      const snapMeta = extractSnapshotMeta(r.plan_snapshot);
                      const projName = projectNameById.get(r.project_id);
                      return (
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                          <Typography.Text strong className="sentriq-break">
                            {snapMeta.targetName ?? `Plan ${shortUUID(r.test_plan_id)}`}
                          </Typography.Text>
                          <Typography.Text type="tertiary" size="small" className="sentriq-mono">
                            {projName ? `${projName} · ` : ''}v{r.plan_version}
                            {snapMeta.module ? ` · ${snapMeta.module}/${snapMeta.scanMode ?? '-'}` : ''}
                          </Typography.Text>
                          <Typography.Text type="quaternary" size="small" className="sentriq-mono">
                            Plan: {shortUUID(r.test_plan_id)}
                          </Typography.Text>
                        </div>
                      );
                    },
                  },
                  {
                    title: 'Plan Hash',
                    dataIndex: 'plan_hash',
                    width: '13%',
                    render: (hash: string) => (
                      <span title={hash}>
                        <Tag size="small" className="sentriq-mono">
                          {hash.slice(0, 8)}…
                        </Tag>
                      </span>
                    ),
                  },
                  {
                    title: 'Effective State',
                    key: 'effective_state',
                    width: '16%',
                    render: (_, r: Approval) => {
                      const eff = r.effective_state as EffectiveApprovalState;
                      return (
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                          <ApprovalStatusTag status={eff} />
                          {eff !== r.status && (
                            <Typography.Text type="tertiary" size="small">
                              DB: {r.status}
                            </Typography.Text>
                          )}
                          {(eff === 'Rejected' || eff === 'Invalidated') &&
                            (r.invalidation_reason || r.decision_note) && (
                              <Typography.Text type="tertiary" size="small" className="sentriq-break">
                                {(() => {
                                  const note = r.invalidation_reason || r.decision_note || '';
                                  return `${note.slice(0, 48)}${note.length > 48 ? '...' : ''}`;
                                })()}
                              </Typography.Text>
                            )}
                        </div>
                      );
                    },
                  },
                  {
                    title: 'Quota',
                    key: 'quota',
                    width: '9%',
                    render: (_, r: Approval) => (
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                        <span className="sentriq-mono">
                          {r.executions_used} / {r.max_executions}
                        </span>
                        {r.is_consumed && (
                          <Typography.Text type="tertiary" size="small">
                            Already used
                          </Typography.Text>
                        )}
                      </div>
                    ),
                  },
                  {
                    title: 'Requested & TTL',
                    key: 'timestamps',
                    width: '18%',
                    render: (_, r: Approval) => (
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                        <Typography.Text size="small">
                          {formatApprovalTimestamp(r.requested_at)}
                        </Typography.Text>
                        {r.expires_at ? (
                          <Typography.Text
                            size="small"
                            type={r.is_expired ? 'danger' : 'tertiary'}
                          >
                            TTL: {formatRemainingTTL(r.expires_at, r.is_expired)}
                          </Typography.Text>
                        ) : r.invalidated_at ? (
                          <Typography.Text size="small" type="warning">
                            Invalid: {formatApprovalTimestamp(r.invalidated_at)}
                          </Typography.Text>
                        ) : (
                          <Typography.Text size="small" type="tertiary">
                            Expires: -
                          </Typography.Text>
                        )}
                      </div>
                    ),
                  },
                  {
                    title: 'Actions',
                    key: 'actions',
                    width: '18%',
                    render: (_, r: Approval) => {
                      const eff = r.effective_state;
                      return (
                        <Space wrap spacing={4}>
                          <Button size="small" onClick={() => setSelectedApprovalId(r.id)}>
                            Details
                          </Button>
                          {eff === 'Pending Approval' && (
                            <>
                              <Button
                                size="small"
                                type="primary"
                                theme="solid"
                                onClick={() => openDecisionModal(r, 'approve')}
                              >
                                Approve
                              </Button>
                              <Button
                                size="small"
                                type="danger"
                                onClick={() => openDecisionModal(r, 'reject')}
                              >
                                Reject
                              </Button>
                            </>
                          )}
                          {eff === 'Approved' && !r.is_consumed && !r.is_expired && (
                            <>
                              <Tag color="green" type="ghost" size="small">
                                Ready (0/1)
                              </Tag>
                              <Button
                                size="small"
                                type="primary"
                                theme="solid"
                                loading={executeMutation.isPending}
                                onClick={() => executeMutation.mutate(r.id)}
                              >
                                Execute Now
                              </Button>
                            </>
                          )}
                          {eff === 'Consumed' && (
                            <Tag color="cyan" type="ghost" size="small">
                              Consumed (1/1)
                            </Tag>
                          )}
                        </Space>
                      );
                    },
                  },
                ]}
              />
            </div>

            {pagination && pagination.total_items > 0 && (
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
                  Showing page {pagination.page} of {Math.max(1, pagination.total_pages)} ({pagination.total_items} total approvals)
                </Typography.Text>
                <Pagination
                  total={pagination.total_items}
                  pageSize={pagination.limit}
                  currentPage={pagination.page}
                  onPageChange={(nextPage) => setPage(nextPage)}
                />
              </div>
            )}
          </StateView>
        </Card>
      </div>

      {/* Approval Detail & Sanitized Snapshot SideSheet */}
      <SideSheet
        title="Approval Detail & Canonical Snapshot"
        visible={selectedApprovalId !== null}
        onCancel={() => setSelectedApprovalId(null)}
        width="min(600px, 100vw)"
      >
        {approvalDetailQuery.isLoading ? (
          <div style={{ padding: 32, textAlign: 'center' }}>
            <Spin size="large" />
          </div>
        ) : approvalDetailQuery.isError ? (
          <Banner
            type="danger"
            fullMode={false}
            title={formatApprovalActionError(approvalDetailQuery.error).title}
            description={formatApprovalActionError(approvalDetailQuery.error).description}
          />
        ) : selectedDetail ? (
          <Space vertical align="start" style={{ width: '100%' }} spacing={12}>
            <Space wrap align="center">
              <ApprovalStatusTag status={selectedDetail.effective_state} />
              <Tag size="small" className="sentriq-mono">
                DB Status: {selectedDetail.status}
              </Tag>
              <Tag size="small" className="sentriq-mono">
                Quota: {selectedDetail.executions_used}/{selectedDetail.max_executions}
              </Tag>
              <Tag size="small" className="sentriq-mono">
                Plan v{selectedDetail.plan_version}
              </Tag>
            </Space>

            {selectedDetail.effective_state === 'Consumed' && (
              <Banner
                type="info"
                fullMode={false}
                title="Approval Already Consumed (Single-Use)"
                description="Execution quota 1/1 has been used. This approval is immutable and cannot be reused for a new primary execution."
              />
            )}

            {selectedDetail.effective_state === 'Expired' && (
              <Banner
                type="warning"
                fullMode={false}
                title="Approval Expired (24-Hour TTL Exceeded)"
                description={`Validity expired at ${formatApprovalTimestamp(selectedDetail.expires_at)}. Request a new approval to run the plan.`}
              />
            )}

            {selectedDetail.effective_state === 'Invalidated' && (
              <Banner
                type="warning"
                fullMode={false}
                title="Approval Invalidated"
                description={
                  selectedDetail.invalidation_reason
                    ? `Reason (audit log): ${selectedDetail.invalidation_reason}${selectedDetail.decision_note ? ` — ${selectedDetail.decision_note}` : ''}`
                    : selectedDetail.decision_note ||
                      extractSnapshotMeta(selectedDetail.plan_snapshot).invalidationReason ||
                      'Target, scope, test plan, or test cases materially changed after approval was requested.'
                }
              />
            )}

            {selectedDetail.effective_state === 'Rejected' && (
              <Banner
                type="danger"
                fullMode={false}
                title="Approval Rejected"
                description={`Rejection note: ${selectedDetail.decision_note || '-'}`}
              />
            )}

            {selectedDetail.effective_state === 'Approved' && !selectedDetail.is_consumed && !selectedDetail.is_expired && (
              <Banner
                type="success"
                fullMode={false}
                title="Approval Active & Ready for Execution"
                description={`Valid until ${formatApprovalTimestamp(selectedDetail.expires_at)} (${formatRemainingTTL(selectedDetail.expires_at, selectedDetail.is_expired)}) with 1/1 quota remaining.`}
              />
            )}

            {selectedDetail.effective_state === 'Pending Approval' && (
              <Space wrap>
                <Button
                  type="primary"
                  theme="solid"
                  onClick={() => openDecisionModal(selectedDetail, 'approve')}
                >
                  Approve
                </Button>
                <Button
                  type="danger"
                  onClick={() => openDecisionModal(selectedDetail, 'reject')}
                >
                  Reject
                </Button>
              </Space>
            )}

            <div
              style={{
                width: '100%',
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))',
                gap: 8,
                background: 'var(--sentriq-bg-subtle)',
                padding: 12,
                borderRadius: 6,
              }}
            >
              <div>
                <Typography.Text type="tertiary" size="small">Approval ID</Typography.Text>
                <div className="sentriq-mono sentriq-break" style={{ fontSize: 12 }}>{selectedDetail.id}</div>
              </div>
              <div>
                <Typography.Text type="tertiary" size="small">Project</Typography.Text>
                <div className="sentriq-break" style={{ fontSize: 12 }}>
                  {projectNameById.get(selectedDetail.project_id) ?? selectedDetail.project_id}
                </div>
              </div>
              <div>
                <Typography.Text type="tertiary" size="small">Test Plan ID</Typography.Text>
                <div className="sentriq-mono sentriq-break" style={{ fontSize: 12 }}>{selectedDetail.test_plan_id}</div>
              </div>
              <div>
                <Typography.Text type="tertiary" size="small">Requested At</Typography.Text>
                <div style={{ fontSize: 12 }}>{formatApprovalTimestamp(selectedDetail.requested_at)}</div>
              </div>
              <div>
                <Typography.Text type="tertiary" size="small">Decided At</Typography.Text>
                <div style={{ fontSize: 12 }}>{formatApprovalTimestamp(selectedDetail.decided_at)}</div>
              </div>
              <div>
                <Typography.Text type="tertiary" size="small">Expires At (24h TTL)</Typography.Text>
                <div style={{ fontSize: 12 }}>{formatApprovalTimestamp(selectedDetail.expires_at)}</div>
              </div>
            </div>

            <Typography.Text strong>Canonical Plan Hash (SHA-256)</Typography.Text>
            <Tag className="sentriq-mono sentriq-break" size="large" style={{ height: 'auto', whiteSpace: 'normal', padding: '6px 8px' }}>
              {selectedDetail.plan_hash}
            </Tag>

            <Typography.Text strong>Approved Plan Snapshot (Sanitized)</Typography.Text>
            <pre
              className="sentriq-mono"
              style={{
                width: '100%',
                background: 'var(--sentriq-bg-subtle)',
                padding: 12,
                borderRadius: 6,
                fontSize: 12,
                overflowX: 'auto',
                margin: 0,
              }}
            >
              {JSON.stringify(sanitizedSnapshot, null, 2)}
            </pre>
          </Space>
        ) : null}
      </SideSheet>

      {/* Approve / Reject Confirmation Modal */}
      {decisionModal && (
        <Modal
          title={decisionModal.mode === 'approve' ? 'Confirm Approve Test Plan' : 'Confirm Reject Test Plan'}
          visible
          onCancel={() => {
            if (!isMutatingDecision) {
              setDecisionModal(null);
              setModalError(null);
            }
          }}
          closable={!isMutatingDecision}
          maskClosable={!isMutatingDecision}
          footer={null}
          width="min(540px, calc(100vw - 24px))"
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {modalError && (
              <Banner
                type="danger"
                fullMode={false}
                title={modalError.title}
                description={modalError.description}
              />
            )}

            <Banner
              type="info"
              fullMode={false}
              description={
                <span>
                  Approval is bound to canonical hash{' '}
                  <span className="sentriq-mono">{decisionModal.approval.plan_hash.slice(0, 16)}...</span>{' '}
                  (24h TTL, Single-Use 1/1 quota). The backend will reject the decision if the plan or target changed.
                </span>
              }
            />

            <div>
              <Typography.Text strong style={{ display: 'block', marginBottom: 6 }}>
                {decisionModal.mode === 'reject' ? 'Rejection Decision Note (required, 3–1000 characters)' : 'Decision Note (optional)'}
              </Typography.Text>
              <textarea
                aria-label="Decision Note"
                rows={3}
                value={decisionNote}
                disabled={isMutatingDecision}
                onChange={(e) => setDecisionNote(e.target.value)}
                placeholder={
                  decisionModal.mode === 'reject'
                    ? 'Explain the rejection reason (minimum 3 characters)...'
                    : 'Notes on scope, rate limit, or authorization verification...'
                }
                style={{
                  width: '100%',
                  padding: '8px 10px',
                  borderRadius: 6,
                  border: '1px solid var(--semi-color-border)',
                  fontFamily: 'inherit',
                  fontSize: 13,
                }}
              />
            </div>

            {decisionModal.mode === 'approve' && (
              <Checkbox
                checked={approveConfirmed}
                disabled={isMutatingDecision}
                onChange={(e) => setApproveConfirmed(Boolean(e.target.checked))}
              >
                I confirm the plan_hash and target scope match authorization.
              </Checkbox>
            )}

            <Space style={{ marginTop: 4, width: '100%', justifyContent: 'flex-end' }}>
              <Button disabled={isMutatingDecision} onClick={() => setDecisionModal(null)}>
                Cancel
              </Button>
              {decisionModal.mode === 'approve' ? (
                <Button
                  type="primary"
                  theme="solid"
                  loading={approveMutation.isPending}
                  disabled={!approveConfirmed || isMutatingDecision}
                  onClick={() => {
                    if (decisionInFlightRef.current || isMutatingDecision || !approveConfirmed) return;
                    decisionInFlightRef.current = true;
                    approveMutation.mutate({
                      approval: decisionModal.approval,
                      note: decisionNote,
                    });
                  }}
                >
                  Confirm Approve
                </Button>
              ) : (
                <Button
                  type="danger"
                  theme="solid"
                  loading={rejectMutation.isPending}
                  disabled={decisionNote.trim().length < 3 || decisionNote.trim().length > 1000 || isMutatingDecision}
                  onClick={() => {
                    const len = decisionNote.trim().length;
                    if (decisionInFlightRef.current || isMutatingDecision || len < 3 || len > 1000) return;
                    decisionInFlightRef.current = true;
                    rejectMutation.mutate({
                      approval: decisionModal.approval,
                      note: decisionNote,
                    });
                  }}
                >
                  Confirm Reject
                </Button>
              )}
            </Space>
          </div>
        </Modal>
      )}

      {/* Request Approval Modal */}
      {requestModalOpen && (
        <Modal
          title="Request Approval Test Plan"
          visible
          onCancel={() => {
            if (!requestMutation.isPending) {
              setRequestModalOpen(false);
              setReqModalError(null);
            }
          }}
          closable={!requestMutation.isPending}
          maskClosable={!requestMutation.isPending}
          footer={null}
          width="min(560px, calc(100vw - 24px))"
        >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          {reqModalError && (
            <Banner
              type="danger"
              fullMode={false}
              title={reqModalError.title}
              description={reqModalError.description}
            />
          )}

          <div>
            <Typography.Text strong style={{ display: 'block', marginBottom: 4 }}>
              Select Project
            </Typography.Text>
            <select
              aria-label="Select Request Project"
              value={reqProjectId}
              disabled={requestMutation.isPending}
              onChange={(e) => {
                setReqProjectId(e.target.value);
                setReqPlanId('');
                setReqModalError(null);
              }}
              style={{
                width: '100%',
                height: 34,
                padding: '4px 10px',
                borderRadius: 6,
                border: '1px solid var(--semi-color-border)',
                background: 'var(--semi-color-bg-2)',
                color: 'var(--sentriq-text-primary)',
                fontSize: 13,
              }}
            >
              <option value="">Select project...</option>
              {(projectsQuery.data?.items ?? [])
                .filter((p) => p.status === 'active')
                .map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
            </select>
          </div>

          <div>
            <Typography.Text strong style={{ display: 'block', marginBottom: 4 }}>
              Select Test Plan
            </Typography.Text>
            <select
              aria-label="Select Request Test Plan"
              value={reqPlanId}
              disabled={!reqProjectId || requestMutation.isPending || reqPlansQuery.isLoading}
              onChange={(e) => {
                setReqPlanId(e.target.value);
                setReqModalError(null);
              }}
              style={{
                width: '100%',
                height: 34,
                padding: '4px 10px',
                borderRadius: 6,
                border: '1px solid var(--semi-color-border)',
                background: 'var(--semi-color-bg-2)',
                color: 'var(--sentriq-text-primary)',
                fontSize: 13,
              }}
            >
              <option value="">
                {reqProjectId ? 'Select test plan...' : 'Select a project first'}
              </option>
              {(reqPlansQuery.data?.items ?? [])
                .filter((tp) => tp.status !== 'archived')
                .map((tp) => (
                  <option key={tp.id} value={tp.id}>
                    {`${tp.title} (${tp.module} · v${tp.version})`}
                  </option>
                ))}
            </select>
          </div>

          {reqPlanDetailQuery.isLoading && (
            <div style={{ padding: 12, textAlign: 'center' }}>
              <Spin />
            </div>
          )}

          {selectedPlanDetail && (
            <div
              style={{
                background: 'var(--sentriq-bg-subtle)',
                padding: 12,
                borderRadius: 6,
                display: 'flex',
                flexDirection: 'column',
                gap: 6,
              }}
            >
              <Space wrap>
                <Tag size="small">v{selectedPlanDetail.version}</Tag>
                <Tag size="small">{selectedPlanDetail.module}</Tag>
                <Tag size="small">{selectedPlanDetail.scan_mode}</Tag>
                <Tag
                  size="small"
                  color={selectedPlanDetail.approval_readiness.ready_for_approval ? 'green' : 'orange'}
                >
                  {selectedPlanDetail.approval_readiness.ready_for_approval ? 'Ready for Approval' : 'Not Ready'}
                </Tag>
              </Space>
              <Typography.Text size="small" className="sentriq-mono sentriq-break">
                Plan Hash: {selectedPlanDetail.plan_hash}
              </Typography.Text>
              {!selectedPlanDetail.approval_readiness.plan_hash_matches_live_state && (
                <Banner
                  type="warning"
                  fullMode={false}
                  description="Target or scope changed since this test plan was last saved. Re-save the test plan to synchronize plan_hash."
                />
              )}
              {selectedPlanDetail.approval_readiness.blocking_reasons.length > 0 && (
                <Banner
                  type="warning"
                  fullMode={false}
                  title="Not Ready to Submit"
                  description={selectedPlanDetail.approval_readiness.blocking_reasons.join('; ')}
                />
              )}
            </div>
          )}

          <Form
            onSubmit={() => {
              if (canSubmitRequest && !requestInFlightRef.current) {
                requestInFlightRef.current = true;
                requestMutation.mutate(reqPlanId);
              }
            }}
          >
            <Space style={{ marginTop: 4, width: '100%', justifyContent: 'flex-end' }}>
              <Button disabled={requestMutation.isPending} onClick={() => setRequestModalOpen(false)}>
                Cancel
              </Button>
              <Button
                type="primary"
                theme="solid"
                htmlType="submit"
                loading={requestMutation.isPending}
                disabled={!canSubmitRequest}
              >
                Submit Approval Request
              </Button>
            </Space>
          </Form>
        </div>
        </Modal>
      )}
    </AppShell>
  );
}
