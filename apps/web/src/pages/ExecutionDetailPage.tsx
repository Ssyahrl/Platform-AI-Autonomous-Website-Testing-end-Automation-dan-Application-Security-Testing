import { Banner, Button, Card, Descriptions, Empty, Input, Modal, Select, Space, Steps, Table, Tag, Toast, Typography } from '@douyinfe/semi-ui';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useCallback, useMemo, useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import { AppShell } from '../components/AppShell';
import { EvidenceTraceViewerModal } from '../components/EvidenceTraceViewerModal';
import {
  ExecutionMetricsStrip,
  ExecutionStepsPanel,
  LiveBrowserPreviewCard,
  LiveLogViewerCard,
} from '../components/ExecutionMonitorPanels';
import { StateView } from '../components/StateView';
import { JobStatusTag, OutcomeTag, StreamConnectionTag } from '../components/StatusBadges';
import { isExecutionTerminalStatus, useExecutionMonitor } from '../hooks/useExecutionMonitor';
import { ApiClientError, sentriqApiClient } from '../services/apiClient';
import type { EvidenceItem, ExecutionJobStatus } from '../types/api';

function getPipelineStepState(status: ExecutionJobStatus): { current: number; stepStatus: 'wait' | 'process' | 'finish' | 'error' } {
  switch (status) {
    case 'Queued':
      return { current: 0, stepStatus: 'process' };
    case 'Validating':
      return { current: 1, stepStatus: 'process' };
    case 'Running':
      return { current: 2, stepStatus: 'process' };
    case 'Collecting':
      return { current: 3, stepStatus: 'process' };
    case 'Analyzing':
      return { current: 4, stepStatus: 'process' };
    case 'Completed':
      return { current: 5, stepStatus: 'finish' };
    case 'Failed':
    case 'TimedOut':
      return { current: 2, stepStatus: 'error' };
    case 'Cancelled':
      return { current: 2, stepStatus: 'wait' };
  }
}

export function ExecutionDetailPage() {
  const { executionId } = useParams<{ executionId: string }>();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [selectedTestCaseId, setSelectedTestCaseId] = useState('');
  const [actionError, setActionError] = useState<string | null>(null);
  const [previewEvidence, setPreviewEvidence] = useState<EvidenceItem | null>(null);
  const [selectedTurnSeq, setSelectedTurnSeq] = useState<number | null>(null);
  const [linkTargetEvidence, setLinkTargetEvidence] = useState<EvidenceItem | null>(null);
  const [linkFindingType, setLinkFindingType] = useState<'defect' | 'security_finding' | 'source_audit_finding'>('security_finding');
  const [linkFindingId, setLinkFindingId] = useState('');
  const [linkError, setLinkError] = useState<string | null>(null);

  const execQuery = useQuery({
    queryKey: ['execution', executionId],
    queryFn: () => sentriqApiClient.getExecution(executionId!),
    enabled: Boolean(executionId),
  });

  const stepsQuery = useQuery({
    queryKey: ['execution-steps', executionId, selectedTestCaseId],
    queryFn: () => sentriqApiClient.getExecutionSteps(executionId!, selectedTestCaseId || undefined),
    enabled: Boolean(executionId),
  });

  const evidenceQuery = useQuery({
    queryKey: ['execution-evidence', executionId],
    queryFn: () => sentriqApiClient.listExecutionEvidence(executionId!),
    enabled: Boolean(executionId),
  });

  const turnsQuery = useQuery({
    queryKey: ['execution-turns', executionId],
    queryFn: () => sentriqApiClient.listExecutionTurns(executionId!, { limit: 100 }),
    enabled: Boolean(executionId),
    retry: false,
  });

  const turnRecoveryQuery = useQuery({
    queryKey: ['execution-turn-recovery', executionId],
    queryFn: () => sentriqApiClient.getExecutionTurnRecovery(executionId!),
    enabled: Boolean(executionId),
    retry: false,
  });

  const selectedTurnQuery = useQuery({
    queryKey: ['execution-turn-detail', executionId, selectedTurnSeq],
    queryFn: () => sentriqApiClient.getExecutionTurn(executionId!, selectedTurnSeq!),
    enabled: Boolean(executionId) && selectedTurnSeq !== null,
    retry: false,
  });

  const linkEvidenceMutation = useMutation({
    mutationFn: () =>
      sentriqApiClient.linkEvidenceToFinding(linkTargetEvidence!.id, {
        related_finding_type: linkFindingType,
        related_finding_id: linkFindingId.trim(),
      }),
    onSuccess: () => {
      Toast.success({ content: 'Evidence linked to finding.' });
      setLinkTargetEvidence(null);
      setLinkFindingId('');
      setLinkError(null);
      void queryClient.invalidateQueries({ queryKey: ['execution-evidence', executionId] });
    },
    onError: (err) => setLinkError(err instanceof Error ? err.message : 'Failed to link evidence.'),
  });

  const handleTerminalReached = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: ['execution', executionId] });
    void queryClient.invalidateQueries({ queryKey: ['execution-steps', executionId] });
    void queryClient.invalidateQueries({ queryKey: ['execution-evidence', executionId] });
  }, [executionId, queryClient]);

  const handleStepsSignal = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: ['execution-steps', executionId] });
  }, [executionId, queryClient]);

  const monitor = useExecutionMonitor({
    executionId,
    initialStatus: execQuery.data?.status,
    enabled: execQuery.isSuccess,
    onTerminalReached: handleTerminalReached,
    onStepsSignal: handleStepsSignal,
  });

  const activeExec = useMemo(() => {
    if (!execQuery.data) return null;
    if (!monitor.liveJob) return execQuery.data;
    return {
      ...execQuery.data,
      ...monitor.liveJob,
      result: monitor.liveResult ?? execQuery.data.result ?? null,
    };
  }, [execQuery.data, monitor.liveJob, monitor.liveResult]);

  const cancelMutation = useMutation({
    mutationFn: () => sentriqApiClient.cancelExecution(executionId!, 'Cancelled from live monitoring UI'),
    onSuccess: (updated) => {
      setActionError(null);
      Toast.success(`Execution moved to ${updated.status}`);
      handleTerminalReached();
    },
    onError: (err) => {
      setActionError(err instanceof Error ? err.message : 'Failed to cancel execution.');
    },
  });

  const retryMutation = useMutation({
    mutationFn: () => sentriqApiClient.retryExecution(executionId!, 'Zero-contact infra retry from execution detail'),
    onSuccess: (queued) => {
      setActionError(null);
      Toast.success(`Retry queued as attempt #${queued.attempt_number}`);
      navigate(`/executions/${queued.execution_id}`);
    },
    onError: (err) => {
      setActionError(err instanceof Error ? err.message : 'Failed to queue retry execution.');
    },
  });

  const viewMode = execQuery.isPending
    ? 'loading'
    : execQuery.isError || !activeExec
      ? 'error'
      : 'ready';

  const errorMessage =
    execQuery.error instanceof ApiClientError
      ? `${execQuery.error.code}: ${execQuery.error.message}`
      : execQuery.error instanceof Error
        ? execQuery.error.message
        : 'Unable to load execution details.';

  const terminal = activeExec ? isExecutionTerminalStatus(activeExec.status) : false;
  const canCancel = Boolean(activeExec && !terminal);
  const canZeroContactRetry = Boolean(
    activeExec && activeExec.status === 'Failed' && !activeExec.target_contacted && activeExec.attempt_number === 1,
  );
  const effectiveBrowserSession = monitor.liveBrowserSession ?? stepsQuery.data?.browser_session ?? null;
  const artifacts = evidenceQuery.data?.items ?? [];
  const pipeline = activeExec ? getPipelineStepState(activeExec.status) : { current: 0, stepStatus: 'wait' as const };

  return (
    <AppShell
      pageTitle={`Execution ${executionId ?? ''}`}
      pageSubtitle="Live monitoring stream, isolated browser preview, ordered verification steps, redacted logs, and evidence artifacts."
      showDemoBanner={false}
      headerActions={
        <Space wrap>
          <Button onClick={() => navigate('/executions')}>Back</Button>
          {canCancel && (
            <Button
              type="warning"
              loading={cancelMutation.isPending}
              onClick={() => cancelMutation.mutate()}
            >
              Cancel Execution
            </Button>
          )}
          {canZeroContactRetry && (
            <Button
              type="primary"
              theme="solid"
              loading={retryMutation.isPending}
              onClick={() => retryMutation.mutate()}
            >
              Retry Attempt (Pre-Target)
            </Button>
          )}
        </Space>
      }
    >
      <StateView
        mode={viewMode}
        errorTitle="Execution unavailable"
        errorDescription={errorMessage}
        onRetry={() => void execQuery.refetch()}
      >
        {activeExec && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            {actionError && (
              <Banner
                type="danger"
                fullMode={false}
                description={actionError}
                onClose={() => setActionError(null)}
              />
            )}

            {monitor.streamError && (
              <Banner
                type={monitor.sseState === 'auth_error' || monitor.wsState === 'auth_error' ? 'danger' : 'warning'}
                fullMode={false}
                description={
                  <Space wrap>
                    <span>{monitor.streamError}</span>
                    {!terminal && monitor.sseState !== 'auth_error' && (
                      <Button size="small" onClick={monitor.reconnectStreams}>
                        Reconnect Live Streams
                      </Button>
                    )}
                  </Space>
                }
              />
            )}

            <Card
              title="Execution Pipeline & Live Connection"
              headerExtraContent={
                <Space wrap>
                  <StreamConnectionTag label="SSE" state={monitor.sseState} />
                  <StreamConnectionTag label="Live WS" state={monitor.wsState} />
                  {monitor.sseReplayMode && (
                    <Tag size="small" color="cyan">
                      {monitor.sseReplayMode}
                    </Tag>
                  )}
                  {!terminal && (monitor.sseState === 'disconnected' || monitor.wsState === 'disconnected') && (
                    <Button size="small" onClick={monitor.reconnectStreams}>
                      Reconnect
                    </Button>
                  )}
                </Space>
              }
            >
              <Steps current={pipeline.current} status={pipeline.stepStatus}>
                <Steps.Step title="Queued" />
                <Steps.Step title="Validating" />
                <Steps.Step title="Running" />
                <Steps.Step title="Collecting" />
                <Steps.Step title="Analyzing" />
                <Steps.Step title="Completed" />
              </Steps>
              <div
                style={{
                  marginTop: 12,
                  display: 'flex',
                  justifyContent: 'space-between',
                  flexWrap: 'wrap',
                  gap: 8,
                }}
              >
                <Typography.Text size="small" type="tertiary">
                  {monitor.livePhase ? `Current worker phase: ${monitor.livePhase}` : `Status: ${activeExec.status}`}
                  {monitor.lastSequenceId > 0 ? ` · Seq #${monitor.lastSequenceId}` : ''}
                </Typography.Text>
                <Typography.Text size="small" type="tertiary">
                  {monitor.lastHeartbeatAt
                    ? `Last heartbeat: ${new Date(monitor.lastHeartbeatAt).toLocaleTimeString()}`
                    : activeExec.last_heartbeat_at
                      ? `Last heartbeat: ${new Date(activeExec.last_heartbeat_at).toLocaleTimeString()}`
                      : 'No heartbeat timestamp yet'}
                </Typography.Text>
              </div>
            </Card>

            {activeExec.status === 'Failed' && activeExec.target_contacted && (
              <Banner
                type="warning"
                fullMode={false}
                description="Requests have already been sent to the target (target_contacted = true). Per ADR-010, retrying requires submitting a new approval in Approval Center."
              />
            )}

            <ExecutionMetricsStrip
              liveMetric={monitor.liveMetric}
              result={activeExec.result}
              stepsResponse={stepsQuery.data}
            />

            <div className="sentriq-monitor-grid">
              <LiveBrowserPreviewCard
                executionStatus={activeExec.status}
                wsState={monitor.wsState}
                browserSession={effectiveBrowserSession}
                framePreview={monitor.framePreview}
              />
              <LiveLogViewerCard
                logs={monitor.logs}
                truncatedLogCount={monitor.truncatedLogCount}
                sseState={monitor.sseState}
              />
            </div>

            <ExecutionStepsPanel
              stepsResponse={stepsQuery.data}
              stepsLoading={stepsQuery.isFetching}
              stepsError={
                stepsQuery.isError
                  ? stepsQuery.error instanceof Error
                    ? stepsQuery.error.message
                    : 'Failed to load persisted test steps.'
                  : null
              }
              liveSteps={monitor.liveSteps}
              selectedTestCaseId={selectedTestCaseId}
              onSelectTestCaseId={setSelectedTestCaseId}
              onRetrySteps={() => void stepsQuery.refetch()}
              onPreviewEvidence={(evId) => {
                const found = artifacts.find((a) => a.id === evId);
                if (found) {
                  setPreviewEvidence(found);
                } else {
                  setPreviewEvidence({
                    id: evId,
                    execution_result_id: activeExec.result?.id ?? '',
                    evidence_type: 'screenshot',
                    file_name: `screenshot-${evId.slice(0, 8)}.png`,
                    mime_type: 'image/png',
                    size_bytes: 0,
                    sha256_digest: '',
                    related_finding_type: null,
                    related_finding_id: null,
                    created_at: new Date().toISOString(),
                  });
                }
              }}
            />

            <Card title="Execution Metadata & Final Result">
              <Descriptions
                row
                data={[
                  { key: 'Status', value: <JobStatusTag status={activeExec.status} /> },
                  { key: 'Outcome', value: activeExec.result ? <OutcomeTag outcome={activeExec.result.outcome} /> : '-' },
                  { key: 'Module / Worker', value: `${activeExec.module} / ${activeExec.worker_type}` },
                  { key: 'Attempt', value: `#${activeExec.attempt_number}` },
                  { key: 'Target Contacted', value: activeExec.target_contacted ? 'Yes' : 'No (Zero-Contact)' },
                  {
                    key: 'Verified Plan Hash',
                    value: <span className="sentriq-mono">{activeExec.verified_plan_hash.slice(0, 24)}...</span>,
                  },
                ]}
              />
              {activeExec.failure_classification && (
                <Typography.Text type="warning" style={{ display: 'block', marginTop: 10 }}>
                  Failure Classification: {activeExec.failure_classification}
                </Typography.Text>
              )}
              {activeExec.error_message && (
                <Typography.Text type="danger" className="sentriq-break" style={{ display: 'block', marginTop: 8 }}>
                  Error: {activeExec.error_message}
                </Typography.Text>
              )}
              {activeExec.result?.ai_summary && (
                <Typography.Paragraph style={{ marginTop: 12 }}>
                  <strong>Execution Summary:</strong> {activeExec.result.ai_summary}
                </Typography.Paragraph>
              )}
            </Card>

            <Card title="Evidence Artifacts (SHA-256 Verified)">
              {evidenceQuery.isError ? (
                <Banner
                  type="danger"
                  fullMode={false}
                  description={
                    evidenceQuery.error instanceof Error
                      ? evidenceQuery.error.message
                      : 'Failed to load execution evidence.'
                  }
                />
              ) : artifacts.length === 0 ? (
                <Empty
                  title="No evidence artifacts uploaded yet"
                  description="Screenshots, traces, and redacted logs appear here once stored and verified by the backend."
                />
              ) : (
                <Table
                  rowKey="id"
                  pagination={false}
                  dataSource={artifacts}
                  columns={[
                    { title: 'File', dataIndex: 'file_name', render: (f: string) => <span className="sentriq-mono">{f}</span> },
                    { title: 'Type', dataIndex: 'evidence_type', render: (t: string) => <Tag size="small">{t}</Tag> },
                    {
                      title: 'Size',
                      dataIndex: 'size_bytes',
                      render: (b: number) => `${(b / 1024).toFixed(1)} KB`,
                    },
                    {
                      title: 'SHA-256',
                      dataIndex: 'sha256_digest',
                      render: (h: string) => <span className="sentriq-mono">{h.slice(0, 16)}...</span>,
                    },
                    {
                      title: 'Actions',
                      key: 'dl',
                      render: (_, r) => (
                        <Space>
                          <Button size="small" type="primary" onClick={() => setPreviewEvidence(r)}>
                            {r.evidence_type === 'playwright_trace' ? 'Inspect Trace' : 'Preview'}
                          </Button>
                          <Button size="small" onClick={() => { setLinkTargetEvidence(r); setLinkError(null); setLinkFindingId(r.related_finding_id ?? ''); }}>
                            Link
                          </Button>
                          <a
                            href={sentriqApiClient.getEvidenceDownloadURL(r.id)}
                            target="_blank"
                            rel="noopener noreferrer"
                          >
                            <Button size="small">Download</Button>
                          </a>
                        </Space>
                      ),
                    },
                  ]}
                />
              )}
            </Card>

            <Card
              title="Autonomous Execution Turns & Recovery"
              headerExtraContent={
                <Button
                  size="small"
                  onClick={() => {
                    void turnsQuery.refetch();
                    void turnRecoveryQuery.refetch();
                  }}
                >
                  Refresh
                </Button>
              }
            >
              {turnRecoveryQuery.isLoading && (
                <Typography.Text size="small" type="tertiary" style={{ display: 'block', marginBottom: 8 }}>
                  Loading recovery snapshot...
                </Typography.Text>
              )}
              {turnRecoveryQuery.isError && (
                <Banner
                  type="warning"
                  fullMode={false}
                  style={{ marginBottom: 8 }}
                  description={turnRecoveryQuery.error instanceof Error ? turnRecoveryQuery.error.message : 'Unable to load turn recovery snapshot.'}
                />
              )}
              {turnRecoveryQuery.data && (
                <Typography.Text size="small" type="tertiary" style={{ display: 'block', marginBottom: 8 }}>
                  Recovery: obs #{turnRecoveryQuery.data.last_obs_seq} · cmd #{turnRecoveryQuery.data.last_cmd_seq} ·{' '}
                  incomplete {turnRecoveryQuery.data.incomplete_turns_found}
                  {turnRecoveryQuery.data.divergence_detected ? ' · divergence detected' : ''}
                  {turnRecoveryQuery.data.transitioned_failed ? ' · transitioned failed' : ''}
                  {turnRecoveryQuery.data.termination_reason ? ` · ${turnRecoveryQuery.data.termination_reason}` : ''}
                </Typography.Text>
              )}
              {turnsQuery.isLoading ? (
                <Typography.Text type="tertiary">Loading autonomous turn trace...</Typography.Text>
              ) : turnsQuery.isError ? (
                <Space vertical align="start">
                  <Banner
                    type="warning"
                    fullMode={false}
                    description={turnsQuery.error instanceof Error ? turnsQuery.error.message : 'Unable to load autonomous turns.'}
                  />
                  <Button size="small" onClick={() => void turnsQuery.refetch()}>
                    Retry
                  </Button>
                </Space>
              ) : (turnsQuery.data?.items?.length ?? 0) === 0 ? (
                <Empty
                  title="No autonomous turns recorded"
                  description="Per-turn AI planning and execution traces appear here for autonomous plan_hash 1.3 runs."
                />
              ) : (
                <Table
                  rowKey={(r) => String(r?.seq ?? '')}
                  size="small"
                  pagination={false}
                  dataSource={turnsQuery.data?.items ?? []}
                  columns={[
                    { title: 'Seq', dataIndex: 'seq', width: 70 },
                    { title: 'Agent', dataIndex: 'agent_name', render: (v: string) => <Tag size="small">{v}</Tag> },
                    { title: 'State', dataIndex: 'state', render: (v: string) => <Tag size="small" color={v === 'COMPLETED' ? 'green' : 'blue'}>{v}</Tag> },
                    { title: 'Action', dataIndex: 'cmd_action', render: (v: string | null) => v ?? '-' },
                    { title: 'Verification', dataIndex: 'verification_status', render: (v: string | null) => v ?? '-' },
                    {
                      title: 'Detail',
                      key: 'detail',
                      render: (_: unknown, row) => (
                        <Button
                          size="small"
                          onClick={() => setSelectedTurnSeq(row.seq)}
                        >
                          Inspect
                        </Button>
                      ),
                    },
                  ]}
                />
              )}
            </Card>
          </div>
        )}
      </StateView>
      <EvidenceTraceViewerModal evidence={previewEvidence} onClose={() => setPreviewEvidence(null)} />
      <Modal
        title={selectedTurnSeq !== null ? `Autonomous Turn #${selectedTurnSeq}` : 'Autonomous Turn'}
        visible={selectedTurnSeq !== null}
        onCancel={() => setSelectedTurnSeq(null)}
        footer={<Button onClick={() => setSelectedTurnSeq(null)}>Close</Button>}
      >
        {selectedTurnQuery.isLoading ? (
          <Typography.Text type="tertiary">Loading turn detail...</Typography.Text>
        ) : selectedTurnQuery.isError ? (
          <Banner type="danger" fullMode={false} description={selectedTurnQuery.error instanceof Error ? selectedTurnQuery.error.message : 'Failed to load turn detail.'} />
        ) : (
          <pre className="sentriq-mono" style={{ maxHeight: 340, overflow: 'auto', fontSize: 12 }}>
            {JSON.stringify(selectedTurnQuery.data ?? {}, null, 2)}
          </pre>
        )}
      </Modal>
      <Modal
        title={linkTargetEvidence ? `Link Evidence: ${linkTargetEvidence.file_name}` : 'Link Evidence'}
        visible={Boolean(linkTargetEvidence)}
        okText="Link Finding"
        confirmLoading={linkEvidenceMutation.isPending}
        okButtonProps={{ disabled: !linkFindingId.trim() }}
        onOk={() => linkEvidenceMutation.mutate()}
        onCancel={() => { setLinkTargetEvidence(null); setLinkError(null); }}
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          {linkError && <Banner type="danger" fullMode={false} description={linkError} />}
          <Select
            aria-label="Finding Type"
            value={linkFindingType}
            onChange={(v) => setLinkFindingType(v as 'defect' | 'security_finding' | 'source_audit_finding')}
            optionList={[
              { value: 'security_finding', label: 'Security Finding' },
              { value: 'source_audit_finding', label: 'Source Audit Finding' },
              { value: 'defect', label: 'QA Defect' },
            ]}
          />
          <Input
            aria-label="Finding ID"
            placeholder="Target finding UUID"
            value={linkFindingId}
            onChange={setLinkFindingId}
          />
        </div>
      </Modal>
    </AppShell>
  );
}
