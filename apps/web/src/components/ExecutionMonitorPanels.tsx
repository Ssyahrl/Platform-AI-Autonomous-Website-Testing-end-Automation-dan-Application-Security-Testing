import { Banner, Button, Card, Empty, Select, Space, Tag, Typography } from '@douyinfe/semi-ui';
import { useEffect, useRef } from 'react';
import { isExecutionTerminalStatus } from '../hooks/useExecutionMonitor';
import type { LiveFramePreviewState, MonitorLogEntry, StreamConnectionState } from '../hooks/useExecutionMonitor';
import { sentriqApiClient } from '../services/apiClient';
import type {
  BrowserSession,
  ExecutionJobStatus,
  ExecutionResult,
  ExecutionSSEMetricEvent,
  ExecutionStepsResponse,
  LiveStreamStepTelemetry,
} from '../types/api';
import { KpiMetricCard } from './KpiMetricCard';
import { StepStatusTag, StreamConnectionTag } from './StatusBadges';

interface LiveBrowserPreviewCardProps {
  executionStatus: ExecutionJobStatus;
  wsState: StreamConnectionState;
  browserSession: BrowserSession | null;
  framePreview: LiveFramePreviewState;
}

export function LiveBrowserPreviewCard({
  executionStatus,
  wsState,
  browserSession,
  framePreview,
}: LiveBrowserPreviewCardProps) {
  const terminal = isExecutionTerminalStatus(executionStatus);

  return (
    <Card
      title="Live Browser Preview"
      headerExtraContent={
        <Space wrap>
          <StreamConnectionTag label="WS" state={wsState} />
          {browserSession && (
            <Tag size="small" color={browserSession.stream_status === 'streaming' ? 'green' : 'grey'}>
              {browserSession.browser_name} {browserSession.browser_version || ''} · {browserSession.viewport}
            </Tag>
          )}
        </Space>
      }
    >
      <div className="sentriq-preview-frame-box" data-testid="browser-preview-viewport">
        {framePreview.objectUrl ? (
          <img
            src={framePreview.objectUrl}
            alt="Live browser frame preview"
            className="sentriq-preview-frame-img"
          />
        ) : (
          <div style={{ textAlign: 'center', padding: 16, maxWidth: 420 }}>
            <Typography.Text style={{ color: '#cbd5e1', display: 'block', marginBottom: 6 }}>
              {terminal
                ? 'Execution finished — live preview stopped'
                : 'Waiting for live browser frame'}
            </Typography.Text>
            <Typography.Text size="small" style={{ color: '#94a3b8' }}>
              {terminal
                ? 'Live JPEG streaming stops when execution becomes terminal. Refer to persisted step screenshots and evidence artifacts below.'
                : 'Pre-masked JPEG frames emitted by the active worker appear here automatically in read-only mode.'}
            </Typography.Text>
          </div>
        )}
      </div>
      <div
        style={{
          marginTop: 10,
          display: 'flex',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: 8,
        }}
      >
        <Typography.Text size="small" type="tertiary">
          {browserSession
            ? `Session status: ${browserSession.stream_status} · Server frames: ${browserSession.frames_emitted}`
            : 'No active browser session metadata reported yet'}
        </Typography.Text>
        <Typography.Text size="small" type="tertiary">
          {framePreview.frameSequence !== null
            ? `Frame #${framePreview.frameSequence} (${framePreview.framesReceived} received in view)`
            : 'Read-only live viewport'}
        </Typography.Text>
      </div>
    </Card>
  );
}

interface LiveLogViewerCardProps {
  logs: MonitorLogEntry[];
  truncatedLogCount: number;
  sseState: StreamConnectionState;
}

const LOG_LEVEL_COLORS: Record<MonitorLogEntry['level'], string> = {
  debug: '#94a3b8',
  info: '#93c5fd',
  warn: '#fcd34d',
  error: '#fca5a5',
};

export function LiveLogViewerCard({ logs, truncatedLogCount, sseState }: LiveLogViewerCardProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const el = containerRef.current;
    if (el) {
      el.scrollTop = el.scrollHeight;
    }
  }, [logs.length]);

  return (
    <Card
      title="Execution Logs"
      headerExtraContent={
        <Space wrap>
          <StreamConnectionTag label="SSE" state={sseState} />
          <Tag size="small" color="grey">
            {logs.length} {logs.length === 1 ? 'line' : 'lines'}
          </Tag>
        </Space>
      }
    >
      {truncatedLogCount > 0 && (
        <Banner
          type="info"
          fullMode={false}
          style={{ marginBottom: 10 }}
          description={`Displaying latest ${logs.length} log entries (${truncatedLogCount} older lines trimmed from frontend buffer).`}
        />
      )}
      {logs.length === 0 ? (
        <Empty
          title="No log output yet"
          description="Worker stdout, stderr, and execution lifecycle logs will stream here when emitted by the backend."
        />
      ) : (
        <div ref={containerRef} className="sentriq-log-viewer" data-testid="live-log-viewer">
          {logs.map((entry) => (
            <div
              key={entry.id}
              className="sentriq-break"
              style={{ display: 'flex', gap: 8, alignItems: 'baseline', marginBottom: 2 }}
            >
              <span style={{ color: '#64748b', flexShrink: 0 }}>
                {entry.timestamp.slice(11, 19) || entry.timestamp}
              </span>
              <span
                style={{
                  color: LOG_LEVEL_COLORS[entry.level] ?? '#cbd5e1',
                  textTransform: 'uppercase',
                  flexShrink: 0,
                  minWidth: 44,
                }}
              >
                {entry.level}
              </span>
              <span style={{ color: '#94a3b8', flexShrink: 0 }}>[{entry.stream}]</span>
              <span style={{ color: '#f1f5f9', whiteSpace: 'pre-wrap' }}>{entry.message}</span>
            </div>
          ))}
        </div>
      )}
    </Card>
  );
}

interface ExecutionMetricsStripProps {
  liveMetric: ExecutionSSEMetricEvent | null;
  result: ExecutionResult | null | undefined;
  stepsResponse: ExecutionStepsResponse | undefined;
}

function readNumericMetric(metrics: Record<string, unknown> | undefined, key: string): number | null {
  if (!metrics) return null;
  const val = metrics[key];
  return typeof val === 'number' && Number.isFinite(val) ? val : null;
}

export function ExecutionMetricsStrip({
  liveMetric,
  result,
  stepsResponse,
}: ExecutionMetricsStripProps) {
  const resultMetrics = result?.summary_metrics as Record<string, unknown> | undefined;

  const passed = liveMetric?.passed ?? readNumericMetric(resultMetrics, 'passed');
  const failed = liveMetric?.failed ?? readNumericMetric(resultMetrics, 'failed');
  const skipped = liveMetric?.skipped ?? readNumericMetric(resultMetrics, 'skipped');
  const errorCount = liveMetric?.error ?? readNumericMetric(resultMetrics, 'error');
  const durationMs = liveMetric?.duration_ms ?? result?.duration_ms ?? null;

  const totalCases = stepsResponse?.items.length ?? 0;
  const completedCases =
    stepsResponse?.items.filter((item) => item.status !== 'QUEUED' && item.status !== 'RUNNING').length ?? 0;

  return (
    <div className="sentriq-kpi-grid" data-testid="execution-metrics-strip">
      <KpiMetricCard
        title="Passed Steps / Cases"
        value={passed !== null ? passed : '-'}
        subtitle={liveMetric ? 'From live backend metric event' : result ? 'From persisted execution result' : 'No metrics reported yet'}
        accent={passed !== null && passed > 0 ? 'success' : 'default'}
      />
      <KpiMetricCard
        title="Failed / Error"
        value={failed !== null || errorCount !== null ? `${failed ?? 0} / ${errorCount ?? 0}` : '-'}
        subtitle={skipped !== null ? `Skipped: ${skipped}` : 'Awaiting test outcomes'}
        accent={(failed ?? 0) > 0 || (errorCount ?? 0) > 0 ? 'danger' : 'default'}
      />
      <KpiMetricCard
        title="Persisted Cases"
        value={totalCases > 0 ? `${completedCases} / ${totalCases}` : '-'}
        subtitle={totalCases > 0 ? 'Test case executions in DB' : 'No test case executions yet'}
      />
      <KpiMetricCard
        title="Duration"
        value={durationMs !== null ? `${durationMs} ms` : '-'}
        subtitle={liveMetric ? `Findings: ${liveMetric.findings_count}` : result ? `Outcome: ${result.outcome}` : 'Awaiting completion'}
      />
    </div>
  );
}

interface ExecutionStepsPanelProps {
  stepsResponse: ExecutionStepsResponse | undefined;
  stepsLoading: boolean;
  stepsError: string | null;
  liveSteps: LiveStreamStepTelemetry[];
  selectedTestCaseId: string;
  onSelectTestCaseId: (testCaseId: string) => void;
  onRetrySteps: () => void;
  onPreviewEvidence?: (evidenceId: string) => void;
}

export function ExecutionStepsPanel({
  stepsResponse,
  stepsLoading,
  stepsError,
  liveSteps,
  selectedTestCaseId,
  onSelectTestCaseId,
  onRetrySteps,
  onPreviewEvidence,
}: ExecutionStepsPanelProps) {
  const items = stepsResponse?.items ?? [];

  const testCaseOptions = [
    { value: '', label: 'All Test Cases' },
    ...items.map((item) => ({
      value: item.test_case_id,
      label: item.test_case_code ? `${item.test_case_code} — ${item.test_case_title ?? item.test_case_id}` : item.test_case_id,
    })),
  ];

  // Ensure selected option remains visible even when filter returns zero persisted rows.
  if (selectedTestCaseId && !testCaseOptions.some((o) => o.value === selectedTestCaseId)) {
    testCaseOptions.push({ value: selectedTestCaseId, label: selectedTestCaseId });
  }

  return (
    <Card
      title="Test Case Executions & Ordered Steps"
      headerExtraContent={
        <Space wrap>
          <Select
            aria-label="Filter steps by test case"
            value={selectedTestCaseId}
            onChange={(val) => onSelectTestCaseId(String(val ?? ''))}
            optionList={testCaseOptions}
            style={{ width: 240 }}
          />
          <Button size="small" onClick={onRetrySteps} loading={stepsLoading}>
            Refresh Steps
          </Button>
        </Space>
      }
    >
      {stepsError && (
        <Banner
          type="danger"
          fullMode={false}
          style={{ marginBottom: 12 }}
          description={
            <Space>
              <span>{stepsError}</span>
              <Button size="small" onClick={onRetrySteps}>
                Retry
              </Button>
            </Space>
          }
        />
      )}

      {liveSteps.length > 0 && (
        <div
          style={{
            marginBottom: 14,
            padding: 10,
            borderRadius: 8,
            border: '1px solid var(--sentriq-border)',
            background: 'var(--sentriq-bg-subtle)',
          }}
        >
          <Typography.Text strong size="small" style={{ display: 'block', marginBottom: 6 }}>
            In-Flight Live Step Telemetry ({liveSteps.length})
          </Typography.Text>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            {liveSteps.map((st) => (
              <div
                key={`${st.test_case_id}-${st.step_index}`}
                style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}
              >
                <Tag size="small">Step #{st.step_index}</Tag>
                <StepStatusTag status={st.status} />
                <span className="sentriq-mono">{st.action}</span>
                <Typography.Text type="secondary" size="small" className="sentriq-break">
                  {st.target_locator || '-'}
                </Typography.Text>
                <Typography.Text type="tertiary" size="small">
                  {st.duration_ms} ms
                </Typography.Text>
              </div>
            ))}
          </div>
        </div>
      )}

      {items.length === 0 ? (
        <Empty
          title="No persisted test steps yet"
          description="Ordered test steps and verification outcomes appear once worker execution records step results."
        />
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          {items.map((tcExec) => (
            <div
              key={tcExec.id}
              data-testid={`test-case-exec-${tcExec.test_case_id}`}
              style={{
                border: '1px solid var(--sentriq-border)',
                borderRadius: 8,
                padding: 12,
                background: 'var(--sentriq-bg-surface)',
              }}
            >
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  flexWrap: 'wrap',
                  gap: 8,
                  marginBottom: 8,
                }}
              >
                <Space wrap>
                  <span className="sentriq-mono" style={{ fontWeight: 600 }}>
                    {tcExec.test_case_code ?? tcExec.test_case_id}
                  </span>
                  {tcExec.test_case_title && (
                    <Typography.Text strong>{tcExec.test_case_title}</Typography.Text>
                  )}
                  <StepStatusTag status={tcExec.status} />
                </Space>
                <Typography.Text size="small" type="tertiary">
                  Duration: {tcExec.duration_ms} ms · Steps: {tcExec.steps.length}
                </Typography.Text>
              </div>

              {tcExec.actual_result && (
                <Typography.Paragraph size="small" style={{ marginBottom: 8 }}>
                  <strong>Actual Result:</strong> {tcExec.actual_result}
                </Typography.Paragraph>
              )}

              {tcExec.steps.length === 0 ? (
                <Typography.Text type="tertiary" size="small">
                  No step rows persisted for this test case execution.
                </Typography.Text>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  {tcExec.steps.map((step) => (
                    <div
                      key={step.id}
                      data-testid={`step-row-${tcExec.test_case_id}-${step.step_index}`}
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'flex-start',
                        gap: 10,
                        flexWrap: 'wrap',
                        padding: '8px 10px',
                        borderRadius: 6,
                        background: 'var(--sentriq-bg-canvas)',
                      }}
                    >
                      <div style={{ minWidth: 0, flex: '1 1 280px' }}>
                        <Space wrap>
                          <Tag size="small">#{step.step_index}</Tag>
                          <StepStatusTag status={step.status} />
                          <span className="sentriq-mono" style={{ fontWeight: 600 }}>
                            {step.action}
                          </span>
                          <Typography.Text size="small" type="secondary" className="sentriq-break">
                            {step.target_locator || '-'}
                          </Typography.Text>
                        </Space>
                        {step.actual_output && (
                          <Typography.Text
                            size="small"
                            type="tertiary"
                            className="sentriq-break"
                            style={{ display: 'block', marginTop: 4 }}
                          >
                            {step.actual_output}
                          </Typography.Text>
                        )}
                        {step.error_message && (
                          <Typography.Text
                            size="small"
                            type="danger"
                            className="sentriq-break"
                            style={{ display: 'block', marginTop: 4 }}
                          >
                            {step.error_message}
                          </Typography.Text>
                        )}
                      </div>
                      <Space style={{ flexShrink: 0 }}>
                        <Typography.Text size="small" type="tertiary">
                          {step.duration_ms} ms
                        </Typography.Text>
                        {step.screenshot_evidence_id && (
                          <Space spacing={4}>
                            {onPreviewEvidence && (
                              <Button size="small" onClick={() => onPreviewEvidence(step.screenshot_evidence_id!)}>
                                View Screenshot
                              </Button>
                            )}
                            <a
                              href={sentriqApiClient.getEvidenceDownloadURL(step.screenshot_evidence_id)}
                              target="_blank"
                              rel="noopener noreferrer"
                            >
                              <Button size="small" type="secondary">
                                Screenshot
                              </Button>
                            </a>
                          </Space>
                        )}
                      </Space>
                    </div>
                  ))}
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </Card>
  );
}
