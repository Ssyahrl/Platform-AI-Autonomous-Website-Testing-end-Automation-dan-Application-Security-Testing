import { Tag } from '@douyinfe/semi-ui';
import type {
  ApprovalStatus,
  AuditVerdict,
  DefectPriority,
  EffectiveApprovalState,
  ExecutionJobStatus,
  ExecutionOutcome,
  ExecutionStepStatus,
  SeverityLevel,
  TestCaseExecutionSummary,
} from '../types/api';
import type { StreamConnectionState } from '../hooks/useExecutionMonitor';

type TagColor =
  | 'amber'
  | 'blue'
  | 'cyan'
  | 'green'
  | 'grey'
  | 'indigo'
  | 'light-blue'
  | 'light-green'
  | 'lime'
  | 'orange'
  | 'pink'
  | 'purple'
  | 'red'
  | 'teal'
  | 'violet'
  | 'white'
  | 'yellow';

export function OutcomeTag({ outcome }: { outcome: ExecutionOutcome }) {
  const map: Record<ExecutionOutcome, TagColor> = {
    Passed: 'green',
    Failed: 'red',
    Skipped: 'grey',
    Error: 'amber',
  };
  return (
    <Tag color={map[outcome]} type="solid" size="small">
      {outcome}
    </Tag>
  );
}

export function SeverityTag({ severity }: { severity: SeverityLevel | null | undefined }) {
  if (!severity) {
    return (
      <Tag color="grey" type="light" size="small">
        N/A
      </Tag>
    );
  }
  const map: Record<SeverityLevel, TagColor> = {
    Critical: 'red',
    High: 'orange',
    Medium: 'amber',
    Low: 'blue',
    Informational: 'grey',
  };
  return (
    <Tag color={map[severity]} type="light" size="small">
      {severity}
    </Tag>
  );
}

export function PriorityTag({ priority }: { priority: DefectPriority | 'Critical' }) {
  const map: Record<DefectPriority | 'Critical', TagColor> = {
    Critical: 'red',
    Blocker: 'red',
    High: 'orange',
    Medium: 'amber',
    Low: 'blue',
  };
  return (
    <Tag color={map[priority]} type="light" size="small">
      {priority}
    </Tag>
  );
}

export function ApprovalStatusTag({ status }: { status: ApprovalStatus | EffectiveApprovalState }) {
  const map: Record<ApprovalStatus | EffectiveApprovalState, TagColor> = {
    Draft: 'grey',
    'Pending Approval': 'amber',
    Approved: 'green',
    Consumed: 'cyan',
    Rejected: 'red',
    Invalidated: 'orange',
    Expired: 'grey',
  };
  return (
    <Tag color={map[status]} type="light" size="small">
      {status}
    </Tag>
  );
}

export function JobStatusTag({ status }: { status: ExecutionJobStatus }) {
  const map: Record<ExecutionJobStatus, TagColor> = {
    Queued: 'blue',
    Validating: 'cyan',
    Running: 'indigo',
    Collecting: 'purple',
    Analyzing: 'violet',
    Completed: 'green',
    Failed: 'red',
    TimedOut: 'orange',
    Cancelled: 'grey',
  };
  return (
    <Tag color={map[status]} type="light" size="small">
      {status}
    </Tag>
  );
}

export function VerdictTag({ verdict }: { verdict: AuditVerdict }) {
  const map: Record<AuditVerdict, TagColor> = {
    confirmed: 'red',
    needs_validation: 'amber',
    rejected: 'grey',
  };
  return (
    <Tag color={map[verdict]} type="light" size="small">
      {verdict}
    </Tag>
  );
}

export function StepStatusTag({
  status,
}: {
  status: ExecutionStepStatus | TestCaseExecutionSummary['status'] | 'Running' | string;
}) {
  const normalized = status.toUpperCase();
  const map: Record<string, TagColor> = {
    PASS: 'green',
    PASSED: 'green',
    FAIL: 'red',
    FAILED: 'red',
    SKIPPED: 'grey',
    ERROR: 'orange',
    BLOCKED: 'amber',
    RUNNING: 'indigo',
    QUEUED: 'blue',
  };
  return (
    <Tag color={map[normalized] ?? 'grey'} type="light" size="small">
      {status}
    </Tag>
  );
}

export function StreamConnectionTag({ label, state }: { label: string; state: StreamConnectionState }) {
  const colorMap: Record<StreamConnectionState, TagColor> = {
    idle: 'grey',
    connecting: 'blue',
    connected: 'green',
    reconnecting: 'amber',
    disconnected: 'red',
    auth_error: 'red',
    closed: 'grey',
  };
  const textMap: Record<StreamConnectionState, string> = {
    idle: 'Idle',
    connecting: 'Connecting',
    connected: 'Connected',
    reconnecting: 'Reconnecting',
    disconnected: 'Disconnected',
    auth_error: 'Auth Failed',
    closed: 'Closed',
  };
  return (
    <Tag color={colorMap[state]} type="light" size="small">
      {label}: {textMap[state]}
    </Tag>
  );
}
