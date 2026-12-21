import { Button, Card, Radio, RadioGroup, Space, Table, Tag, Timeline, Typography } from '@douyinfe/semi-ui';
import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { AppShell } from '../components/AppShell';
import { KpiMetricCard } from '../components/KpiMetricCard';
import { StateView } from '../components/StateView';
import { ApprovalStatusTag, JobStatusTag, OutcomeTag, SeverityTag } from '../components/StatusBadges';
import {
  demoApprovals,
  demoAuditLogs,
  demoExecutions,
  demoProjects,
  demoSecurityFindings,
  demoSourceAuditFindings,
} from '../services/mockData';
import type { ViewStateMode } from '../types/api';

export function DashboardPage() {
  const navigate = useNavigate();
  const [viewMode, setViewMode] = useState<ViewStateMode>('ready');

  const activeProjects = demoProjects.filter((p) => p.status === 'active').length;
  const archivedProjects = demoProjects.filter((p) => p.status === 'archived').length;
  const pendingApprovals = demoApprovals.filter((a) => a.status === 'Pending Approval').length;

  const outcomeCounts = demoExecutions.reduce(
    (acc, ex) => {
      if (ex.result?.outcome === 'Passed') acc.passed += 1;
      if (ex.result?.outcome === 'Failed') acc.failed += 1;
      if (ex.result?.outcome === 'Skipped') acc.skipped += 1;
      if (ex.status === 'Failed' || ex.result?.outcome === 'Error') acc.error += 1;
      return acc;
    },
    { passed: 0, failed: 0, skipped: 0, error: 0 },
  );

  const severityCounts = {
    Critical: demoSecurityFindings.filter((f) => f.severity === 'Critical').length,
    High:
      demoSecurityFindings.filter((f) => f.severity === 'High').length +
      demoSourceAuditFindings.filter((f) => f.verdict === 'confirmed' && f.severity === 'High').length,
    Medium: demoSecurityFindings.filter((f) => f.severity === 'Medium').length,
    Low: demoSecurityFindings.filter((f) => f.severity === 'Low').length,
    Informational: demoSecurityFindings.filter((f) => f.severity === 'Informational').length,
  };

  return (
    <AppShell
      pageTitle="Dashboard Overview"
      pageSubtitle="Overview of project status, automation & security executions, approval queue, and recent QA activity."
      headerActions={
        <Space>
          <RadioGroup
            type="button"
            buttonSize="small"
            value={viewMode}
            onChange={(e) => setViewMode(e.target.value as ViewStateMode)}
            aria-label="Preview UI state"
          >
            <Radio value="ready">Demo Data</Radio>
            <Radio value="loading">Loading</Radio>
            <Radio value="empty">Empty</Radio>
            <Radio value="error">Error</Radio>
          </RadioGroup>
          <Button type="primary" theme="solid" onClick={() => navigate('/projects')}>
            Manage Projects
          </Button>
        </Space>
      }
    >
      <StateView
        mode={viewMode}
        emptyTitle="No testing activity yet"
        emptyDescription="Create a new project and submit a test plan to view the execution summary."
        errorDescription="Simulated error state while fetching /api/v1/dashboard/summary."
        onRetry={() => setViewMode('ready')}
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <div className="sentriq-kpi-grid">
            <KpiMetricCard
              title="Total Projects"
              value={demoProjects.length}
              subtitle={`${activeProjects} active · ${archivedProjects} archived`}
              badge={<Tag color="amber" size="small">Demo</Tag>}
            />
            <KpiMetricCard
              title="Automation & Test Executions"
              value={demoExecutions.length}
              subtitle={`Passed ${outcomeCounts.passed} · Failed ${outcomeCounts.failed} · Error ${outcomeCounts.error} · Skipped ${outcomeCounts.skipped}`}
              badge={<Tag color="blue" size="small">Jobs</Tag>}
            />
            <KpiMetricCard
              title="Pending Approvals"
              value={pendingApprovals}
              subtitle={`${demoApprovals.length} total approval requests`}
              accent={pendingApprovals > 0 ? 'warning' : 'success'}
              badge={<ApprovalStatusTag status="Pending Approval" />}
            />
            <KpiMetricCard
              title="Critical & Total Vulnerabilities"
              value={demoSecurityFindings.length + demoSourceAuditFindings.filter((f) => f.verdict === 'confirmed').length}
              subtitle={`Critical: ${severityCounts.Critical} · High: ${severityCounts.High} · Medium: ${severityCounts.Medium}`}
              accent={severityCounts.Critical > 0 ? 'danger' : 'default'}
              badge={<SeverityTag severity="Critical" />}
            />
          </div>

          <Card
            title="Security Findings Summary by Severity (Demo Data)"
            headerExtraContent={<Button size="small" theme="borderless" onClick={() => navigate('/findings')}>Open Findings</Button>}
          >
            <Space wrap spacing="medium">
              {(['Critical', 'High', 'Medium', 'Low', 'Informational'] as const).map((sev) => (
                <div
                  key={sev}
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: 8,
                    padding: '6px 12px',
                    border: '1px solid var(--sentriq-border)',
                    borderRadius: 6,
                    background: 'var(--sentriq-bg-subtle)',
                  }}
                >
                  <SeverityTag severity={sev} />
                  <Typography.Text strong>{severityCounts[sev]}</Typography.Text>
                </div>
              ))}
            </Space>
          </Card>

          <div className="sentriq-two-col">
            <Card
              title="Latest Test Results (Demo Data)"
              headerExtraContent={<Button size="small" theme="borderless" onClick={() => navigate('/executions')}>View All</Button>}
            >
              <Table
                size="small"
                pagination={false}
                rowKey="id"
                dataSource={demoExecutions}
                columns={[
                  {
                    title: 'Execution ID',
                    dataIndex: 'id',
                    render: (id: string) => (
                      <Button size="small" theme="borderless" onClick={() => navigate(`/executions/${id}`)}>
                        <span className="sentriq-mono">{id}</span>
                      </Button>
                    ),
                  },
                  { title: 'Module', dataIndex: 'module' },
                  {
                    title: 'Job Status',
                    dataIndex: 'status',
                    render: (st) => <JobStatusTag status={st} />,
                  },
                  {
                    title: 'Outcome',
                    key: 'outcome',
                    render: (_, row) => (row.result ? <OutcomeTag outcome={row.result.outcome} /> : <Tag size="small">N/A</Tag>),
                  },
                ]}
              />
            </Card>

            <Card
              title="Recent Activities (Demo Data)"
              headerExtraContent={<Button size="small" theme="borderless" onClick={() => navigate('/settings?tab=audit-logs')}>Audit Logs</Button>}
            >
              <Timeline>
                {demoAuditLogs.map((log) => (
                  <Timeline.Item key={log.id} time={log.created_at}>
                    <Typography.Text strong size="small">{log.event_type}</Typography.Text>
                    <Typography.Text type="tertiary" size="small" style={{ display: 'block' }}>
                      {log.entity_type}: <span className="sentriq-mono">{log.entity_id}</span>
                    </Typography.Text>
                  </Timeline.Item>
                ))}
              </Timeline>
            </Card>
          </div>

          <Card
            title="Recent Projects (Demo Data)"
            headerExtraContent={<Button size="small" theme="borderless" onClick={() => navigate('/projects')}>All Projects</Button>}
          >
            <Table
              size="small"
              pagination={false}
              rowKey="id"
              dataSource={demoProjects}
              columns={[
                {
                  title: 'Project Name',
                  dataIndex: 'name',
                  render: (name: string, row) => (
                    <Button theme="borderless" size="small" onClick={() => navigate(`/projects/${row.id}`)}>
                      {name}
                    </Button>
                  ),
                },
                {
                  title: 'Status',
                  dataIndex: 'status',
                  render: (s: string) => (
                    <Tag color={s === 'active' ? 'green' : 'grey'} size="small">
                      {s}
                    </Tag>
                  ),
                },
                { title: 'Targets', dataIndex: 'targets_count' },
                { title: 'Open Defects', dataIndex: 'open_defects_count' },
                { title: 'Open Vulnerabilities', dataIndex: 'open_vulnerabilities_count' },
              ]}
            />
          </Card>
        </div>
      </StateView>
    </AppShell>
  );
}
