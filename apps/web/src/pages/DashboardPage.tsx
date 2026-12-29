import { Banner, Button, Card, Empty, Space, Spin, Table, Tag, Timeline, Typography } from '@douyinfe/semi-ui';
import { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { AppShell } from '../components/AppShell';
import { KpiMetricCard } from '../components/KpiMetricCard';
import { ApprovalStatusTag, JobStatusTag } from '../components/StatusBadges';
import { sentriqApiClient as apiClient } from '../services/apiClient';
import type { Approval, AuditLogEntry, ExecutionJob, Project } from '../types/api';

export function DashboardPage() {
  const navigate = useNavigate();
  const [projects, setProjects] = useState<Project[]>([]);
  const [executions, setExecutions] = useState<ExecutionJob[]>([]);
  const [approvals, setApprovals] = useState<Approval[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadDashboard = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [projRes, execRes, appRes, auditRes] = await Promise.all([
        apiClient.listProjects(),
        apiClient.listExecutions({ limit: 10 }),
        apiClient.listApprovals(),
        apiClient.listAuditLogs({ limit: 10 }),
      ]);
      setProjects(projRes.items ?? []);
      setExecutions(execRes.items ?? []);
      setApprovals(appRes.items ?? []);
      setAuditLogs(auditRes.items ?? []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load live dashboard data.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadDashboard();
  }, [loadDashboard]);

  const activeProjects = projects.filter((p) => p.status === 'active').length;
  const archivedProjects = projects.filter((p) => p.status === 'archived').length;
  const pendingApprovals = approvals.filter((a) => a.status === 'Pending Approval').length;
  const completedExecs = executions.filter((e) => e.status === 'Completed').length;
  const failedExecs = executions.filter((e) => e.status === 'Failed' || e.status === 'TimedOut').length;

  return (
    <AppShell
      pageTitle="Dashboard Overview"
      pageSubtitle="Live overview of project status, executions, approval queue, and recent QA activity."
      showDemoBanner={false}
      headerActions={
        <Space>
          <Button onClick={() => void loadDashboard()}>Refresh</Button>
          <Button type="primary" theme="solid" onClick={() => navigate('/projects')}>
            Manage Projects
          </Button>
        </Space>
      }
    >
      <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
        {error && <Banner type="danger" fullMode={false} description={error} />}
        {loading ? (
          <Card>
            <div style={{ padding: 24, textAlign: 'center' }}><Spin /></div>
          </Card>
        ) : (
          <>
            <div className="sentriq-kpi-grid">
              <KpiMetricCard
                title="Total Projects"
                value={projects.length}
                subtitle={`${activeProjects} active · ${archivedProjects} archived`}
                badge={<Tag color="green" size="small">Live</Tag>}
              />
              <KpiMetricCard
                title="Recent Executions"
                value={executions.length}
                subtitle={`Completed ${completedExecs} · Failed/TimedOut ${failedExecs}`}
                badge={<Tag color="blue" size="small">Jobs</Tag>}
              />
              <KpiMetricCard
                title="Pending Approvals"
                value={pendingApprovals}
                subtitle={`${approvals.length} total approval requests`}
                accent={pendingApprovals > 0 ? 'warning' : 'success'}
                badge={<ApprovalStatusTag status="Pending Approval" />}
              />
              <KpiMetricCard
                title="Recent Audit Events"
                value={auditLogs.length}
                subtitle="Latest immutable hash-chained entries"
                badge={<Tag color="cyan" size="small">Audit</Tag>}
              />
            </div>

            <div className="sentriq-two-col">
              <Card
                title="Latest Executions"
                headerExtraContent={<Button size="small" theme="borderless" onClick={() => navigate('/executions')}>View All</Button>}
              >
                {executions.length === 0 ? (
                  <Empty description="No execution jobs recorded yet." />
                ) : (
                  <Table
                    size="small"
                    pagination={false}
                    rowKey="id"
                    dataSource={executions}
                    columns={[
                      {
                        title: 'Execution ID',
                        dataIndex: 'id',
                        render: (id: string) => (
                          <Button size="small" theme="borderless" onClick={() => navigate(`/executions/${id}`)}>
                            <span className="sentriq-mono">{id.slice(0, 8)}</span>
                          </Button>
                        ),
                      },
                      { title: 'Module', dataIndex: 'module' },
                      { title: 'Scanner / Worker', dataIndex: 'worker_type' },
                      { title: 'Job Status', dataIndex: 'status', render: (st) => <JobStatusTag status={st} /> },
                    ]}
                  />
                )}
              </Card>

              <Card
                title="Recent Activities"
                headerExtraContent={<Button size="small" theme="borderless" onClick={() => navigate('/settings?tab=audit-logs')}>Audit Logs</Button>}
              >
                {auditLogs.length === 0 ? (
                  <Empty description="No audit log events recorded yet." />
                ) : (
                  <Timeline>
                    {auditLogs.map((log) => (
                      <Timeline.Item key={log.id} time={new Date(log.created_at).toLocaleString()}>
                        <Typography.Text strong size="small">{log.event_type}</Typography.Text>
                        <Typography.Text type="tertiary" size="small" style={{ display: 'block' }}>
                          {log.entity_type}: <span className="sentriq-mono">{log.entity_id}</span>
                        </Typography.Text>
                      </Timeline.Item>
                    ))}
                  </Timeline>
                )}
              </Card>
            </div>

            <Card
              title="Projects"
              headerExtraContent={<Button size="small" theme="borderless" onClick={() => navigate('/projects')}>All Projects</Button>}
            >
              {projects.length === 0 ? (
                <Empty description="No projects created yet." />
              ) : (
                <Table
                  size="small"
                  pagination={false}
                  rowKey="id"
                  dataSource={projects}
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
                      render: (s: string) => <Tag color={s === 'active' ? 'green' : 'grey'} size="small">{s}</Tag>,
                    },
                    { title: 'Created At', dataIndex: 'created_at', render: (v: string) => v ? new Date(v).toLocaleString() : '-' },
                  ]}
                />
              )}
            </Card>
          </>
        )}
      </div>
    </AppShell>
  );
}
