import { Banner, Button, Card, Empty, Select, Space, Table, Tag } from '@douyinfe/semi-ui';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useMemo, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { AppShell } from '../components/AppShell';
import { QATestCaseSpreadsheet } from '../components/QATestCaseSpreadsheet';
import { StateView } from '../components/StateView';
import { ApiClientError, sentriqApiClient } from '../services/apiClient';
import type { TestPlan } from '../types/api';

function formatErr(err: unknown): string {
  if (err instanceof ApiClientError) {
    return `${err.code}: ${err.message}`;
  }
  if (err instanceof Error) {
    return err.message;
  }
  return 'Request failed.';
}

export function AutomationPage() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();
  const [actionError, setActionError] = useState<string | null>(null);

  const projectsQuery = useQuery({
    queryKey: ['projects', 'automation-picker'],
    queryFn: () => sentriqApiClient.listProjects('?limit=50'),
  });

  const projects = useMemo(() => projectsQuery.data?.items ?? [], [projectsQuery.data]);
  const selectedProjectId = searchParams.get('project_id') ?? projects[0]?.id ?? '';
  const activeProject = projects.find((p) => p.id === selectedProjectId) ?? projects[0] ?? null;

  useEffect(() => {
    if (!searchParams.get('project_id') && projects[0]?.id) {
      setSearchParams({ project_id: projects[0].id }, { replace: true });
    }
  }, [projects, searchParams, setSearchParams]);

  const targetsQuery = useQuery({
    queryKey: ['project-targets', activeProject?.id],
    queryFn: () => sentriqApiClient.listTargets(activeProject!.id),
    enabled: Boolean(activeProject?.id),
  });

  const plansQuery = useQuery({
    queryKey: ['test-plans', activeProject?.id],
    queryFn: () => sentriqApiClient.listTestPlans(activeProject!.id, { limit: 50 }),
    enabled: Boolean(activeProject?.id),
  });

  const requestApprovalMutation = useMutation({
    mutationFn: (planId: string) => sentriqApiClient.requestPlanApproval(planId),
    onSuccess: () => {
      setActionError(null);
      void queryClient.invalidateQueries({ queryKey: ['approvals'] });
      navigate(`/approvals?project_id=${encodeURIComponent(activeProject!.id)}`);
    },
    onError: (err) => setActionError(formatErr(err)),
  });

  const automationPlans = (plansQuery.data?.items ?? []).filter((p) => p.module === 'automation');
  const pageMode = projectsQuery.isPending
    ? 'loading'
    : projectsQuery.isError
      ? 'error'
      : projects.length === 0
        ? 'empty'
        : 'ready';

  return (
    <AppShell
      pageTitle="Automation Testing"
      pageSubtitle="12-column QA Test Case Spreadsheet, website exploration observations, and governed Playwright plans."
      showDemoBanner={false}
      headerActions={
        <Space wrap>
          {projects.length > 0 && (
            <Select
              aria-label="Select project for automation"
              value={activeProject?.id}
              onChange={(val) => setSearchParams({ project_id: String(val) })}
              style={{ width: 240 }}
              optionList={projects.map((p) => ({ value: p.id, label: p.name }))}
            />
          )}
          <Button onClick={() => navigate('/approvals')}>Approval Center</Button>
        </Space>
      }
    >
      <StateView
        mode={pageMode}
        emptyTitle="No projects available"
        emptyDescription="Create a project and register a web target first before managing automation test cases."
        errorTitle="Failed to load projects"
        errorDescription={formatErr(projectsQuery.error)}
        onRetry={() => void projectsQuery.refetch()}
      >
        {activeProject && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            {actionError && (
              <Banner type="danger" fullMode={false} description={actionError} onClose={() => setActionError(null)} />
            )}

            <QATestCaseSpreadsheet
              projectId={activeProject.id}
              targets={targetsQuery.data?.items ?? []}
              projectArchived={activeProject.status === 'archived'}
            />

            <Card title={`Automation Test Plans (${automationPlans.length})`}>
              {automationPlans.length === 0 ? (
                <Empty
                  title="No automation test plans yet"
                  description="Select approved & enabled test cases in the spreadsheet above and click Build Plan & Request Approval."
                />
              ) : (
                <Table
                  rowKey="id"
                  pagination={false}
                  dataSource={automationPlans}
                  columns={[
                    { title: 'Plan Title', dataIndex: 'title' },
                    { title: 'Scan Mode', dataIndex: 'scan_mode', render: (m: string) => <Tag size="small">{m}</Tag> },
                    { title: 'Status', dataIndex: 'status', render: (s: string) => <Tag size="small">{s}</Tag> },
                    { title: 'Version', dataIndex: 'version', render: (v: number) => `v${v}` },
                    {
                      title: 'Plan Hash',
                      dataIndex: 'plan_hash',
                      render: (h: string) => <span className="sentriq-mono">{h.slice(0, 16)}...</span>,
                    },
                    {
                      title: 'Action',
                      key: 'act',
                      render: (_: unknown, row: TestPlan) => (
                        <Space>
                          <Button
                            size="small"
                            type="primary"
                            disabled={row.status !== 'ready' || activeProject.status === 'archived'}
                            loading={requestApprovalMutation.isPending}
                            onClick={() => requestApprovalMutation.mutate(row.id)}
                          >
                            Request Approval
                          </Button>
                          <Button size="small" onClick={() => navigate(`/approvals?project_id=${encodeURIComponent(activeProject.id)}`)}>
                            Approvals
                          </Button>
                        </Space>
                      ),
                    },
                  ]}
                />
              )}
            </Card>
          </div>
        )}
      </StateView>
    </AppShell>
  );
}
