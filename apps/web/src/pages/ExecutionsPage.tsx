import { Button, Card, Select, Space, Table, Tag } from '@douyinfe/semi-ui';
import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { AppShell } from '../components/AppShell';
import { StateView } from '../components/StateView';
import { JobStatusTag } from '../components/StatusBadges';
import { ApiClientError, sentriqApiClient } from '../services/apiClient';

export function ExecutionsPage() {
  const navigate = useNavigate();
  const [moduleFilter, setModuleFilter] = useState('all');

  const execListQuery = useQuery({
    queryKey: ['executions', moduleFilter],
    queryFn: () =>
      sentriqApiClient.listExecutions({
        module: moduleFilter === 'all' ? undefined : moduleFilter,
        limit: 50,
      }),
  });

  const items = execListQuery.data?.items ?? [];
  const mode = execListQuery.isPending
    ? 'loading'
    : execListQuery.isError
      ? 'error'
      : items.length === 0
        ? 'empty'
        : 'ready';

  const errorMsg =
    execListQuery.error instanceof ApiClientError
      ? `${execListQuery.error.code}: ${execListQuery.error.message}`
      : execListQuery.error instanceof Error
        ? execListQuery.error.message
        : 'Failed to load execution jobs.';

  return (
    <AppShell
      pageTitle="Test Executions"
      pageSubtitle="Live monitoring and execution history for isolated Docker workers, target_contacted status, and verified evidence artifacts."
      showDemoBanner={false}
    >
      <Card
        title="Execution Jobs"
        headerExtraContent={
          <Space>
            <Select
              aria-label="Filter executions by module"
              value={moduleFilter}
              onChange={(v) => setModuleFilter(String(v))}
              style={{ width: 170 }}
              optionList={[
                { value: 'all', label: 'All Modules' },
                { value: 'automation', label: 'Automation' },
                { value: 'security', label: 'Security' },
                { value: 'source_audit', label: 'Source Audit' },
              ]}
            />
            <Button onClick={() => void execListQuery.refetch()} loading={execListQuery.isFetching}>
              Refresh
            </Button>
          </Space>
        }
      >
        <StateView
          mode={mode}
          emptyTitle="No executions yet"
          emptyDescription="Trigger an approved test plan from Approval Center to start an isolated worker execution."
          errorTitle="Failed to load executions"
          errorDescription={errorMsg}
          onRetry={() => void execListQuery.refetch()}
        >
          <Table
            rowKey="id"
            pagination={false}
            tableLayout="fixed"
            dataSource={items}
            columns={[
              {
                title: 'Execution ID',
                dataIndex: 'id',
                width: 160,
                render: (id: string) => (
                  <Button
                    theme="borderless"
                    size="small"
                    style={{ padding: 0 }}
                    onClick={() => navigate(`/executions/${id}`)}
                  >
                    <span className="sentriq-mono">{id.slice(0, 12)}...</span>
                  </Button>
                ),
              },
              { title: 'Attempt', dataIndex: 'attempt_number', width: 85, render: (n: number) => `#${n}` },
              {
                title: 'Worker',
                dataIndex: 'worker_type',
                width: 120,
                render: (w: string) => <Tag size="small">{w}</Tag>,
              },
              {
                title: 'Status',
                dataIndex: 'status',
                width: 120,
                render: (s) => <JobStatusTag status={s} />,
              },
              {
                title: 'Target Contacted',
                dataIndex: 'target_contacted',
                width: 145,
                render: (tc: boolean) => (
                  <Tag color={tc ? 'blue' : 'amber'} size="small">
                    {tc ? 'Target Contacted' : 'Pre-Target'}
                  </Tag>
                ),
              },
              {
                title: 'Queued At',
                dataIndex: 'queued_at',
                width: 170,
                render: (q: string) => new Date(q).toLocaleString(),
              },
              {
                title: 'Action',
                key: 'act',
                width: 150,
                render: (_, r) => (
                  <Button size="small" type="primary" onClick={() => navigate(`/executions/${r.id}`)}>
                    Live Monitor
                  </Button>
                ),
              },
            ]}
          />
        </StateView>
      </Card>
    </AppShell>
  );
}
