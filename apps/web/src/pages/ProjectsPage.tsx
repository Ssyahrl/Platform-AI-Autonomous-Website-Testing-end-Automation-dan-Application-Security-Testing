import { Banner, Button, Card, Form, Input, Modal, Select, Space, Table, Tag, Typography } from '@douyinfe/semi-ui';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { AppShell } from '../components/AppShell';
import { StateView } from '../components/StateView';
import { ApiClientError, sentriqApiClient } from '../services/apiClient';
import type { Project } from '../types/api';

function formatApiError(err: unknown, fallback: string): string {
  if (err instanceof ApiClientError) {
    return err.message || fallback;
  }
  return fallback;
}

export function ProjectsPage() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | 'active' | 'archived'>('all');
  const [createOpen, setCreateOpen] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  const queryParam = statusFilter === 'all' ? '?page=1&limit=100' : `?page=1&limit=100&status=${statusFilter}`;
  const projectsQuery = useQuery({
    queryKey: ['projects', statusFilter],
    queryFn: () => sentriqApiClient.listProjects(queryParam),
    retry: false,
  });

  const filtered = useMemo(() => {
    const items: Project[] = projectsQuery.data?.items ?? [];
    if (!search.trim()) return items;
    const q = search.toLowerCase();
    return items.filter(
      (p) => p.name.toLowerCase().includes(q) || p.description.toLowerCase().includes(q),
    );
  }, [projectsQuery.data, search]);

  const handleCreateProject = async (values: Record<string, unknown>) => {
    setActionError(null);
    setSubmitting(true);
    try {
      const created = await sentriqApiClient.createProject({
        name: String(values.name ?? '').trim(),
        description: String(values.description ?? ''),
      });
      setCreateOpen(false);
      await queryClient.invalidateQueries({ queryKey: ['projects'] });
      navigate(`/projects/${created.id}`);
    } catch (err) {
      setActionError(formatApiError(err, 'Failed to create project.'));
    } finally {
      setSubmitting(false);
    }
  };

  const handleArchiveProject = async (projectId: string) => {
    setActionError(null);
    try {
      await sentriqApiClient.archiveProject(projectId);
      await queryClient.invalidateQueries({ queryKey: ['projects'] });
    } catch (err) {
      setActionError(formatApiError(err, 'Failed to archive project.'));
    }
  };

  const viewMode = projectsQuery.isLoading
    ? 'loading'
    : projectsQuery.isError
      ? 'error'
      : filtered.length === 0
        ? 'empty'
        : 'ready';

  return (
    <AppShell
      pageTitle="Projects"
      pageSubtitle="Manage QA Engineer testing projects (Live API — isolated per account owner)."
      showDemoBanner={false}
      headerActions={
        <Button type="primary" theme="solid" onClick={() => setCreateOpen(true)}>
          + Create New Project
        </Button>
      }
    >
      <Card>
        {actionError && (
          <Banner
            type="danger"
            fullMode={false}
            style={{ marginBottom: 14 }}
            description={actionError}
            onClose={() => setActionError(null)}
          />
        )}

        <Space wrap style={{ marginBottom: 16 }}>
          <Input
            placeholder="Search project name or description..."
            value={search}
            onChange={(val) => setSearch(val)}
            showClear
            style={{ width: 280 }}
          />
          <Select
            value={statusFilter}
            onChange={(val) => setStatusFilter(val as 'all' | 'active' | 'archived')}
            style={{ width: 160 }}
            optionList={[
              { value: 'all', label: 'All Statuses' },
              { value: 'active', label: 'Active' },
              { value: 'archived', label: 'Archived' },
            ]}
          />
        </Space>

        <StateView
          mode={viewMode}
          emptyTitle="No projects yet"
          emptyDescription="Create a new project to register target websites, GitHub repositories, test accounts, and OTP sandbox providers."
          errorTitle="Failed to load project list"
          errorDescription={formatApiError(projectsQuery.error, 'Unable to connect to SENTRIQ Control Plane.')}
          onRetry={() => void projectsQuery.refetch()}
        >
          <Table
            rowKey="id"
            dataSource={filtered}
            pagination={false}
            tableLayout="fixed"
            columns={[
              {
                title: 'Project Name',
                dataIndex: 'name',
                width: '46%',
                render: (name: string, row) => (
                  <div style={{ minWidth: 0 }}>
                    <Button
                      theme="borderless"
                      style={{ padding: 0, fontWeight: 600, height: 'auto', textAlign: 'left', whiteSpace: 'normal' }}
                      onClick={() => navigate(`/projects/${row.id}`)}
                    >
                      {name}
                    </Button>
                    <Typography.Text type="tertiary" size="small" style={{ display: 'block', whiteSpace: 'normal' }}>
                      {row.description || 'No description'}
                    </Typography.Text>
                  </div>
                ),
              },
              {
                title: 'Status',
                dataIndex: 'status',
                width: 110,
                render: (s: string) => (
                  <Tag color={s === 'active' ? 'green' : 'grey'} size="small">
                    {s}
                  </Tag>
                ),
              },
              {
                title: 'Created',
                dataIndex: 'created_at',
                width: 180,
                render: (ts: string) => <span className="sentriq-mono">{ts.slice(0, 10)}</span>,
              },
              {
                title: 'Actions',
                key: 'actions',
                width: 200,
                render: (_, row) => (
                  <Space>
                    <Button size="small" onClick={() => navigate(`/projects/${row.id}`)}>
                      Open Details
                    </Button>
                    {row.status === 'active' && (
                      <Button size="small" type="tertiary" onClick={() => void handleArchiveProject(row.id)}>
                        Archive
                      </Button>
                    )}
                  </Space>
                ),
              },
            ]}
          />
        </StateView>
      </Card>

      <Modal
        title="Create New Testing Project"
        visible={createOpen}
        onCancel={() => setCreateOpen(false)}
        footer={null}
        width={520}
      >
        <Form onSubmit={(vals) => void handleCreateProject(vals)}>
          <Form.Input
            field="name"
            label="Project Name"
            placeholder="Example: Payment Gateway Staging"
            rules={[
              { required: true, message: 'Project name is required' },
              { min: 3, max: 150, message: 'Name must be 3–150 characters' },
            ]}
          />
          <Form.TextArea
            field="description"
            label="Description"
            placeholder="Functional scope, security scope, and target repository"
          />
          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 12 }}>
            <Button onClick={() => setCreateOpen(false)}>Cancel</Button>
            <Button type="primary" theme="solid" htmlType="submit" loading={submitting}>
              Save Project
            </Button>
          </div>
        </Form>
      </Modal>
    </AppShell>
  );
}
