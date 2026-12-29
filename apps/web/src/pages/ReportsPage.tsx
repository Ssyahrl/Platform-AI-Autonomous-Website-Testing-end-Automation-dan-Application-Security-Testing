import { Banner, Button, Card, Empty, Form, Modal, Select, Space, Spin, Table, Tag } from '@douyinfe/semi-ui';
import { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { AppShell } from '../components/AppShell';
import { sentriqApiClient as apiClient } from '../services/apiClient';
import type { ExecutionJob, Project, Report } from '../types/api';

export function ReportsPage() {
  const navigate = useNavigate();
  const [projects, setProjects] = useState<Project[]>([]);
  const [selectedProjectId, setSelectedProjectId] = useState<string>('');
  const [reports, setReports] = useState<Report[]>([]);
  const [executions, setExecutions] = useState<ExecutionJob[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [modalOpen, setModalOpen] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const loadProjects = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiClient.listProjects();
      const items = res.items ?? [];
      setProjects(items);
      if (items.length > 0 && !selectedProjectId) {
        setSelectedProjectId(items[0].id);
      } else if (items.length === 0) {
        setLoading(false);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load projects.');
      setLoading(false);
    }
  }, [selectedProjectId]);

  const loadProjectReports = useCallback(async () => {
    if (!selectedProjectId) return;
    setLoading(true);
    setError(null);
    try {
      const [repRes, execRes] = await Promise.all([
        apiClient.listReports(selectedProjectId),
        apiClient.listExecutions({ project_id: selectedProjectId, limit: 50 }),
      ]);
      setReports(repRes.items ?? []);
      setExecutions(execRes.items ?? []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load reports.');
    } finally {
      setLoading(false);
    }
  }, [selectedProjectId]);

  useEffect(() => {
    void loadProjects();
  }, [loadProjects]);

  useEffect(() => {
    void loadProjectReports();
  }, [loadProjectReports]);

  return (
    <AppShell
      pageTitle="Reports"
      pageSubtitle="Live consolidated cross-module reports strictly separating functional defects, dynamic security findings, and source audit findings."
      showDemoBanner={false}
      headerActions={
        <Space>
          <Select
            aria-label="Select Project"
            placeholder="Select Project"
            style={{ width: 220 }}
            value={selectedProjectId || undefined}
            onChange={(v) => setSelectedProjectId(String(v || ''))}
            optionList={projects.map((p) => ({ value: p.id, label: p.name }))}
          />
          <Button type="primary" theme="solid" disabled={!selectedProjectId} onClick={() => { setSubmitError(null); setModalOpen(true); }}>
            + Generate Report
          </Button>
        </Space>
      }
    >
      <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
        {error && <Banner type="danger" fullMode={false} description={error} />}
        <Card title="Consolidated Reports" headerExtraContent={<Button size="small" onClick={() => void loadProjectReports()}>Refresh</Button>}>
          {loading ? (
            <div style={{ padding: 24, textAlign: 'center' }}><Spin /></div>
          ) : reports.length === 0 ? (
            <Empty description="No consolidated reports generated for this project yet." />
          ) : (
            <Table
              rowKey="id"
              pagination={false}
              dataSource={reports}
              columns={[
                {
                  title: 'Report Title',
                  dataIndex: 'title',
                  render: (t: string, r) => (
                    <Button theme="borderless" size="small" onClick={() => navigate(`/reports/${r.id}`)}>
                      {t}
                    </Button>
                  ),
                },
                {
                  title: 'Executions',
                  dataIndex: 'included_execution_ids',
                  render: (ids: string[]) => <Tag size="small">{(ids ?? []).length} executions</Tag>,
                },
                { title: 'Created At', dataIndex: 'created_at', render: (v: string) => v ? new Date(v).toLocaleString() : '-' },
                {
                  title: 'Action',
                  key: 'act',
                  render: (_, r) => (
                    <Button size="small" onClick={() => navigate(`/reports/${r.id}`)}>
                      Open Report Detail
                    </Button>
                  ),
                },
              ]}
            />
          )}
        </Card>
      </div>

      <Modal title="Generate Consolidated Report" visible={modalOpen} onCancel={() => setModalOpen(false)} footer={null} width={520}>
        {submitError && <Banner type="danger" fullMode={false} description={submitError} style={{ marginBottom: 12 }} />}
        <Form
          onSubmit={async (vals: Record<string, unknown>) => {
            setSubmitError(null);
            try {
              const title = String(vals.title ?? '').trim();
              const execIDs = Array.isArray(vals.included_execution_ids) ? (vals.included_execution_ids as string[]) : [];
              await apiClient.createReport(selectedProjectId, {
                title,
                included_execution_ids: execIDs,
              });
              setModalOpen(false);
              await loadProjectReports();
            } catch (err) {
              setSubmitError(err instanceof Error ? err.message : 'Failed to generate report.');
            }
          }}
        >
          <Form.Input field="title" label="Report Title" rules={[{ required: true, min: 3, message: 'Minimum 3 characters' }]} />
          <Form.Select
            field="included_execution_ids"
            label="Included Execution Jobs (optional)"
            multiple
            optionList={executions.map((e) => ({ value: e.id, label: `${e.id.slice(0, 8)} (${e.module}/${e.worker_type} · ${e.status})` }))}
          />
          <Space style={{ marginTop: 12, width: '100%', justifyContent: 'flex-end' }}>
            <Button onClick={() => setModalOpen(false)}>Cancel</Button>
            <Button type="primary" theme="solid" htmlType="submit">Generate Report</Button>
          </Space>
        </Form>
      </Modal>
    </AppShell>
  );
}
