import { Button, Card, Form, Modal, Space, Table, Tag } from '@douyinfe/semi-ui';
import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { AppShell } from '../components/AppShell';
import { PreviewNoticeModal } from '../components/PreviewNoticeModal';
import { demoExecutions, demoProjects, demoReports } from '../services/mockData';

export function ReportsPage() {
  const navigate = useNavigate();
  const [modalOpen, setModalOpen] = useState(false);
  const [previewPayload, setPreviewPayload] = useState<unknown>(null);

  return (
    <AppShell
      pageTitle="Reports"
      pageSubtitle="Consolidated cross-module reports (Automation, Dynamic Security, Source Audit) strictly separating defects and vulnerabilities."
      headerActions={
        <Button type="primary" theme="solid" onClick={() => setModalOpen(true)}>
          + Generate Report
        </Button>
      }
    >
      <Card title="Reports List (Demo Data)">
        <Table
          rowKey="id"
          pagination={false}
          dataSource={demoReports}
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
              title: 'Project',
              dataIndex: 'project_id',
              render: (pid: string) => demoProjects.find((p) => p.id === pid)?.name ?? pid,
            },
            {
              title: 'Executions',
              dataIndex: 'included_execution_ids',
              render: (ids: string[]) => <Tag size="small">{ids.length} executions</Tag>,
            },
            { title: 'Created At', dataIndex: 'created_at' },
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
      </Card>

      <Modal title="Generate Consolidated Report" visible={modalOpen} onCancel={() => setModalOpen(false)} footer={null} width={520}>
        <Form
          onSubmit={(vals) => {
            setModalOpen(false);
            setPreviewPayload(vals);
          }}
        >
          <Form.Select
            field="project_id"
            label="Project"
            rules={[{ required: true, message: 'Select a project' }]}
            optionList={demoProjects.map((p) => ({ value: p.id, label: p.name }))}
          />
          <Form.Input field="title" label="Report Title" rules={[{ required: true, min: 3, message: 'Minimum 3 characters' }]} />
          <Form.Select
            field="included_execution_ids"
            label="Included Execution Jobs"
            multiple
            rules={[{ required: true, message: 'Select at least 1 execution' }]}
            optionList={demoExecutions.map((e) => ({ value: e.id, label: `${e.id} (${e.module})` }))}
          />
          <Space style={{ marginTop: 12, width: '100%', justifyContent: 'flex-end' }}>
            <Button onClick={() => setModalOpen(false)}>Cancel</Button>
            <Button type="primary" theme="solid" htmlType="submit">Preview Generate Report</Button>
          </Space>
        </Form>
      </Modal>

      <PreviewNoticeModal
        visible={previewPayload !== null}
        title="Preview Consolidated Report Generation"
        actionSummary="Report input validation succeeded."
        payload={previewPayload}
        onClose={() => setPreviewPayload(null)}
      />
    </AppShell>
  );
}
