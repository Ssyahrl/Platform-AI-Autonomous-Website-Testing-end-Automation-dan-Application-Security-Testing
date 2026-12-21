import { Banner, Button, Card, Form, Modal, Space, Table, Tag } from '@douyinfe/semi-ui';
import { useState } from 'react';
import { AppShell } from '../components/AppShell';
import { PreviewNoticeModal } from '../components/PreviewNoticeModal';
import { SeverityTag, VerdictTag } from '../components/StatusBadges';
import { demoSourceAuditFindings, demoTargets, demoTestPlans } from '../services/mockData';

export function SourceAuditPage() {
  const [modalOpen, setModalOpen] = useState(false);
  const [preview, setPreview] = useState<unknown>(null);

  const auditPlans = demoTestPlans.filter((p) => p.module === 'source_audit');

  return (
    <AppShell
      pageTitle="Source Code Audit"
      pageSubtitle="Audit repository GitHub read-only (Gitleaks + Semgrep + Hybrid AI 6-fase mengacu Cloudflare Security Audit Skill)."
      headerActions={
        <Button type="primary" theme="solid" onClick={() => setModalOpen(true)}>
          + Create Audit Plan
        </Button>
      }
    >
      <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
        <Banner
          type="info"
          fullMode={false}
          description="Locked repository limits: max archive 100 MB, max extracted 250 MB, max 15,000 files, read-only retrieval, zero target code execution. Findings without concrete evidence are marked needs_validation with no severity."
        />

        <Card title="Source Audit Plans (Demo Data)">
          <Table
            rowKey="id"
            pagination={false}
            dataSource={auditPlans}
            columns={[
              { title: 'Plan Title', dataIndex: 'title' },
              { title: 'Analyzers', dataIndex: 'tools', render: (t: string[]) => t.map((x) => <Tag key={x} size="small" style={{ marginRight: 4 }}>{x}</Tag>) },
              { title: 'Plan Hash', dataIndex: 'plan_hash', render: (h: string) => <span className="sentriq-mono">{h.slice(0, 16)}...</span> },
            ]}
          />
        </Card>

        <Card title="Repository Audit Findings (Demo Data)">
          <Table
            rowKey="id"
            pagination={false}
            dataSource={demoSourceAuditFindings}
            columns={[
              { title: 'Title', dataIndex: 'title' },
              { title: 'Verdict', dataIndex: 'verdict', render: (v) => <VerdictTag verdict={v} /> },
              { title: 'Severity', dataIndex: 'severity', render: (s) => <SeverityTag severity={s} /> },
              { title: 'File Location', key: 'loc', render: (_, r) => <span className="sentriq-mono">{r.file_path}:{r.line_start ?? '-'}</span> },
              { title: 'Analyzer', dataIndex: 'analyzer_source' },
            ]}
          />
        </Card>
      </div>

      <Modal title="Create Source-Code Audit Plan" visible={modalOpen} onCancel={() => setModalOpen(false)} footer={null} width={540}>
        <Form
          onSubmit={(vals) => {
            setModalOpen(false);
            setPreview(vals);
          }}
        >
          <Form.Select
            field="target_id"
            label="Target GitHub Repository"
            rules={[{ required: true, message: 'Select a target repository' }]}
            optionList={demoTargets
              .filter((t) => t.target_type === 'github_repo')
              .map((t) => ({ value: t.id, label: `${t.name} (${t.repo_url})` }))}
          />
          <Form.Input field="title" label="Audit Plan Title" rules={[{ required: true, min: 3, message: 'Minimum 3 characters' }]} />
          <Form.Input
            field="commit_sha"
            label="Pinned Commit SHA (40 hex)"
            placeholder="0123456789abcdef0123456789abcdef01234567"
            rules={[{ pattern: /^[a-f0-9]{40}$/, message: 'Must be a 40-char hex SHA-1 commit' }]}
          />
          <Space style={{ marginTop: 12, width: '100%', justifyContent: 'flex-end' }}>
            <Button onClick={() => setModalOpen(false)}>Cancel</Button>
            <Button type="primary" theme="solid" htmlType="submit">Preview Audit Plan</Button>
          </Space>
        </Form>
      </Modal>

      <PreviewNoticeModal
        visible={preview !== null}
        title="Preview Source Audit Plan"
        actionSummary="Commit SHA and repository target validation succeeded."
        payload={preview}
        onClose={() => setPreview(null)}
      />
    </AppShell>
  );
}
