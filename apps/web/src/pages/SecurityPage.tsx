import { Banner, Button, Card, Form, Modal, Space, Table, Tag } from '@douyinfe/semi-ui';
import { useState } from 'react';
import { AppShell } from '../components/AppShell';
import { PreviewNoticeModal } from '../components/PreviewNoticeModal';
import { ApprovalStatusTag, SeverityTag } from '../components/StatusBadges';
import { demoApprovals, demoScopes, demoSecurityFindings, demoTargets, demoTestPlans } from '../services/mockData';

export function SecurityPage() {
  const [modalOpen, setModalOpen] = useState(false);
  const [preview, setPreview] = useState<unknown>(null);

  const securityPlans = demoTestPlans.filter((p) => p.module === 'security');

  return (
    <AppShell
      pageTitle="Security Testing"
      pageSubtitle="Dynamic Application Security Testing (OWASP ZAP & Nuclei) inside isolated containers with strict scope limits."
      headerActions={
        <Button type="primary" theme="solid" onClick={() => setModalOpen(true)}>
          + Create Security Scan Plan
        </Button>
      }
    >
      <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
        <Banner
          type="info"
          fullMode={false}
          description="Active scanning is only allowed when target_scopes.allow_active_scan = true and approved in Approval Center. Destructive exploits are prohibited."
        />

        <Card title="Dynamic Security Plans (Demo Data)">
          <Table
            rowKey="id"
            pagination={false}
            dataSource={securityPlans}
            columns={[
              { title: 'Plan Title', dataIndex: 'title' },
              {
                title: 'Mode',
                dataIndex: 'scan_mode',
                render: (m: string) => <Tag color={m === 'active' ? 'orange' : 'blue'} size="small">{m}</Tag>,
              },
              { title: 'Tools', dataIndex: 'tools', render: (t: string[]) => t.join(' + ') },
              {
                title: 'Approval',
                key: 'apr',
                render: (_, r) => {
                  const apr = demoApprovals.find((a) => a.test_plan_id === r.id);
                  return apr ? <ApprovalStatusTag status={apr.status} /> : <Tag size="small">Draft</Tag>;
                },
              },
            ]}
          />
        </Card>

        <Card title="Security Findings Summary (Demo Data)">
          <Table
            rowKey="id"
            pagination={false}
            dataSource={demoSecurityFindings}
            columns={[
              { title: 'Finding Title', dataIndex: 'title' },
              { title: 'Tool', dataIndex: 'tool_source' },
              { title: 'Severity', dataIndex: 'severity', render: (s) => <SeverityTag severity={s} /> },
              { title: 'Affected URL', dataIndex: 'affected_url', render: (u: string) => <span className="sentriq-mono">{u}</span> },
            ]}
          />
        </Card>
      </div>

      <Modal title="Create Dynamic Security Plan" visible={modalOpen} onCancel={() => setModalOpen(false)} footer={null} width={540}>
        <Form
          onSubmit={(vals: Record<string, unknown>) => {
            const scope = demoScopes[String(vals.target_id)];
            if (vals.scan_mode === 'active' && scope && !scope.allow_active_scan) {
              setPreview({
                blocked_by_scope: true,
                reason: '422 Unprocessable Entity: allow_active_scan=false on target_scopes for this target.',
                submitted: vals,
              });
              setModalOpen(false);
              return;
            }
            setModalOpen(false);
            setPreview(vals);
          }}
        >
          <Form.Select
            field="target_id"
            label="Target URL"
            rules={[{ required: true, message: 'Select a target URL' }]}
            optionList={demoTargets
              .filter((t) => t.target_type === 'web_url')
              .map((t) => ({ value: t.id, label: `${t.name} (active_scan=${demoScopes[t.id]?.allow_active_scan ? 'ON' : 'OFF'})` }))}
          />
          <Form.Input field="title" label="Security Plan Title" rules={[{ required: true, min: 3, message: 'Minimum 3 characters' }]} />
          <Form.Select
            field="scan_mode"
            label="Scan Mode"
            initValue="passive"
            optionList={[
              { value: 'passive', label: 'Passive Scan' },
              { value: 'active', label: 'Active Scan (Requires allow_active_scan=true)' },
            ]}
          />
          <Space style={{ marginTop: 12, width: '100%', justifyContent: 'flex-end' }}>
            <Button onClick={() => setModalOpen(false)}>Cancel</Button>
            <Button type="primary" theme="solid" htmlType="submit">Validate & Preview</Button>
          </Space>
        </Form>
      </Modal>

      <PreviewNoticeModal
        visible={preview !== null}
        title="Preview Security Plan"
        actionSummary="Frontend scope validation ran (including allow_active_scan guard)."
        payload={preview}
        onClose={() => setPreview(null)}
      />
    </AppShell>
  );
}
