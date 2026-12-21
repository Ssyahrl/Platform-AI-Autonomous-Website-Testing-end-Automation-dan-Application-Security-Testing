import { Button, Card, Descriptions, Dropdown, Space, Table, Tag, Typography } from '@douyinfe/semi-ui';
import { useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import { AppShell } from '../components/AppShell';
import { PreviewNoticeModal } from '../components/PreviewNoticeModal';
import { PriorityTag, SeverityTag, VerdictTag } from '../components/StatusBadges';
import { demoDefects, demoReports, demoSecurityFindings, demoSourceAuditFindings } from '../services/mockData';

export function ReportDetailPage() {
  const { reportId } = useParams<{ reportId: string }>();
  const navigate = useNavigate();
  const [exportPreview, setExportPreview] = useState<{ format: string; note: string } | null>(null);

  const report = demoReports.find((r) => r.id === reportId) ?? demoReports[0];
  const defects = demoDefects.filter((d) => d.project_id === report.project_id);
  const secFindings = demoSecurityFindings.filter((f) => f.project_id === report.project_id);
  const srcFindings = demoSourceAuditFindings.filter((f) => f.project_id === report.project_id);

  return (
    <AppShell
      pageTitle={report.title}
      pageSubtitle="Consolidated report strictly separating Functional Defects, Security Findings, and Source-Code Audit Findings."
      headerActions={
        <Space>
          <Button onClick={() => navigate('/reports')}>Back</Button>
          <Dropdown
            trigger="click"
            render={
              <Dropdown.Menu>
                {(['markdown', 'json', 'html', 'pdf'] as const).map((fmt) => (
                  <Dropdown.Item
                    key={fmt}
                    onClick={() =>
                      setExportPreview({
                        format: fmt,
                        note:
                          fmt === 'pdf'
                            ? 'PDF format is rendered by an isolated Chromium container (--network=none, ADR-013).'
                            : `Export ${fmt.toUpperCase()} generated from GET /api/v1/reports/${report.id}/export?format=${fmt}.`,
                      })
                    }
                  >
                    Export {fmt.toUpperCase()}
                  </Dropdown.Item>
                ))}
              </Dropdown.Menu>
            }
          >
            <Button type="primary" theme="solid">Export Report</Button>
          </Dropdown>
        </Space>
      }
    >
      <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
        <Card title="Metadata & Executive Summary (Demo Data)">
          <Descriptions
            row
            data={[
              { key: 'Report ID', value: <span className="sentriq-mono">{report.id}</span> },
              { key: 'Executions Included', value: report.included_execution_ids.join(', ') },
              { key: 'Generated At', value: report.created_at },
            ]}
          />
          <Typography.Paragraph style={{ marginTop: 12, marginBottom: 0 }}>
            {report.executive_summary}
          </Typography.Paragraph>
        </Card>

        <Card title={`Section 1 — Functional Quality & Defects (${defects.length})`}>
          <Table
            rowKey="id"
            pagination={false}
            dataSource={defects}
            columns={[
              { title: 'Defect', dataIndex: 'title' },
              { title: 'Type', dataIndex: 'defect_type', render: (t: string) => <Tag size="small">{t}</Tag> },
              { title: 'Priority', dataIndex: 'priority', render: (p) => <PriorityTag priority={p} /> },
              { title: 'Recommendation', dataIndex: 'ai_recommendation' },
            ]}
          />
        </Card>

        <Card title={`Section 2 — Dynamic Security Posture (${secFindings.length})`}>
          <Table
            rowKey="id"
            pagination={false}
            dataSource={secFindings}
            columns={[
              { title: 'Vulnerability', dataIndex: 'title' },
              { title: 'Tool', dataIndex: 'tool_source' },
              { title: 'Severity', dataIndex: 'severity', render: (s) => <SeverityTag severity={s} /> },
              { title: 'Remediation', dataIndex: 'remediation' },
            ]}
          />
        </Card>

        <Card title={`Section 3 — Source-Code Audit Summary (${srcFindings.length})`}>
          <Table
            rowKey="id"
            pagination={false}
            dataSource={srcFindings}
            columns={[
              { title: 'Finding', dataIndex: 'title' },
              { title: 'Verdict', dataIndex: 'verdict', render: (v) => <VerdictTag verdict={v} /> },
              { title: 'Severity', dataIndex: 'severity', render: (s) => <SeverityTag severity={s} /> },
              { title: 'Location', key: 'loc', render: (_, r) => <span className="sentriq-mono">{r.file_path}:{r.line_start ?? '-'}</span> },
            ]}
          />
        </Card>
      </div>

      <PreviewNoticeModal
        visible={exportPreview !== null}
        title={`Preview Export (${exportPreview?.format.toUpperCase() ?? ''})`}
        actionSummary={exportPreview?.note ?? ''}
        payload={exportPreview}
        onClose={() => setExportPreview(null)}
      />
    </AppShell>
  );
}
