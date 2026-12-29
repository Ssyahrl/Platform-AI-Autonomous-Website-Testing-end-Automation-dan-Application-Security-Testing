import { Banner, Button, Card, Descriptions, Dropdown, Empty, Space, Spin, Typography } from '@douyinfe/semi-ui';
import { useCallback, useEffect, useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import { AppShell } from '../components/AppShell';
import { sentriqApiClient as apiClient } from '../services/apiClient';
import type { Report } from '../types/api';

export function ReportDetailPage() {
  const { reportId } = useParams<{ reportId: string }>();
  const navigate = useNavigate();
  const [report, setReport] = useState<Report | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [exportNote, setExportNote] = useState<string | null>(null);

  const loadReport = useCallback(async () => {
    if (!reportId) return;
    setLoading(true);
    setError(null);
    try {
      const data = await apiClient.getReport(reportId);
      setReport(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load report.');
    } finally {
      setLoading(false);
    }
  }, [reportId]);

  useEffect(() => {
    void loadReport();
  }, [loadReport]);

  const handleExport = (fmt: 'markdown' | 'json' | 'html' | 'pdf') => {
    if (!report) return;
    setExportNote(null);
    window.open(`/api/v1/reports/${encodeURIComponent(report.id)}/export?format=${fmt}`, '_blank', 'noopener,noreferrer');
  };

  return (
    <AppShell
      pageTitle={report?.title ?? 'Report Detail'}
      pageSubtitle="Live consolidated report strictly separating Functional Defects, Dynamic Security Findings, and Source-Code Audit Findings."
      showDemoBanner={false}
      headerActions={
        <Space>
          <Button onClick={() => navigate('/reports')}>Back</Button>
          <Dropdown
            trigger="click"
            render={
              <Dropdown.Menu>
                <Dropdown.Item onClick={() => handleExport('markdown')}>Export MARKDOWN</Dropdown.Item>
                <Dropdown.Item onClick={() => handleExport('json')}>Export JSON</Dropdown.Item>
                <Dropdown.Item onClick={() => handleExport('html')}>Export HTML</Dropdown.Item>
                <Dropdown.Item onClick={() => handleExport('pdf')}>
                  Export PDF (--network=none)
                </Dropdown.Item>
              </Dropdown.Menu>
            }
          >
            <Button type="primary" theme="solid" disabled={!report}>Export Report</Button>
          </Dropdown>
        </Space>
      }
    >
      <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
        {error && <Banner type="danger" fullMode={false} description={error} />}
        {exportNote && <Banner type="info" fullMode={false} description={exportNote} />}
        {loading ? (
          <Card><div style={{ padding: 24, textAlign: 'center' }}><Spin /></div></Card>
        ) : !report ? (
          <Card><Empty description="Report not found." /></Card>
        ) : (
          <Card title="Metadata & Executive Summary">
            <Descriptions
              row
              data={[
                { key: 'Report ID', value: <span className="sentriq-mono">{report.id}</span> },
                { key: 'Project ID', value: <span className="sentriq-mono">{report.project_id}</span> },
                { key: 'Executions Included', value: (report.included_execution_ids ?? []).join(', ') || '-' },
                { key: 'Generated At', value: report.created_at ? new Date(report.created_at).toLocaleString() : '-' },
              ]}
            />
            <Typography.Paragraph style={{ marginTop: 12, marginBottom: 0 }}>
              {report.executive_summary || 'No executive summary recorded.'}
            </Typography.Paragraph>
          </Card>
        )}
      </div>
    </AppShell>
  );
}
