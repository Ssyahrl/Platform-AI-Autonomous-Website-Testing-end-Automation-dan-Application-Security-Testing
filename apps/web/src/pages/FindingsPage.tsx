import { Banner, Button, Card, Input, Select, SideSheet, Space, TabPane, Table, Tabs, Tag, Typography } from '@douyinfe/semi-ui';
import { useQuery } from '@tanstack/react-query';
import { useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { AppShell } from '../components/AppShell';
import { DefectsPanel } from '../components/DefectsPanel';
import { StateView } from '../components/StateView';
import { SeverityTag, VerdictTag } from '../components/StatusBadges';
import { ApiClientError, sentriqApiClient } from '../services/apiClient';
import type { SecurityFinding, SourceAuditFinding } from '../types/api';

type SecurityOrAuditItem =
  | { kind: 'security'; item: SecurityFinding }
  | { kind: 'source_audit'; item: SourceAuditFinding };

function formatErr(err: unknown): string {
  if (err instanceof ApiClientError) {
    return `${err.code}: ${err.message}`;
  }
  if (err instanceof Error) {
    return err.message;
  }
  return 'Request failed.';
}

export function FindingsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const [tab, setTab] = useState<'defects' | 'security' | 'source_audit'>('defects');
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState('all');
  const [selected, setSelected] = useState<SecurityOrAuditItem | null>(null);

  const projectsQuery = useQuery({
    queryKey: ['projects', 'findings-picker'],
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

  const secQuery = useQuery({
    queryKey: ['security-findings', activeProject?.id],
    queryFn: () => sentriqApiClient.listSecurityFindings(activeProject!.id),
    enabled: Boolean(activeProject?.id) && tab === 'security',
  });

  const srcQuery = useQuery({
    queryKey: ['source-audit-findings', activeProject?.id],
    queryFn: () => sentriqApiClient.listSourceAuditFindings(activeProject!.id),
    enabled: Boolean(activeProject?.id) && tab === 'source_audit',
  });

  const secFindings = useMemo(
    () =>
      (secQuery.data?.items ?? []).filter((f) => {
        if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
        if (search && !f.title.toLowerCase().includes(search.toLowerCase())) return false;
        return true;
      }),
    [secQuery.data, search, severityFilter],
  );

  const srcFindings = useMemo(
    () =>
      (srcQuery.data?.items ?? []).filter((f) => {
        if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
        if (search && !f.title.toLowerCase().includes(search.toLowerCase())) return false;
        return true;
      }),
    [srcQuery.data, search, severityFilter],
  );

  const pageMode = projectsQuery.isPending
    ? 'loading'
    : projectsQuery.isError
      ? 'error'
      : projects.length === 0
        ? 'empty'
        : 'ready';

  return (
    <AppShell
      pageTitle="Findings"
      pageSubtitle="Strict separation of Functional Defects, Dynamic Security Findings, and Source-Code Audit Findings (PRD v5 AC-016)."
      showDemoBanner={false}
      headerActions={
        projects.length > 0 ? (
          <Select
            aria-label="Select project for findings"
            value={activeProject?.id}
            onChange={(val) => setSearchParams({ project_id: String(val) })}
            style={{ width: 240 }}
            optionList={projects.map((p) => ({ value: p.id, label: p.name }))}
          />
        ) : undefined
      }
    >
      <StateView
        mode={pageMode}
        emptyTitle="No projects found"
        emptyDescription="Create a project first to view functional defects and security findings."
        errorTitle="Failed to load projects"
        errorDescription={formatErr(projectsQuery.error)}
        onRetry={() => void projectsQuery.refetch()}
      >
        {activeProject && (
          <Card>
            <Tabs activeKey={tab} onChange={(k) => setTab(k as 'defects' | 'security' | 'source_audit')}>
              <TabPane tab="Functional Defects" itemKey="defects">
                <DefectsPanel
                  projectId={activeProject.id}
                  projectArchived={activeProject.status === 'archived'}
                />
              </TabPane>

              <TabPane tab={`Security Findings (${secFindings.length})`} itemKey="security">
                <Space wrap style={{ marginBottom: 14 }}>
                  <Input
                    placeholder="Search finding title..."
                    value={search}
                    onChange={(v) => setSearch(v)}
                    showClear
                    style={{ width: 260 }}
                  />
                  <Select
                    value={severityFilter}
                    onChange={(v) => setSeverityFilter(String(v))}
                    style={{ width: 170 }}
                    optionList={[
                      { value: 'all', label: 'All Severities' },
                      { value: 'Critical', label: 'Critical' },
                      { value: 'High', label: 'High' },
                      { value: 'Medium', label: 'Medium' },
                      { value: 'Low', label: 'Low' },
                      { value: 'Informational', label: 'Informational' },
                    ]}
                  />
                </Space>
                <StateView
                  mode={
                    secQuery.isPending
                      ? 'loading'
                      : secQuery.isError
                        ? 'error'
                        : secFindings.length === 0
                          ? 'empty'
                          : 'ready'
                  }
                  emptyTitle="No dynamic security findings"
                  emptyDescription="Dynamic ZAP and Nuclei findings will appear here once security scans run."
                  errorTitle="Failed to load security findings"
                  errorDescription={formatErr(secQuery.error)}
                  onRetry={() => void secQuery.refetch()}
                >
                  <Table
                    rowKey="id"
                    pagination={false}
                    tableLayout="fixed"
                    dataSource={secFindings}
                    columns={[
                      { title: 'Vulnerability', dataIndex: 'title', width: '25%' },
                      { title: 'Tool', dataIndex: 'tool_source', width: 110, render: (t: string) => <Tag size="small">{t}</Tag> },
                      { title: 'Severity', dataIndex: 'severity', width: 105, render: (s) => <SeverityTag severity={s} /> },
                      { title: 'Confidence', dataIndex: 'confidence', width: 105 },
                      { title: 'Endpoint', dataIndex: 'affected_url', width: '32%', render: (u: string) => <span className="sentriq-mono sentriq-break">{u}</span> },
                      {
                        title: 'Actions',
                        key: 'act',
                        width: 90,
                        render: (_, r) => (
                          <Button size="small" onClick={() => setSelected({ kind: 'security', item: r })}>
                            Details
                          </Button>
                        ),
                      },
                    ]}
                  />
                </StateView>
              </TabPane>

              <TabPane tab={`Source-Code Audit (${srcFindings.length})`} itemKey="source_audit">
                <Space wrap style={{ marginBottom: 14 }}>
                  <Input
                    placeholder="Search finding title..."
                    value={search}
                    onChange={(v) => setSearch(v)}
                    showClear
                    style={{ width: 260 }}
                  />
                  <Select
                    value={severityFilter}
                    onChange={(v) => setSeverityFilter(String(v))}
                    style={{ width: 170 }}
                    optionList={[
                      { value: 'all', label: 'All Severities' },
                      { value: 'Critical', label: 'Critical' },
                      { value: 'High', label: 'High' },
                      { value: 'Medium', label: 'Medium' },
                      { value: 'Low', label: 'Low' },
                      { value: 'Informational', label: 'Informational' },
                    ]}
                  />
                </Space>
                <StateView
                  mode={
                    srcQuery.isPending
                      ? 'loading'
                      : srcQuery.isError
                        ? 'error'
                        : srcFindings.length === 0
                          ? 'empty'
                          : 'ready'
                  }
                  emptyTitle="No source audit findings"
                  emptyDescription="Repository static analysis findings appear here once source audit scans complete."
                  errorTitle="Failed to load source audit findings"
                  errorDescription={formatErr(srcQuery.error)}
                  onRetry={() => void srcQuery.refetch()}
                >
                  <Table
                    rowKey="id"
                    pagination={false}
                    tableLayout="fixed"
                    dataSource={srcFindings}
                    columns={[
                      { title: 'Finding', dataIndex: 'title', width: '32%' },
                      { title: 'Verdict', dataIndex: 'verdict', width: 120, render: (v) => <VerdictTag verdict={v} /> },
                      { title: 'Severity', dataIndex: 'severity', width: 105, render: (s) => <SeverityTag severity={s} /> },
                      { title: 'File & Line', key: 'loc', width: '32%', render: (_, r) => <span className="sentriq-mono sentriq-break">{r.file_path}:{r.line_start ?? '-'}</span> },
                      {
                        title: 'Actions',
                        key: 'act',
                        width: 90,
                        render: (_, r) => (
                          <Button size="small" onClick={() => setSelected({ kind: 'source_audit', item: r })}>
                            Details
                          </Button>
                        ),
                      },
                    ]}
                  />
                </StateView>
              </TabPane>
            </Tabs>
          </Card>
        )}
      </StateView>

      <SideSheet
        title="Finding Details"
        visible={selected !== null}
        onCancel={() => setSelected(null)}
        width={520}
      >
        {selected && (
          <Space vertical align="start" style={{ width: '100%' }}>
            <Banner type="info" fullMode={false} description="Read-only verified scanner finding snapshot." />
            <Typography.Title heading={5}>{selected.item.title}</Typography.Title>
            <pre
              className="sentriq-mono"
              style={{ width: '100%', background: 'var(--sentriq-bg-subtle)', padding: 12, borderRadius: 6, fontSize: 12, overflowX: 'auto' }}
            >
              {JSON.stringify(selected.item, null, 2)}
            </pre>
          </Space>
        )}
      </SideSheet>
    </AppShell>
  );
}
