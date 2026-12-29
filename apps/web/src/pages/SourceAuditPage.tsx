import { Banner, Button, Card, Descriptions, Empty, Form, Modal, Select, Space, Spin, Table, Tag, Typography } from '@douyinfe/semi-ui';
import { useCallback, useEffect, useState } from 'react';
import { AppShell } from '../components/AppShell';
import { GitHubIntegrationPanel } from '../components/GitHubIntegrationPanel';
import { SeverityTag, VerdictTag } from '../components/StatusBadges';
import { sentriqApiClient as apiClient, type SourceAuditCodeContext } from '../services/apiClient';
import type { ExecutionJob, Project, ProjectTarget as Target, SourceAuditFinding, TestPlan } from '../types/api';

export function SourceAuditPage() {
  const [projects, setProjects] = useState<Project[]>([]);
  const [selectedProjectId, setSelectedProjectId] = useState<string>('');
  const [targets, setTargets] = useState<Target[]>([]);
  const [plans, setPlans] = useState<TestPlan[]>([]);
  const [executions, setExecutions] = useState<ExecutionJob[]>([]);
  const [executionsError, setExecutionsError] = useState<string | null>(null);
  const [findings, setFindings] = useState<SourceAuditFinding[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedFinding, setSelectedFinding] = useState<SourceAuditFinding | null>(null);
  const [reviewLoading, setReviewLoading] = useState(false);
  const [reviewError, setReviewError] = useState<string | null>(null);
  const [reviewResult, setReviewResult] = useState<{
    verdict: string;
    severity?: string | null;
    rationale: string;
    model_used?: string;
    path_line_verified?: boolean;
    deterministic_fallback: boolean;
    fallback_reason?: string;
    code_context?: SourceAuditCodeContext;
  } | null>(null);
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
      setError(err instanceof Error ? err.message : 'Failed to load projects (check authentication).');
      setLoading(false);
    }
  }, [selectedProjectId]);

  const loadProjectData = useCallback(async () => {
    if (!selectedProjectId) return;
    setLoading(true);
    setError(null);
    setExecutionsError(null);
    try {
      const [tgtRes, planRes, findRes, execRes] = await Promise.all([
        apiClient.listTargets(selectedProjectId),
        apiClient.listTestPlans(selectedProjectId),
        apiClient.listSourceAuditFindings(selectedProjectId),
        apiClient.listExecutions({ project_id: selectedProjectId, module: 'source_audit', limit: 20 }).catch((err: unknown) => {
          setExecutionsError(err instanceof Error ? err.message : 'Failed to load source audit executions.');
          return { items: [] as ExecutionJob[] };
        }),
      ]);
      setTargets(tgtRes.items ?? []);
      setPlans((planRes.items ?? []).filter((p) => p.module === 'source_audit'));
      setFindings(findRes.items ?? []);
      setExecutions(execRes.items ?? []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load source audit data.');
    } finally {
      setLoading(false);
    }
  }, [selectedProjectId]);

  useEffect(() => {
    void loadProjects();
  }, [loadProjects]);

  useEffect(() => {
    void loadProjectData();
  }, [loadProjectData]);

  const repoTargets = targets.filter((t) => t.target_type === 'github_repo');

  return (
    <AppShell
      pageTitle="Source Code Audit"
      pageSubtitle="Read-only offline Gitleaks & Semgrep source audit with SHA-256-pinned rulesets and zero secret leakage."
      showDemoBanner={false}
      headerActions={
        <Space>
          <Select
            placeholder="Select Project"
            style={{ width: 220 }}
            value={selectedProjectId || undefined}
            onChange={(v) => setSelectedProjectId(String(v || ''))}
            optionList={projects.map((p) => ({ value: p.id, label: p.name }))}
          />
          <Button type="primary" theme="solid" disabled={!selectedProjectId} onClick={() => { setSubmitError(null); setModalOpen(true); }}>
            + Create Audit Plan
          </Button>
        </Space>
      }
    >
      <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
        <Banner
          type="info"
          fullMode={false}
          description="Read-only repository mount, --network none worker isolation, pinned rulesets, max archive 100 MB / 250 MB extracted / 15,000 files. Unvalidated findings stay needs_validation with no severity assigned."
        />

        {error && <Banner type="danger" fullMode={false} description={error} />}

        <GitHubIntegrationPanel projectId={selectedProjectId} onRepositoryAssociated={() => void loadProjectData()} />

        <Card title="Source Audit Plans" loading={loading}>
          {plans.length === 0 ? (
            <Empty description="No source audit plans created for this project yet." />
          ) : (
            <Table
              rowKey="id"
              pagination={false}
              dataSource={plans}
              columns={[
                { title: 'Plan Title', dataIndex: 'title' },
                { title: 'Analyzers', dataIndex: 'tools', render: (t: string[]) => (t ?? []).map((x) => <Tag key={x} size="small" style={{ marginRight: 4 }}>{x}</Tag>) },
                { title: 'Plan Hash', dataIndex: 'plan_hash', render: (h: string) => <span className="sentriq-mono">{h ? `${h.slice(0, 16)}...` : '-'}</span> },
                { title: 'Status', dataIndex: 'status', render: (s: string) => <Tag size="small">{s}</Tag> },
              ]}
            />
          )}
        </Card>

        <Card
          title="Source Audit Executions"
          loading={loading}
          headerExtraContent={<Button size="small" disabled={!selectedProjectId} onClick={() => void loadProjectData()}>Refresh</Button>}
        >
          {executionsError && <Banner type="warning" fullMode={false} description={executionsError} style={{ marginBottom: 12 }} />}
          {executions.length === 0 ? (
            <Empty description="No source audit executions recorded for this project yet." />
          ) : (
            <Table
              rowKey="id"
              pagination={false}
              dataSource={executions}
              columns={[
                { title: 'Worker', dataIndex: 'worker_type', render: (wt: string) => <Tag size="small" color="purple">{String(wt).toUpperCase()}</Tag> },
                {
                  title: 'Status',
                  dataIndex: 'status',
                  render: (st: string) => (
                    <Tag size="small" color={st === 'Completed' ? 'green' : st === 'Running' || st === 'Queued' ? 'blue' : st === 'Cancelled' ? 'grey' : 'red'}>
                      {st}
                    </Tag>
                  ),
                },
                { title: 'Attempt', dataIndex: 'attempt_number' },
                { title: 'Failure / Error', render: (_, r) => r.error_message || r.failure_classification || '-' },
                { title: 'Queued At', dataIndex: 'queued_at', render: (v: string) => (v ? new Date(v).toLocaleString() : '-') },
              ]}
            />
          )}
        </Card>

        <Card title="Repository Audit Findings" headerExtraContent={<Button onClick={() => void loadProjectData()}>Refresh</Button>}>
          {loading ? (
            <div style={{ padding: 24, textAlign: 'center' }}><Spin /></div>
          ) : findings.length === 0 ? (
            <Empty description="No source audit findings recorded yet." />
          ) : (
            <Table
              rowKey="id"
              pagination={{ pageSize: 20 }}
              dataSource={findings}
              columns={[
                { title: 'Title', dataIndex: 'title' },
                { title: 'Verdict', dataIndex: 'verdict', render: (v) => <VerdictTag verdict={v} /> },
                { title: 'Severity', dataIndex: 'severity', render: (s) => <SeverityTag severity={s} /> },
                { title: 'File Location', key: 'loc', render: (_, r) => <span className="sentriq-mono">{r.file_path}:{r.line_start ?? '-'}</span> },
                {
                  title: 'Analyzer',
                  dataIndex: 'analyzer_source',
                  render: (a: string) => (
                    <Tag size="small" color={a === 'sca_offline' ? 'orange' : a === 'gitleaks' ? 'red' : 'blue'}>
                      {a === 'sca_offline' ? 'Offline SCA' : a}
                    </Tag>
                  ),
                },
                { title: 'Action', key: 'act', render: (_, r) => <Button size="small" onClick={() => setSelectedFinding(r)}>Inspect</Button> },
              ]}
            />
          )}
        </Card>
      </div>

      <Modal title="Create Source-Code Audit Plan" visible={modalOpen} onCancel={() => setModalOpen(false)} footer={null} width={540}>
        {submitError && <Banner type="danger" fullMode={false} description={submitError} style={{ marginBottom: 12 }} />}
        <Form
          onSubmit={async (vals: Record<string, unknown>) => {
            setSubmitError(null);
            try {
              const rawAnalyzers = Array.isArray(vals.analyzers) ? vals.analyzers : [];
              const analyzers = rawAnalyzers.filter(
                (a): a is 'gitleaks' | 'semgrep' | 'ai_audit_hybrid' =>
                  a === 'gitleaks' || a === 'semgrep' || a === 'ai_audit_hybrid',
              );
              if (analyzers.length === 0) {
                setSubmitError('Select at least one analyzer.');
                return;
              }
              const params: {
                analyzers: Array<'gitleaks' | 'semgrep' | 'ai_audit_hybrid'>;
                commit_sha?: string;
                audit_profile?: 'quick' | 'standard' | 'deep';
              } = { analyzers };
              if (typeof vals.commit_sha === 'string' && vals.commit_sha.trim()) {
                params.commit_sha = vals.commit_sha.trim();
              }
              if (vals.audit_profile === 'quick' || vals.audit_profile === 'standard' || vals.audit_profile === 'deep') {
                params.audit_profile = vals.audit_profile;
              }
              await apiClient.createSourceAuditPlan(selectedProjectId, {
                target_id: String(vals.target_id),
                title: String(vals.title),
                parameters: params,
              });
              setModalOpen(false);
              await loadProjectData();
            } catch (err) {
              setSubmitError(err instanceof Error ? err.message : 'Failed to create source audit plan.');
            }
          }}
        >
          <Form.Select
            field="target_id"
            label="Authorized GitHub Repository"
            rules={[{ required: true, message: 'Select a target repository' }]}
            optionList={repoTargets.map((t) => ({ value: t.id, label: `${t.name} (${t.repo_url ?? ''})` }))}
          />
          <Form.Input field="title" label="Audit Plan Title" rules={[{ required: true, min: 3, message: 'Minimum 3 characters' }]} />
          <Form.CheckboxGroup
            field="analyzers"
            label="Analyzers"
            initValue={['gitleaks', 'semgrep']}
            rules={[{ required: true, message: 'Select at least one analyzer' }]}
          >
            <Form.Checkbox value="gitleaks">Gitleaks (Secrets)</Form.Checkbox>
            <Form.Checkbox value="semgrep">Semgrep (SAST)</Form.Checkbox>
            <Form.Checkbox value="ai_audit_hybrid">AI Audit Hybrid</Form.Checkbox>
          </Form.CheckboxGroup>
          <Form.Select
            field="audit_profile"
            label="Audit Profile"
            initValue="standard"
            optionList={[
              { value: 'quick', label: 'Quick' },
              { value: 'standard', label: 'Standard' },
              { value: 'deep', label: 'Deep' },
            ]}
          />
          <Form.Input
            field="commit_sha"
            label="Pinned Commit SHA (40 hex, optional)"
            placeholder="0123456789abcdef0123456789abcdef01234567"
            rules={[{ pattern: /^[a-f0-9]{40}$/, message: 'Must be a 40-char hex SHA-1 commit' }]}
          />
          <Space style={{ marginTop: 12, width: '100%', justifyContent: 'flex-end' }}>
            <Button onClick={() => setModalOpen(false)}>Cancel</Button>
            <Button type="primary" theme="solid" htmlType="submit">Create Plan</Button>
          </Space>
        </Form>
      </Modal>

      <Modal
        title={selectedFinding?.title ?? 'Source Audit Finding'}
        visible={selectedFinding !== null}
        onCancel={() => { setSelectedFinding(null); setReviewResult(null); setReviewError(null); }}
        footer={null}
        width={680}
      >
        {selectedFinding && (
          <Space vertical align="start" style={{ width: '100%' }}>
            <Space wrap>
              <Button
                size="small"
                type="primary"
                loading={reviewLoading}
                onClick={async () => {
                  setReviewLoading(true);
                  setReviewError(null);
                  setReviewResult(null);
                  try {
                    const body = (await apiClient.reviewSourceAuditFinding(selectedFinding.id, { confidential: true })) as typeof reviewResult;
                    setReviewResult(body);
                  } catch (err) {
                    setReviewError(err instanceof Error ? err.message : '6-phase review failed.');
                  } finally {
                    setReviewLoading(false);
                  }
                }}
              >
                Run 6-Phase AI Review (Local Only)
              </Button>
              <Button
                size="small"
                onClick={async () => {
                  setReviewError(null);
                  try {
                    await apiClient.validateFindingEvidence('source_audit_findings', selectedFinding.id, {
                      validation_mode: 'non_destructive',
                      authorized_scope_verified: true,
                      approval_verified: true,
                      expected_behavior: 'Secure implementation without static flaw',
                      observed_behavior: selectedFinding.rationale || selectedFinding.title,
                    });
                    setReviewResult({
                      verdict: selectedFinding.verdict,
                      severity: null,
                      rationale: 'Stage 3 evidence validation recorded.',
                      deterministic_fallback: false,
                    });
                  } catch (err) {
                    setReviewError(err instanceof Error ? err.message : 'Evidence validation failed.');
                  }
                }}
              >
                Validate Evidence
              </Button>
              <Button
                size="small"
                type="warning"
                onClick={async () => {
                  setReviewError(null);
                  try {
                    await apiClient.confirmFinding('source_audit_findings', selectedFinding.id, {
                      demonstrated_impact: selectedFinding.rationale || selectedFinding.title,
                    });
                    setReviewResult({
                      verdict: 'CONFIRMED',
                      severity: null,
                      rationale: 'Stage 4 human confirmation recorded.',
                      deterministic_fallback: false,
                    });
                  } catch (err) {
                    setReviewError(err instanceof Error ? err.message : 'Human confirmation failed.');
                  }
                }}
              >
                Confirm Finding
              </Button>
              <Button
                size="small"
                type="tertiary"
                onClick={async () => {
                  setReviewError(null);
                  try {
                    await apiClient.overrideFindingStatus('source_audit_findings', selectedFinding.id, {
                      target_status: 'FALSE_POSITIVE',
                      demonstrated_impact: 'Marked false positive during human review.',
                    });
                    setReviewResult({
                      verdict: 'FALSE_POSITIVE',
                      severity: null,
                      rationale: 'Status override recorded as FALSE_POSITIVE.',
                      deterministic_fallback: false,
                    });
                  } catch (err) {
                    setReviewError(err instanceof Error ? err.message : 'Status override failed.');
                  }
                }}
              >
                Override: False Positive
              </Button>
            </Space>
            {reviewError && <Banner type="danger" fullMode={false} description={reviewError} />}
            {reviewResult && (
              <Banner
                type={reviewResult.deterministic_fallback ? 'warning' : 'info'}
                fullMode={false}
                description={`Verdict: ${reviewResult.verdict} · Severity: ${reviewResult.severity ?? 'NULL'}${reviewResult.path_line_verified !== undefined ? ` · line_verified=${reviewResult.path_line_verified}` : ''}${reviewResult.model_used ? ` · model=${reviewResult.model_used}` : ''}${reviewResult.fallback_reason ? ` · fallback=${reviewResult.fallback_reason}` : ''} — ${reviewResult.rationale}`}
              />
            )}
            {reviewResult?.code_context && (
              <div style={{ width: '100%', padding: 10, border: '1px solid var(--semi-color-border)', borderRadius: 6 }}>
                <Typography.Text strong style={{ display: 'block', marginBottom: 6 }}>
                  AST &amp; Cross-File Context
                </Typography.Text>
                <Descriptions
                  row
                  data={[
                    { key: 'Language', value: reviewResult.code_context.language || '-' },
                    { key: 'Context Complete', value: reviewResult.code_context.context_complete ? 'Yes' : `No (${reviewResult.code_context.missing_reason ?? 'incomplete'})` },
                    { key: 'Enclosing Function', value: reviewResult.code_context.enclosing_function || '-' },
                    { key: 'Related Files', value: reviewResult.code_context.related_files?.join(', ') || 'None' },
                    { key: 'Sources / Sinks / Sanitizers', value: `${reviewResult.code_context.sources?.length ?? 0} / ${reviewResult.code_context.sinks?.length ?? 0} / ${reviewResult.code_context.sanitizers?.length ?? 0}` },
                  ]}
                />
              </div>
            )}
            {selectedFinding.analyzer_source === 'sca_offline' && (
              <Banner
                type="info"
                fullMode={false}
                description="Offline SCA finding generated strictly without network access against the local checksum-verified advisory database. Review DB status and coverage limitations in Rationale below."
              />
            )}
            {selectedFinding.rationale?.includes('[ast_context ') && (
              <Tag size="small" color="cyan">AST Context Enriched</Tag>
            )}
            <Descriptions
              data={[
                { key: 'Analyzer', value: selectedFinding.analyzer_source },
                { key: 'Category', value: selectedFinding.finding_category },
                { key: 'Verdict', value: selectedFinding.verdict },
                { key: 'File', value: `${selectedFinding.file_path}:${selectedFinding.line_start ?? '-'}` },
                { key: 'Commit SHA', value: selectedFinding.commit_sha },
              ]}
            />
            <Typography.Text strong>Rationale</Typography.Text>
            <Typography.Paragraph>{selectedFinding.rationale || '-'}</Typography.Paragraph>
            <Typography.Text strong>Redacted Snippet</Typography.Text>
            <pre style={{ width: '100%', padding: 10, background: '#161b22', color: '#e6edf3', borderRadius: 6, overflowX: 'auto' }}>
              {selectedFinding.code_snippet_redacted || '[none]'}
            </pre>
            <Typography.Text strong>Remediation Guidance</Typography.Text>
            <Typography.Paragraph>{selectedFinding.remediation || '-'}</Typography.Paragraph>
          </Space>
        )}
      </Modal>
    </AppShell>
  );
}
