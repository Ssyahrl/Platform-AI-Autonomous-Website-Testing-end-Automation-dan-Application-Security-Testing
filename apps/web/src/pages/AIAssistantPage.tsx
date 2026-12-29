import { Banner, Button, Card, Empty, Input, Select, Space, Spin, Table, Tag, Typography } from '@douyinfe/semi-ui';
import { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { AppShell } from '../components/AppShell';
import { sentriqApiClient as apiClient } from '../services/apiClient';
import type { AIModelConfig, AISession, AISessionDetail, Project } from '../types/api';

export function AIAssistantPage() {
  const navigate = useNavigate();
  const [projects, setProjects] = useState<Project[]>([]);
  const [models, setModels] = useState<AIModelConfig[]>([]);
  const [sessions, setSessions] = useState<AISession[]>([]);
  const [activeSession, setActiveSession] = useState<AISessionDetail | null>(null);
  const [selectedProjectId, setSelectedProjectId] = useState<string>('');
  const [newTitle, setNewTitle] = useState('');
  const [privacyMode, setPrivacyMode] = useState<'standard' | 'local_only'>('standard');
  const [draftMsg, setDraftMsg] = useState('');
  const [sending, setSending] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [projRes, modelRes, sessRes] = await Promise.all([
        apiClient.listProjects(),
        apiClient.listAIModels(),
        apiClient.listAISessions().catch(() => ({ items: [] as AISession[] })),
      ]);
      const items = projRes.items ?? [];
      setProjects(items);
      if (items.length > 0 && !selectedProjectId) {
        setSelectedProjectId(items[0].id);
      }
      setModels(modelRes.items ?? []);
      setSessions(sessRes.items ?? []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load AI orchestration metadata.');
    } finally {
      setLoading(false);
    }
  }, [selectedProjectId]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const handleOpenSession = async (sessionId: string) => {
    setError(null);
    try {
      const detail = await apiClient.getAISession(sessionId);
      setActiveSession(detail);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load AI session.');
    }
  };

  const handleCreateSession = async () => {
    const title = newTitle.trim() || 'QA & AppSec Assistant Session';
    setError(null);
    try {
      const created = await apiClient.createAISession({
        project_id: selectedProjectId || null,
        session_purpose: 'assistant_chat',
        title,
        privacy_mode: privacyMode,
      });
      setNewTitle('');
      setSessions((prev) => [created, ...prev]);
      await handleOpenSession(created.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create AI session.');
    }
  };

  const handleSendMessage = async () => {
    if (!activeSession || !draftMsg.trim()) return;
    setSending(true);
    setError(null);
    try {
      await apiClient.sendAIMessage(activeSession.id, { content: draftMsg.trim(), agent_hint: 'orchestrator' });
      setDraftMsg('');
      await handleOpenSession(activeSession.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to send message to AI Orchestrator.');
    } finally {
      setSending(false);
    }
  };

  return (
    <AppShell
      pageTitle="AI Assistant"
      pageSubtitle="Live persistent /ai/sessions chat, BYOAI/Ollama routing status, and governed agent workflows."
      showDemoBanner={false}
      headerActions={
        <Space>
          <Button onClick={() => navigate('/settings?tab=ai-models')}>Configure AI Models</Button>
          <Button type="primary" theme="solid" onClick={() => navigate('/approvals')}>
            Open Approval Center
          </Button>
        </Space>
      }
    >
      <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
        <Banner
          type="info"
          fullMode={false}
          description="Security Guardrail: AI agents cannot launch Docker workers, mutate raw findings, confirm vulnerabilities, or bypass Approval Center."
        />
        {error && <Banner type="danger" fullMode={false} description={error} onClose={() => setError(null)} />}

        <Card title="Persistent AI Sessions">
          <Space wrap style={{ marginBottom: 12 }}>
            <Select
              aria-label="Select Project"
              placeholder="Select Project"
              style={{ width: 220 }}
              value={selectedProjectId || undefined}
              onChange={(v) => setSelectedProjectId(String(v || ''))}
              optionList={projects.map((p) => ({ value: p.id, label: p.name }))}
            />
            <Input
              aria-label="New session title"
              placeholder="Session title..."
              value={newTitle}
              onChange={(v) => setNewTitle(v)}
              style={{ width: 240 }}
            />
            <Select
              aria-label="Privacy mode"
              value={privacyMode}
              onChange={(v) => setPrivacyMode(v === 'local_only' ? 'local_only' : 'standard')}
              style={{ width: 150 }}
              optionList={[
                { value: 'standard', label: 'Standard' },
                { value: 'local_only', label: 'Local Only' },
              ]}
            />
            <Button type="primary" onClick={() => void handleCreateSession()}>+ New Session</Button>
          </Space>

          {sessions.length === 0 ? (
            <Empty description="No AI sessions yet. Create one to start a persisted conversation via your configured provider." />
          ) : (
            <Table
              rowKey="id"
              size="small"
              pagination={false}
              dataSource={sessions}
              columns={[
                {
                  title: 'Title',
                  dataIndex: 'title',
                  render: (t: string, row: AISession) => (
                    <Button theme="borderless" size="small" onClick={() => void handleOpenSession(row.id)}>
                      {t}
                    </Button>
                  ),
                },
                { title: 'Purpose', dataIndex: 'session_purpose', render: (v: string) => <Tag size="small">{v}</Tag> },
                { title: 'Privacy', dataIndex: 'privacy_mode', render: (v: string) => <Tag size="small" color={v === 'local_only' ? 'orange' : 'cyan'}>{v}</Tag> },
                { title: 'Tokens', key: 'tok', render: (_: unknown, r: AISession) => `${r.total_tokens_in}/${r.total_tokens_out}` },
              ]}
            />
          )}

          {activeSession && (
            <div style={{ marginTop: 16, borderTop: '1px solid var(--semi-color-border)', paddingTop: 12 }}>
              <Typography.Title heading={6}>{activeSession.title}</Typography.Title>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginBottom: 12, maxHeight: 280, overflowY: 'auto' }}>
                {(activeSession.messages ?? []).length === 0 ? (
                  <Typography.Text type="tertiary">No messages yet.</Typography.Text>
                ) : (
                  (activeSession.messages ?? []).map((m) => (
                    <Card key={m.id} bodyStyle={{ padding: 10 }}>
                      <Typography.Text strong size="small">{m.role}</Typography.Text>{' '}
                      <Typography.Text style={{ whiteSpace: 'pre-wrap' }}>{m.content}</Typography.Text>
                    </Card>
                  ))
                )}
              </div>
              <Space style={{ width: '100%' }}>
                <Input
                  aria-label="AI message input"
                  placeholder="Ask SENTRIQ AI about test design, triage, or evidence..."
                  value={draftMsg}
                  onChange={(v) => setDraftMsg(v)}
                  onEnterPress={() => void handleSendMessage()}
                  style={{ width: 480 }}
                />
                <Button type="primary" theme="solid" loading={sending} disabled={!draftMsg.trim()} onClick={() => void handleSendMessage()}>
                  Send
                </Button>
              </Space>
            </div>
          )}
        </Card>

        <Card title="Configured AI Providers & Models" headerExtraContent={<Button size="small" onClick={() => void loadData()}>Refresh</Button>}>
          {loading ? (
            <div style={{ padding: 24, textAlign: 'center' }}><Spin /></div>
          ) : models.length === 0 ? (
            <Empty description="No AI model providers configured yet. Add an Ollama or cloud provider in Settings -> AI Models." />
          ) : (
            <Table
              rowKey="id"
              pagination={false}
              dataSource={models}
              columns={[
                { title: 'Name', dataIndex: 'name' },
                { title: 'Adapter', dataIndex: 'adapter_kind', render: (v: string) => <Tag size="small">{v}</Tag> },
                { title: 'Type', dataIndex: 'provider_type', render: (v: string) => <Tag size="small" color={v === 'local' ? 'orange' : 'cyan'}>{v}</Tag> },
                { title: 'Model ID', dataIndex: 'model_id', render: (v: string) => <span className="sentriq-mono">{v}</span> },
                { title: 'Connection', dataIndex: 'connection_status', render: (v: string) => <Tag size="small" color={v === 'connected' ? 'green' : 'grey'}>{v}</Tag> },
                { title: 'Enabled', dataIndex: 'is_enabled', render: (v: boolean) => (v ? 'Yes' : 'No') },
              ]}
            />
          )}
        </Card>
      </div>
    </AppShell>
  );
}
