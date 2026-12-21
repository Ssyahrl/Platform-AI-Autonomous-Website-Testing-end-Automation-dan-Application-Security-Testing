import { Banner, Button, Card, Input, Select, Space, Tag, Typography } from '@douyinfe/semi-ui';
import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { AppShell } from '../components/AppShell';
import { PreviewNoticeModal } from '../components/PreviewNoticeModal';
import { demoAISessions, demoProjects } from '../services/mockData';

export function AIAssistantPage() {
  const navigate = useNavigate();
  const [selectedSessionId, setSelectedSessionId] = useState(demoAISessions[0].id);
  const [selectedProjectId, setSelectedProjectId] = useState(demoProjects[0].id);
  const [privacyMode, setPrivacyMode] = useState<'standard' | 'local_only'>('standard');
  const [promptInput, setPromptInput] = useState('');
  const [previewPayload, setPreviewPayload] = useState<unknown>(null);

  const session = demoAISessions.find((s) => s.id === selectedSessionId) ?? demoAISessions[0];

  const handleSend = () => {
    if (!promptInput.trim()) return;
    setPreviewPayload({
      session_id: session.id,
      project_id: selectedProjectId,
      privacy_mode: privacyMode,
      content: promptInput.trim(),
    });
  };

  return (
    <AppShell
      pageTitle="AI Assistant"
      pageSubtitle="QA Engineer interaction interface with AI Orchestrator (QA, Automation, Security, SourceAudit, Reporting Agents)."
      headerActions={
        <Button type="primary" theme="solid" onClick={() => navigate('/approvals')}>
          Open Approval Center
        </Button>
      }
    >
      <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
        <Banner
          type="info"
          fullMode={false}
          description="Security Guardrail: AI Assistant cannot launch Docker workers or bypass Approval Center. Generated plans remain in Draft status only."
        />

        <div className="sentriq-ai-grid">
          <Card title="AI Interaction Sessions (Demo Data)">
            <Space vertical align="start" style={{ width: '100%' }}>
              <Select
                style={{ width: '100%' }}
                value={selectedProjectId}
                onChange={(v) => setSelectedProjectId(String(v))}
                optionList={demoProjects.map((p) => ({ value: p.id, label: p.name }))}
              />
              <Select
                style={{ width: '100%' }}
                value={privacyMode}
                onChange={(v) => setPrivacyMode(v as 'standard' | 'local_only')}
                optionList={[
                  { value: 'standard', label: 'Privacy Gate: Hybrid (Cloud + Local Ollama)' },
                  { value: 'local_only', label: 'Privacy Gate: Local Only (Ollama RTX 3050)' },
                ]}
              />
              {demoAISessions.map((s) => (
                <div
                  key={s.id}
                  role="button"
                  tabIndex={0}
                  style={{ width: '100%', cursor: 'pointer', minWidth: 0 }}
                  onClick={() => setSelectedSessionId(s.id)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') setSelectedSessionId(s.id);
                  }}
                >
                  <Card
                    bodyStyle={{ padding: 12 }}
                    style={{
                      width: '100%',
                      borderColor: s.id === session.id ? 'var(--sentriq-brand)' : 'var(--sentriq-border)',
                    }}
                  >
                    <Typography.Text strong size="small" style={{ display: 'block', whiteSpace: 'normal', lineHeight: 1.4 }}>
                      {s.title}
                    </Typography.Text>
                    <div style={{ marginTop: 6, display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                      <Tag size="small" color="blue">{s.session_purpose}</Tag>
                      <Tag size="small" color={s.privacy_mode === 'local_only' ? 'orange' : 'green'}>
                        {s.privacy_mode}
                      </Tag>
                    </div>
                  </Card>
                </div>
              ))}
            </Space>
          </Card>

          <Card
            title={session.title}
            headerExtraContent={<Tag color="purple" size="small">Tokens: {session.total_tokens_in + session.total_tokens_out}</Tag>}
          >
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12, marginBottom: 16, minWidth: 0 }}>
              {session.messages.map((msg) => (
                <div
                  key={msg.id}
                  style={{
                    padding: 12,
                    borderRadius: 8,
                    background: msg.role === 'user' ? 'var(--sentriq-brand-soft)' : 'var(--sentriq-bg-subtle)',
                    border: '1px solid var(--sentriq-border)',
                    minWidth: 0,
                    overflow: 'hidden',
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 6, flexWrap: 'wrap', gap: 6 }}>
                    <Space wrap spacing={6} style={{ maxWidth: '100%' }}>
                      <Tag size="small" color={msg.role === 'user' ? 'blue' : 'indigo'}>
                        {msg.agent_name ?? msg.role}
                      </Tag>
                      {msg.provider_used && (
                        <Tag size="small" color={msg.provider_used === 'local_ollama' ? 'orange' : 'cyan'} style={{ maxWidth: '100%' }}>
                          <span className="sentriq-break">{msg.provider_used} · {msg.model_used}</span>
                        </Tag>
                      )}
                    </Space>
                    <Typography.Text type="tertiary" size="small">{msg.created_at}</Typography.Text>
                  </div>
                  <Typography.Paragraph style={{ margin: 0, overflowWrap: 'anywhere' }}>{msg.content}</Typography.Paragraph>
                  {msg.referenced_evidence_ids.length > 0 && (
                    <div style={{ marginTop: 8, display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                      {msg.referenced_evidence_ids.map((eid) => (
                        <Tag key={eid} size="small" color="grey">
                          evidence:{eid}
                        </Tag>
                      ))}
                    </div>
                  )}
                </div>
              ))}
            </div>

            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', width: '100%' }}>
              <Input
                placeholder="Ask AI to draft a test plan or analyze findings..."
                value={promptInput}
                onChange={(v) => setPromptInput(v)}
                style={{ flex: '1 1 240px', minWidth: 0 }}
              />
              <Button type="primary" theme="solid" onClick={handleSend} disabled={!promptInput.trim()}>
                Send Prompt (Preview)
              </Button>
            </div>
          </Card>
        </div>
      </div>

      <PreviewNoticeModal
        visible={previewPayload !== null}
        title="Preview AI Orchestrator Request"
        actionSummary="Prompt validated against the frontend Privacy Gate."
        payload={previewPayload}
        onClose={() => setPreviewPayload(null)}
      />
    </AppShell>
  );
}
