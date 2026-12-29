import {
  Banner,
  Button,
  Card,
  Checkbox,
  Descriptions,
  Form,
  Input,
  Modal,
  Select,
  Space,
  TabPane,
  Table,
  Tabs,
  Tag,
  Typography,
} from '@douyinfe/semi-ui';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { AppShell } from '../components/AppShell';
import { StateView } from '../components/StateView';
import { useAuth } from '../contexts/AuthContext';
import { ApiClientError, sentriqApiClient } from '../services/apiClient';
import type {
  AIModelConfig,
  CreateInvitationResponse,
  TestAIModelResponse,
} from '../types/api';

type AdapterKind = AIModelConfig['adapter_kind'];
type ProviderType = AIModelConfig['provider_type'];

interface ProviderPreset {
  kind: AdapterKind;
  label: string;
  providerType: ProviderType;
  defaultBaseUrl: string;
  modelPlaceholder: string;
  requiresApiKey: boolean;
  ownerOnly: boolean;
}

const PROVIDER_PRESETS: ProviderPreset[] = [
  {
    kind: 'openai',
    label: 'OpenAI API',
    providerType: 'cloud',
    defaultBaseUrl: 'https://api.openai.com/v1',
    modelPlaceholder: 'gpt-4o-mini',
    requiresApiKey: true,
    ownerOnly: false,
  },
  {
    kind: 'gemini',
    label: 'Google Gemini API',
    providerType: 'cloud',
    defaultBaseUrl: 'https://generativelanguage.googleapis.com/v1beta',
    modelPlaceholder: 'gemini-2.5-flash',
    requiresApiKey: true,
    ownerOnly: false,
  },
  {
    kind: 'anthropic',
    label: 'Anthropic Claude API',
    providerType: 'cloud',
    defaultBaseUrl: 'https://api.anthropic.com/v1',
    modelPlaceholder: 'claude-3-5-sonnet-latest',
    requiresApiKey: true,
    ownerOnly: false,
  },
  {
    kind: 'deepseek',
    label: 'DeepSeek API',
    providerType: 'cloud',
    defaultBaseUrl: 'https://api.deepseek.com/v1',
    modelPlaceholder: 'deepseek-chat',
    requiresApiKey: true,
    ownerOnly: false,
  },
  {
    kind: 'nvidia_build',
    label: 'NVIDIA Build API',
    providerType: 'cloud',
    defaultBaseUrl: 'https://integrate.api.nvidia.com/v1',
    modelPlaceholder: 'meta/llama-3.3-70b-instruct',
    requiresApiKey: true,
    ownerOnly: false,
  },
  {
    kind: 'openai_compat',
    label: 'OpenAI-compatible Cloud API',
    providerType: 'cloud',
    defaultBaseUrl: '',
    modelPlaceholder: 'custom-model-id',
    requiresApiKey: true,
    ownerOnly: false,
  },
  {
    kind: 'ollama',
    label: 'Ollama (Local — Owner Only)',
    providerType: 'local',
    defaultBaseUrl: 'http://127.0.0.1:11434',
    modelPlaceholder: 'qwen2.5-coder:3b',
    requiresApiKey: false,
    ownerOnly: true,
  },
  {
    kind: 'lmstudio',
    label: 'LM Studio (Local — Owner Only)',
    providerType: 'local',
    defaultBaseUrl: 'http://127.0.0.1:1234/v1',
    modelPlaceholder: 'local-model',
    requiresApiKey: false,
    ownerOnly: true,
  },
  {
    kind: 'vllm',
    label: 'Local vLLM (Owner Only)',
    providerType: 'local',
    defaultBaseUrl: 'http://127.0.0.1:8000/v1',
    modelPlaceholder: 'Qwen/Qwen2.5-Coder-3B-Instruct',
    requiresApiKey: false,
    ownerOnly: true,
  },
];

const ROUTING_TASK_OPTIONS = [
  { value: 'assistant_chat', label: 'assistant_chat' },
  { value: 'test_planning', label: 'test_planning' },
  { value: 'result_analysis', label: 'result_analysis' },
  { value: 'source_audit', label: 'source_audit' },
  { value: 'report_generation', label: 'report_generation' },
];

function presetForKind(kind: AdapterKind): ProviderPreset {
  return PROVIDER_PRESETS.find((p) => p.kind === kind) ?? PROVIDER_PRESETS[0];
}

function statusTagColor(status: AIModelConfig['connection_status']): 'green' | 'red' | 'orange' | 'grey' {
  switch (status) {
    case 'connected':
      return 'green';
    case 'auth_failed':
    case 'invalid_model':
    case 'config_invalid':
      return 'red';
    case 'timeout':
    case 'unavailable':
      return 'orange';
    default:
      return 'grey';
  }
}

function mapAIError(err: unknown): string {
  if (err instanceof ApiClientError) {
    switch (err.status) {
      case 403:
        return err.message || 'Access denied. Local AI can only be configured by the Deployment Owner.';
      case 409:
        return err.message || 'An AI profile with that name already exists on your account.';
      case 422:
      case 400:
        return err.message || 'AI provider configuration is invalid.';
      default:
        return err.message || 'Failed to process AI configuration operation on Control Plane.';
    }
  }
  return 'Unable to connect to SENTRIQ Control Plane.';
}

function mapInviteError(err: unknown): string {
  if (err instanceof ApiClientError) {
    switch (err.status) {
      case 409:
        return 'This email is already registered or still has an active non-expired invitation.';
      case 400:
        return err.message || 'Email or full name is invalid (name must be at least 2 characters).';
      case 401:
        return 'Authentication session is invalid or expired. Please sign in again.';
      case 403:
        return 'Request rejected by Control Plane CSRF/Origin validation.';
      default:
        return err.message || 'Failed to issue invitation on Control Plane.';
    }
  }
  return 'Unable to connect to SENTRIQ Control Plane.';
}

interface AIFormState {
  name: string;
  adapterKind: AdapterKind;
  baseUrl: string;
  modelId: string;
  apiKey: string;
  clearApiKey: boolean;
  maxContextTokens: string;
  temperature: string;
  routingTasks: string[];
  isDefault: boolean;
  isEnabled: boolean;
}

const INITIAL_FORM_STATE: AIFormState = {
  name: '',
  adapterKind: 'openai',
  baseUrl: 'https://api.openai.com/v1',
  modelId: '',
  apiKey: '',
  clearApiKey: false,
  maxContextTokens: '8192',
  temperature: '',
  routingTasks: [],
  isDefault: false,
  isEnabled: true,
};

export function SettingsPage() {
  const { user } = useAuth();
  const isOwner = Boolean(user?.is_owner);
  const queryClient = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();
  const activeTab = searchParams.get('tab') || 'ai-models';
  const [eventFilter, setEventFilter] = useState('');

  // BYOAI modal & action state
  const [modalOpen, setModalOpen] = useState(false);
  const [editingConfig, setEditingConfig] = useState<AIModelConfig | null>(null);
  const [formState, setFormState] = useState<AIFormState>(INITIAL_FORM_STATE);
  const [formError, setFormError] = useState<string | null>(null);
  const [formSaving, setFormSaving] = useState(false);

  const [actionError, setActionError] = useState<string | null>(null);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [lastTestBanner, setLastTestBanner] = useState<TestAIModelResponse | null>(null);
  const [discoveredModelsByConfig, setDiscoveredModelsByConfig] = useState<Record<string, string[]>>({});
  const [deleteTarget, setDeleteTarget] = useState<AIModelConfig | null>(null);

  // User invitation state
  const [inviteSubmitting, setInviteSubmitting] = useState(false);
  const [inviteError, setInviteError] = useState<string | null>(null);
  const [issuedInvite, setIssuedInvite] = useState<CreateInvitationResponse | null>(null);

  const visiblePresets = useMemo(
    () => PROVIDER_PRESETS.filter((p) => (p.ownerOnly ? isOwner : true)),
    [isOwner],
  );

  const aiModelsQuery = useQuery({
    queryKey: ['ai-models', user?.id ?? 'anonymous'],
    queryFn: () => sentriqApiClient.listAIModels(),
    enabled: activeTab === 'ai-models' && Boolean(user),
    retry: false,
  });

  const governanceQuery = useQuery({
    queryKey: ['settings-governance'],
    queryFn: () => sentriqApiClient.getGovernanceSettings(),
    enabled: activeTab === 'governance' && Boolean(user),
    retry: false,
  });

  const auditLogsQuery = useQuery({
    queryKey: ['audit-logs', eventFilter],
    queryFn: () =>
      sentriqApiClient.listAuditLogs({
        event_type: eventFilter.trim() || undefined,
        page: 1,
        limit: 20,
      }),
    enabled: activeTab === 'audit-logs',
    retry: false,
  });

  const openCreateModal = () => {
    const first = visiblePresets[0] ?? PROVIDER_PRESETS[0];
    setEditingConfig(null);
    setFormError(null);
    setFormState({
      name: '',
      adapterKind: first.kind,
      baseUrl: first.defaultBaseUrl,
      modelId: '',
      apiKey: '',
      clearApiKey: false,
      maxContextTokens: '8192',
      temperature: '',
      routingTasks: [],
      isDefault: (aiModelsQuery.data?.items.length ?? 0) === 0,
      isEnabled: true,
    });
    setModalOpen(true);
  };

  const openEditModal = (cfg: AIModelConfig) => {
    setEditingConfig(cfg);
    setFormError(null);
    setFormState({
      name: cfg.name,
      adapterKind: cfg.adapter_kind,
      baseUrl: cfg.base_url,
      modelId: cfg.model_id,
      apiKey: '',
      clearApiKey: false,
      maxContextTokens: String(cfg.max_context_tokens),
      temperature: cfg.temperature !== null ? String(cfg.temperature) : '',
      routingTasks: cfg.routing_tasks,
      isDefault: cfg.is_default,
      isEnabled: cfg.is_enabled,
    });
    setModalOpen(true);
  };

  const handleAdapterChange = (nextKind: AdapterKind) => {
    const preset = presetForKind(nextKind);
    setFormState((prev) => ({
      ...prev,
      adapterKind: nextKind,
      baseUrl: preset.defaultBaseUrl,
      clearApiKey: false,
    }));
  };

  const handleSaveAIProvider = async () => {
    setFormError(null);
    const preset = presetForKind(formState.adapterKind);
    const name = formState.name.trim();
    const baseUrl = formState.baseUrl.trim();
    const modelId = formState.modelId.trim();
    const apiKey = formState.apiKey.trim();
    const ctxTokens = Number.parseInt(formState.maxContextTokens.trim(), 10);

    if (!name) {
      setFormError('Profile Name is required.');
      return;
    }
    if (!baseUrl) {
      setFormError('API Base URL is required.');
      return;
    }
    if (!modelId) {
      setFormError('Model ID is required.');
      return;
    }
    if (!Number.isFinite(ctxTokens) || ctxTokens < 512 || ctxTokens > 2000000) {
      setFormError('Context Window must be between 512 and 2,000,000 tokens.');
      return;
    }
    let parsedTemp: number | undefined;
    const rawTemp = formState.temperature.trim();
    if (rawTemp !== '') {
      parsedTemp = Number.parseFloat(rawTemp);
      if (!Number.isFinite(parsedTemp) || parsedTemp < 0 || parsedTemp > 2) {
        setFormError('Temperature must be a number between 0.0 and 2.0.');
        return;
      }
    }
    if (!editingConfig && preset.requiresApiKey && !apiKey) {
      setFormError('API Key is required for Cloud AI providers.');
      return;
    }

    setFormSaving(true);
    try {
      if (!editingConfig) {
        await sentriqApiClient.createAIModel({
          name,
          provider_type: preset.providerType,
          adapter_kind: preset.kind,
          base_url: baseUrl,
          model_id: modelId,
          api_key: apiKey || undefined,
          max_context_tokens: ctxTokens,
          temperature: parsedTemp,
          routing_tasks: formState.routingTasks,
          is_default: formState.isDefault,
          is_enabled: formState.isEnabled,
        });
      } else {
        await sentriqApiClient.updateAIModel(editingConfig.id, {
          name,
          base_url: baseUrl,
          model_id: modelId,
          api_key: apiKey !== '' ? apiKey : undefined,
          clear_api_key: apiKey === '' && formState.clearApiKey ? true : undefined,
          max_context_tokens: ctxTokens,
          temperature: parsedTemp,
          clear_temperature: rawTemp === '' && editingConfig.temperature !== null ? true : undefined,
          routing_tasks: formState.routingTasks,
          is_default: formState.isDefault,
          is_enabled: formState.isEnabled,
        });
      }
      setModalOpen(false);
      await queryClient.invalidateQueries({ queryKey: ['ai-models'] });
    } catch (err) {
      setFormError(mapAIError(err));
    } finally {
      setFormSaving(false);
    }
  };

  const handleTestConnection = async (cfg: AIModelConfig) => {
    setActionError(null);
    setTestingId(cfg.id);
    try {
      const res = await sentriqApiClient.testAIModel(cfg.id);
      setLastTestBanner(res);
      if (res.available_models.length > 0) {
        setDiscoveredModelsByConfig((prev) => ({
          ...prev,
          [cfg.id]: res.available_models,
        }));
      }
      await queryClient.invalidateQueries({ queryKey: ['ai-models'] });
    } catch (err) {
      setActionError(mapAIError(err));
    } finally {
      setTestingId(null);
    }
  };

  const handleSetDefault = async (cfg: AIModelConfig) => {
    setActionError(null);
    setBusyId(cfg.id);
    try {
      await sentriqApiClient.updateAIModel(cfg.id, { is_default: true });
      await queryClient.invalidateQueries({ queryKey: ['ai-models'] });
    } catch (err) {
      setActionError(mapAIError(err));
    } finally {
      setBusyId(null);
    }
  };

  const handleToggleEnabled = async (cfg: AIModelConfig) => {
    setActionError(null);
    setBusyId(cfg.id);
    try {
      await sentriqApiClient.updateAIModel(cfg.id, { is_enabled: !cfg.is_enabled });
      await queryClient.invalidateQueries({ queryKey: ['ai-models'] });
    } catch (err) {
      setActionError(mapAIError(err));
    } finally {
      setBusyId(null);
    }
  };

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return;
    setActionError(null);
    setBusyId(deleteTarget.id);
    try {
      await sentriqApiClient.deleteAIModel(deleteTarget.id);
      if (lastTestBanner?.config_id === deleteTarget.id) {
        setLastTestBanner(null);
      }
      setDeleteTarget(null);
      await queryClient.invalidateQueries({ queryKey: ['ai-models'] });
    } catch (err) {
      setActionError(mapAIError(err));
    } finally {
      setBusyId(null);
    }
  };

  const handleCreateInvitation = async (values: Record<string, unknown>) => {
    const email = String(values.email ?? '').trim();
    const fullName = String(values.full_name ?? '').trim();

    setInviteError(null);
    setIssuedInvite(null);
    setInviteSubmitting(true);
    try {
      const created = await sentriqApiClient.createInvitation({
        email,
        full_name: fullName,
      });
      setIssuedInvite(created);
    } catch (err) {
      setInviteError(mapInviteError(err));
    } finally {
      setInviteSubmitting(false);
    }
  };

  const activePreset = presetForKind(formState.adapterKind);
  const discoveredModelsForEdit = editingConfig ? discoveredModelsByConfig[editingConfig.id] ?? [] : [];

  return (
    <AppShell
      pageTitle="Settings & Audit Logs"
      pageSubtitle="Per-User BYOAI Model Configuration (AES-256-GCM Vault), User Provisioning, Policy Governance, dan Audit Logs."
      showDemoBanner={false}
    >
      <Card>
        <Tabs activeKey={activeTab} onChange={(k) => setSearchParams({ tab: k })}>
          <TabPane tab="AI Models" itemKey="ai-models">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, marginBottom: 14, flexWrap: 'wrap' }}>
              <Banner
                type="info"
                fullMode={false}
                style={{ flex: 1, minWidth: 280 }}
                description={
                  isOwner
                    ? 'Live BYOAI (Deployment Owner): You can configure personal Cloud AI providers as well as Local AI (Ollama, LM Studio, Local vLLM) connected to the backend runtime. API Keys are encrypted with AES-256-GCM per account.'
                    : 'Live BYOAI (QA Engineer): Configure your own Cloud AI provider and personal API Key (OpenAI, Gemini, Anthropic, DeepSeek, NVIDIA Build, or OpenAI-compatible). Configurations are fully isolated per user.'
                }
              />
              <Space>
                <Button onClick={() => void aiModelsQuery.refetch()} loading={aiModelsQuery.isFetching}>
                  Refresh
                </Button>
                <Button type="primary" theme="solid" onClick={openCreateModal}>
                  + Add AI Provider
                </Button>
              </Space>
            </div>

            {actionError && (
              <Banner
                type="danger"
                fullMode={false}
                style={{ marginBottom: 12 }}
                description={actionError}
                onClose={() => setActionError(null)}
              />
            )}

            {lastTestBanner && (
              <Banner
                type={lastTestBanner.reachable ? 'success' : 'warning'}
                fullMode={false}
                style={{ marginBottom: 12 }}
                onClose={() => setLastTestBanner(null)}
                description={
                  <div>
                    <strong>Test Connection ({lastTestBanner.adapter_kind} / {lastTestBanner.model_id}):</strong>{' '}
                    status <span className="sentriq-mono">{lastTestBanner.connection_status}</span> • latency{' '}
                    <span className="sentriq-mono">{lastTestBanner.latency_ms} ms</span> • tested at{' '}
                    <span className="sentriq-mono">{lastTestBanner.tested_at}</span>
                    {lastTestBanner.detail ? ` — ${lastTestBanner.detail}` : ''}
                  </div>
                }
              />
            )}

            <StateView
              mode={
                aiModelsQuery.isLoading
                  ? 'loading'
                  : aiModelsQuery.isError
                    ? 'error'
                    : (aiModelsQuery.data?.items.length ?? 0) === 0
                      ? 'empty'
                      : 'ready'
              }
              errorDescription={
                aiModelsQuery.error instanceof Error
                  ? aiModelsQuery.error.message
                  : 'Failed to load AI configurations from Control Plane.'
              }
              emptyTitle="No AI Providers configured on your account yet"
              emptyDescription={
                isOwner
                  ? 'Add a Cloud AI API Key or Local AI (Ollama / LM Studio / vLLM) to enable the AI Model Router.'
                  : 'Every QA Engineer must add their own Cloud AI provider and API Key before running AI features.'
              }
              onRetry={() => void aiModelsQuery.refetch()}
            >
              <Table
                rowKey="id"
                pagination={false}
                dataSource={aiModelsQuery.data?.items ?? []}
                columns={[
                  {
                    title: 'Profile',
                    dataIndex: 'name',
                    render: (name: string, r: AIModelConfig) => (
                      <Space wrap>
                        <strong>{name}</strong>
                        {r.is_default && (
                          <Tag color="green" size="small">
                            Default
                          </Tag>
                        )}
                        {!r.is_enabled && (
                          <Tag color="grey" size="small">
                            Inactive
                          </Tag>
                        )}
                      </Space>
                    ),
                  },
                  {
                    title: 'Provider',
                    key: 'provider',
                    render: (_, r: AIModelConfig) => (
                      <Space wrap>
                        <Tag color={r.provider_type === 'local' ? 'orange' : 'blue'} size="small">
                          {r.provider_type}
                        </Tag>
                        <span className="sentriq-mono">{r.adapter_kind}</span>
                      </Space>
                    ),
                  },
                  {
                    title: 'Model & Endpoint',
                    key: 'model',
                    render: (_, r: AIModelConfig) => (
                      <div>
                        <div className="sentriq-mono sentriq-break">{r.model_id}</div>
                        <Typography.Text type="tertiary" size="small">
                          <span className="sentriq-mono sentriq-break">{r.base_url}</span>
                        </Typography.Text>
                      </div>
                    ),
                  },
                  {
                    title: 'API Key',
                    key: 'api_key',
                    render: (_, r: AIModelConfig) => (
                      <span className="sentriq-mono">
                        {r.has_api_key ? (r.api_key_masked ?? '****') : 'No Key (Local)'}
                      </span>
                    ),
                  },
                  {
                    title: 'Connection',
                    key: 'status',
                    render: (_, r: AIModelConfig) => (
                      <div>
                        <Space wrap>
                          <Tag color={statusTagColor(r.connection_status)} size="small">
                            {r.connection_status}
                          </Tag>
                          {r.last_latency_ms !== null && (
                            <span className="sentriq-mono" style={{ fontSize: 12 }}>
                              {r.last_latency_ms} ms
                            </span>
                          )}
                        </Space>
                        {r.last_error && (
                          <div style={{ fontSize: 12, color: 'var(--semi-color-danger)', marginTop: 4 }}>
                            {r.last_error}
                          </div>
                        )}
                      </div>
                    ),
                  },
                  {
                    title: 'Actions',
                    key: 'actions',
                    render: (_, r: AIModelConfig) => (
                      <Space wrap>
                        <Button
                          size="small"
                          loading={testingId === r.id}
                          disabled={testingId === r.id || busyId === r.id}
                          onClick={() => void handleTestConnection(r)}
                        >
                          Test Connection
                        </Button>
                        {!r.is_default && (
                          <Button
                            size="small"
                            disabled={busyId === r.id}
                            onClick={() => void handleSetDefault(r)}
                          >
                            Set Default
                          </Button>
                        )}
                        <Button
                          size="small"
                          disabled={busyId === r.id}
                          onClick={() => void handleToggleEnabled(r)}
                        >
                          {r.is_enabled ? 'Disable' : 'Enable'}
                        </Button>
                        <Button size="small" onClick={() => openEditModal(r)}>
                          Edit
                        </Button>
                        <Button
                          size="small"
                          type="danger"
                          disabled={busyId === r.id}
                          onClick={() => setDeleteTarget(r)}
                        >
                          Delete
                        </Button>
                      </Space>
                    ),
                  },
                ]}
              />
            </StateView>
          </TabPane>

          <TabPane tab="User Provisioning" itemKey="provisioning">
            <Banner
              type="info"
              fullMode={false}
              style={{ marginBottom: 14 }}
              description="Live API (E2-T04): The first account is created via sentriq-cli seed-user (Deployment Owner). Public self-registration is disabled (ADR-012). Additional qa_engineer accounts are invited using single-use tokens (24h TTL) and must configure their own Cloud AI keys."
            />
            <Descriptions
              row
              style={{ marginBottom: 16 }}
              data={[
                { key: 'Active User', value: user?.email ?? '-' },
                { key: 'Full Name', value: user?.full_name ?? '-' },
                { key: 'Role', value: <Tag color="blue">{user?.role ?? 'qa_engineer'}</Tag> },
                {
                  key: 'AI Access Tier',
                  value: isOwner ? (
                    <Tag color="orange">Deployment Owner (Cloud + Local AI)</Tag>
                  ) : (
                    <Tag color="cyan">Invited QA Engineer (Per-User Cloud AI)</Tag>
                  ),
                },
                { key: 'Account Status', value: <Tag color="green">{user?.account_status ?? 'active'}</Tag> },
              ]}
            />
            <Card title="Invite Additional QA Engineer (POST /api/v1/auth/invitations)" style={{ maxWidth: 560 }}>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 12, width: '100%' }}>
                {inviteError && (
                  <Banner
                    type="danger"
                    fullMode={false}
                    style={{ width: '100%' }}
                    description={inviteError}
                    onClose={() => setInviteError(null)}
                  />
                )}

                {issuedInvite && (
                  <Banner
                    type="success"
                    fullMode={false}
                    style={{ width: '100%' }}
                    description={
                      <div>
                        <div>
                          Invitation successfully issued for <strong>{issuedInvite.email}</strong> (expires{' '}
                          <span className="sentriq-mono">{issuedInvite.expires_at}</span>).
                        </div>
                        <div style={{ marginTop: 6 }}>
                          Single-use token (copy now, not stored in browser):{' '}
                          <code className="sentriq-mono sentriq-break">{issuedInvite.invitation_token}</code>
                        </div>
                        <div style={{ marginTop: 4 }}>
                          Activation URL:{' '}
                          <Typography.Text copyable={{ content: `${window.location.origin}/accept-invitation?token=${issuedInvite.invitation_token}` }}>
                            <span className="sentriq-mono sentriq-break">
                              /accept-invitation?token={issuedInvite.invitation_token}
                            </span>
                          </Typography.Text>
                        </div>
                        <div style={{ marginTop: 8 }}>
                          <Button size="small" onClick={() => setIssuedInvite(null)}>
                            Dismiss Token from Screen
                          </Button>
                        </div>
                      </div>
                    }
                  />
                )}

                <Form onSubmit={handleCreateInvitation} style={{ width: '100%' }}>
                  <Form.Input
                    field="email"
                    label="QA Engineer Email"
                    placeholder="colleague.qa@sentriq.local"
                    rules={[
                      { required: true, message: 'Email is required' },
                      { type: 'email', message: 'Invalid email format' },
                    ]}
                  />
                  <Form.Input
                    field="full_name"
                    label="Full Name"
                    placeholder="QA Engineer Full Name"
                    rules={[
                      { required: true, message: 'Full name is required' },
                      { min: 2, message: 'Minimum 2 characters' },
                    ]}
                  />
                  <Button type="primary" theme="solid" htmlType="submit" loading={inviteSubmitting} disabled={inviteSubmitting}>
                    {inviteSubmitting ? 'Issuing Invitation...' : 'Issue Invitation Token'}
                  </Button>
                </Form>
              </div>
            </Card>
          </TabPane>

          <TabPane tab="Governance Policy" itemKey="governance">
            {governanceQuery.isError && (
              <Banner
                type="danger"
                fullMode={false}
                description="Failed to load governance settings from Control Plane."
                style={{ marginBottom: 12 }}
              />
            )}
            <Descriptions
              row
              data={[
                {
                  key: 'Approval TTL (Locked ADR-010)',
                  value: governanceQuery.data
                    ? `${governanceQuery.data.approval_ttl_hours} hours`
                    : governanceQuery.isError
                      ? 'Unavailable'
                      : 'Loading...',
                },
                {
                  key: 'Max Executions per Approval (Locked ADR-010)',
                  value: governanceQuery.data
                    ? `${governanceQuery.data.max_executions_per_approval} (Single-Use, zero-contact infra retry only)`
                    : governanceQuery.isError
                      ? 'Unavailable'
                      : 'Loading...',
                },
                {
                  key: 'Evidence Retention (ADR-006)',
                  value: governanceQuery.data
                    ? `${governanceQuery.data.evidence_retention_days} days`
                    : governanceQuery.isError
                      ? 'Unavailable'
                      : 'Loading...',
                },
                {
                  key: 'Max Repo Archive',
                  value: governanceQuery.data
                    ? `${governanceQuery.data.repo_max_size_mb} MB`
                    : governanceQuery.isError
                      ? 'Unavailable'
                      : 'Loading...',
                },
                {
                  key: 'Max Repo Extracted Size',
                  value: governanceQuery.data
                    ? `${governanceQuery.data.repo_max_extracted_mb} MB`
                    : governanceQuery.isError
                      ? 'Unavailable'
                      : 'Loading...',
                },
                {
                  key: 'Max Repo File Count',
                  value: governanceQuery.data
                    ? `${governanceQuery.data.repo_max_file_count.toLocaleString()} files`
                    : governanceQuery.isError
                      ? 'Unavailable'
                      : 'Loading...',
                },
                {
                  key: 'Max Concurrent Heavy Workers (ZAP/Playwright)',
                  value: governanceQuery.data
                    ? `${governanceQuery.data.max_concurrent_heavy_workers} (serial semaphore)`
                    : governanceQuery.isError
                      ? 'Unavailable'
                      : 'Loading...',
                },
                {
                  key: 'Max Concurrent Workers',
                  value: governanceQuery.data
                    ? String(governanceQuery.data.max_concurrent_workers)
                    : governanceQuery.isError
                      ? 'Unavailable'
                      : 'Loading...',
                },
              ]}
            />
          </TabPane>

          <TabPane tab="Audit Logs" itemKey="audit-logs">
            <Space style={{ marginBottom: 12, flexWrap: 'wrap' }}>
              <Input
                placeholder="Exact event_type filter (e.g. ai_model_config.created)..."
                value={eventFilter}
                onChange={(v) => setEventFilter(v)}
                showClear
                style={{ width: 290 }}
              />
              <Select
                placeholder="Preset event"
                style={{ width: 240 }}
                value={eventFilter || undefined}
                onChange={(v) => setEventFilter(String(v ?? ''))}
                showClear
                optionList={[
                  { value: 'auth.login_succeeded', label: 'auth.login_succeeded' },
                  { value: 'auth.token_refreshed', label: 'auth.token_refreshed' },
                  { value: 'auth.logout_completed', label: 'auth.logout_completed' },
                  { value: 'user.invited', label: 'user.invited' },
                  { value: 'user.activated', label: 'user.activated' },
                  { value: 'ai_model_config.created', label: 'ai_model_config.created' },
                  { value: 'ai_model_config.updated', label: 'ai_model_config.updated' },
                  { value: 'ai_model_config.tested', label: 'ai_model_config.tested' },
                  { value: 'ai_model_config.deleted', label: 'ai_model_config.deleted' },
                  { value: 'ai_router.completed', label: 'ai_router.completed' },
                ]}
              />
              <Button onClick={() => void auditLogsQuery.refetch()} loading={auditLogsQuery.isFetching}>
                Refresh Logs
              </Button>
            </Space>

            <StateView
              mode={
                auditLogsQuery.isLoading
                  ? 'loading'
                  : auditLogsQuery.isError
                    ? 'error'
                    : (auditLogsQuery.data?.items.length ?? 0) === 0
                      ? 'empty'
                      : 'ready'
              }
              errorDescription={
                auditLogsQuery.error instanceof Error
                  ? auditLogsQuery.error.message
                  : 'Failed to load audit logs from server.'
              }
              emptyTitle="No matching audit log entries yet"
              emptyDescription="Audit logs only display activity belonging to your QA Engineer account (actor_id isolation)."
              onRetry={() => void auditLogsQuery.refetch()}
            >
              <Table
                rowKey="id"
                pagination={false}
                dataSource={auditLogsQuery.data?.items ?? []}
                columns={[
                  { title: 'ID', dataIndex: 'id' },
                  { title: 'Event Type', dataIndex: 'event_type', render: (e: string) => <Tag size="small">{e}</Tag> },
                  {
                    title: 'Entity',
                    key: 'ent',
                    render: (_, r) => (
                      <span className="sentriq-mono">
                        {r.entity_type}:{r.entity_id}
                      </span>
                    ),
                  },
                  {
                    title: 'Entry Hash',
                    dataIndex: 'entry_hash',
                    render: (h: string) => <span className="sentriq-mono">{h.slice(0, 16)}...</span>,
                  },
                  { title: 'Timestamp', dataIndex: 'created_at' },
                ]}
              />
            </StateView>
          </TabPane>
        </Tabs>
      </Card>

      <Modal
        title={editingConfig ? `Edit AI Provider — ${editingConfig.name}` : 'Add AI Provider'}
        visible={modalOpen}
        onCancel={() => setModalOpen(false)}
        footer={
          <Space>
            <Button onClick={() => setModalOpen(false)} disabled={formSaving}>
              Cancel
            </Button>
            <Button type="primary" theme="solid" loading={formSaving} onClick={() => void handleSaveAIProvider()}>
              Save AI Provider
            </Button>
          </Space>
        }
        width={620}
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          {formError && (
            <Banner type="danger" fullMode={false} description={formError} onClose={() => setFormError(null)} />
          )}

          <div>
            <label htmlFor="ai-profile-name" style={{ display: 'block', fontWeight: 600, marginBottom: 4 }}>
              Profile Name
            </label>
            <Input
              id="ai-profile-name"
              aria-label="Profile Name"
              value={formState.name}
              onChange={(v) => setFormState((prev) => ({ ...prev, name: v }))}
              placeholder="Example: Personal OpenAI Primary"
            />
          </div>

          <div>
            <label htmlFor="ai-provider-select" style={{ display: 'block', fontWeight: 600, marginBottom: 4 }}>
              Provider Type
            </label>
            <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
              <select
                id="ai-provider-select"
                aria-label="Provider Type"
                disabled={Boolean(editingConfig)}
                value={formState.adapterKind}
                onChange={(e) => handleAdapterChange(e.target.value as AdapterKind)}
                style={{
                  flex: 1,
                  padding: '6px 10px',
                  borderRadius: 6,
                  border: '1px solid var(--semi-color-border)',
                  background: 'var(--semi-color-bg-2)',
                  color: 'var(--semi-color-text-0)',
                }}
              >
                {visiblePresets.map((p) => (
                  <option key={p.kind} value={p.kind}>
                    {p.label}
                  </option>
                ))}
              </select>
              <Tag color={activePreset.providerType === 'local' ? 'orange' : 'blue'}>
                {activePreset.providerType === 'local' ? 'Local (Owner-only)' : 'Cloud (HTTPS)'}
              </Tag>
            </div>
          </div>

          <div>
            <label htmlFor="ai-base-url" style={{ display: 'block', fontWeight: 600, marginBottom: 4 }}>
              API Base URL
            </label>
            <Input
              id="ai-base-url"
              aria-label="API Base URL"
              value={formState.baseUrl}
              onChange={(v) => setFormState((prev) => ({ ...prev, baseUrl: v }))}
              placeholder={activePreset.defaultBaseUrl || 'https://api.provider.example/v1'}
            />
          </div>

          <div>
            <label htmlFor="ai-model-id" style={{ display: 'block', fontWeight: 600, marginBottom: 4 }}>
              Model ID
            </label>
            <Input
              id="ai-model-id"
              aria-label="Model ID"
              value={formState.modelId}
              onChange={(v) => setFormState((prev) => ({ ...prev, modelId: v }))}
              placeholder={activePreset.modelPlaceholder}
            />
            {discoveredModelsForEdit.length > 0 && (
              <div style={{ marginTop: 6 }}>
                <Typography.Text type="tertiary" size="small">
                  Models detected on server:{' '}
                </Typography.Text>
                <Space wrap style={{ marginTop: 4 }}>
                  {discoveredModelsForEdit.slice(0, 8).map((m) => (
                    <Button
                      key={m}
                      size="small"
                      onClick={() => setFormState((prev) => ({ ...prev, modelId: m }))}
                    >
                      {m}
                    </Button>
                  ))}
                </Space>
              </div>
            )}
          </div>

          <div>
            <label htmlFor="ai-api-key" style={{ display: 'block', fontWeight: 600, marginBottom: 4 }}>
              API Key {activePreset.requiresApiKey ? '(Required for Cloud AI)' : '(Optional for Local AI)'}
            </label>
            <Input
              id="ai-api-key"
              aria-label="API Key"
              mode="password"
              value={formState.apiKey}
              onChange={(v) => setFormState((prev) => ({ ...prev, apiKey: v, clearApiKey: false }))}
              placeholder={
                editingConfig
                  ? editingConfig.has_api_key
                    ? `Stored (${editingConfig.api_key_masked ?? '****'}) — leave empty to keep existing key`
                    : 'Leave empty if no key is used'
                  : activePreset.requiresApiKey
                    ? 'Enter your personal API Key (encrypted with AES-256-GCM)'
                    : 'Optional for local runtime'
              }
            />
            {editingConfig && !activePreset.requiresApiKey && editingConfig.has_api_key && (
              <div style={{ marginTop: 6 }}>
                <Checkbox
                  checked={formState.clearApiKey}
                  onChange={(e) =>
                    setFormState((prev) => ({ ...prev, clearApiKey: Boolean(e.target.checked), apiKey: '' }))
                  }
                >
                  Remove optional stored API Key from this Local AI
                </Checkbox>
              </div>
            )}
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
            <div>
              <label htmlFor="ai-context-window" style={{ display: 'block', fontWeight: 600, marginBottom: 4 }}>
                Context Window (tokens)
              </label>
              <Input
                id="ai-context-window"
                aria-label="Context Window"
                value={formState.maxContextTokens}
                onChange={(v) => setFormState((prev) => ({ ...prev, maxContextTokens: v }))}
                placeholder="8192"
              />
            </div>
            <div>
              <label htmlFor="ai-temperature" style={{ display: 'block', fontWeight: 600, marginBottom: 4 }}>
                Temperature (0.0 – 2.0, optional)
              </label>
              <Input
                id="ai-temperature"
                aria-label="Temperature"
                value={formState.temperature}
                onChange={(v) => setFormState((prev) => ({ ...prev, temperature: v }))}
                placeholder="0.2"
              />
            </div>
          </div>

          <div>
            <div style={{ fontWeight: 600, marginBottom: 4 }}>Routing Tasks (optional — empty = all tasks)</div>
            <Select
              multiple
              style={{ width: '100%' }}
              placeholder="All AI tasks"
              optionList={ROUTING_TASK_OPTIONS}
              value={formState.routingTasks}
              onChange={(vals) =>
                setFormState((prev) => ({
                  ...prev,
                  routingTasks: Array.isArray(vals) ? vals.map(String) : [],
                }))
              }
            />
          </div>

          <Space wrap>
            <Checkbox
              checked={formState.isEnabled}
              onChange={(e) => setFormState((prev) => ({ ...prev, isEnabled: Boolean(e.target.checked) }))}
            >
              Active / Enabled
            </Checkbox>
            <Checkbox
              checked={formState.isDefault}
              onChange={(e) => setFormState((prev) => ({ ...prev, isDefault: Boolean(e.target.checked) }))}
            >
              Set as Default Provider for my account
            </Checkbox>
          </Space>
        </div>
      </Modal>

      <Modal
        title="Delete AI Provider Configuration?"
        visible={deleteTarget !== null}
        onCancel={() => setDeleteTarget(null)}
        onOk={() => void handleConfirmDelete()}
        okText="Yes, Delete Configuration"
        okButtonProps={{ type: 'danger', loading: deleteTarget !== null && busyId === deleteTarget.id }}
        cancelText="Cancel"
      >
        <p>
          Configuration <strong>{deleteTarget?.name}</strong> (<span className="sentriq-mono">{deleteTarget?.adapter_kind}</span> /{' '}
          <span className="sentriq-mono">{deleteTarget?.model_id}</span>) and its encrypted API Key will be permanently removed from your account.
        </p>
      </Modal>
    </AppShell>
  );
}
