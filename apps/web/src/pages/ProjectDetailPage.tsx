import {
  Banner,
  Button,
  Card,
  Checkbox,
  Descriptions,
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
import { useState } from 'react';
import { useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { AppShell } from '../components/AppShell';
import { DefectsPanel } from '../components/DefectsPanel';
import { QATestCaseSpreadsheet } from '../components/QATestCaseSpreadsheet';
import { StateView } from '../components/StateView';
import {
  JobStatusTag,
  SeverityTag,
  VerdictTag,
} from '../components/StatusBadges';
import { ApiClientError, sentriqApiClient } from '../services/apiClient';
import type {
  CreateTargetRequest,
  ProjectTarget,
  TargetAccount,
  TargetAccountTestResponse,
  TargetScope,
  TestEmailProviderTestResponse,
  UpdateTargetRequest,
} from '../types/api';

const PROJECT_TABS = [
  { key: 'overview', label: 'Overview' },
  { key: 'targets', label: 'Targets' },
  { key: 'automation', label: 'Automation' },
  { key: 'security', label: 'Security' },
  { key: 'source-audit', label: 'Source Audit' },
  { key: 'test-plans', label: 'Test Plans' },
  { key: 'executions', label: 'Executions' },
  { key: 'findings', label: 'Findings' },
  { key: 'reports', label: 'Reports' },
];

const ALLOWED_HTTP_METHOD_OPTIONS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'].map((m) => ({
  value: m,
  label: m,
}));

function extractError(err: unknown, fallback: string): string {
  if (err instanceof ApiClientError) {
    return err.message || fallback;
  }
  return fallback;
}

function splitCommaList(raw: string): string[] {
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function authStatusTagColor(status: ProjectTarget['authorization_status']): 'green' | 'orange' | 'red' {
  switch (status) {
    case 'declared_authorized':
      return 'green';
    case 'revoked':
      return 'red';
    default:
      return 'orange';
  }
}

interface TargetFormState {
  targetType: 'web_url' | 'github_repo';
  name: string;
  url: string;
  defaultBranch: string;
  authorizationStatus: 'declared_authorized' | 'pending_verification' | 'revoked';
  authorizationNote: string;
  authToken: string;
  isPrivateLab: boolean;
  labHost: string;
  labIp: string;
  labPort: string;
}

const DEFAULT_TARGET_FORM: TargetFormState = {
  targetType: 'web_url',
  name: '',
  url: '',
  defaultBranch: 'main',
  authorizationStatus: 'declared_authorized',
  authorizationNote: '',
  authToken: '',
  isPrivateLab: false,
  labHost: '',
  labIp: '',
  labPort: '3000',
};

interface EmailFormState {
  name: string;
  providerKind: 'mailpit' | 'mailhog' | 'sandbox_webhook';
  endpointUrl: string;
  credential: string;
  isPrivateLab: boolean;
  labHost: string;
  labIp: string;
  labPort: string;
}

export function ProjectDetailPage() {
  const { projectId = '' } = useParams<{ projectId: string }>();
  const [searchParams, setSearchParams] = useSearchParams();
  const navigate = useNavigate();
  const queryClient = useQueryClient();

  const activeTab = searchParams.get('tab') || 'overview';

  const [bannerError, setBannerError] = useState<string | null>(null);
  const [bannerSuccess, setBannerSuccess] = useState<string | null>(null);

  // Project edit state
  const [editProjectOpen, setEditProjectOpen] = useState(false);
  const [editProjectName, setEditProjectName] = useState('');
  const [editProjectDesc, setEditProjectDesc] = useState('');
  const [projectSaving, setProjectSaving] = useState(false);

  // Target create/edit modal state
  const [targetModalOpen, setTargetModalOpen] = useState(false);
  const [editingTarget, setEditingTarget] = useState<ProjectTarget | null>(null);
  const [targetForm, setTargetForm] = useState<TargetFormState>(DEFAULT_TARGET_FORM);
  const [targetSubmitting, setTargetSubmitting] = useState(false);

  // Scope modal state
  const [scopeTarget, setScopeTarget] = useState<ProjectTarget | null>(null);
  const [scopeDraft, setScopeDraft] = useState<TargetScope | null>(null);
  const [scopeLoading, setScopeLoading] = useState(false);
  const [scopeSaving, setScopeSaving] = useState(false);

  // Email provider modal & test state
  const [emailModalOpen, setEmailModalOpen] = useState(false);
  const [emailForm, setEmailForm] = useState<EmailFormState>({
    name: 'Lab Mailpit',
    providerKind: 'mailpit',
    endpointUrl: '',
    credential: '',
    isPrivateLab: false,
    labHost: 'mailpit.lab',
    labIp: '172.29.0.20',
    labPort: '8025',
  });
  const [emailSaving, setEmailSaving] = useState(false);
  const [emailTesting, setEmailTesting] = useState(false);
  const [emailTestResult, setEmailTestResult] = useState<TestEmailProviderTestResponse | null>(null);

  // Target account modal & test state
  const [accountModalOpen, setAccountModalOpen] = useState(false);
  const [editingAccount, setEditingAccount] = useState<TargetAccount | null>(null);
  const [accountTargetId, setAccountTargetId] = useState<string>('');
  const [accountLabel, setAccountLabel] = useState('');
  const [accountUsername, setAccountUsername] = useState('');
  const [accountEmail, setAccountEmail] = useState('');
  const [accountPassword, setAccountPassword] = useState('');
  const [accountSaving, setAccountSaving] = useState(false);
  const [accountTestResults, setAccountTestResults] = useState<Record<string, TargetAccountTestResponse>>({});

  const projectQuery = useQuery({
    queryKey: ['project', projectId],
    queryFn: () => sentriqApiClient.getProject(projectId),
    enabled: Boolean(projectId),
    retry: false,
  });

  const targetsQuery = useQuery({
    queryKey: ['project-targets', projectId],
    queryFn: () => sentriqApiClient.listTargets(projectId),
    enabled: Boolean(projectId),
    retry: false,
  });

  const accountsQuery = useQuery({
    queryKey: ['project-target-accounts', projectId],
    queryFn: () => sentriqApiClient.listTargetAccounts(projectId),
    enabled: Boolean(projectId),
    retry: false,
  });

  const emailProviderQuery = useQuery({
    queryKey: ['project-email-provider', projectId],
    queryFn: async () => {
      try {
        return await sentriqApiClient.getTestEmailProvider(projectId);
      } catch (err) {
        if (err instanceof ApiClientError && err.status === 404) {
          return null;
        }
        throw err;
      }
    },
    enabled: Boolean(projectId),
    retry: false,
  });

  const project = projectQuery.data;
  const targets = targetsQuery.data?.items ?? [];
  const webTargets = targets.filter((t) => t.target_type === 'web_url');
  const targetAccounts = accountsQuery.data?.items ?? [];
  const emailProvider = emailProviderQuery.data ?? null;

  const plansQuery = useQuery({
    queryKey: ['test-plans', projectId],
    queryFn: () => sentriqApiClient.listTestPlans(projectId!, { limit: 50 }),
    enabled:
      Boolean(projectId) &&
      (activeTab === 'test-plans' ||
        activeTab === 'security' ||
        activeTab === 'source-audit'),
  });

  const executionsQuery = useQuery({
    queryKey: ['executions', 'project', projectId],
    queryFn: () => sentriqApiClient.listExecutions({ project_id: projectId, limit: 50 }),
    enabled: Boolean(projectId) && activeTab === 'executions',
  });

  const secFindingsQuery = useQuery({
    queryKey: ['security-findings', projectId],
    queryFn: () => sentriqApiClient.listSecurityFindings(projectId!),
    enabled: Boolean(projectId) && activeTab === 'findings',
  });

  const srcFindingsQuery = useQuery({
    queryKey: ['source-audit-findings', projectId],
    queryFn: () => sentriqApiClient.listSourceAuditFindings(projectId!),
    enabled: Boolean(projectId) && activeTab === 'findings',
  });

  const reportsQuery = useQuery({
    queryKey: ['project-reports', projectId],
    queryFn: () => sentriqApiClient.listReports(projectId!),
    enabled: Boolean(projectId) && activeTab === 'reports',
  });

  const plans = plansQuery.data?.items ?? [];
  const executions = executionsQuery.data?.items ?? [];
  const secFindings = secFindingsQuery.data?.items ?? [];
  const srcFindings = srcFindingsQuery.data?.items ?? [];
  const reports = reportsQuery.data?.items ?? [];

  const refreshPhase3Queries = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ['project', projectId] }),
      queryClient.invalidateQueries({ queryKey: ['projects'] }),
      queryClient.invalidateQueries({ queryKey: ['project-targets', projectId] }),
      queryClient.invalidateQueries({ queryKey: ['project-target-accounts', projectId] }),
      queryClient.invalidateQueries({ queryKey: ['project-email-provider', projectId] }),
    ]);
  };

  const openEditProjectModal = () => {
    if (!project) return;
    setEditProjectName(project.name);
    setEditProjectDesc(project.description);
    setEditProjectOpen(true);
  };

  const handleSaveProject = async () => {
    if (!project) return;
    setBannerError(null);
    setProjectSaving(true);
    try {
      await sentriqApiClient.updateProject(project.id, {
        name: editProjectName.trim(),
        description: editProjectDesc,
      });
      setEditProjectOpen(false);
      setBannerSuccess('Project details updated successfully.');
      await refreshPhase3Queries();
    } catch (err) {
      setBannerError(extractError(err, 'Failed to update project.'));
    } finally {
      setProjectSaving(false);
    }
  };

  const handleArchiveProject = async () => {
    if (!project) return;
    setBannerError(null);
    try {
      await sentriqApiClient.archiveProject(project.id);
      setBannerSuccess('Project archived (read-only).');
      await refreshPhase3Queries();
    } catch (err) {
      setBannerError(extractError(err, 'Failed to archive project.'));
    }
  };

  const openCreateTargetModal = () => {
    setEditingTarget(null);
    setTargetForm(DEFAULT_TARGET_FORM);
    setTargetModalOpen(true);
  };

  const openEditTargetModal = (tgt: ProjectTarget) => {
    const ep = tgt.private_lab_endpoints[0];
    setEditingTarget(tgt);
    setTargetForm({
      targetType: tgt.target_type,
      name: tgt.name,
      url: tgt.web_url ?? tgt.repo_url ?? '',
      defaultBranch: tgt.default_branch ?? 'main',
      authorizationStatus: tgt.authorization_status,
      authorizationNote: tgt.authorization_note ?? '',
      authToken: '',
      isPrivateLab: tgt.is_private_lab,
      labHost: ep?.host ?? '',
      labIp: ep?.ip ?? '',
      labPort: ep ? String(ep.port) : '3000',
    });
    setTargetModalOpen(true);
  };

  const handleSaveTarget = async () => {
    setBannerError(null);
    setBannerSuccess(null);
    setTargetSubmitting(true);
    try {
      const isWeb = targetForm.targetType === 'web_url';
      const useLab = isWeb && targetForm.isPrivateLab;
      const endpoints = useLab
        ? [
            {
              host: targetForm.labHost.trim(),
              ip: targetForm.labIp.trim(),
              port: Number(targetForm.labPort.trim() || 3000),
            },
          ]
        : [];
      const token = targetForm.authToken.trim();

      if (!editingTarget) {
        const createStatus =
          targetForm.authorizationStatus === 'revoked' ? 'pending_verification' : targetForm.authorizationStatus;
        const payload: CreateTargetRequest = {
          target_type: targetForm.targetType,
          name: targetForm.name.trim(),
          authorization_status: createStatus,
          authorization_note: targetForm.authorizationNote.trim(),
          is_private_lab: useLab,
          private_lab_endpoints: endpoints,
        };
        if (isWeb) {
          payload.web_url = targetForm.url.trim();
        } else {
          payload.repo_url = targetForm.url.trim();
          if (targetForm.defaultBranch.trim()) {
            payload.default_branch = targetForm.defaultBranch.trim();
          }
        }
        if (token) {
          payload.auth_config = {
            type: isWeb ? 'bearer' : 'github_pat_ro',
            token,
          };
        }
        await sentriqApiClient.createTarget(projectId, payload);
        setBannerSuccess('Target registered and encrypted successfully.');
      } else {
        const updatePayload: UpdateTargetRequest = {
          name: targetForm.name.trim(),
          authorization_status: targetForm.authorizationStatus,
          authorization_note: targetForm.authorizationNote.trim(),
        };
        if (isWeb) {
          updatePayload.web_url = targetForm.url.trim();
          updatePayload.is_private_lab = useLab;
          updatePayload.private_lab_endpoints = endpoints;
        } else {
          updatePayload.repo_url = targetForm.url.trim();
          if (targetForm.defaultBranch.trim()) {
            updatePayload.default_branch = targetForm.defaultBranch.trim();
          }
        }
        if (token) {
          updatePayload.auth_config = {
            type: isWeb ? 'bearer' : 'github_pat_ro',
            token,
          };
        }
        await sentriqApiClient.updateTarget(editingTarget.id, updatePayload);
        setBannerSuccess('Target configuration updated successfully.');
      }
      setTargetModalOpen(false);
      await refreshPhase3Queries();
    } catch (err) {
      setBannerError(extractError(err, 'Failed to save target configuration.'));
    } finally {
      setTargetSubmitting(false);
    }
  };

  const handleRevokeTargetAuthorization = async (tgt: ProjectTarget) => {
    setBannerError(null);
    try {
      await sentriqApiClient.updateTarget(tgt.id, {
        authorization_status: 'revoked',
      });
      setBannerSuccess(
        tgt.is_private_lab
          ? `Authorized Private Lab "${tgt.name}" authorization revoked.`
          : `Target "${tgt.name}" testing authorization revoked.`,
      );
      await refreshPhase3Queries();
    } catch (err) {
      setBannerError(extractError(err, 'Failed to revoke target authorization.'));
    }
  };

  const handleValidateTarget = async (targetId: string) => {
    setBannerError(null);
    try {
      const res = await sentriqApiClient.validateTarget(targetId);
      const conn = String((res.details as Record<string, unknown> | undefined)?.connectivity_status ?? res.validation_status);
      setBannerSuccess(`Target validation completed: status=${res.validation_status}, connectivity=${conn}.`);
      await queryClient.invalidateQueries({ queryKey: ['project-targets', projectId] });
    } catch (err) {
      setBannerError(extractError(err, 'Target connectivity/SSRF validation failed.'));
      await queryClient.invalidateQueries({ queryKey: ['project-targets', projectId] });
    }
  };

  const handleDeleteTarget = async (targetId: string) => {
    setBannerError(null);
    try {
      await sentriqApiClient.deleteTarget(targetId);
      setBannerSuccess('Target deleted.');
      await refreshPhase3Queries();
    } catch (err) {
      setBannerError(extractError(err, 'Failed to delete target.'));
    }
  };

  const openScopeEditor = async (tgt: ProjectTarget) => {
    setScopeTarget(tgt);
    setScopeLoading(true);
    setBannerError(null);
    try {
      const scp = await sentriqApiClient.getScope(tgt.id);
      setScopeDraft(scp);
    } catch (err) {
      setBannerError(extractError(err, 'Failed to load target scope.'));
      setScopeTarget(null);
    } finally {
      setScopeLoading(false);
    }
  };

  const handleSaveScope = async () => {
    if (!scopeTarget || !scopeDraft) return;
    setScopeSaving(true);
    setBannerError(null);
    try {
      await sentriqApiClient.updateScope(scopeTarget.id, {
        allowed_hosts: scopeDraft.allowed_hosts,
        include_paths: scopeDraft.include_paths,
        exclude_paths: scopeDraft.exclude_paths,
        allowed_methods: scopeDraft.allowed_methods,
        allow_active_scan: scopeDraft.allow_active_scan,
        max_requests_per_sec: scopeDraft.max_requests_per_sec,
        max_crawl_depth: scopeDraft.max_crawl_depth,
        privacy_level: scopeDraft.privacy_level,
        ...(scopeTarget.target_type === 'web_url'
          ? {
              allow_auto_register: scopeDraft.allow_auto_register,
              consent_policy: scopeDraft.consent_policy,
            }
          : {
              repo_max_size_mb: scopeDraft.repo_max_size_mb,
              repo_max_extracted_mb: scopeDraft.repo_max_extracted_mb,
              repo_max_file_count: scopeDraft.repo_max_file_count,
              repo_max_single_file_kb: scopeDraft.repo_max_single_file_kb,
              repo_exclude_globs: scopeDraft.repo_exclude_globs,
            }),
      });
      setBannerSuccess('Scope configuration saved successfully.');
      setScopeTarget(null);
      setScopeDraft(null);
    } catch (err) {
      setBannerError(extractError(err, 'Failed to update target scope.'));
    } finally {
      setScopeSaving(false);
    }
  };

  const openEmailModal = () => {
    const ep = emailProvider?.private_lab_endpoints[0];
    setEmailForm({
      name: emailProvider?.name ?? 'Lab Mailpit',
      providerKind: emailProvider?.provider_kind ?? 'mailpit',
      endpointUrl: emailProvider?.endpoint_url ?? '',
      credential: '',
      isPrivateLab: emailProvider?.is_private_lab ?? false,
      labHost: ep?.host ?? 'mailpit.lab',
      labIp: ep?.ip ?? '172.29.0.20',
      labPort: ep ? String(ep.port) : '8025',
    });
    setEmailModalOpen(true);
  };

  const handleSaveEmailProvider = async () => {
    setBannerError(null);
    setEmailSaving(true);
    try {
      const cred = emailForm.credential.trim();
      await sentriqApiClient.upsertTestEmailProvider(projectId, {
        name: emailForm.name.trim(),
        provider_kind: emailForm.providerKind,
        endpoint_url: emailForm.endpointUrl.trim(),
        ...(cred ? { credential: cred } : {}),
        is_private_lab: emailForm.isPrivateLab,
        private_lab_endpoints: emailForm.isPrivateLab
          ? [
              {
                host: emailForm.labHost.trim(),
                ip: emailForm.labIp.trim(),
                port: Number(emailForm.labPort.trim() || 8025),
              },
            ]
          : [],
        is_enabled: true,
      });
      setEmailModalOpen(false);
      setBannerSuccess('Provider email/OTP testing tersimpan di Credential Vault.');
      await queryClient.invalidateQueries({ queryKey: ['project-email-provider', projectId] });
    } catch (err) {
      setBannerError(extractError(err, 'Failed to save sandbox email provider.'));
    } finally {
      setEmailSaving(false);
    }
  };

  const handleTestEmailProvider = async () => {
    setEmailTesting(true);
    setBannerError(null);
    try {
      const res = await sentriqApiClient.testEmailProvider(projectId);
      setEmailTestResult(res);
      await queryClient.invalidateQueries({ queryKey: ['project-email-provider', projectId] });
    } catch (err) {
      setBannerError(extractError(err, 'Email provider connection test failed.'));
    } finally {
      setEmailTesting(false);
    }
  };

  const handleDeleteEmailProvider = async () => {
    setBannerError(null);
    try {
      await sentriqApiClient.deleteTestEmailProvider(projectId);
      setEmailTestResult(null);
      setBannerSuccess('Sandbox email provider deleted.');
      await refreshPhase3Queries();
    } catch (err) {
      setBannerError(extractError(err, 'Failed to delete sandbox email provider.'));
    }
  };

  const openAddAccountModal = () => {
    setEditingAccount(null);
    setAccountTargetId(webTargets[0]?.id ?? '');
    setAccountLabel('');
    setAccountUsername('');
    setAccountEmail('');
    setAccountPassword('');
    setAccountModalOpen(true);
  };

  const openEditAccountModal = (acc: TargetAccount) => {
    setEditingAccount(acc);
    setAccountTargetId(acc.target_id);
    setAccountLabel(acc.account_label);
    setAccountUsername(acc.username ?? '');
    setAccountEmail(acc.email);
    setAccountPassword('');
    setAccountModalOpen(true);
  };

  const handleSaveAccount = async () => {
    setBannerError(null);
    setAccountSaving(true);
    try {
      if (editingAccount) {
        await sentriqApiClient.updateTargetAccount(editingAccount.id, {
          account_label: accountLabel.trim(),
          username: accountUsername.trim() || null,
          email: accountEmail.trim(),
          ...(accountPassword ? { password: accountPassword } : {}),
        });
        setBannerSuccess('Target test account updated (existing password preserved if blank).');
      } else {
        await sentriqApiClient.createTargetAccount(accountTargetId, {
          account_label: accountLabel.trim(),
          username: accountUsername.trim() || null,
          email: accountEmail.trim(),
          password: accountPassword,
          ...(emailProvider ? { email_provider_id: emailProvider.id } : {}),
        });
        setBannerSuccess('Target test account encrypted into Credential Vault.');
      }
      setAccountModalOpen(false);
      await queryClient.invalidateQueries({ queryKey: ['project-target-accounts', projectId] });
    } catch (err) {
      setBannerError(extractError(err, 'Failed to save target test account.'));
    } finally {
      setAccountSaving(false);
    }
  };

  const handleRequestAutoRegister = async (targetId: string) => {
    setBannerError(null);
    try {
      await sentriqApiClient.requestAutoRegister(targetId);
      setBannerSuccess('Automated test account registration request submitted.');
    } catch (err) {
      setBannerError(extractError(err, 'Auto account registration is not permitted or requires the Approval Engine.'));
    }
  };

  const handleTestAccount = async (accountId: string) => {
    setBannerError(null);
    try {
      const res = await sentriqApiClient.testTargetAccount(accountId);
      setAccountTestResults((prev) => ({ ...prev, [accountId]: res }));
    } catch (err) {
      setBannerError(extractError(err, 'Test account check failed.'));
    }
  };

  const handleRevokeAccount = async (accountId: string) => {
    setBannerError(null);
    try {
      await sentriqApiClient.revokeTargetAccount(accountId);
      setBannerSuccess('Target test account revoked.');
      await queryClient.invalidateQueries({ queryKey: ['project-target-accounts', projectId] });
    } catch (err) {
      setBannerError(extractError(err, 'Failed to revoke target test account.'));
    }
  };

  const handleDeleteAccount = async (accountId: string) => {
    setBannerError(null);
    try {
      await sentriqApiClient.deleteTargetAccount(accountId);
      setBannerSuccess('Target test account deleted.');
      await queryClient.invalidateQueries({ queryKey: ['project-target-accounts', projectId] });
    } catch (err) {
      setBannerError(extractError(err, 'Failed to delete target test account.'));
    }
  };

  if (projectQuery.isLoading) {
    return (
      <AppShell pageTitle="Loading Project..." pageSubtitle="Fetching project details from Control Plane" showDemoBanner={false}>
        <Card>
          <StateView mode="loading" />
        </Card>
      </AppShell>
    );
  }

  if (projectQuery.isError || !project) {
    return (
      <AppShell pageTitle="Project Detail" pageSubtitle="Failed to load project" showDemoBanner={false}>
        <Card>
          <StateView
            mode="error"
            errorTitle="Project not found or access denied"
            errorDescription={extractError(projectQuery.error, 'Unable to load project details.')}
            onRetry={() => void projectQuery.refetch()}
          />
        </Card>
      </AppShell>
    );
  }

  return (
    <AppShell
      pageTitle={project.name}
      pageSubtitle={project.description || 'Project QA & security testing workspace'}
      showDemoBanner={false}
      headerActions={
        <Space wrap>
          {project.status === 'active' && (
            <>
              <Button onClick={openEditProjectModal}>Edit Project</Button>
              <Button type="tertiary" onClick={() => void handleArchiveProject()}>
                Archive Project
              </Button>
            </>
          )}
          <Button onClick={() => navigate('/ai-assistant')}>Generate AI Plan</Button>
          <Button
            type="primary"
            theme="solid"
            disabled={project.status === 'archived'}
            onClick={openCreateTargetModal}
          >
            + Add Target
          </Button>
        </Space>
      }
    >
      <Card>
        {bannerError && (
          <Banner
            type="danger"
            fullMode={false}
            style={{ marginBottom: 12 }}
            description={bannerError}
            onClose={() => setBannerError(null)}
          />
        )}
        {bannerSuccess && (
          <Banner
            type="success"
            fullMode={false}
            style={{ marginBottom: 12 }}
            description={bannerSuccess}
            onClose={() => setBannerSuccess(null)}
          />
        )}

        <Tabs
          className="sentriq-compact-tabs"
          activeKey={PROJECT_TABS.some((t) => t.key === activeTab) ? activeTab : 'overview'}
          onChange={(key) => setSearchParams({ tab: key })}
        >
          <TabPane tab="Overview" itemKey="overview">
            <Descriptions
              row
              data={[
                { key: 'Project ID', value: <span className="sentriq-mono">{project.id}</span> },
                {
                  key: 'Status',
                  value: <Tag color={project.status === 'active' ? 'green' : 'grey'}>{project.status}</Tag>,
                },
                { key: 'Targets', value: project.targets_count },
                { key: 'Target Accounts', value: targetAccounts.length },
                { key: 'Test Plans', value: project.test_plans_count },
                { key: 'Open Defects', value: project.open_defects_count },
                { key: 'Open Vulnerabilities', value: project.open_vulnerabilities_count },
              ]}
            />
          </TabPane>

          <TabPane tab="Targets" itemKey="targets">
            <Typography.Title heading={6} style={{ marginBottom: 8 }}>
              Registered Targets ({targets.length})
            </Typography.Title>
            <StateView
              mode={targetsQuery.isLoading ? 'loading' : targetsQuery.isError ? 'error' : targets.length === 0 ? 'empty' : 'ready'}
              emptyTitle="No targets registered yet"
              emptyDescription="Add a Website URL or GitHub Repository to start configuring scopes and test accounts."
              errorDescription={extractError(targetsQuery.error, 'Failed to load target list.')}
              onRetry={() => void targetsQuery.refetch()}
            >
              <Table
                rowKey="id"
                pagination={false}
                tableLayout="fixed"
                dataSource={targets}
                columns={[
                  { title: 'Target Name', dataIndex: 'name', width: '17%' },
                  {
                    title: 'Type',
                    dataIndex: 'target_type',
                    width: 100,
                    render: (v: string) => <Tag size="small">{v}</Tag>,
                  },
                  {
                    title: 'URL / Repository',
                    key: 'url',
                    width: '25%',
                    render: (_, r) => <span className="sentriq-mono sentriq-break">{r.web_url ?? r.repo_url}</span>,
                  },
                  {
                    title: 'Authorization & Status',
                    key: 'authz',
                    width: '22%',
                    render: (_, r) => (
                      <Space wrap spacing={4}>
                        <Tag color={authStatusTagColor(r.authorization_status)} size="small">
                          {r.authorization_status}
                        </Tag>
                        <Tag color={r.validation_status === 'valid' ? 'blue' : 'red'} size="small">
                          {r.validation_status}
                        </Tag>
                        {r.is_private_lab && (
                          <Tag color="purple" size="small">
                            Private Lab ({r.private_lab_endpoints.length})
                          </Tag>
                        )}
                        {r.has_auth_config && (
                          <Tag color="cyan" size="small">
                            Vault Auth
                          </Tag>
                        )}
                      </Space>
                    ),
                  },
                  {
                    title: 'Actions',
                    key: 'actions',
                    width: 260,
                    render: (_, r) => (
                      <Space wrap>
                        <Button size="small" onClick={() => void openScopeEditor(r)}>
                          Scope
                        </Button>
                        <Button
                          size="small"
                          disabled={project.status === 'archived'}
                          onClick={() => openEditTargetModal(r)}
                        >
                          Edit
                        </Button>
                        <Button size="small" onClick={() => void handleValidateTarget(r.id)}>
                          Validate
                        </Button>
                        {r.authorization_status !== 'revoked' && (
                          <Button
                            size="small"
                            type="warning"
                            disabled={project.status === 'archived'}
                            onClick={() => void handleRevokeTargetAuthorization(r)}
                          >
                            {r.is_private_lab ? 'Revoke Lab' : 'Revoke Auth'}
                          </Button>
                        )}
                        <Button
                          size="small"
                          type="danger"
                          disabled={project.status === 'archived'}
                          onClick={() => void handleDeleteTarget(r.id)}
                        >
                          Delete
                        </Button>
                      </Space>
                    ),
                  },
                ]}
              />
            </StateView>

            {/* Test Email Provider Section */}
            <Card
              title="Test Email / OTP Sandbox Provider"
              style={{ marginTop: 20 }}
              headerExtraContent={
                <Space>
                  {emailProvider && (
                    <>
                      <Button size="small" loading={emailTesting} onClick={() => void handleTestEmailProvider()}>
                        Test Connection
                      </Button>
                      <Button
                        size="small"
                        type="danger"
                        disabled={project.status === 'archived'}
                        onClick={() => void handleDeleteEmailProvider()}
                      >
                        Delete
                      </Button>
                    </>
                  )}
                  <Button
                    size="small"
                    type="primary"
                    disabled={project.status === 'archived'}
                    onClick={openEmailModal}
                  >
                    {emailProvider ? 'Edit Provider' : '+ Configure Email Sandbox'}
                  </Button>
                </Space>
              }
            >
              {emailProviderQuery.isLoading ? (
                <StateView mode="loading" />
              ) : !emailProvider ? (
                <Typography.Text type="tertiary">
                  No email/OTP testing provider configured yet (supports Mailpit, Mailhog, or official Sandbox Webhook).
                </Typography.Text>
              ) : (
                <>
                  <Descriptions
                    row
                    data={[
                      { key: 'Name', value: emailProvider.name },
                      { key: 'Provider Kind', value: <Tag size="small">{emailProvider.provider_kind}</Tag> },
                      { key: 'Endpoint', value: <span className="sentriq-mono">{emailProvider.endpoint_url}</span> },
                      {
                        key: 'Credential',
                        value: emailProvider.has_credentials ? (emailProvider.credentials_masked ?? '********') : 'None',
                      },
                      {
                        key: 'Connection Status',
                        value: (
                          <Tag color={emailProvider.connection_status === 'connected' ? 'green' : 'orange'}>
                            {emailProvider.connection_status}
                          </Tag>
                        ),
                      },
                      {
                        key: 'Last Tested',
                        value: emailProvider.last_tested_at
                          ? `${emailProvider.last_tested_at} (${emailProvider.last_latency_ms ?? 0} ms)`
                          : 'Not tested yet',
                      },
                    ]}
                  />
                  {(emailTestResult || emailProvider.last_error) && (
                    <Typography.Text type="secondary" size="small" style={{ display: 'block', marginTop: 8 }}>
                      Detail: {emailTestResult?.detail ?? emailProvider.last_error}
                    </Typography.Text>
                  )}
                </>
              )}
            </Card>

            {/* Target Accounts Section */}
            <Card
              title={`Target Test Accounts (${targetAccounts.length})`}
              style={{ marginTop: 20 }}
              headerExtraContent={
                <Space wrap>
                  {webTargets.length > 0 && (
                    <Button
                      size="small"
                      disabled={project.status === 'archived'}
                      onClick={() => void handleRequestAutoRegister(webTargets[0].id)}
                    >
                      Auto-Register Account
                    </Button>
                  )}
                  <Button
                    size="small"
                    type="primary"
                    disabled={project.status === 'archived' || webTargets.length === 0}
                    onClick={openAddAccountModal}
                  >
                    + Add Target Account
                  </Button>
                </Space>
              }
            >
              <StateView
                mode={
                  accountsQuery.isLoading
                    ? 'loading'
                    : accountsQuery.isError
                      ? 'error'
                      : targetAccounts.length === 0
                        ? 'empty'
                        : 'ready'
                }
                emptyTitle="No target test accounts yet"
                emptyDescription="Store website test accounts encrypted with AES-256-GCM in Credential Vault for authenticated scenarios."
              >
                <Table
                  rowKey="id"
                  pagination={false}
                  dataSource={targetAccounts}
                  columns={[
                    { title: 'Label', dataIndex: 'account_label' },
                    { title: 'Email', dataIndex: 'email' },
                    {
                      title: 'Password',
                      dataIndex: 'password_masked',
                      render: (m: string) => <span className="sentriq-mono">{m}</span>,
                    },
                    {
                      title: 'Origin / Status',
                      key: 'status',
                      render: (_, r) => (
                        <Space spacing={4}>
                          <Tag size="small">{r.account_origin}</Tag>
                          <Tag color={r.registration_status === 'revoked' ? 'red' : 'green'} size="small">
                            {r.registration_status}
                          </Tag>
                        </Space>
                      ),
                    },
                    {
                      title: 'Hasil Cek Terakhir',
                      key: 'check',
                      render: (_, r) => {
                        const res = accountTestResults[r.id];
                        if (!res) return '-';
                        return (
                          <Tag color={res.vault_integrity && res.target_reachable ? 'green' : 'orange'} size="small">
                            {res.target_reachable ? `Reachable (${res.latency_ms}ms)` : 'Vault OK / Unreachable'}
                          </Tag>
                        );
                      },
                    },
                    {
                      title: 'Actions',
                      key: 'actions',
                      render: (_, r) => (
                        <Space wrap>
                          <Button size="small" onClick={() => void handleTestAccount(r.id)}>
                            Test
                          </Button>
                          {r.registration_status !== 'revoked' && (
                            <>
                              <Button size="small" onClick={() => openEditAccountModal(r)}>
                                Edit
                              </Button>
                              <Button size="small" type="warning" onClick={() => void handleRevokeAccount(r.id)}>
                                Revoke
                              </Button>
                            </>
                          )}
                          <Button size="small" type="danger" onClick={() => void handleDeleteAccount(r.id)}>
                            Delete
                          </Button>
                        </Space>
                      ),
                    },
                  ]}
                />
              </StateView>
            </Card>
          </TabPane>

          <TabPane tab="Automation" itemKey="automation">
            <QATestCaseSpreadsheet
              projectId={project.id}
              targets={targets}
              projectArchived={project.status === 'archived'}
            />
          </TabPane>

          <TabPane tab="Security" itemKey="security">
            <Table
              rowKey="id"
              pagination={false}
              loading={plansQuery.isFetching}
              dataSource={plans.filter((p) => p.module === 'security')}
              columns={[
                { title: 'Plan', dataIndex: 'title' },
                { title: 'Scan Mode', dataIndex: 'scan_mode', render: (m: string) => <Tag size="small">{m}</Tag> },
                { title: 'Tools', dataIndex: 'tools', render: (tools: string[]) => tools.join(', ') },
              ]}
            />
          </TabPane>

          <TabPane tab="Source Audit" itemKey="source-audit">
            <Table
              rowKey="id"
              pagination={false}
              loading={plansQuery.isFetching}
              dataSource={plans.filter((p) => p.module === 'source_audit')}
              columns={[
                { title: 'Plan', dataIndex: 'title' },
                { title: 'Tools', dataIndex: 'tools', render: (tools: string[]) => tools.join(', ') },
                { title: 'Plan Hash', dataIndex: 'plan_hash', render: (h: string) => <span className="sentriq-mono">{h.slice(0, 16)}...</span> },
              ]}
            />
          </TabPane>

          <TabPane tab="Test Plans" itemKey="test-plans">
            <Table
              rowKey="id"
              pagination={false}
              loading={plansQuery.isFetching}
              dataSource={plans}
              columns={[
                { title: 'Plan Title', dataIndex: 'title' },
                { title: 'Module', dataIndex: 'module', render: (m: string) => <Tag size="small">{m}</Tag> },
                { title: 'Scan Mode', dataIndex: 'scan_mode', render: (m: string) => <Tag size="small">{m}</Tag> },
                { title: 'Version', dataIndex: 'version', render: (v: number) => `v${v}` },
                { title: 'Status', dataIndex: 'status', render: (s: string) => <Tag size="small">{s}</Tag> },
                {
                  title: 'Action',
                  key: 'act',
                  render: (_, r) => (
                    <Space>
                      <Button
                        size="small"
                        type="primary"
                        disabled={r.status !== 'ready' || project.status === 'archived'}
                        onClick={async () => {
                          setBannerError(null);
                          try {
                            await sentriqApiClient.requestPlanApproval(r.id);
                            navigate(`/approvals?project_id=${encodeURIComponent(project.id)}`);
                          } catch (err) {
                            setBannerError(extractError(err, 'Failed to request approval for test plan.'));
                          }
                        }}
                      >
                        Request Approval
                      </Button>
                      <Button size="small" onClick={() => navigate(`/approvals?project_id=${encodeURIComponent(project.id)}`)}>
                        Approvals
                      </Button>
                    </Space>
                  ),
                },
              ]}
            />
          </TabPane>

          <TabPane tab="Executions" itemKey="executions">
            <Table
              rowKey="id"
              pagination={false}
              loading={executionsQuery.isFetching}
              dataSource={executions}
              columns={[
                {
                  title: 'Execution ID',
                  dataIndex: 'id',
                  render: (id: string) => (
                    <Button size="small" theme="borderless" onClick={() => navigate(`/executions/${id}`)}>
                      <span className="sentriq-mono">{id.slice(0, 12)}...</span>
                    </Button>
                  ),
                },
                { title: 'Module', dataIndex: 'module', render: (m: string) => <Tag size="small">{m}</Tag> },
                { title: 'Worker', dataIndex: 'worker_type' },
                { title: 'Status', dataIndex: 'status', render: (s) => <JobStatusTag status={s} /> },
                {
                  title: 'Action',
                  key: 'act',
                  render: (_, r) => (
                    <Button size="small" type="primary" onClick={() => navigate(`/executions/${r.id}`)}>
                      Live Monitor
                    </Button>
                  ),
                },
              ]}
            />
          </TabPane>

          <TabPane tab="Findings" itemKey="findings">
            <DefectsPanel projectId={project.id} projectArchived={project.status === 'archived'} />
            <Typography.Title heading={6} style={{ marginTop: 20 }}>Dynamic Security Findings ({secFindings.length})</Typography.Title>
            <Table
              size="small"
              pagination={false}
              loading={secFindingsQuery.isFetching}
              rowKey="id"
              dataSource={secFindings}
              columns={[
                { title: 'Title', dataIndex: 'title' },
                { title: 'Tool', dataIndex: 'tool_source' },
                { title: 'Severity', dataIndex: 'severity', render: (s) => <SeverityTag severity={s} /> },
                { title: 'Endpoint', dataIndex: 'affected_url', render: (u: string) => <span className="sentriq-mono sentriq-break">{u}</span> },
              ]}
            />
            <Typography.Title heading={6} style={{ marginTop: 20 }}>Source Audit Findings ({srcFindings.length})</Typography.Title>
            <Table
              size="small"
              pagination={false}
              loading={srcFindingsQuery.isFetching}
              rowKey="id"
              dataSource={srcFindings}
              columns={[
                { title: 'Title', dataIndex: 'title' },
                { title: 'Verdict', dataIndex: 'verdict', render: (v) => <VerdictTag verdict={v} /> },
                { title: 'Location', key: 'loc', render: (_, r) => <span className="sentriq-mono">{r.file_path}:{r.line_start ?? '-'}</span> },
                { title: 'Severity', dataIndex: 'severity', render: (s) => <SeverityTag severity={s} /> },
              ]}
            />
          </TabPane>

          <TabPane tab="Reports" itemKey="reports">
            <Table
              rowKey="id"
              pagination={false}
              dataSource={reports}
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
                { title: 'Created', dataIndex: 'created_at' },
              ]}
            />
          </TabPane>
        </Tabs>
      </Card>

      {/* Edit Project Modal */}
      <Modal
        title="Edit Project Details"
        visible={editProjectOpen}
        onCancel={() => setEditProjectOpen(false)}
        onOk={() => void handleSaveProject()}
        okText="Save Project Changes"
        confirmLoading={projectSaving}
        width={520}
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div>
            <label htmlFor="edit-project-name" style={{ display: 'block', fontWeight: 600, marginBottom: 4 }}>
              Project Name
            </label>
            <Input
              id="edit-project-name"
              aria-label="Edit Project Name"
              value={editProjectName}
              onChange={(v) => setEditProjectName(v)}
            />
          </div>
          <div>
            <label htmlFor="edit-project-desc" style={{ display: 'block', fontWeight: 600, marginBottom: 4 }}>
              Project Description
            </label>
            <Input
              id="edit-project-desc"
              aria-label="Edit Project Description"
              value={editProjectDesc}
              onChange={(v) => setEditProjectDesc(v)}
            />
          </div>
        </div>
      </Modal>

      {/* Create / Edit Target Modal */}
      <Modal
        title={editingTarget ? `Edit Target — ${editingTarget.name}` : 'Add Test Target'}
        visible={targetModalOpen}
        onCancel={() => setTargetModalOpen(false)}
        onOk={() => void handleSaveTarget()}
        okText={editingTarget ? 'Update Target' : 'Save Target'}
        confirmLoading={targetSubmitting}
        width={580}
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div>
            <label htmlFor="target-type-select" style={{ display: 'block', fontWeight: 600, marginBottom: 4 }}>
              Target Type
            </label>
            <select
              id="target-type-select"
              aria-label="Target Type"
              disabled={Boolean(editingTarget)}
              value={targetForm.targetType}
              onChange={(e) =>
                setTargetForm((prev) => ({
                  ...prev,
                  targetType: e.target.value as 'web_url' | 'github_repo',
                  isPrivateLab: e.target.value === 'web_url' ? prev.isPrivateLab : false,
                }))
              }
              style={{
                width: '100%',
                padding: '6px 10px',
                borderRadius: 6,
                border: '1px solid var(--semi-color-border)',
                background: 'var(--semi-color-bg-2)',
                color: 'var(--semi-color-text-0)',
              }}
            >
              <option value="web_url">Website URL (Automation / DAST)</option>
              <option value="github_repo">GitHub Repository (Read-Only Audit)</option>
            </select>
          </div>

          <div>
            <label htmlFor="target-name-input" style={{ display: 'block', fontWeight: 600, marginBottom: 4 }}>
              Target Name
            </label>
            <Input
              id="target-name-input"
              aria-label="Target Name"
              value={targetForm.name}
              onChange={(v) => setTargetForm((prev) => ({ ...prev, name: v }))}
              placeholder="Example: Checkout Staging Web"
            />
          </div>

          <div>
            <label htmlFor="target-url-input" style={{ display: 'block', fontWeight: 600, marginBottom: 4 }}>
              {targetForm.targetType === 'web_url' ? 'Website URL' : 'GitHub Repository URL'}
            </label>
            <Input
              id="target-url-input"
              aria-label="Target URL"
              value={targetForm.url}
              onChange={(v) => setTargetForm((prev) => ({ ...prev, url: v }))}
              placeholder={
                targetForm.targetType === 'web_url' ? 'https://staging.example.test' : 'https://github.com/org/repo'
              }
            />
          </div>

          {targetForm.targetType === 'github_repo' && (
            <div>
              <label htmlFor="target-branch-input" style={{ display: 'block', fontWeight: 600, marginBottom: 4 }}>
                Default Branch
              </label>
              <Input
                id="target-branch-input"
                aria-label="Default Branch"
                value={targetForm.defaultBranch}
                onChange={(v) => setTargetForm((prev) => ({ ...prev, defaultBranch: v }))}
                placeholder="main"
              />
            </div>
          )}

          <div>
            <label htmlFor="target-authz-select" style={{ display: 'block', fontWeight: 600, marginBottom: 4 }}>
              Authorization Status
            </label>
            <select
              id="target-authz-select"
              aria-label="Authorization Status"
              value={targetForm.authorizationStatus}
              onChange={(e) =>
                setTargetForm((prev) => ({
                  ...prev,
                  authorizationStatus: e.target.value as TargetFormState['authorizationStatus'],
                }))
              }
              style={{
                width: '100%',
                padding: '6px 10px',
                borderRadius: 6,
                border: '1px solid var(--semi-color-border)',
                background: 'var(--semi-color-bg-2)',
                color: 'var(--semi-color-text-0)',
              }}
            >
              <option value="declared_authorized">Declared Authorized</option>
              <option value="pending_verification">Pending Verification</option>
              {editingTarget && <option value="revoked">Revoked (Revoke Testing Authorization)</option>}
            </select>
          </div>

          <div>
            <label htmlFor="target-note-input" style={{ display: 'block', fontWeight: 600, marginBottom: 4 }}>
              Authorization Proof / Notes
            </label>
            <Input
              id="target-note-input"
              aria-label="Authorization Notes"
              value={targetForm.authorizationNote}
              onChange={(v) => setTargetForm((prev) => ({ ...prev, authorizationNote: v }))}
              placeholder="Assignment Letter / QA Ticket"
            />
          </div>

          <div>
            <label htmlFor="target-token-input" style={{ display: 'block', fontWeight: 600, marginBottom: 4 }}>
              {editingTarget
                ? 'Rotate Auth Token / Read-Only PAT (Leave blank to keep existing secret)'
                : 'Auth Token / Read-Only PAT (Optional — Vault Encrypted)'}
            </label>
            <Input
              id="target-token-input"
              aria-label="Target Auth Token"
              mode="password"
              value={targetForm.authToken}
              onChange={(v) => setTargetForm((prev) => ({ ...prev, authToken: v }))}
            />
          </div>

          {targetForm.targetType === 'web_url' && (
            <div style={{ marginTop: 4 }}>
              <Checkbox
                checked={targetForm.isPrivateLab}
                onChange={(e) => setTargetForm((prev) => ({ ...prev, isPrivateLab: Boolean(e.target.checked) }))}
              >
                Authorized Private Lab (`sentriq-lab-targets` 172.29.0.0/24)
              </Checkbox>
              {targetForm.isPrivateLab && (
                <div style={{ display: 'grid', gridTemplateColumns: '1.2fr 1.2fr 0.7fr', gap: 8, marginTop: 8 }}>
                  <Input
                    aria-label="Lab Host"
                    placeholder="dummy-shop.lab"
                    value={targetForm.labHost}
                    onChange={(v) => setTargetForm((prev) => ({ ...prev, labHost: v }))}
                  />
                  <Input
                    aria-label="Lab IPv4"
                    placeholder="172.29.0.10"
                    value={targetForm.labIp}
                    onChange={(v) => setTargetForm((prev) => ({ ...prev, labIp: v }))}
                  />
                  <Input
                    aria-label="Lab Port"
                    placeholder="3000"
                    value={targetForm.labPort}
                    onChange={(v) => setTargetForm((prev) => ({ ...prev, labPort: v }))}
                  />
                </div>
              )}
            </div>
          )}
        </div>
      </Modal>

      {/* Granular Scope Editor Modal */}
      <Modal
        title={`Target Scope — ${scopeTarget?.name ?? ''}`}
        visible={scopeTarget !== null}
        onCancel={() => {
          setScopeTarget(null);
          setScopeDraft(null);
        }}
        onOk={() => void handleSaveScope()}
        okText="Save Scope"
        confirmLoading={scopeSaving}
        width={620}
      >
        {scopeLoading || !scopeDraft ? (
          <StateView mode="loading" />
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div>
              <Typography.Text strong>Allowed Hosts (comma-separated)</Typography.Text>
              <Input
                aria-label="Allowed Hosts"
                value={scopeDraft.allowed_hosts.join(', ')}
                onChange={(v) => setScopeDraft({ ...scopeDraft, allowed_hosts: splitCommaList(v) })}
              />
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
              <div>
                <Typography.Text strong>Include Paths (comma-separated)</Typography.Text>
                <Input
                  aria-label="Include Paths"
                  value={scopeDraft.include_paths.join(', ')}
                  onChange={(v) => setScopeDraft({ ...scopeDraft, include_paths: splitCommaList(v) })}
                  placeholder="/*"
                />
              </div>
              <div>
                <Typography.Text strong>Exclude Paths (comma-separated)</Typography.Text>
                <Input
                  aria-label="Exclude Paths"
                  value={scopeDraft.exclude_paths.join(', ')}
                  onChange={(v) => setScopeDraft({ ...scopeDraft, exclude_paths: splitCommaList(v) })}
                  placeholder="/logout, /admin/reset"
                />
              </div>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: '1.2fr 1fr', gap: 10 }}>
              <div>
                <Typography.Text strong>Allowed HTTP Methods</Typography.Text>
                <Select
                  multiple
                  style={{ width: '100%' }}
                  optionList={ALLOWED_HTTP_METHOD_OPTIONS}
                  value={scopeDraft.allowed_methods}
                  onChange={(vals) =>
                    setScopeDraft({
                      ...scopeDraft,
                      allowed_methods: Array.isArray(vals)
                        ? (vals.map(String) as TargetScope['allowed_methods'])
                        : scopeDraft.allowed_methods,
                    })
                  }
                />
              </div>
              <div>
                <Typography.Text strong>Privacy Level</Typography.Text>
                <Select
                  style={{ width: '100%' }}
                  value={scopeDraft.privacy_level}
                  onChange={(v) => setScopeDraft({ ...scopeDraft, privacy_level: v as 'standard' | 'confidential' })}
                  optionList={[
                    { value: 'standard', label: 'Standard' },
                    { value: 'confidential', label: 'Confidential (Local AI Only)' },
                  ]}
                />
              </div>
            </div>

            {scopeTarget?.target_type === 'web_url' ? (
              <>
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                  <div>
                    <Typography.Text strong>Max Requests / Sec (1–100)</Typography.Text>
                    <Input
                      aria-label="Max Requests Per Sec"
                      value={String(scopeDraft.max_requests_per_sec)}
                      onChange={(v) =>
                        setScopeDraft({
                          ...scopeDraft,
                          max_requests_per_sec: Number.parseInt(v || '10', 10) || 1,
                        })
                      }
                    />
                  </div>
                  <div>
                    <Typography.Text strong>Max Crawl Depth (1–10)</Typography.Text>
                    <Input
                      aria-label="Max Crawl Depth"
                      value={String(scopeDraft.max_crawl_depth)}
                      onChange={(v) =>
                        setScopeDraft({
                          ...scopeDraft,
                          max_crawl_depth: Number.parseInt(v || '3', 10) || 1,
                        })
                      }
                    />
                  </div>
                </div>

                <Checkbox
                  checked={scopeDraft.allow_active_scan}
                  onChange={(e) => setScopeDraft({ ...scopeDraft, allow_active_scan: Boolean(e.target.checked) })}
                >
                  Allow Active Security Scan (ZAP / Nuclei)
                </Checkbox>
                <Checkbox
                  checked={scopeDraft.allow_auto_register}
                  onChange={(e) => setScopeDraft({ ...scopeDraft, allow_auto_register: Boolean(e.target.checked) })}
                >
                  Allow Autonomous Test Account Registration
                </Checkbox>
                <div>
                  <Typography.Text strong>Consent Policy</Typography.Text>
                  <Select
                    style={{ width: '100%' }}
                    value={scopeDraft.consent_policy}
                    onChange={(v) =>
                      setScopeDraft({
                        ...scopeDraft,
                        consent_policy: v as 'reject_all' | 'explicit_required_only',
                      })
                    }
                    optionList={[
                      { value: 'reject_all', label: 'Reject All Automatic Consent' },
                      { value: 'explicit_required_only', label: 'Required Registration Consent Only' },
                    ]}
                  />
                </div>
              </>
            ) : (
              <>
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                  <div>
                    <Typography.Text strong>Max Archive Size MB (1–100)</Typography.Text>
                    <Input
                      aria-label="Repo Max Size MB"
                      value={String(scopeDraft.repo_max_size_mb)}
                      onChange={(v) =>
                        setScopeDraft({ ...scopeDraft, repo_max_size_mb: Number.parseInt(v || '100', 10) || 1 })
                      }
                    />
                  </div>
                  <div>
                    <Typography.Text strong>Max Extracted Size MB (1–250)</Typography.Text>
                    <Input
                      aria-label="Repo Max Extracted MB"
                      value={String(scopeDraft.repo_max_extracted_mb)}
                      onChange={(v) =>
                        setScopeDraft({ ...scopeDraft, repo_max_extracted_mb: Number.parseInt(v || '250', 10) || 1 })
                      }
                    />
                  </div>
                  <div>
                    <Typography.Text strong>Max File Count (1–15000)</Typography.Text>
                    <Input
                      aria-label="Repo Max File Count"
                      value={String(scopeDraft.repo_max_file_count)}
                      onChange={(v) =>
                        setScopeDraft({ ...scopeDraft, repo_max_file_count: Number.parseInt(v || '15000', 10) || 1 })
                      }
                    />
                  </div>
                  <div>
                    <Typography.Text strong>Max Single File KB (1–2048)</Typography.Text>
                    <Input
                      aria-label="Repo Max Single File KB"
                      value={String(scopeDraft.repo_max_single_file_kb)}
                      onChange={(v) =>
                        setScopeDraft({
                          ...scopeDraft,
                          repo_max_single_file_kb: Number.parseInt(v || '2048', 10) || 1,
                        })
                      }
                    />
                  </div>
                </div>
                <div>
                  <Typography.Text strong>Exclude Globs (comma-separated)</Typography.Text>
                  <Input
                    aria-label="Repo Exclude Globs"
                    value={scopeDraft.repo_exclude_globs.join(', ')}
                    onChange={(v) => setScopeDraft({ ...scopeDraft, repo_exclude_globs: splitCommaList(v) })}
                  />
                </div>
              </>
            )}
          </div>
        )}
      </Modal>

      {/* Email Provider Modal */}
      <Modal
        title="Configure Test Email / OTP Sandbox"
        visible={emailModalOpen}
        onCancel={() => setEmailModalOpen(false)}
        onOk={() => void handleSaveEmailProvider()}
        okText="Save Provider"
        confirmLoading={emailSaving}
        width={540}
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div>
            <Typography.Text strong>Provider Name</Typography.Text>
            <Input
              aria-label="Email Provider Name"
              value={emailForm.name}
              onChange={(v) => setEmailForm((prev) => ({ ...prev, name: v }))}
            />
          </div>
          <div>
            <Typography.Text strong>Sandbox Provider Type</Typography.Text>
            <select
              aria-label="Email Provider Kind"
              value={emailForm.providerKind}
              onChange={(e) =>
                setEmailForm((prev) => ({
                  ...prev,
                  providerKind: e.target.value as EmailFormState['providerKind'],
                }))
              }
              style={{
                width: '100%',
                padding: '6px 10px',
                borderRadius: 6,
                border: '1px solid var(--semi-color-border)',
                background: 'var(--semi-color-bg-2)',
                color: 'var(--semi-color-text-0)',
              }}
            >
              <option value="mailpit">Mailpit</option>
              <option value="mailhog">Mailhog</option>
              <option value="sandbox_webhook">Authorized Sandbox Webhook</option>
            </select>
          </div>
          <div>
            <Typography.Text strong>Endpoint URL</Typography.Text>
            <Input
              aria-label="Email Endpoint URL"
              value={emailForm.endpointUrl}
              onChange={(v) => setEmailForm((prev) => ({ ...prev, endpointUrl: v }))}
              placeholder="https://otp-sandbox.example.test or http://mailpit.lab:8025"
            />
          </div>
          <div>
            <Typography.Text strong>
              API Key / Bearer Token (Leave blank to keep existing secret)
            </Typography.Text>
            <Input
              aria-label="Email Provider Token"
              mode="password"
              value={emailForm.credential}
              onChange={(v) => setEmailForm((prev) => ({ ...prev, credential: v }))}
            />
          </div>
          <Checkbox
            checked={emailForm.isPrivateLab}
            onChange={(e) => setEmailForm((prev) => ({ ...prev, isPrivateLab: Boolean(e.target.checked) }))}
          >
            Private Lab Endpoint (`sentriq-lab-targets`)
          </Checkbox>
          {emailForm.isPrivateLab && (
            <div style={{ display: 'grid', gridTemplateColumns: '1.2fr 1.2fr 0.7fr', gap: 8 }}>
              <Input
                aria-label="Email Lab Host"
                value={emailForm.labHost}
                onChange={(v) => setEmailForm((prev) => ({ ...prev, labHost: v }))}
              />
              <Input
                aria-label="Email Lab IPv4"
                value={emailForm.labIp}
                onChange={(v) => setEmailForm((prev) => ({ ...prev, labIp: v }))}
              />
              <Input
                aria-label="Email Lab Port"
                value={emailForm.labPort}
                onChange={(v) => setEmailForm((prev) => ({ ...prev, labPort: v }))}
              />
            </div>
          )}
        </div>
      </Modal>

      {/* Add/Edit Target Account Modal */}
      <Modal
        title={editingAccount ? 'Edit Target Test Account' : 'Add Target Test Account'}
        visible={accountModalOpen}
        onCancel={() => setAccountModalOpen(false)}
        onOk={() => void handleSaveAccount()}
        okText="Save to Credential Vault"
        confirmLoading={accountSaving}
        width={520}
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          {!editingAccount && (
            <div>
              <Typography.Text strong>Website Target</Typography.Text>
              <Select
                style={{ width: '100%' }}
                value={accountTargetId}
                onChange={(v) => setAccountTargetId(String(v))}
                optionList={webTargets.map((t) => ({ value: t.id, label: `${t.name} (${t.web_url ?? ''})` }))}
              />
            </div>
          )}
          <div>
            <Typography.Text strong>Account Label</Typography.Text>
            <Input
              aria-label="Account Label"
              value={accountLabel}
              onChange={(v) => setAccountLabel(v)}
              placeholder="checkout_buyer_01"
            />
          </div>
          <div>
            <Typography.Text strong>Username (Optional)</Typography.Text>
            <Input aria-label="Account Username" value={accountUsername} onChange={(v) => setAccountUsername(v)} />
          </div>
          <div>
            <Typography.Text strong>Email</Typography.Text>
            <Input
              aria-label="Account Email"
              value={accountEmail}
              onChange={(v) => setAccountEmail(v)}
              placeholder="buyer01@mailpit.lab"
            />
          </div>
          <div>
            <Typography.Text strong>
              {editingAccount ? 'New Password (Leave blank to keep existing password)' : 'Password'}
            </Typography.Text>
            <Input
              aria-label="Account Password"
              mode="password"
              value={accountPassword}
              onChange={(v) => setAccountPassword(v)}
            />
          </div>
        </div>
      </Modal>
    </AppShell>
  );
}
