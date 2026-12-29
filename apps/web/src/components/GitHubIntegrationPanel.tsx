import {
  Banner,
  Button,
  Card,
  Checkbox,
  Descriptions,
  Empty,
  Input,
  Modal,
  Popconfirm,
  Select,
  SideSheet,
  Space,
  Spin,
  Table,
  Tag,
  TextArea,
  Typography,
} from '@douyinfe/semi-ui';
import { useCallback, useEffect, useState } from 'react';
import { sentriqApiClient as apiClient } from '../services/apiClient';
import type {
  AssociatedGitHubRepo,
  GitHubConnection,
  GitHubContentResponse,
  GitHubRepositorySummary,
  GitHubTreeEntry,
} from '../types/api';

interface GitHubIntegrationPanelProps {
  projectId: string;
  onRepositoryAssociated?: () => void;
}

export function GitHubIntegrationPanel({ projectId, onRepositoryAssociated }: GitHubIntegrationPanelProps) {
  const [connections, setConnections] = useState<GitHubConnection[]>([]);
  const [associatedRepos, setAssociatedRepos] = useState<AssociatedGitHubRepo[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);

  // Connect modal state
  const [connectOpen, setConnectOpen] = useState(false);
  const [label, setLabel] = useState('');
  const [authType, setAuthType] = useState<'fine_grained_pat' | 'github_app_installation'>('fine_grained_pat');
  const [token, setToken] = useState('');
  const [appId, setAppId] = useState('');
  const [installationId, setInstallationId] = useState('');
  const [privateKeyPem, setPrivateKeyPem] = useState('');
  const [connecting, setConnecting] = useState(false);
  const [connectErr, setConnectErr] = useState<string | null>(null);

  // Browse repositories modal state
  const [browseConn, setBrowseConn] = useState<GitHubConnection | null>(null);
  const [repos, setRepos] = useState<GitHubRepositorySummary[]>([]);
  const [reposLoading, setReposLoading] = useState(false);
  const [repoSearch, setRepoSearch] = useState('');
  const [repoVisibility, setRepoVisibility] = useState<'all' | 'public' | 'private'>('all');
  const [browseErr, setBrowseErr] = useState<string | null>(null);

  // Associate confirmation modal state
  const [assocTarget, setAssocTarget] = useState<GitHubRepositorySummary | null>(null);
  const [confirmPrivate, setConfirmPrivate] = useState(false);
  const [authNote, setAuthNote] = useState('');
  const [associating, setAssociating] = useState(false);
  const [assocErr, setAssocErr] = useState<string | null>(null);

  // Read-only inspector SideSheet state
  const [inspectRepo, setInspectRepo] = useState<AssociatedGitHubRepo | null>(null);
  const [inspectMeta, setInspectMeta] = useState<GitHubRepositorySummary | null>(null);
  const [inspectTree, setInspectTree] = useState<GitHubTreeEntry[]>([]);
  const [inspectContent, setInspectContent] = useState<GitHubContentResponse | null>(null);
  const [inspectLoading, setInspectLoading] = useState(false);
  const [inspectErr, setInspectErr] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [connRes, assocRes] = await Promise.all([
        apiClient.listGitHubConnections(),
        projectId ? apiClient.listProjectGitHubRepositories(projectId) : Promise.resolve({ items: [] }),
      ]);
      setConnections(connRes.items ?? []);
      setAssociatedRepos(assocRes.items ?? []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load GitHub integration state.');
    } finally {
      setLoading(false);
    }
  }, [projectId]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const loadReposForConnection = useCallback(
    async (conn: GitHubConnection, vis: 'all' | 'public' | 'private', search: string) => {
      setReposLoading(true);
      setBrowseErr(null);
      try {
        const res = await apiClient.listGitHubRepositories(conn.id, {
          page: 1,
          per_page: 50,
          visibility: vis,
          search: search.trim() || undefined,
        });
        setRepos(res.items ?? []);
      } catch (err) {
        setBrowseErr(err instanceof Error ? err.message : 'Failed to list repositories.');
        setRepos([]);
      } finally {
        setReposLoading(false);
      }
    },
    [],
  );

  const handleCreateConnection = async () => {
    setConnectErr(null);
    setConnecting(true);
    try {
      if (authType === 'fine_grained_pat') {
        await apiClient.createGitHubConnection({
          label: label.trim(),
          auth_type: authType,
          token: token.trim(),
        });
      } else {
        await apiClient.createGitHubConnection({
          label: label.trim(),
          auth_type: authType,
          app_id: Number(appId),
          installation_id: Number(installationId),
          private_key_pem: privateKeyPem.trim(),
        });
      }
      setConnectOpen(false);
      setLabel('');
      setToken('');
      setAppId('');
      setInstallationId('');
      setPrivateKeyPem('');
      setActionMsg('GitHub connection authorized, validated read-only, and encrypted in Vault.');
      await loadData();
    } catch (err) {
      setConnectErr(err instanceof Error ? err.message : 'Failed to authorize GitHub connection.');
    } finally {
      setConnecting(false);
    }
  };

  const handleValidate = async (connId: string) => {
    setError(null);
    setActionMsg(null);
    try {
      const updated = await apiClient.validateGitHubConnection(connId);
      setActionMsg(`Connection "${updated.label}" validated (${updated.status}).`);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Validation failed.');
      await loadData();
    }
  };

  const handleDisconnect = async (connId: string) => {
    setError(null);
    setActionMsg(null);
    try {
      const updated = await apiClient.disconnectGitHubConnection(connId, 'revoked');
      setActionMsg(`Connection "${updated.label}" revoked and encrypted credentials wiped.`);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to revoke connection.');
    }
  };

  const handleAssociate = async () => {
    if (!browseConn || !assocTarget || !projectId) return;
    setAssociating(true);
    setAssocErr(null);
    try {
      await apiClient.associateGitHubRepository(projectId, {
        connection_id: browseConn.id,
        owner: assocTarget.owner,
        repo: assocTarget.name,
        default_branch: assocTarget.default_branch,
        authorization_status: 'declared_authorized',
        authorization_note: authNote.trim(),
        confirm_private_access: assocTarget.private ? confirmPrivate : true,
      });
      setAssocTarget(null);
      setAuthNote('');
      setConfirmPrivate(false);
      setActionMsg(`Associated ${assocTarget.full_name} (read-only) with this project.`);
      await loadData();
      onRepositoryAssociated?.();
    } catch (err) {
      setAssocErr(err instanceof Error ? err.message : 'Failed to associate repository.');
    } finally {
      setAssociating(false);
    }
  };

  const openInspector = async (repo: AssociatedGitHubRepo) => {
    setInspectRepo(repo);
    setInspectMeta(null);
    setInspectTree([]);
    setInspectContent(null);
    setInspectErr(null);
    setInspectLoading(true);
    try {
      const [metaRes, treeRes] = await Promise.all([
        apiClient.getProjectTargetGitHubMetadata(projectId, repo.target_id),
        apiClient.getProjectTargetGitHubTree(projectId, repo.target_id, repo.default_branch ?? undefined),
      ]);
      setInspectMeta(metaRes.repository);
      setInspectTree(treeRes.entries ?? []);
    } catch (err) {
      setInspectErr(err instanceof Error ? err.message : 'Failed to load repository metadata/tree.');
    } finally {
      setInspectLoading(false);
    }
  };

  const openFilePreview = async (entryPath: string) => {
    if (!inspectRepo) return;
    setInspectErr(null);
    setInspectContent(null);
    try {
      const res = await apiClient.getProjectTargetGitHubContent(
        projectId,
        inspectRepo.target_id,
        entryPath,
        inspectRepo.default_branch ?? undefined,
      );
      setInspectContent(res);
    } catch (err) {
      setInspectErr(err instanceof Error ? err.message : 'Failed to preview file content.');
    }
  };

  const statusColor = (status: string) => {
    if (status === 'active') return 'green';
    if (status === 'invalid') return 'orange';
    return 'grey';
  };

  return (
    <Card
      title="GitHub Integration (Read-Only)"
      headerExtraContent={
        <Space>
          <Button size="small" onClick={() => void loadData()}>
            Refresh
          </Button>
          <Button
            size="small"
            type="primary"
            theme="solid"
            onClick={() => {
              setConnectErr(null);
              setConnectOpen(true);
            }}
          >
            + Connect GitHub
          </Button>
        </Space>
      }
    >
      <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
        <Banner
          type="info"
          fullMode={false}
          description="Least-privilege read-only connector supporting Fine-Grained PAT and GitHub App Installation tokens. Credentials are encrypted in Vault, never returned by API, and mutating GitHub operations (push/commit/branch/PR) are strictly blocked."
        />
        {error && <Banner type="danger" fullMode={false} description={error} onClose={() => setError(null)} />}
        {actionMsg && <Banner type="success" fullMode={false} description={actionMsg} onClose={() => setActionMsg(null)} />}

        <div>
          <Typography.Text strong>Authorized Connections</Typography.Text>
          {loading ? (
            <div style={{ padding: 16, textAlign: 'center' }}><Spin /></div>
          ) : connections.length === 0 ? (
            <Empty description="No GitHub connections configured yet." />
          ) : (
            <Table
              rowKey="id"
              pagination={false}
              dataSource={connections}
              style={{ marginTop: 8 }}
              columns={[
                { title: 'Label', dataIndex: 'label' },
                {
                  title: 'Auth Mode',
                  dataIndex: 'auth_type',
                  render: (v: string) => (
                    <Tag size="small" color={v === 'github_app_installation' ? 'blue' : 'cyan'}>
                      {v === 'github_app_installation' ? 'GitHub App (RO)' : 'Fine-Grained PAT'}
                    </Tag>
                  ),
                },
                { title: 'Account', dataIndex: 'github_account_login', render: (v: string) => v || '-' },
                {
                  title: 'Status',
                  dataIndex: 'status',
                  render: (s: string, row) => (
                    <Space>
                      <Tag size="small" color={statusColor(s)}>{s}</Tag>
                      {row.permission_warning && (
                        <Tag size="small" color="orange">Broad Scope Warning</Tag>
                      )}
                    </Space>
                  ),
                },
                {
                  title: 'Fingerprint',
                  dataIndex: 'token_fingerprint',
                  render: (fp: string) => <span className="sentriq-mono">{fp || '-'}</span>,
                },
                {
                  title: 'Actions',
                  key: 'actions',
                  render: (_, row) => (
                    <Space>
                      <Button
                        size="small"
                        disabled={row.status !== 'active' || !projectId}
                        onClick={() => {
                          setBrowseConn(row);
                          setRepoSearch('');
                          setRepoVisibility('all');
                          void loadReposForConnection(row, 'all', '');
                        }}
                      >
                        Browse Repos
                      </Button>
                      <Button size="small" disabled={row.status === 'revoked' || row.status === 'disconnected'} onClick={() => void handleValidate(row.id)}>
                        Validate
                      </Button>
                      {row.status !== 'revoked' && row.status !== 'disconnected' && (
                        <Popconfirm title="Revoke connection and wipe encrypted credential?" onConfirm={() => void handleDisconnect(row.id)}>
                          <Button size="small" type="danger">
                            Revoke
                          </Button>
                        </Popconfirm>
                      )}
                    </Space>
                  ),
                },
              ]}
            />
          )}
        </div>

        <div>
          <Typography.Text strong>Project Associated Repositories</Typography.Text>
          {associatedRepos.length === 0 ? (
            <Empty description="No GitHub repositories associated with this project yet." />
          ) : (
            <Table
              rowKey="target_id"
              pagination={false}
              dataSource={associatedRepos}
              style={{ marginTop: 8 }}
              columns={[
                { title: 'Target Name', dataIndex: 'name' },
                { title: 'Repository', dataIndex: 'repo_url', render: (u: string) => <span className="sentriq-mono">{u}</span> },
                { title: 'Branch', dataIndex: 'default_branch', render: (b: string | null) => b || 'main' },
                {
                  title: 'Connection',
                  key: 'conn',
                  render: (_, r) =>
                    r.connection_label ? (
                      <Tag size="small" color={statusColor(r.connection_status ?? '')}>
                        {r.connection_label} ({r.connection_status})
                      </Tag>
                    ) : (
                      <Tag size="small">Legacy PAT / Unlinked</Tag>
                    ),
                },
                {
                  title: 'Action',
                  key: 'act',
                  render: (_, r) => (
                    <Button size="small" disabled={!r.github_connection_id || r.connection_status !== 'active'} onClick={() => void openInspector(r)}>
                      Inspect (RO)
                    </Button>
                  ),
                },
              ]}
            />
          )}
        </div>
      </div>

      {/* Connect GitHub Modal */}
      <Modal
        title="Connect GitHub Account or App (Read-Only)"
        visible={connectOpen}
        onCancel={() => setConnectOpen(false)}
        onOk={() => void handleCreateConnection()}
        okText="Validate & Save"
        confirmLoading={connecting}
        width={560}
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          {connectErr && <Banner type="danger" fullMode={false} description={connectErr} />}
          <div>
            <Typography.Text strong>Connection Label</Typography.Text>
            <Input value={label} onChange={setLabel} placeholder="e.g. Org Security Audit RO" />
          </div>
          <div>
            <Typography.Text strong>Authentication Mechanism</Typography.Text>
            <Select
              style={{ width: '100%' }}
              value={authType}
              onChange={(v) => setAuthType(v as 'fine_grained_pat' | 'github_app_installation')}
              optionList={[
                { value: 'fine_grained_pat', label: 'Fine-Grained PAT (Contents: Read, Metadata: Read)' },
                { value: 'github_app_installation', label: 'GitHub App Installation (Recommended Least-Privilege)' },
              ]}
            />
          </div>
          {authType === 'fine_grained_pat' ? (
            <div>
              <Typography.Text strong>Read-Only Token</Typography.Text>
              <Input mode="password" value={token} onChange={setToken} placeholder="github_pat_..." />
            </div>
          ) : (
            <>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
                <div>
                  <Typography.Text strong>App ID</Typography.Text>
                  <Input value={appId} onChange={setAppId} placeholder="123456" />
                </div>
                <div>
                  <Typography.Text strong>Installation ID</Typography.Text>
                  <Input value={installationId} onChange={setInstallationId} placeholder="789012" />
                </div>
              </div>
              <div>
                <Typography.Text strong>App Private Key (PEM)</Typography.Text>
                <TextArea
                  rows={4}
                  value={privateKeyPem}
                  onChange={setPrivateKeyPem}
                  placeholder="-----BEGIN RSA PRIVATE KEY-----"
                />
              </div>
            </>
          )}
        </div>
      </Modal>

      {/* Browse Repositories Modal */}
      <Modal
        title={browseConn ? `Repositories — ${browseConn.label}` : 'Repositories'}
        visible={Boolean(browseConn)}
        onCancel={() => setBrowseConn(null)}
        footer={null}
        width={760}
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          {browseErr && <Banner type="danger" fullMode={false} description={browseErr} />}
          <Space>
            <Input
              placeholder="Search repository..."
              value={repoSearch}
              onChange={setRepoSearch}
              style={{ width: 260 }}
            />
            <Select
              value={repoVisibility}
              style={{ width: 140 }}
              onChange={(v) => setRepoVisibility(v as 'all' | 'public' | 'private')}
              optionList={[
                { value: 'all', label: 'All' },
                { value: 'public', label: 'Public' },
                { value: 'private', label: 'Private' },
              ]}
            />
            <Button
              onClick={() => {
                if (browseConn) void loadReposForConnection(browseConn, repoVisibility, repoSearch);
              }}
            >
              Filter
            </Button>
          </Space>
          <Table
            rowKey="id"
            loading={reposLoading}
            pagination={{ pageSize: 10 }}
            dataSource={repos}
            columns={[
              { title: 'Repository', dataIndex: 'full_name', render: (v: string) => <span className="sentriq-mono">{v}</span> },
              {
                title: 'Visibility',
                dataIndex: 'private',
                render: (priv: boolean) => <Tag size="small" color={priv ? 'orange' : 'green'}>{priv ? 'private' : 'public'}</Tag>,
              },
              { title: 'Default Branch', dataIndex: 'default_branch' },
              { title: 'Language', dataIndex: 'language', render: (l: string) => l || '-' },
              {
                title: 'Action',
                key: 'sel',
                render: (_, r) => (
                  <Button
                    size="small"
                    type="primary"
                    onClick={() => {
                      setAssocErr(null);
                      setConfirmPrivate(false);
                      setAuthNote('');
                      setAssocTarget(r);
                    }}
                  >
                    Associate
                  </Button>
                ),
              },
            ]}
          />
        </div>
      </Modal>

      {/* Associate Confirmation Modal */}
      <Modal
        title={assocTarget ? `Associate ${assocTarget.full_name}` : 'Associate Repository'}
        visible={Boolean(assocTarget)}
        onCancel={() => setAssocTarget(null)}
        onOk={() => void handleAssociate()}
        okText="Associate (Read-Only)"
        confirmLoading={associating}
        okButtonProps={{ disabled: Boolean(assocTarget?.private && !confirmPrivate) }}
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          {assocErr && <Banner type="danger" fullMode={false} description={assocErr} />}
          {assocTarget?.private && (
            <Banner
              type="warning"
              fullMode={false}
              description="This is a private repository. Explicit QA authorization confirmation is required before associating it with a project."
            />
          )}
          <div>
            <Typography.Text strong>Authorization Note</Typography.Text>
            <Input value={authNote} onChange={setAuthNote} placeholder="e.g. Approved under security audit ticket" />
          </div>
          {assocTarget?.private && (
            <Checkbox checked={confirmPrivate} onChange={(e) => setConfirmPrivate(Boolean(e.target.checked))}>
              I confirm read-only security audit access to this private repository is explicitly authorized.
            </Checkbox>
          )}
        </div>
      </Modal>

      {/* Read-Only Metadata & File Preview SideSheet */}
      <SideSheet
        title={inspectRepo ? `Read-Only Inspector — ${inspectRepo.name}` : 'Inspector'}
        visible={Boolean(inspectRepo)}
        onCancel={() => setInspectRepo(null)}
        width={680}
      >
        {inspectLoading ? (
          <div style={{ padding: 24, textAlign: 'center' }}><Spin /></div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            {inspectErr && <Banner type="danger" fullMode={false} description={inspectErr} />}
            {inspectMeta && (
              <Descriptions
                size="small"
                data={[
                  { key: 'Full Name', value: inspectMeta.full_name },
                  { key: 'Visibility', value: inspectMeta.private ? 'private' : 'public' },
                  { key: 'Default Branch', value: inspectMeta.default_branch },
                  { key: 'Language', value: inspectMeta.language || '-' },
                  { key: 'Size (KB)', value: String(inspectMeta.size_kb ?? 0) },
                ]}
              />
            )}
            <Table
              rowKey="path"
              pagination={{ pageSize: 10 }}
              size="small"
              dataSource={inspectTree}
              columns={[
                { title: 'Path', dataIndex: 'path', render: (p: string) => <span className="sentriq-mono">{p}</span> },
                { title: 'Type', dataIndex: 'type' },
                {
                  title: 'Preview',
                  key: 'prev',
                  render: (_, e) =>
                    e.type === 'blob' ? (
                      <Button size="small" onClick={() => void openFilePreview(e.path)}>
                        Read
                      </Button>
                    ) : (
                      '-'
                    ),
                },
              ]}
            />
            {inspectContent && (
              <Card
                title={
                  <Space>
                    <span className="sentriq-mono">{inspectContent.path}</span>
                    {inspectContent.redacted && <Tag size="small" color="orange">Secrets Redacted</Tag>}
                  </Space>
                }
              >
                <pre style={{ maxHeight: 280, overflow: 'auto', fontSize: 12, margin: 0 }}>{inspectContent.content}</pre>
              </Card>
            )}
          </div>
        )}
      </SideSheet>
    </Card>
  );
}
