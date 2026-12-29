import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { GitHubIntegrationPanel } from '../components/GitHubIntegrationPanel';
import { sentriqApiClient } from '../services/apiClient';

vi.mock('../services/apiClient', () => ({
  sentriqApiClient: {
    listGitHubConnections: vi.fn(),
    listProjectGitHubRepositories: vi.fn(),
    createGitHubConnection: vi.fn(),
    validateGitHubConnection: vi.fn(),
    disconnectGitHubConnection: vi.fn(),
    listGitHubRepositories: vi.fn(),
    associateGitHubRepository: vi.fn(),
    getProjectTargetGitHubMetadata: vi.fn(),
    getProjectTargetGitHubTree: vi.fn(),
    getProjectTargetGitHubContent: vi.fn(),
  },
}));

describe('GitHubIntegrationPanel', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(sentriqApiClient.listGitHubConnections).mockResolvedValue({
      items: [
        {
          id: '11111111-1111-4111-8111-111111111111',
          auth_type: 'fine_grained_pat',
          label: 'Audit RO Connection',
          github_account_login: 'alice-sec',
          has_credential: true,
          token_fingerprint: 'sha256:0123456789abcdef',
          granted_scopes: ['fine_grained_read_only_enforced'],
          read_only_enforced: true,
          status: 'active',
          created_at: '2026-12-23T00:00:00Z',
          updated_at: '2026-12-23T00:00:00Z',
        },
      ],
    });
    vi.mocked(sentriqApiClient.listProjectGitHubRepositories).mockResolvedValue({
      items: [],
    });
    vi.mocked(sentriqApiClient.listGitHubRepositories).mockResolvedValue({
      items: [
        {
          id: 42,
          name: 'private-api',
          full_name: 'alice-sec/private-api',
          owner: 'alice-sec',
          private: true,
          default_branch: 'main',
          html_url: 'https://github.com/alice-sec/private-api',
          visibility: 'private',
        },
      ],
      page: 1,
      per_page: 50,
      has_more: false,
    });
    vi.mocked(sentriqApiClient.associateGitHubRepository).mockResolvedValue({
      target_id: '22222222-2222-4222-8222-222222222222',
      project_id: '33333333-3333-4333-8333-333333333333',
      name: 'alice-sec/private-api',
      repo_url: 'https://github.com/alice-sec/private-api',
      default_branch: 'main',
      authorization_status: 'declared_authorized',
      validation_status: 'valid',
      read_only_enforced: true,
      created_at: '2026-12-23T00:00:00Z',
    });
  });

  it('renders authorized connections without secrets and requires explicit confirmation for private repos', async () => {
    render(<GitHubIntegrationPanel projectId="33333333-3333-4333-8333-333333333333" />);

    await waitFor(() => {
      expect(screen.getByText('Audit RO Connection')).toBeInTheDocument();
      expect(screen.getByText('alice-sec')).toBeInTheDocument();
      expect(screen.getByText('sha256:0123456789abcdef')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByText('Browse Repos'));
    await waitFor(() => {
      expect(screen.getByText('alice-sec/private-api')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByText('Associate'));
    await waitFor(() => {
      expect(screen.getByText(/This is a private repository/i)).toBeInTheDocument();
    });

    const confirmBtn = screen.getByRole('button', { name: 'Associate (Read-Only)' });
    expect(confirmBtn).toBeDisabled();

    fireEvent.click(screen.getByRole('checkbox'));
    expect(confirmBtn).not.toBeDisabled();

    fireEvent.click(confirmBtn);
    await waitFor(() => {
      expect(sentriqApiClient.associateGitHubRepository).toHaveBeenCalledWith(
        '33333333-3333-4333-8333-333333333333',
        expect.objectContaining({
          connection_id: '11111111-1111-4111-8111-111111111111',
          owner: 'alice-sec',
          repo: 'private-api',
          confirm_private_access: true,
        }),
      );
    });
  });

  it('supports connecting a read-only PAT, inspecting redacted file preview, and revoking a connection', async () => {
    vi.mocked(sentriqApiClient.createGitHubConnection).mockResolvedValue({
      id: '44444444-4444-4444-8444-444444444444',
      auth_type: 'fine_grained_pat',
      label: 'New RO PAT',
      github_account_login: 'alice-sec',
      has_credential: true,
      token_fingerprint: 'sha256:fedcba9876543210',
      granted_scopes: ['fine_grained_read_only_enforced'],
      read_only_enforced: true,
      status: 'active',
      created_at: '2026-12-23T00:00:00Z',
      updated_at: '2026-12-23T00:00:00Z',
    });
    vi.mocked(sentriqApiClient.listProjectGitHubRepositories).mockResolvedValue({
      items: [
        {
          target_id: '22222222-2222-4222-8222-222222222222',
          project_id: '33333333-3333-4333-8333-333333333333',
          name: 'alice-sec/private-api',
          repo_url: 'https://github.com/alice-sec/private-api',
          default_branch: 'main',
          authorization_status: 'declared_authorized',
          validation_status: 'valid',
          github_connection_id: '11111111-1111-4111-8111-111111111111',
          connection_label: 'Audit RO Connection',
          connection_status: 'active',
          read_only_enforced: true,
          created_at: '2026-12-23T00:00:00Z',
        },
      ],
    });
    vi.mocked(sentriqApiClient.getProjectTargetGitHubMetadata).mockResolvedValue({
      repository: {
        id: 42,
        name: 'private-api',
        full_name: 'alice-sec/private-api',
        owner: 'alice-sec',
        private: true,
        default_branch: 'main',
        html_url: 'https://github.com/alice-sec/private-api',
        visibility: 'private',
        language: 'TypeScript',
        size_kb: 120,
      },
      rate_limit: { remaining: 4990 },
    });
    vi.mocked(sentriqApiClient.getProjectTargetGitHubTree).mockResolvedValue({
      owner: 'alice-sec',
      repo: 'private-api',
      ref: 'main',
      truncated: false,
      entries: [{ path: 'src/config.ts', mode: '100644', type: 'blob', sha: 'abc', size: 64 }],
      rate_limit: { remaining: 4989 },
    });
    vi.mocked(sentriqApiClient.getProjectTargetGitHubContent).mockResolvedValue({
      owner: 'alice-sec',
      repo: 'private-api',
      path: 'src/config.ts',
      ref: 'main',
      sha: 'abc',
      size: 64,
      content: 'export const TOKEN = "[REDACTED_SECRET]";',
      redacted: true,
      rate_limit: { remaining: 4988 },
    });
    vi.mocked(sentriqApiClient.disconnectGitHubConnection).mockResolvedValue({
      id: '11111111-1111-4111-8111-111111111111',
      auth_type: 'fine_grained_pat',
      label: 'Audit RO Connection',
      github_account_login: 'alice-sec',
      has_credential: false,
      token_fingerprint: 'sha256:0123456789abcdef',
      granted_scopes: [],
      read_only_enforced: true,
      status: 'revoked',
      created_at: '2026-12-23T00:00:00Z',
      updated_at: '2026-12-23T00:00:00Z',
    });

    render(<GitHubIntegrationPanel projectId="33333333-3333-4333-8333-333333333333" />);
    await waitFor(() => {
      expect(screen.getByText('Audit RO Connection')).toBeInTheDocument();
    });

    // Connect PAT flow
    fireEvent.click(screen.getByRole('button', { name: '+ Connect GitHub' }));
    fireEvent.change(screen.getByPlaceholderText('e.g. Org Security Audit RO'), { target: { value: 'New RO PAT' } });
    fireEvent.change(screen.getByPlaceholderText('github_pat_...'), { target: { value: 'github_pat_MOCK_ONLY_123456' } });
    fireEvent.click(screen.getByRole('button', { name: 'Validate & Save' }));
    await waitFor(() => {
      expect(sentriqApiClient.createGitHubConnection).toHaveBeenCalledWith({
        label: 'New RO PAT',
        auth_type: 'fine_grained_pat',
        token: 'github_pat_MOCK_ONLY_123456',
      });
    });

    // Read-only inspector + redacted file preview
    fireEvent.click(screen.getByRole('button', { name: 'Inspect (RO)' }));
    await waitFor(() => {
      expect(screen.getByText('src/config.ts')).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole('button', { name: 'Read' }));
    await waitFor(() => {
      expect(screen.getByText('Secrets Redacted')).toBeInTheDocument();
      expect(screen.getByText(/\[REDACTED_SECRET\]/)).toBeInTheDocument();
    });

    // Close inspector and revoke connection
    const closeBtn = document.querySelector('.semi-sidesheet-close') as HTMLButtonElement | null;
    if (closeBtn) {
      fireEvent.click(closeBtn);
    }
    fireEvent.click(screen.getByRole('button', { name: 'Revoke' }));
    await waitFor(() => {
      expect(document.querySelector('.semi-popconfirm-footer button.semi-button-primary')).toBeTruthy();
    });
    const confirmRevoke = document.querySelector('.semi-popconfirm-footer button.semi-button-primary') as HTMLButtonElement;
    fireEvent.click(confirmRevoke);
    await waitFor(() => {
      expect(sentriqApiClient.disconnectGitHubConnection).toHaveBeenCalledWith(
        '11111111-1111-4111-8111-111111111111',
        'revoked',
      );
    });
  });
});
