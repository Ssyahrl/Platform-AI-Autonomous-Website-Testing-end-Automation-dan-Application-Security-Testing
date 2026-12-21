import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AppRoutes } from '../App';
import { resetApiClientInternalState, sentriqApiClient } from '../services/apiClient';
import type { UserProfile } from '../types/api';

const QA_USER: UserProfile = {
  id: '11111111-1111-1111-1111-111111111111',
  email: 'qa.lead@sentriq.local',
  full_name: 'Nadia Pratama',
  role: 'qa_engineer',
  is_owner: true,
  account_status: 'active',
  last_login_at: '2026-12-09T10:00:00Z',
};

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function errorResponse(status: number, code: string, message: string): Response {
  return jsonResponse(status, {
    error: { code, message, request_id: 'req-test-1' },
  });
}

function renderWithRouter(initialRoute: string) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[initialRoute]}>
        <AppRoutes />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('SENTRIQ E2-T05 Authentication, Session Lifecycle & Protected Routes', () => {
  beforeEach(() => {
    resetApiClientInternalState();
    localStorage.clear();
    sessionStorage.clear();
  });

  afterEach(() => {
    vi.restoreAllMocks();
    resetApiClientInternalState();
    localStorage.clear();
    sessionStorage.clear();
  });

  it('redirects unauthenticated users from protected dashboard to /login without infinite refresh loops', async () => {
    let meCalls = 0;
    let refreshCalls = 0;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/me')) {
        meCalls++;
        return errorResponse(401, 'UNAUTHENTICATED', 'Authentication required');
      }
      if (url.endsWith('/api/v1/auth/refresh')) {
        refreshCalls++;
        return errorResponse(401, 'UNAUTHENTICATED', 'No refresh token cookie');
      }
      return errorResponse(404, 'RESOURCE_NOT_FOUND', 'not found');
    });

    renderWithRouter('/dashboard');

    expect(await screen.findByRole('heading', { name: 'Sign In as QA Engineer' })).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Dashboard Overview' })).not.toBeInTheDocument();
    expect(meCalls).toBe(1);
    expect(refreshCalls).toBe(1);
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it('redirects already-authenticated users away from /login to /dashboard', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return jsonResponse(200, QA_USER);
      }
      return errorResponse(404, 'RESOURCE_NOT_FOUND', 'not found');
    });

    renderWithRouter('/login');

    expect(await screen.findByRole('heading', { name: 'Dashboard Overview' })).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Sign In as QA Engineer' })).not.toBeInTheDocument();
  });

  it('handles login failure (401/429) cleanly and redirects on successful login without storing secrets', async () => {
    let attempt = 0;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/me') || url.endsWith('/api/v1/auth/refresh')) {
        return errorResponse(401, 'UNAUTHENTICATED', 'unauthenticated');
      }
      if (url.endsWith('/api/v1/auth/login') && init?.method === 'POST') {
        attempt++;
        const parsed = JSON.parse(String(init.body)) as { email: string; password: string };
        expect(init.credentials).toBe('include');
        if (attempt === 1) {
          return errorResponse(401, 'UNAUTHENTICATED', 'Invalid email or password');
        }
        if (attempt === 2) {
          return errorResponse(429, 'RATE_LIMIT_EXCEEDED', 'Too many failed login attempts');
        }
        expect(parsed.email).toBe('qa.lead@sentriq.local');
        return jsonResponse(200, { user: QA_USER, expires_in: 900 });
      }
      return errorResponse(404, 'RESOURCE_NOT_FOUND', 'not found');
    });

    renderWithRouter('/approvals');

    expect(await screen.findByRole('heading', { name: 'Sign In as QA Engineer' })).toBeInTheDocument();

    const emailInput = screen.getByLabelText('QA Engineer Email');
    const passwordInput = screen.getByLabelText('Password');
    const submitBtn = screen.getByRole('button', { name: 'Sign In' });

    fireEvent.change(emailInput, { target: { value: 'qa.lead@sentriq.local' } });
    fireEvent.change(passwordInput, { target: { value: 'WrongPassword123!' } });
    fireEvent.click(submitBtn);

    expect(await screen.findByText(/Invalid email or password/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Sign In' }));
    expect(await screen.findByText(/Too many failed login attempts/i)).toBeInTheDocument();

    fireEvent.change(passwordInput, { target: { value: 'CorrectPassword123!' } });
    fireEvent.click(screen.getByRole('button', { name: 'Sign In' }));

    // Redirects back to originally requested protected route (/approvals)
    expect(await screen.findByRole('heading', { name: 'Approvals' })).toBeInTheDocument();
    expect(screen.getByText('qa.lead@sentriq.local')).toBeInTheDocument();
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it('recovers expired access token via single-flight refresh on boot and handles 204 No Content logout', async () => {
    let meCalls = 0;
    let refreshCalls = 0;
    let logoutCalls = 0;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/me')) {
        meCalls++;
        return errorResponse(401, 'UNAUTHENTICATED', 'access token expired');
      }
      if (url.endsWith('/api/v1/auth/refresh') && init?.method === 'POST') {
        refreshCalls++;
        return jsonResponse(200, { user: QA_USER, expires_in: 900 });
      }
      if (url.endsWith('/api/v1/auth/logout') && init?.method === 'POST') {
        logoutCalls++;
        return new Response(null, { status: 204 });
      }
      return errorResponse(404, 'RESOURCE_NOT_FOUND', 'not found');
    });

    renderWithRouter('/dashboard');

    expect(await screen.findByRole('heading', { name: 'Dashboard Overview' })).toBeInTheDocument();
    expect(meCalls).toBe(1);
    expect(refreshCalls).toBe(1);

    const logoutButtons = screen.getAllByRole('button', { name: /Logout/i });
    fireEvent.click(logoutButtons[0]);

    expect(await screen.findByRole('heading', { name: 'Sign In as QA Engineer' })).toBeInTheDocument();
    expect(logoutCalls).toBe(1);
  });

  it('deduplicates concurrent 401 refresh calls (single-flight) and handles mid-session expiry safely', async () => {
    let refreshCount = 0;
    let auditCallCount = 0;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/refresh')) {
        refreshCount++;
        await new Promise((r) => setTimeout(r, 15));
        return jsonResponse(200, { user: QA_USER, expires_in: 900 });
      }
      if (url.includes('/api/v1/audit-logs')) {
        auditCallCount++;
        if (auditCallCount <= 2) {
          return errorResponse(401, 'UNAUTHENTICATED', 'expired access token');
        }
        return jsonResponse(200, { items: [], pagination: { page: 1, limit: 20, total_items: 0, total_pages: 0 } });
      }
      return errorResponse(404, 'RESOURCE_NOT_FOUND', 'not found');
    });

    // Trigger two concurrent protected API calls that both initially hit 401
    const [resA, resB] = await Promise.all([sentriqApiClient.listAuditLogs(), sentriqApiClient.listAuditLogs()]);
    expect(resA.items).toEqual([]);
    expect(resB.items).toEqual([]);
    expect(refreshCount).toBe(1);
  });

  it('shows session-expired notice and redirects to /login when an active session loses refresh validity', async () => {
    let auditAttempts = 0;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return jsonResponse(200, QA_USER);
      }
      if (url.includes('/api/v1/audit-logs')) {
        auditAttempts++;
        return errorResponse(401, 'UNAUTHENTICATED', 'session revoked');
      }
      if (url.endsWith('/api/v1/auth/refresh')) {
        return errorResponse(401, 'UNAUTHENTICATED', 'refresh token revoked');
      }
      return errorResponse(404, 'RESOURCE_NOT_FOUND', 'not found');
    });

    renderWithRouter('/settings?tab=audit-logs');

    expect(await screen.findByRole('heading', { name: 'Sign In as QA Engineer' })).toBeInTheDocument();
    expect(screen.getByText(/Your authentication session has expired or been revoked/i)).toBeInTheDocument();
    expect(auditAttempts).toBe(1);
  });

  it('handles 403 FORBIDDEN consistently without logging out authenticated user or refreshing', async () => {
    let refreshCalls = 0;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return jsonResponse(200, QA_USER);
      }
      if (url.endsWith('/api/v1/auth/refresh')) {
        refreshCalls++;
        return errorResponse(401, 'UNAUTHENTICATED', 'should not refresh on 403');
      }
      if (url.includes('/api/v1/audit-logs')) {
        return errorResponse(403, 'FORBIDDEN', 'You do not have permission to access this resource');
      }
      return errorResponse(404, 'RESOURCE_NOT_FOUND', 'not found');
    });

    renderWithRouter('/settings?tab=audit-logs');

    expect(await screen.findByRole('heading', { name: 'Settings & Audit Logs' })).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getAllByText(/You do not have permission to access this resource/i).length).toBeGreaterThan(0);
    });
    expect(refreshCalls).toBe(0);
    expect(screen.getAllByText('qa.lead@sentriq.local').length).toBeGreaterThan(0);
  });

  it('validates and submits Accept Invitation for valid, expired/invalid (401), and already-used (409) tokens', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/me') || url.endsWith('/api/v1/auth/refresh')) {
        return errorResponse(401, 'UNAUTHENTICATED', 'not logged in');
      }
      if (url.endsWith('/api/v1/auth/accept-invitation') && init?.method === 'POST') {
        const body = JSON.parse(String(init.body)) as { token: string; password: string };
        if (body.token === 'inv_expired_token_1234567890') {
          return errorResponse(401, 'UNAUTHENTICATED', 'Invalid or expired invitation token');
        }
        if (body.token === 'inv_consumed_token_123456789') {
          return errorResponse(409, 'CONFLICT', 'Invitation already consumed');
        }
        return jsonResponse(200, {
          ...QA_USER,
          email: 'invited.qa@sentriq.local',
          full_name: 'Invited QA',
        });
      }
      return errorResponse(404, 'RESOURCE_NOT_FOUND', 'not found');
    });

    renderWithRouter('/accept-invitation?token=inv_expired_token_1234567890');

    expect(await screen.findByRole('heading', { name: 'Accept Invitation' })).toBeInTheDocument();

    const tokenInput = screen.getByLabelText('Invitation Token') as HTMLInputElement;
    expect(tokenInput.value).toBe('inv_expired_token_1234567890');

    // Client-side password confirmation mismatch guard
    fireEvent.change(screen.getByLabelText('New Password'), { target: { value: 'StrongPassword123!' } });
    fireEvent.change(screen.getByLabelText('Confirm Password'), { target: { value: 'DifferentPassword!' } });
    fireEvent.click(screen.getByRole('button', { name: 'Activate QA Engineer Account' }));
    expect(await screen.findByText(/Password confirmation does not match/i)).toBeInTheDocument();

    // Expired/invalid token -> 401 message
    fireEvent.change(screen.getByLabelText('Confirm Password'), { target: { value: 'StrongPassword123!' } });
    fireEvent.click(screen.getByRole('button', { name: 'Activate QA Engineer Account' }));
    expect(await screen.findByText(/expired after 24 hours/i)).toBeInTheDocument();

    // Already consumed token -> 409 message
    fireEvent.change(tokenInput, { target: { value: 'inv_consumed_token_123456789' } });
    fireEvent.click(screen.getByRole('button', { name: 'Activate QA Engineer Account' }));
    expect(await screen.findByText(/already been used/i)).toBeInTheDocument();

    // Valid token -> 200 activation
    fireEvent.change(tokenInput, { target: { value: 'inv_valid_token_9876543210' } });
    fireEvent.click(screen.getByRole('button', { name: 'Activate QA Engineer Account' }));
    expect(await screen.findByText(/invited\.qa@sentriq\.local/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Continue to Login Page' })).toBeInTheDocument();
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it('prevents ApiClientError wrapper from swallowing backend error codes', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      errorResponse(409, 'CONFLICT', 'A user with this email already exists'),
    );

    await expect(
      sentriqApiClient.createInvitation({ email: 'dup@sentriq.local', full_name: 'Dup QA' }),
    ).rejects.toMatchObject({
      status: 409,
      code: 'CONFLICT',
    });
  });
});
