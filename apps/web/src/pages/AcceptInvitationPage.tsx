import { Banner, Button, Card, Form, Space, Tag, Typography } from '@douyinfe/semi-ui';
import { useEffect, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { useAuth } from '../contexts/AuthContext';
import { ApiClientError, sentriqApiClient } from '../services/apiClient';
import type { UserProfile } from '../types/api';

function mapInvitationError(err: unknown): string {
  if (err instanceof ApiClientError) {
    switch (err.status) {
      case 401:
        return 'Invitation token is invalid or has expired after 24 hours.';
      case 409:
        return 'Invitation token has already been used or account is already active.';
      case 429:
        return 'Too many failed activation attempts. Please wait a moment before trying again.';
      case 403:
        return 'Request rejected by Control Plane CSRF/Origin validation.';
      case 400:
        return err.message || 'Token must be at least 16 characters and password must be 12–128 characters.';
      default:
        return err.message || 'Invitation activation failed on the server.';
    }
  }
  return 'Unable to connect to SENTRIQ Control Plane.';
}

export function AcceptInvitationPage() {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const { isAuthenticated, user, logout } = useAuth();

  // Capture query token transiently in memory and strip it from the URL query string immediately.
  const [initialToken] = useState(() => (searchParams.get('token') ?? '').trim());
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [activatedProfile, setActivatedProfile] = useState<UserProfile | null>(null);

  useEffect(() => {
    if (searchParams.has('token')) {
      navigate('/accept-invitation', { replace: true });
    }
  }, [navigate, searchParams]);

  const handleSubmit = async (values: Record<string, unknown>) => {
    const token = String(values.token ?? '').trim();
    const password = String(values.password ?? '');
    const confirmPassword = String(values.confirmPassword ?? '');

    if (token.length < 16 || /\s/.test(token)) {
      setErrorMsg('Invitation token must be at least 16 characters without whitespace.');
      return;
    }
    if (password.length < 12 || password.length > 128) {
      setErrorMsg('New password must be between 12 and 128 characters.');
      return;
    }
    if (password !== confirmPassword) {
      setErrorMsg('Password confirmation does not match.');
      return;
    }

    setErrorMsg(null);
    setSubmitting(true);
    try {
      const profile = await sentriqApiClient.acceptInvitation({ token, password });
      setActivatedProfile(profile);
    } catch (err) {
      setErrorMsg(mapInvitationError(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <main
      style={{
        minHeight: '100vh',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        padding: 24,
        background: 'var(--sentriq-bg-canvas)',
      }}
    >
      <div style={{ width: '100%', maxWidth: 460 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 16 }}>
          <div
            style={{
              width: 34,
              height: 34,
              borderRadius: 8,
              background: 'var(--sentriq-brand)',
              color: '#fff',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              fontWeight: 700,
              fontSize: 16,
            }}
          >
            S
          </div>
          <div>
            <Typography.Title heading={4} style={{ margin: 0 }}>
              Activate SENTRIQ Account
            </Typography.Title>
            <Typography.Text type="tertiary" size="small">
              Single-Use Invitation Token (24-Hour TTL — ADR-012)
            </Typography.Text>
          </div>
        </div>

        <Card>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14, width: '100%' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', width: '100%' }}>
              <Typography.Title heading={4} style={{ margin: 0 }}>
                Accept Invitation
              </Typography.Title>
              <Tag color="blue" type="light" size="small">
                qa_engineer
              </Tag>
            </div>

            {isAuthenticated && user && !activatedProfile && (
              <Banner
                type="warning"
                fullMode={false}
                style={{ width: '100%' }}
                description={
                  <div>
                    You are currently signed in as <strong>{user.email}</strong>. Sign out first if you want to sign in
                    with the newly activated account.
                    <div style={{ marginTop: 8 }}>
                      <Button size="small" onClick={() => void logout()}>
                        Sign Out Current Session
                      </Button>
                    </div>
                  </div>
                }
              />
            )}

            {errorMsg && (
              <Banner
                type="danger"
                fullMode={false}
                style={{ width: '100%' }}
                description={errorMsg}
                onClose={() => setErrorMsg(null)}
              />
            )}

            {activatedProfile ? (
              <Space vertical align="start" style={{ width: '100%' }} spacing={12}>
                <Banner
                  type="success"
                  fullMode={false}
                  style={{ width: '100%' }}
                  description={`Account ${activatedProfile.email} (${activatedProfile.role}) is now active and ready to use.`}
                />
                <Button
                  type="primary"
                  theme="solid"
                  block
                  onClick={() => navigate('/login', { replace: true, state: { activatedEmail: activatedProfile.email } })}
                >
                  Continue to Login Page
                </Button>
              </Space>
            ) : (
              <Form initValues={initialToken ? { token: initialToken } : undefined} onSubmit={handleSubmit} style={{ width: '100%' }}>
                <Form.Input
                  field="token"
                  label="Invitation Token"
                  placeholder="inv_..."
                  autoComplete="off"
                  rules={[
                    { required: true, message: 'Invitation token is required' },
                    { min: 16, message: 'Token must be at least 16 characters' },
                  ]}
                />
                <Form.Input
                  field="password"
                  mode="password"
                  label="New Password"
                  placeholder="Minimum 12 characters"
                  autoComplete="new-password"
                  rules={[
                    { required: true, message: 'Password is required' },
                    { min: 12, message: 'Password must be at least 12 characters' },
                    { max: 128, message: 'Password must be at most 128 characters' },
                  ]}
                />
                <Form.Input
                  field="confirmPassword"
                  mode="password"
                  label="Confirm Password"
                  placeholder="Re-enter new password"
                  autoComplete="new-password"
                  rules={[{ required: true, message: 'Password confirmation is required' }]}
                />
                <Button
                  type="primary"
                  theme="solid"
                  htmlType="submit"
                  block
                  loading={submitting}
                  disabled={submitting}
                  style={{ marginTop: 8 }}
                >
                  {submitting ? 'Activating Account...' : 'Activate QA Engineer Account'}
                </Button>
              </Form>
            )}

            <Link to="/login" style={{ fontSize: 13, color: 'var(--sentriq-brand)', fontWeight: 500 }}>
              Back to Login page
            </Link>
          </div>
        </Card>
      </div>
    </main>
  );
}
