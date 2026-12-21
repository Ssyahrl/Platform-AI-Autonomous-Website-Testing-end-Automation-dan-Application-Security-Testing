import { Banner, Button, Card, Form, Tag, Typography } from '@douyinfe/semi-ui';
import { useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { useAuth } from '../contexts/AuthContext';
import { ApiClientError } from '../services/apiClient';

interface LoginLocationState {
  from?: string;
  activatedEmail?: string;
}

function mapLoginErrorMessage(err: unknown): string {
  if (err instanceof ApiClientError) {
    switch (err.status) {
      case 401:
        return 'Invalid email or password, or account is not active.';
      case 429:
        return 'Too many failed login attempts. Please wait a few minutes before trying again.';
      case 403:
        return 'Request rejected by Control Plane CSRF/Origin validation.';
      case 400:
        return err.message || 'Invalid email or password format.';
      default:
        return err.message || 'Failed to authenticate with Control Plane.';
    }
  }
  return 'Unable to connect to SENTRIQ Control Plane.';
}

export function LoginPage() {
  const { login, sessionExpired, clearSessionExpired } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();
  const state = (location.state as LoginLocationState | null) ?? null;

  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const destination =
    state?.from && state.from.startsWith('/') && !state.from.startsWith('//') ? state.from : '/dashboard';

  const handleSubmit = async (values: Record<string, unknown>) => {
    const email = String(values.email ?? '').trim();
    const password = String(values.password ?? '');

    setErrorMsg(null);
    clearSessionExpired();
    setSubmitting(true);

    try {
      await login({ email, password });
      navigate(destination, { replace: true });
    } catch (err) {
      setErrorMsg(mapLoginErrorMessage(err));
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
      <div style={{ width: '100%', maxWidth: 440 }}>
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
              SENTRIQ Control Plane
            </Typography.Title>
            <Typography.Text type="tertiary" size="small">
              AI Testing &amp; Security Platform
            </Typography.Text>
          </div>
        </div>

        <Card>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14, width: '100%' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', width: '100%' }}>
              <Typography.Title heading={4} style={{ margin: 0 }}>
                Sign In as QA Engineer
              </Typography.Title>
              <Tag color="blue" type="light" size="small">
                qa_engineer
              </Tag>
            </div>

            {sessionExpired && (
              <Banner
                type="warning"
                fullMode={false}
                style={{ width: '100%' }}
                description="Your authentication session has expired or been revoked. Please sign in again."
              />
            )}

            {state?.activatedEmail && (
              <Banner
                type="success"
                fullMode={false}
                style={{ width: '100%' }}
                description={`Account ${state.activatedEmail} has been activated. Please sign in with your new password.`}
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

            <Form
              initValues={state?.activatedEmail ? { email: state.activatedEmail } : undefined}
              onSubmit={handleSubmit}
              style={{ width: '100%' }}
            >
              <Form.Input
                field="email"
                label="QA Engineer Email"
                placeholder="qa@sentriq.local"
                autoComplete="username"
                rules={[
                  { required: true, message: 'Email is required' },
                  { type: 'email', message: 'Invalid email format' },
                ]}
              />
              <Form.Input
                field="password"
                mode="password"
                label="Password"
                placeholder="Enter your account password"
                autoComplete="current-password"
                rules={[
                  { required: true, message: 'Password is required' },
                  { min: 8, message: 'Password must be at least 8 characters' },
                ]}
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
                {submitting ? 'Verifying...' : 'Sign In'}
              </Button>
            </Form>

            <Typography.Text type="tertiary" size="small">
              Public registration is disabled (ADR-012). The first account is seeded via CLI; additional accounts are
              activated via single-use invitations.
            </Typography.Text>

            <Link to="/accept-invitation" style={{ fontSize: 13, color: 'var(--sentriq-brand)', fontWeight: 500 }}>
              Have an invitation token? Activate QA Engineer account
            </Link>
          </div>
        </Card>
      </div>
    </main>
  );
}
