import { Spin } from '@douyinfe/semi-ui';
import { Navigate, Outlet, useLocation, type Location } from 'react-router-dom';
import { useAuth } from '../contexts/AuthContext';

function sanitizePostLoginRedirect(loc: Location): string {
  const candidate = `${loc.pathname}${loc.search}${loc.hash}`;
  if (!candidate.startsWith('/') || candidate.startsWith('//')) {
    return '/dashboard';
  }
  if (loc.pathname === '/login' || loc.pathname === '/accept-invitation') {
    return '/dashboard';
  }
  return candidate;
}

function AuthBootLoader({ tip }: { tip: string }) {
  return (
    <div
      style={{
        minHeight: '100vh',
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        justifyContent: 'center',
        gap: 12,
        background: 'var(--sentriq-bg-canvas)',
      }}
      role="status"
      aria-live="polite"
    >
      <Spin size="large" tip={tip} />
    </div>
  );
}

export function ProtectedRoute() {
  const { isLoading, isAuthenticated } = useAuth();
  const location = useLocation();

  if (isLoading) {
    return <AuthBootLoader tip="Verifying QA Engineer session..." />;
  }

  if (!isAuthenticated) {
    return <Navigate to="/login" replace state={{ from: sanitizePostLoginRedirect(location) }} />;
  }

  return <Outlet />;
}

export function PublicOnlyRoute() {
  const { isLoading, isAuthenticated } = useAuth();

  if (isLoading) {
    return <AuthBootLoader tip="Checking authentication status..." />;
  }

  if (isAuthenticated) {
    return <Navigate to="/dashboard" replace />;
  }

  return <Outlet />;
}
