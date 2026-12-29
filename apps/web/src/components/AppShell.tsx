import {
  IconActivity,
  IconAlertTriangle,
  IconApps,
  IconBeaker,
  IconCheckCircleStroked,
  IconCode,
  IconFile,
  IconHome,
  IconMenu,
  IconSetting,
  IconShield,
  IconTerminal,
} from '@douyinfe/semi-icons';
import { IconExit } from '@douyinfe/semi-icons';
import { Banner, Breadcrumb, Button, Nav, SideSheet, Tag, Typography } from '@douyinfe/semi-ui';
import { useState, type ReactNode } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { MAIN_NAV_ITEMS } from '../config/navigation';
import { useAuth } from '../contexts/AuthContext';
import { sentriqApiClient } from '../services/apiClient';
import { DEMO_DATA_LABEL } from '../services/mockData';

const NAV_ICONS: Record<string, ReactNode> = {
  dashboard: <IconHome />,
  projects: <IconApps />,
  automation: <IconBeaker />,
  security: <IconShield />,
  'source-audit': <IconCode />,
  'ai-assistant': <IconTerminal />,
  approvals: <IconCheckCircleStroked />,
  executions: <IconActivity />,
  findings: <IconAlertTriangle />,
  reports: <IconFile />,
  settings: <IconSetting />,
};

function resolveNavKey(pathname: string): string {
  const match = MAIN_NAV_ITEMS.find((item) => pathname === item.path || pathname.startsWith(`${item.path}/`));
  return match?.key ?? 'dashboard';
}

function buildBreadcrumbs(pathname: string): { label: string; path?: string }[] {
  const activeKey = resolveNavKey(pathname);
  const rootItem = MAIN_NAV_ITEMS.find((item) => item.key === activeKey);
  const crumbs: { label: string; path?: string }[] = [{ label: 'SENTRIQ', path: '/dashboard' }];
  if (rootItem) {
    crumbs.push({ label: rootItem.label, path: rootItem.path });
  }
  const segments = pathname.split('/').filter(Boolean);
  if (segments.length > 1) {
    crumbs.push({ label: segments.slice(1).join(' / ') });
  }
  return crumbs;
}

interface AppShellProps {
  pageTitle: string;
  pageSubtitle?: string;
  headerActions?: ReactNode;
  showDemoBanner?: boolean;
  children: ReactNode;
}

export function AppShell({ pageTitle, pageSubtitle, headerActions, showDemoBanner = false, children }: AppShellProps) {
  const location = useLocation();
  const navigate = useNavigate();
  const { user, logout, forbiddenMessage, clearForbiddenMessage } = useAuth();
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [healthText, setHealthText] = useState<string>('Not checked');
  const [loggingOut, setLoggingOut] = useState(false);

  const selectedKey = resolveNavKey(location.pathname);
  const breadcrumbs = buildBreadcrumbs(location.pathname);

  const handleLogout = async () => {
    setLoggingOut(true);
    try {
      await logout();
      navigate('/login', { replace: true });
    } finally {
      setLoggingOut(false);
    }
  };

  const handleCheckHealth = async () => {
    setHealthText('Checking...');
    try {
      const res = await sentriqApiClient.checkHealthz();
      setHealthText(`API ${res.status.toUpperCase()} (${res.version})`);
    } catch {
      setHealthText('API Offline (Demo Mode)');
    }
  };

  const navContent = (
    <Nav
      selectedKeys={[selectedKey]}
      style={{ height: '100%', borderRight: 'none' }}
      header={{
        logo: (
          <div
            style={{
              width: 30,
              height: 30,
              borderRadius: 6,
              background: 'var(--sentriq-brand)',
              color: '#fff',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              fontWeight: 700,
              fontSize: 15,
            }}
          >
            S
          </div>
        ),
        text: 'SENTRIQ',
      }}
      items={MAIN_NAV_ITEMS.map((item) => ({
        itemKey: item.key,
        text: item.label,
        icon: NAV_ICONS[item.key],
      }))}
      onSelect={({ itemKey }) => {
        const target = MAIN_NAV_ITEMS.find((item) => item.key === String(itemKey));
        if (target) {
          navigate(target.path);
          setMobileNavOpen(false);
        }
      }}
      footer={{
        children: (
          <div style={{ padding: '8px 4px', fontSize: 12, color: 'var(--sentriq-text-muted)', width: '100%' }}>
            <div style={{ fontWeight: 600, color: 'var(--sentriq-text-primary)' }}>
              {user?.full_name ?? 'Authenticated User'}
            </div>
            <div className="sentriq-break" style={{ marginTop: 2 }}>
              {user?.email ?? '-'}
            </div>
            <div style={{ marginTop: 4, display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span>Role: {user?.role ?? 'qa_engineer'}</span>
            </div>
            <Button
              icon={<IconExit />}
              size="small"
              theme="borderless"
              type="danger"
              block
              loading={loggingOut}
              onClick={() => void handleLogout()}
              style={{ marginTop: 8, justifyContent: 'flex-start', paddingLeft: 0 }}
            >
              Logout
            </Button>
          </div>
        ),
      }}
    />
  );

  return (
    <div className="sentriq-shell">
      <aside className="sentriq-sidebar" aria-label="Main Navigation">
        {navContent}
      </aside>

      <SideSheet
        title="SENTRIQ Navigation"
        visible={mobileNavOpen}
        placement="left"
        width={260}
        onCancel={() => setMobileNavOpen(false)}
        bodyStyle={{ padding: 0 }}
      >
        {navContent}
      </SideSheet>

      <div className="sentriq-main">
        <header className="sentriq-topbar">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0, flex: '1 1 200px' }}>
            <span className="sentriq-mobile-only">
              <Button
                icon={<IconMenu />}
                theme="borderless"
                aria-label="Buka menu navigasi"
                onClick={() => setMobileNavOpen(true)}
              />
            </span>
            <div style={{ minWidth: 0, overflow: 'hidden' }}>
              <Breadcrumb compact={false}>
                {breadcrumbs.map((c, idx) => (
                  <Breadcrumb.Item
                    key={`${c.label}-${idx}`}
                    onClick={c.path && idx < breadcrumbs.length - 1 ? () => navigate(c.path!) : undefined}
                  >
                    {c.label}
                  </Breadcrumb.Item>
                ))}
              </Breadcrumb>
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexShrink: 0, flexWrap: 'wrap', maxWidth: '100%' }}>
            <Tag color="green" type="light" size="small">
              Auth Live
            </Tag>
            <Tag color="blue" type="light" size="small" className="sentriq-hide-xs">
              {user?.role ?? 'qa_engineer'}
            </Tag>
            <Button size="small" theme="light" onClick={handleCheckHealth}>
              {healthText === 'Not checked' ? 'Check /healthz' : healthText}
            </Button>
            <Button size="small" theme="light" type="danger" loading={loggingOut} onClick={() => void handleLogout()}>
              Logout
            </Button>
          </div>
        </header>

        <main className="sentriq-content">
          {forbiddenMessage && (
            <Banner
              type="danger"
              fullMode={false}
              style={{ marginBottom: 16 }}
              description={forbiddenMessage}
              onClose={clearForbiddenMessage}
            />
          )}

          {showDemoBanner && (
            <Banner
              type="warning"
              fullMode={false}
              style={{ marginBottom: 16 }}
              description={DEMO_DATA_LABEL}
            />
          )}

          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'flex-start',
              gap: 16,
              flexWrap: 'wrap',
              marginBottom: 18,
            }}
          >
            <div>
              <Typography.Title heading={3} style={{ margin: 0 }}>
                {pageTitle}
              </Typography.Title>
              {pageSubtitle && (
                <Typography.Text type="tertiary" style={{ display: 'block', marginTop: 4 }}>
                  {pageSubtitle}
                </Typography.Text>
              )}
            </div>
            {headerActions && <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>{headerActions}</div>}
          </div>

          {children}
        </main>
      </div>
    </div>
  );
}
