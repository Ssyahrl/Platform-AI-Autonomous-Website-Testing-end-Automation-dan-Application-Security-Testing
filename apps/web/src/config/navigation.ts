export interface NavItemDef {
  key: string;
  path: string;
  label: string;
}

export const MAIN_NAV_ITEMS: NavItemDef[] = [
  { key: 'dashboard', path: '/dashboard', label: 'Dashboard' },
  { key: 'projects', path: '/projects', label: 'Projects' },
  { key: 'automation', path: '/automation', label: 'Automation Testing' },
  { key: 'security', path: '/security', label: 'Security Testing' },
  { key: 'source-audit', path: '/source-audit', label: 'Source Code Audit' },
  { key: 'ai-assistant', path: '/ai-assistant', label: 'AI Assistant' },
  { key: 'approvals', path: '/approvals', label: 'Approvals' },
  { key: 'executions', path: '/executions', label: 'Test Executions' },
  { key: 'findings', path: '/findings', label: 'Findings' },
  { key: 'reports', path: '/reports', label: 'Reports' },
  { key: 'settings', path: '/settings', label: 'Settings' },
];
