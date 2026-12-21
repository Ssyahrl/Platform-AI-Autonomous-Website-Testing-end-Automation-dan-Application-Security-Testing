import { Card, Typography } from '@douyinfe/semi-ui';
import type { ReactNode } from 'react';

interface KpiMetricCardProps {
  title: string;
  value: number | string;
  subtitle?: string;
  accent?: 'default' | 'success' | 'warning' | 'danger';
  badge?: ReactNode;
}

const accentColor: Record<NonNullable<KpiMetricCardProps['accent']>, string> = {
  default: 'var(--sentriq-text-primary)',
  success: 'var(--sentriq-accent-pass)',
  warning: 'var(--sentriq-accent-warn)',
  danger: 'var(--sentriq-accent-fail)',
};

export function KpiMetricCard({ title, value, subtitle, accent = 'default', badge }: KpiMetricCardProps) {
  return (
    <Card
      shadows="hover"
      bodyStyle={{ padding: '16px 18px' }}
      style={{ borderColor: 'var(--sentriq-border)' }}
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
        <Typography.Text type="tertiary" size="small" style={{ fontWeight: 500 }}>
          {title}
        </Typography.Text>
        {badge}
      </div>
      <div style={{ fontSize: 28, fontWeight: 700, lineHeight: 1.2, color: accentColor[accent] }}>{value}</div>
      {subtitle && (
        <Typography.Text type="tertiary" size="small" style={{ display: 'block', marginTop: 6 }}>
          {subtitle}
        </Typography.Text>
      )}
    </Card>
  );
}
