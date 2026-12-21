import { Banner, Button, Empty, Spin, Typography } from '@douyinfe/semi-ui';
import type { ReactNode } from 'react';
import type { ViewStateMode } from '../types/api';

interface StateViewProps {
  mode: ViewStateMode;
  emptyTitle?: string;
  emptyDescription?: string;
  errorTitle?: string;
  errorDescription?: string;
  onRetry?: () => void;
  children?: ReactNode;
}

export function StateView({
  mode,
  emptyTitle = 'No data available',
  emptyDescription = 'Adjust filters or add a new item to see results.',
  errorTitle = 'Failed to load data',
  errorDescription = 'The backend endpoint or data source is currently unavailable.',
  onRetry,
  children,
}: StateViewProps) {
  if (mode === 'loading') {
    return (
      <div style={{ padding: '48px 16px', display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 12 }}>
        <Spin size="large" />
        <Typography.Text type="tertiary">Loading data...</Typography.Text>
      </div>
    );
  }

  if (mode === 'error') {
    return (
      <div style={{ padding: '24px 0' }}>
        <Banner
          type="danger"
          fullMode={false}
          title={errorTitle}
          description={
            <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
              <span>{errorDescription}</span>
              {onRetry && (
                <Button size="small" theme="solid" type="danger" onClick={onRetry}>
                  Retry
                </Button>
              )}
            </div>
          }
        />
      </div>
    );
  }

  if (mode === 'empty') {
    return (
      <div style={{ padding: '36px 16px' }}>
        <Empty title={emptyTitle} description={emptyDescription} />
      </div>
    );
  }

  return <>{children}</>;
}
