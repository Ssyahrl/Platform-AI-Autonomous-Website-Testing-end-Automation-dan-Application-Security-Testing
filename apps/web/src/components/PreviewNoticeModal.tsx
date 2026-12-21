import { Banner, Modal, Typography } from '@douyinfe/semi-ui';

interface PreviewNoticeModalProps {
  visible: boolean;
  title: string;
  actionSummary: string;
  payload?: unknown;
  onClose: () => void;
}

export function PreviewNoticeModal({
  visible,
  title,
  actionSummary,
  payload,
  onClose,
}: PreviewNoticeModalProps) {
  return (
    <Modal
      visible={visible}
      title={title}
      onCancel={onClose}
      onOk={onClose}
      okText="Close"
      cancelButtonProps={{ style: { display: 'none' } }}
      width={560}
    >
      <Banner
        type="info"
        fullMode={false}
        style={{ marginBottom: 14 }}
        title="UI Preview Mode — Not Connected to Business Endpoint"
        description="Frontend form validation succeeded, but data is not persisted to PostgreSQL and does not trigger worker execution."
      />
      <Typography.Paragraph>{actionSummary}</Typography.Paragraph>
      {payload !== undefined && (
        <pre
          className="sentriq-mono"
          style={{
            background: 'var(--sentriq-bg-subtle)',
            padding: 12,
            borderRadius: 6,
            fontSize: 12,
            overflowX: 'auto',
            margin: 0,
          }}
        >
          {JSON.stringify(payload, null, 2)}
        </pre>
      )}
    </Modal>
  );
}
