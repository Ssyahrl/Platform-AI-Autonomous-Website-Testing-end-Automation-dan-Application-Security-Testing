import { Banner, Button, Descriptions, Modal, Space, Spin, Table, Tag, Typography } from '@douyinfe/semi-ui';
import { useEffect, useState } from 'react';
import { redactMonitorText } from '../hooks/useExecutionMonitor';
import { ApiClientError, sentriqApiClient } from '../services/apiClient';
import type { EvidenceItem } from '../types/api';
import { inspectZipArchive, type ZipArchiveSummary } from '../utils/zipInspector';

interface EvidenceTraceViewerModalProps {
  evidence: EvidenceItem | null;
  onClose: () => void;
}

const TEXT_PREVIEW_LIMIT = 65536;

function isTextEvidence(item: EvidenceItem): boolean {
  if (
    item.evidence_type === 'console_log' ||
    item.evidence_type === 'execution_log' ||
    item.evidence_type === 'exploration_log' ||
    item.evidence_type === 'network_har' ||
    item.evidence_type === 'dom_snapshot' ||
    item.evidence_type === 'zap_report' ||
    item.evidence_type === 'nuclei_jsonl' ||
    item.evidence_type === 'static_scan_json' ||
    item.evidence_type === 'audit_ledger'
  ) {
    return true;
  }
  const mime = item.mime_type.toLowerCase();
  return mime.startsWith('text/') || mime.includes('json') || mime.includes('ndjson');
}

export function EvidenceTraceViewerModal({ evidence, onClose }: EvidenceTraceViewerModalProps) {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [objectUrl, setObjectUrl] = useState<string | null>(null);
  const [textPreview, setTextPreview] = useState<string | null>(null);
  const [zipSummary, setZipSummary] = useState<ZipArchiveSummary | null>(null);

  useEffect(() => {
    let active = true;
    let createdUrl: string | null = null;

    async function loadPreview(item: EvidenceItem) {
      setLoading(true);
      setError(null);
      setTextPreview(null);
      setZipSummary(null);
      setObjectUrl(null);

      try {
        const { buffer, contentType } = await sentriqApiClient.fetchEvidenceBlob(item.id);
        if (!active) return;

        if (item.evidence_type === 'screenshot' || contentType.startsWith('image/')) {
          createdUrl = URL.createObjectURL(new Blob([buffer], { type: item.mime_type || contentType }));
          setObjectUrl(createdUrl);
        } else if (item.evidence_type === 'video' || contentType.startsWith('video/')) {
          createdUrl = URL.createObjectURL(new Blob([buffer], { type: item.mime_type || contentType }));
          setObjectUrl(createdUrl);
        } else if (item.evidence_type === 'playwright_trace' || item.file_name.toLowerCase().endsWith('.zip')) {
          const parsed = await inspectZipArchive(buffer);
          if (!active) return;
          setZipSummary(parsed);
        } else if (isTextEvidence(item)) {
          const sliced = buffer.byteLength > TEXT_PREVIEW_LIMIT ? buffer.slice(0, TEXT_PREVIEW_LIMIT) : buffer;
          const decoded = new TextDecoder('utf-8', { fatal: false }).decode(sliced);
          const redacted = redactMonitorText(decoded);
          setTextPreview(buffer.byteLength > TEXT_PREVIEW_LIMIT ? `${redacted}\n\n... [truncated preview at 64 KB]` : redacted);
        }
      } catch (err) {
        if (!active) return;
        if (err instanceof ApiClientError) {
          setError(`${err.code}: ${err.message}`);
        } else if (err instanceof Error) {
          setError(err.message);
        } else {
          setError('Failed to load verified evidence artifact.');
        }
      } finally {
        if (active) setLoading(false);
      }
    }

    if (evidence) {
      void loadPreview(evidence);
    } else {
      setObjectUrl(null);
      setTextPreview(null);
      setZipSummary(null);
      setError(null);
      setLoading(false);
    }

    return () => {
      active = false;
      if (createdUrl) {
        URL.revokeObjectURL(createdUrl);
      }
    };
  }, [evidence]);

  return (
    <Modal
      visible={evidence !== null}
      title={evidence ? `Evidence Viewer — ${evidence.file_name}` : 'Evidence Viewer'}
      onCancel={onClose}
      width={840}
      footer={
        evidence && (
          <Space>
            <a href={sentriqApiClient.getEvidenceDownloadURL(evidence.id)} target="_blank" rel="noopener noreferrer">
              <Button type="primary" theme="solid">
                Download Verified Artifact
              </Button>
            </a>
            <Button onClick={onClose}>Close</Button>
          </Space>
        )
      }
    >
      {evidence && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <Descriptions
            row
            data={[
              { key: 'Type', value: <Tag size="small">{evidence.evidence_type}</Tag> },
              { key: 'MIME', value: <span className="sentriq-mono">{evidence.mime_type}</span> },
              { key: 'Size', value: `${(evidence.size_bytes / 1024).toFixed(1)} KB` },
              { key: 'SHA-256', value: <span className="sentriq-mono">{evidence.sha256_digest}</span> },
            ]}
          />

          {loading && (
            <div style={{ padding: 32, textAlign: 'center' }}>
              <Spin size="large" />
              <Typography.Text type="tertiary" style={{ display: 'block', marginTop: 10 }}>
                Verifying &amp; loading SHA-256 evidence stream...
              </Typography.Text>
            </div>
          )}

          {error && <Banner type="danger" fullMode={false} description={error} />}

          {!loading && !error && objectUrl && evidence.evidence_type === 'screenshot' && (
            <div
              data-testid="evidence-image-preview"
              style={{
                border: '1px solid var(--sentriq-border)',
                borderRadius: 8,
                padding: 8,
                background: '#0f172a',
                textAlign: 'center',
              }}
            >
              <img
                src={objectUrl}
                alt={evidence.file_name}
                style={{ maxWidth: '100%', maxHeight: 460, objectFit: 'contain' }}
              />
            </div>
          )}

          {!loading && !error && objectUrl && evidence.evidence_type === 'video' && (
            <div data-testid="evidence-video-preview" style={{ background: '#0f172a', borderRadius: 8, padding: 8 }}>
              <video controls src={objectUrl} style={{ width: '100%', maxHeight: 460 }}>
                <track kind="captions" />
              </video>
            </div>
          )}

          {!loading && !error && zipSummary && (
            <div data-testid="evidence-trace-preview" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <Banner
                type={zipSummary.valid ? 'info' : 'warning'}
                fullMode={false}
                description={
                  zipSummary.valid
                    ? `Playwright Trace ZIP verified client-side from /evidence/${evidence.id}/download (${zipSummary.entryCount} entries, ${(zipSummary.totalUncompressedBytes / 1024).toFixed(1)} KB uncompressed). Download trace.zip to replay interactively in Playwright Trace Viewer.`
                    : (zipSummary.error ?? 'Could not parse ZIP central directory.')
                }
              />
              {zipSummary.valid && (
                <>
                  <Table
                    size="small"
                    rowKey="name"
                    pagination={false}
                    scroll={{ y: 220 }}
                    dataSource={zipSummary.entries}
                    columns={[
                      { title: 'Archive Entry', dataIndex: 'name', render: (n: string) => <span className="sentriq-mono">{n}</span> },
                      {
                        title: 'Compressed',
                        dataIndex: 'compressedSize',
                        width: 110,
                        render: (b: number) => `${b} B`,
                      },
                      {
                        title: 'Uncompressed',
                        dataIndex: 'uncompressedSize',
                        width: 120,
                        render: (b: number) => `${b} B`,
                      },
                    ]}
                  />
                  {zipSummary.entries
                    .filter((e) => e.previewText !== null)
                    .map((e) => (
                      <div key={e.name}>
                        <Typography.Text strong size="small" className="sentriq-mono">
                          Trace Entry Preview: {e.name}
                        </Typography.Text>
                        <pre
                          className="sentriq-mono"
                          style={{
                            marginTop: 4,
                            background: 'var(--sentriq-bg-subtle)',
                            padding: 10,
                            borderRadius: 6,
                            fontSize: 12,
                            maxHeight: 200,
                            overflow: 'auto',
                            whiteSpace: 'pre-wrap',
                          }}
                        >
                          {redactMonitorText(e.previewText ?? '')}
                        </pre>
                      </div>
                    ))}
                </>
              )}
            </div>
          )}

          {!loading && !error && textPreview !== null && (
            <pre
              data-testid="evidence-text-preview"
              className="sentriq-mono"
              style={{
                background: 'var(--sentriq-bg-subtle)',
                padding: 12,
                borderRadius: 6,
                fontSize: 12,
                maxHeight: 420,
                overflow: 'auto',
                whiteSpace: 'pre-wrap',
              }}
            >
              {textPreview}
            </pre>
          )}
        </div>
      )}
    </Modal>
  );
}
