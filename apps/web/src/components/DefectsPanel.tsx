import {
  Banner,
  Button,
  Descriptions,
  Form,
  Input,
  Modal,
  Pagination,
  Select,
  SideSheet,
  Space,
  Table,
  Tag,
  Typography,
} from '@douyinfe/semi-ui';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useMemo, useState } from 'react';
import { ApiClientError, sentriqApiClient } from '../services/apiClient';
import type {
  Defect,
  DefectPriority,
  DefectType,
  EvidenceItem,
  TriageStatus,
} from '../types/api';
import { EvidenceTraceViewerModal } from './EvidenceTraceViewerModal';
import { StateView } from './StateView';
import { PriorityTag } from './StatusBadges';

interface DefectsPanelProps {
  projectId: string;
  projectArchived?: boolean;
}

const DEFECT_TYPES: DefectType[] = [
  'ui',
  'navigation',
  'form',
  'validation',
  'api',
  'assertion',
  'runtime_error',
];

const DEFECT_PRIORITIES: DefectPriority[] = ['Blocker', 'High', 'Medium', 'Low'];
const TRIAGE_STATUSES: TriageStatus[] = ['open', 'triaged', 'resolved', 'false_positive'];

function formatErr(err: unknown): string {
  if (err instanceof ApiClientError) {
    return `${err.code}: ${err.message}`;
  }
  if (err instanceof Error) {
    return err.message;
  }
  return 'Request failed.';
}

export function DefectsPanel({ projectId, projectArchived = false }: DefectsPanelProps) {
  const queryClient = useQueryClient();
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [priorityFilter, setPriorityFilter] = useState<string>('all');
  const [sourceFilter, setSourceFilter] = useState<string>('all');
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);

  const [createOpen, setCreateOpen] = useState(false);
  const [selectedDefectId, setSelectedDefectId] = useState<string | null>(null);
  const [previewEvidence, setPreviewEvidence] = useState<EvidenceItem | null>(null);
  const [exportingFormat, setExportingFormat] = useState<'csv' | 'xlsx' | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const handleExport = async (format: 'csv' | 'xlsx') => {
    setExportingFormat(format);
    setActionError(null);
    try {
      await sentriqApiClient.downloadDefectsExport(projectId, format, filterParams);
    } catch (err) {
      setActionError(formatErr(err));
    } finally {
      setExportingFormat(null);
    }
  };

  const filterParams = useMemo(
    () => ({
      status: statusFilter === 'all' ? undefined : (statusFilter as TriageStatus),
      priority: priorityFilter === 'all' ? undefined : (priorityFilter as DefectPriority),
      source_type: sourceFilter === 'all' ? undefined : (sourceFilter as 'automated' | 'manual'),
      search: search.trim() || undefined,
      page,
      limit: 20,
    }),
    [statusFilter, priorityFilter, sourceFilter, search, page],
  );

  const listQuery = useQuery({
    queryKey: ['defects', projectId, filterParams],
    queryFn: () => sentriqApiClient.listDefects(projectId, filterParams),
    enabled: Boolean(projectId),
  });

  const detailQuery = useQuery({
    queryKey: ['defect-detail', selectedDefectId],
    queryFn: () => sentriqApiClient.getDefect(selectedDefectId!),
    enabled: Boolean(selectedDefectId),
  });

  const createMutation = useMutation({
    mutationFn: (vals: {
      title: string;
      defect_type: DefectType;
      priority: DefectPriority;
      description?: string;
      expected_behavior?: string;
      actual_behavior?: string;
      triage_note?: string;
    }) =>
      sentriqApiClient.createDefect(projectId, {
        title: vals.title,
        defect_type: vals.defect_type,
        priority: vals.priority,
        description: vals.description ?? '',
        expected_behavior: vals.expected_behavior ?? '',
        actual_behavior: vals.actual_behavior ?? '',
        triage_note: vals.triage_note ?? '',
      }),
    onSuccess: () => {
      setCreateOpen(false);
      setActionError(null);
      void queryClient.invalidateQueries({ queryKey: ['defects', projectId] });
    },
    onError: (err) => setActionError(formatErr(err)),
  });

  const updateMutation = useMutation({
    mutationFn: (args: { id: string; status: TriageStatus; priority: DefectPriority; triage_note: string }) =>
      sentriqApiClient.updateDefect(args.id, {
        status: args.status,
        priority: args.priority,
        triage_note: args.triage_note,
      }),
    onSuccess: (_, vars) => {
      setActionError(null);
      void queryClient.invalidateQueries({ queryKey: ['defects', projectId] });
      void queryClient.invalidateQueries({ queryKey: ['defect-detail', vars.id] });
    },
    onError: (err) => setActionError(formatErr(err)),
  });

  const items = listQuery.data?.items ?? [];
  const summary = listQuery.data?.summary ?? {};
  const pagination = listQuery.data?.pagination;
  const mode = listQuery.isPending
    ? 'loading'
    : listQuery.isError
      ? 'error'
      : items.length === 0
        ? 'empty'
        : 'ready';

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      <Banner
        type="info"
        fullMode={false}
        description="Functional Defects are stored and triaged strictly separately from Dynamic Security Findings and Source-Code Audit Findings (PRD v5 AC-016)."
      />

      {actionError && (
        <Banner type="danger" fullMode={false} description={actionError} onClose={() => setActionError(null)} />
      )}

      <div style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10, alignItems: 'center' }}>
        <Space wrap>
          <Input
            aria-label="Search defects"
            placeholder="Search defect title..."
            value={search}
            onChange={(v) => {
              setSearch(v);
              setPage(1);
            }}
            showClear
            style={{ width: 220 }}
          />
          <Select
            aria-label="Filter defects by status"
            value={statusFilter}
            onChange={(v) => {
              setStatusFilter(String(v));
              setPage(1);
            }}
            style={{ width: 140 }}
            optionList={[
              { value: 'all', label: 'All Statuses' },
              ...TRIAGE_STATUSES.map((s) => ({ value: s, label: s })),
            ]}
          />
          <Select
            aria-label="Filter defects by priority"
            value={priorityFilter}
            onChange={(v) => {
              setPriorityFilter(String(v));
              setPage(1);
            }}
            style={{ width: 140 }}
            optionList={[
              { value: 'all', label: 'All Priorities' },
              ...DEFECT_PRIORITIES.map((p) => ({ value: p, label: p })),
            ]}
          />
          <Select
            aria-label="Filter defects by source"
            value={sourceFilter}
            onChange={(v) => {
              setSourceFilter(String(v));
              setPage(1);
            }}
            style={{ width: 140 }}
            optionList={[
              { value: 'all', label: 'All Sources' },
              { value: 'automated', label: 'Automated' },
              { value: 'manual', label: 'Manual' },
            ]}
          />
        </Space>

        <Space wrap>
          <Button size="small" loading={exportingFormat === 'csv'} onClick={() => void handleExport('csv')}>
            Export CSV
          </Button>
          <Button size="small" loading={exportingFormat === 'xlsx'} onClick={() => void handleExport('xlsx')}>
            Export XLSX
          </Button>
          <Button
            size="small"
            type="primary"
            theme="solid"
            disabled={projectArchived}
            onClick={() => setCreateOpen(true)}
          >
            + Report Manual Defect
          </Button>
        </Space>
      </div>

      {Object.keys(summary).length > 0 && (
        <Space wrap>
          {Object.entries(summary).map(([k, v]) => (
            <Tag key={k} size="small" color={k === 'open' ? 'red' : 'grey'}>
              {k}: {v}
            </Tag>
          ))}
        </Space>
      )}

      <StateView
        mode={mode}
        emptyTitle="No functional defects found"
        emptyDescription="Failed automated test case steps automatically generate linked defects, or you can report a manual defect."
        errorTitle="Failed to load defects"
        errorDescription={formatErr(listQuery.error)}
        onRetry={() => void listQuery.refetch()}
      >
        <Table
          rowKey="id"
          pagination={false}
          tableLayout="fixed"
          dataSource={items}
          columns={[
            { title: 'Defect Title', dataIndex: 'title', width: '34%' },
            { title: 'Source', dataIndex: 'source_type', width: 105, render: (s: string) => <Tag size="small">{s}</Tag> },
            { title: 'Type', dataIndex: 'defect_type', width: 115, render: (t: string) => <Tag size="small">{t}</Tag> },
            { title: 'Priority', dataIndex: 'priority', width: 105, render: (p: DefectPriority) => <PriorityTag priority={p} /> },
            { title: 'Status', dataIndex: 'status', width: 115, render: (s: string) => <Tag size="small">{s}</Tag> },
            {
              title: 'Created',
              dataIndex: 'created_at',
              width: 145,
              render: (c: string) => new Date(c).toLocaleDateString(),
            },
            {
              title: 'Actions',
              key: 'act',
              width: 105,
              render: (_, r: Defect) => (
                <Button size="small" onClick={() => setSelectedDefectId(r.id)}>
                  Details
                </Button>
              ),
            },
          ]}
        />
        {pagination && pagination.total_items > pagination.limit && (
          <div style={{ marginTop: 12, display: 'flex', justifyContent: 'flex-end' }}>
            <Pagination
              total={pagination.total_items}
              pageSize={pagination.limit}
              currentPage={page}
              onPageChange={(next) => setPage(next)}
            />
          </div>
        )}
      </StateView>

      <Modal
        title="Report Manual Functional Defect"
        visible={createOpen}
        onCancel={() => setCreateOpen(false)}
        footer={null}
        width={560}
      >
        <Form
          onSubmit={(vals) => {
            createMutation.mutate(
              vals as {
                title: string;
                defect_type: DefectType;
                priority: DefectPriority;
                description?: string;
                expected_behavior?: string;
                actual_behavior?: string;
                triage_note?: string;
              },
            );
          }}
        >
          <Form.Input
            field="title"
            label="Defect Title"
            rules={[{ required: true, min: 3, message: 'Minimum 3 characters' }]}
          />
          <Form.Select
            field="defect_type"
            label="Defect Type"
            initValue="assertion"
            optionList={DEFECT_TYPES.map((t) => ({ value: t, label: t }))}
          />
          <Form.Select
            field="priority"
            label="Priority"
            initValue="High"
            optionList={DEFECT_PRIORITIES.map((p) => ({ value: p, label: p }))}
          />
          <Form.TextArea field="expected_behavior" label="Expected Behavior" rows={2} />
          <Form.TextArea field="actual_behavior" label="Actual Behavior" rows={2} />
          <Form.TextArea field="description" label="Description / Steps to Reproduce" rows={2} />
          <Space style={{ marginTop: 12, width: '100%', justifyContent: 'flex-end' }}>
            <Button onClick={() => setCreateOpen(false)}>Cancel</Button>
            <Button type="primary" theme="solid" htmlType="submit" loading={createMutation.isPending}>
              Create Defect
            </Button>
          </Space>
        </Form>
      </Modal>

      <SideSheet
        title="Defect Detail & Triage"
        visible={selectedDefectId !== null}
        onCancel={() => setSelectedDefectId(null)}
        width={620}
      >
        {detailQuery.isPending ? (
          <Typography.Text type="tertiary">Loading defect details...</Typography.Text>
        ) : detailQuery.isError ? (
          <Banner type="danger" fullMode={false} description={formatErr(detailQuery.error)} />
        ) : detailQuery.data ? (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <Typography.Title heading={5}>{detailQuery.data.title}</Typography.Title>
            <Descriptions
              row
              data={[
                { key: 'Source', value: <Tag size="small">{detailQuery.data.source_type}</Tag> },
                { key: 'Type', value: detailQuery.data.defect_type },
                { key: 'Priority', value: <PriorityTag priority={detailQuery.data.priority} /> },
                { key: 'Status', value: <Tag size="small">{detailQuery.data.status}</Tag> },
                { key: 'Linked Test Case', value: detailQuery.data.test_case_code ?? '-' },
                { key: 'Step Index', value: detailQuery.data.step_index ?? '-' },
              ]}
            />
            {detailQuery.data.expected_behavior && (
              <div>
                <Typography.Text strong size="small">Expected Behavior</Typography.Text>
                <Typography.Paragraph size="small">{detailQuery.data.expected_behavior}</Typography.Paragraph>
              </div>
            )}
            {detailQuery.data.actual_behavior && (
              <div>
                <Typography.Text strong size="small">Actual Behavior</Typography.Text>
                <Typography.Paragraph size="small">{detailQuery.data.actual_behavior}</Typography.Paragraph>
              </div>
            )}
            {detailQuery.data.ai_recommendation && (
              <Banner type="info" fullMode={false} description={`AI Triage Note: ${detailQuery.data.ai_recommendation}`} />
            )}

            <Form
              key={detailQuery.data.id}
              initValues={{
                status: detailQuery.data.status,
                priority: detailQuery.data.priority,
                triage_note: detailQuery.data.triage_note,
              }}
              onSubmit={(vals) => {
                updateMutation.mutate({
                  id: detailQuery.data.id,
                  status: vals.status as TriageStatus,
                  priority: vals.priority as DefectPriority,
                  triage_note: String(vals.triage_note ?? ''),
                });
              }}
            >
              <Form.Select
                field="status"
                label="Triage Status"
                disabled={projectArchived}
                optionList={TRIAGE_STATUSES.map((s) => ({ value: s, label: s }))}
              />
              <Form.Select
                field="priority"
                label="Priority"
                disabled={projectArchived}
                optionList={DEFECT_PRIORITIES.map((p) => ({ value: p, label: p }))}
              />
              <Form.TextArea field="triage_note" label="Triage Note" rows={2} disabled={projectArchived} />
              <Button type="primary" htmlType="submit" disabled={projectArchived} loading={updateMutation.isPending}>
                Save Triage Update
              </Button>
            </Form>

            <div>
              <Typography.Title heading={6} style={{ marginBottom: 8 }}>
                Linked Evidence Artifacts ({detailQuery.data.evidence.length})
              </Typography.Title>
              {detailQuery.data.evidence.length === 0 ? (
                <Typography.Text type="tertiary" size="small">
                  No evidence artifacts linked directly to this defect yet.
                </Typography.Text>
              ) : (
                <Table
                  size="small"
                  rowKey="id"
                  pagination={false}
                  dataSource={detailQuery.data.evidence}
                  columns={[
                    { title: 'File', dataIndex: 'file_name', render: (f: string) => <span className="sentriq-mono">{f}</span> },
                    { title: 'Type', dataIndex: 'evidence_type', render: (t: string) => <Tag size="small">{t}</Tag> },
                    {
                      title: 'Action',
                      key: 'act',
                      render: (_, ev: EvidenceItem) => (
                        <Button size="small" onClick={() => setPreviewEvidence(ev)}>
                          Preview
                        </Button>
                      ),
                    },
                  ]}
                />
              )}
            </div>
          </div>
        ) : null}
      </SideSheet>

      <EvidenceTraceViewerModal evidence={previewEvidence} onClose={() => setPreviewEvidence(null)} />
    </div>
  );
}
