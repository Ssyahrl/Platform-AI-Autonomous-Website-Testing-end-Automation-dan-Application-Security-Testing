import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AuthProvider } from '../contexts/AuthContext';
import { SecurityPage } from '../pages/SecurityPage';
import { sentriqApiClient } from '../services/apiClient';
import type { FindingVerificationRecord } from '../types/api';

function makeFindingItem(overrides?: Record<string, unknown>) {
  return {
    id: 'finding-sec-1',
    source_table: 'security_findings' as const,
    execution_result_id: 'res-1',
    execution_job_id: 'job-exec-1',
    approval_id: 'app-1',
    execution_status: 'Completed',
    approval_status: 'Approved',
    tool: 'zap',
    rule_id: '10021',
    category: 'dast_passive',
    title: 'Missing X-Content-Type-Options Header',
    description: 'Header missing from response',
    severity: 'Medium',
    confidence: 'Medium',
    verification_status: 'POTENTIAL' as const,
    affected_asset: 'http://dummy-shop.lab:3000/',
    location: 'http://dummy-shop.lab:3000/',
    cwe_id: 'CWE-693',
    owasp_category: 'A05:2021',
    evidence_snippet_redacted: '[REDACTED HEADER]',
    remediation: 'Add X-Content-Type-Options: nosniff',
    status: 'open',
    fingerprint: 'f'.repeat(64),
    duplicate_count: 1,
    mapping_status: 'MAPPED_DETERMINISTIC' as const,
    ai_verification_status: 'VERIFIED' as const,
    evidence_validation_status: 'NOT_VALIDATED' as const,
    confirmation_status: 'POTENTIAL' as const,
    deterministic_fallback: false,
    registry_vulnerability_id: 'VULN-SEC-HDR-001',
    verified_at: '2026-12-22T10:00:00Z',
    created_at: '2026-12-22T09:55:00Z',
    ...overrides,
  };
}

function makeVerificationRecord(overrides?: Partial<FindingVerificationRecord>): FindingVerificationRecord {
  return {
    id: 'ver-1',
    project_id: 'proj-alpha',
    source_table: 'security_findings',
    finding_id: 'finding-sec-1',
    verification_seq: 1,
    prior_verification_seq: null,
    record_kind: 'AI_REVERIFY',
    raw_finding_digest_version: 'raw_finding.v1',
    raw_finding_digest: 'a'.repeat(64),
    raw_finding_integrity: 'MATCH',
    taxonomy_version: '1.0.0',
    registry_vulnerability_id: 'VULN-SEC-HDR-001',
    registry_matched: true,
    registry_domain: 'web_application',
    mapping_status: 'MAPPED_DETERMINISTIC',
    detection_status: 'DETECTED',
    ai_verification_status: 'VERIFIED',
    evidence_validation_status: 'NOT_VALIDATED',
    confirmation_status: 'POTENTIAL',
    evidence_refs: ['ev-1'],
    mapped_identifiers: [
      {
        source: 'vulnintel_registry',
        framework: 'CWE',
        identifier: 'CWE-693',
        relation: 'WEAKNESS_CLASS',
        review_status: 'VERIFIED',
        verified_by_registry: true,
        valid_syntax: true,
      },
    ],
    invalid_identifiers: [],
    taxonomy_conflicts: [],
    demonstrated_impact: null,
    ai_schema_version: 'ai_identifier_verif.v1',
    ai_prompt_version: 'v1',
    ai_verdict: 'ACCEPT',
    ai_accepted_identifiers: ['CWE-693'],
    ai_rejected_identifiers: [],
    ai_taxonomy_matches: true,
    ai_confidence: 'High',
    ai_confidence_score: 0.91,
    ai_rationale_redacted: 'Matches missing defensive HTTP response header evidence.',
    deterministic_fallback: false,
    ai_fallback_reason: null,
    ai_provider_used: 'stub',
    ai_model_used: 'stub-model',
    ai_tokens_in: 120,
    ai_tokens_out: 45,
    ai_attempts: 1,
    verification_actor: 'ai_identifier_verifier',
    requested_by_user_id: 'user-1',
    evidence_validated_by: null,
    evidence_validated_at: null,
    confirmed_by_identity: null,
    confirmed_by_user_id: null,
    confirmed_at: null,
    verified_at: '2026-12-22T10:00:00Z',
    created_at: '2026-12-22T10:00:00Z',
    ...overrides,
  };
}

function renderSecurityPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <AuthProvider>
          <SecurityPage />
        </AuthProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

function mockBase(item = makeFindingItem()) {
  vi.spyOn(sentriqApiClient, 'listProjects').mockResolvedValue({
    items: [{ id: 'proj-alpha', name: 'Alpha Project', status: 'active' }],
  } as never);
  vi.spyOn(sentriqApiClient, 'listTargets').mockResolvedValue({ items: [] } as never);
  vi.spyOn(sentriqApiClient, 'listTestPlans').mockResolvedValue({ items: [] } as never);
  vi.spyOn(sentriqApiClient, 'listUnifiedSecurityFindings').mockResolvedValue({
    items: [item],
    summary: {
      total: 1,
      unverified_count: 1,
      duplicate_groups: 0,
      by_severity: { Medium: 1 },
      by_tool: { zap: 1, nuclei: 0, gitleaks: 0, semgrep: 0 },
      by_status: { open: 1 },
      by_verification_status: { POTENTIAL: 1 },
    },
    pagination: { page: 1, limit: 25, total: 1, total_pages: 1 },
  } as never);
}

describe('E7-T04-2A SecurityPage Verification & Re-Verify UI', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('keeps Stage 2 AI VERIFIED distinct from Stage 4 POTENTIAL in table and detail modal', async () => {
    mockBase();
    const rec = makeVerificationRecord();
    const getVerSpy = vi.spyOn(sentriqApiClient, 'getFindingVerification').mockResolvedValue({
      source_table: 'security_findings',
      finding_id: 'finding-sec-1',
      project_id: 'proj-alpha',
      latest: rec,
      history_count: 1,
    });
    const histSpy = vi.spyOn(sentriqApiClient, 'listFindingVerificationHistory').mockResolvedValue({
      source_table: 'security_findings',
      finding_id: 'finding-sec-1',
      project_id: 'proj-alpha',
      items: [rec],
      total: 1,
    });

    renderSecurityPage();

    await waitFor(() => expect(screen.getByText('Missing X-Content-Type-Options Header')).toBeInTheDocument());
    expect(screen.getByText('AI: VERIFIED')).toBeInTheDocument();
    expect(screen.getByText('POTENTIAL')).toBeInTheDocument();
    expect(screen.queryByText('CONFIRMED')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Inspect' }));

    await waitFor(() => expect(getVerSpy).toHaveBeenCalledWith('security_findings', 'finding-sec-1'));
    expect(histSpy).toHaveBeenCalledWith('security_findings', 'finding-sec-1', 50);

    await waitFor(() => expect(screen.getByText('Stage 1 · Detection: DETECTED')).toBeInTheDocument());
    expect(screen.getByText('Stage 2 · AI Verify: VERIFIED')).toBeInTheDocument();
    expect(screen.getByText('Stage 3 · Evidence: NOT_VALIDATED')).toBeInTheDocument();
    expect(screen.getByText('Stage 4 · Confirm: POTENTIAL')).toBeInTheDocument();
    expect(screen.getByText('MATCH')).toBeInTheDocument();
    expect(screen.getByText(/Matches missing defensive HTTP response header evidence/i)).toBeInTheDocument();
    expect(screen.getByText(/Identifier Provenance \(1\)/i)).toBeInTheDocument();
    expect(screen.getByText(/Verification History \(1\)/i)).toBeInTheDocument();
  });

  it('renders loading, empty, and error states for verification details', async () => {
    mockBase();
    let resolveLatest!: (v: unknown) => void;
    vi.spyOn(sentriqApiClient, 'getFindingVerification').mockImplementation(
      () =>
        new Promise((res) => {
          resolveLatest = res;
        }) as never,
    );
    vi.spyOn(sentriqApiClient, 'listFindingVerificationHistory').mockResolvedValue({
      source_table: 'security_findings',
      finding_id: 'finding-sec-1',
      project_id: 'proj-alpha',
      items: [],
      total: 0,
    });

    renderSecurityPage();
    await waitFor(() => expect(screen.getByRole('button', { name: 'Inspect' })).toBeInTheDocument());
    fireEvent.click(screen.getByRole('button', { name: 'Inspect' }));

    expect(await screen.findByTestId('verification-loading')).toBeInTheDocument();

    resolveLatest({
      source_table: 'security_findings',
      finding_id: 'finding-sec-1',
      project_id: 'proj-alpha',
      latest: null,
      history_count: 0,
    });
    expect(await screen.findByText(/No verification record exists yet/i)).toBeInTheDocument();

    // Error state on re-open
    vi.spyOn(sentriqApiClient, 'getFindingVerification').mockRejectedValue(new Error('Verification endpoint offline'));
    const closeBtn = document.querySelector('.semi-modal-close') as HTMLElement;
    expect(closeBtn).not.toBeNull();
    fireEvent.click(closeBtn);
    fireEvent.click(screen.getByRole('button', { name: 'Inspect' }));
    expect(await screen.findByText(/Verification endpoint offline/i)).toBeInTheDocument();
  });

  it('displays MISMATCH integrity alert, fallback warning, and rejected hallucinated identifiers', async () => {
    mockBase(makeFindingItem({ ai_verification_status: 'DEGRADED_FALLBACK', deterministic_fallback: true }));
    const rec = makeVerificationRecord({
      ai_verification_status: 'REJECTED_HALLUCINATION',
      raw_finding_integrity: 'MISMATCH',
      deterministic_fallback: true,
      ai_fallback_reason: 'No live AI provider configured',
      taxonomy_conflicts: ['CWE-999 conflicts with web_application'],
      invalid_identifiers: [
        {
          source: 'ai_verified',
          framework: 'CWE',
          identifier: 'CWE-999',
          relation: 'WEAKNESS_CLASS',
          review_status: 'UNMAPPED',
          verified_by_registry: false,
          valid_syntax: false,
        },
      ],
    });
    vi.spyOn(sentriqApiClient, 'getFindingVerification').mockResolvedValue({
      source_table: 'security_findings',
      finding_id: 'finding-sec-1',
      project_id: 'proj-alpha',
      latest: rec,
      history_count: 2,
    });
    vi.spyOn(sentriqApiClient, 'listFindingVerificationHistory').mockResolvedValue({
      source_table: 'security_findings',
      finding_id: 'finding-sec-1',
      project_id: 'proj-alpha',
      items: [rec],
      total: 1,
    });

    renderSecurityPage();
    await waitFor(() => expect(screen.getByRole('button', { name: 'Inspect' })).toBeInTheDocument());
    fireEvent.click(screen.getByRole('button', { name: 'Inspect' }));

    expect(await screen.findByText(/Raw finding integrity MISMATCH/i)).toBeInTheDocument();
    expect(screen.getByText(/Deterministic fallback active/i)).toBeInTheDocument();
    expect(screen.getByText(/Taxonomy conflicts detected/i)).toBeInTheDocument();
    expect(screen.getByText(/CWE: CWE-999 \(ai_verified\)/i)).toBeInTheDocument();
  });

  it('wires Re-Verify Identifiers (AI) button with Idempotency-Key and refreshes data', async () => {
    mockBase();
    const initial = makeVerificationRecord({ verification_seq: 1, ai_verification_status: 'NEEDS_VALIDATION' });
    const updated = makeVerificationRecord({ verification_seq: 2, prior_verification_seq: 1, ai_verification_status: 'VERIFIED' });

    const getSpy = vi
      .spyOn(sentriqApiClient, 'getFindingVerification')
      .mockResolvedValueOnce({
        source_table: 'security_findings',
        finding_id: 'finding-sec-1',
        project_id: 'proj-alpha',
        latest: initial,
        history_count: 1,
      })
      .mockResolvedValue({
        source_table: 'security_findings',
        finding_id: 'finding-sec-1',
        project_id: 'proj-alpha',
        latest: updated,
        history_count: 2,
      });

    vi.spyOn(sentriqApiClient, 'listFindingVerificationHistory').mockResolvedValue({
      source_table: 'security_findings',
      finding_id: 'finding-sec-1',
      project_id: 'proj-alpha',
      items: [updated, initial],
      total: 2,
    });

    const verifySpy = vi.spyOn(sentriqApiClient, 'verifyFindingIdentifiers').mockResolvedValue({
      idempotent: false,
      verification: updated,
    });

    renderSecurityPage();
    await waitFor(() => expect(screen.getByRole('button', { name: 'Inspect' })).toBeInTheDocument());
    fireEvent.click(screen.getByRole('button', { name: 'Inspect' }));

    await waitFor(() => expect(screen.getByRole('button', { name: 'Re-Verify Identifiers (AI)' })).toBeEnabled());
    fireEvent.click(screen.getByRole('button', { name: 'Re-Verify Identifiers (AI)' }));

    await waitFor(() =>
      expect(verifySpy).toHaveBeenCalledWith(
        'security_findings',
        'finding-sec-1',
        {},
        expect.stringMatching(/^ui-reverify-/),
      ),
    );
    expect(await screen.findByText(/Saved verification revision #2/i)).toBeInTheDocument();
    expect(getSpy).toHaveBeenCalledTimes(2);
  });
});
