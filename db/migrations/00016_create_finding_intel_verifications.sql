-- +goose Up
-- +goose StatementBegin

-- Reusable immutable deny-list preventing LLM, AI, or passive scanner identities
-- from holding evidence-validation, human-confirmation, or status-override authority.
CREATE FUNCTION is_forbidden_fiv_authority_actor(p_actor TEXT) RETURNS BOOLEAN
LANGUAGE sql IMMUTABLE AS $$
    SELECT p_actor IS NULL
        OR BTRIM(p_actor) = ''
        OR LOWER(BTRIM(p_actor)) IN (
            'llm', 'ai', 'ai_verifier', 'ai_identifier_verifier',
            'scanner', 'scanner_ingestion', 'scanner_passive',
            'zap', 'nuclei', 'gitleaks', 'semgrep'
        )
        OR LOWER(BTRIM(p_actor)) LIKE 'llm\_%'
        OR LOWER(BTRIM(p_actor)) LIKE 'ai\_%';
$$;

-- Append-only verification history & 4-stage lifecycle ledger for security_findings
-- and source_audit_findings (E7-T04-2A). Raw scanner findings in 00012 remain untouched.
CREATE TABLE finding_intel_verifications (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,

    -- Exact-one polymorphic target binding backed by composite tenant FKs (00012).
    source_table VARCHAR(32) NOT NULL
        CHECK (source_table IN ('security_findings', 'source_audit_findings')),
    security_finding_id UUID NULL,
    source_audit_finding_id UUID NULL,

    -- Append-only monotonic revision & lineage per (project_id, parent finding).
    verification_seq BIGINT NOT NULL CHECK (verification_seq >= 1),
    prior_verification_seq BIGINT NULL
        CHECK (prior_verification_seq IS NULL OR (prior_verification_seq >= 1 AND prior_verification_seq < verification_seq)),
    record_kind VARCHAR(28) NOT NULL
        CHECK (record_kind IN (
            'INITIAL_INGEST', 'AI_REVERIFY', 'EVIDENCE_VALIDATION',
            'HUMAN_CONFIRMATION', 'STATUS_OVERRIDE'
        )),
    idempotency_key VARCHAR(128) NULL
        CHECK (idempotency_key IS NULL OR (BTRIM(idempotency_key) <> '' AND idempotency_key ~ '^[A-Za-z0-9._:-]+$')),

    -- Canonical RFC 8785 (planhash.HashValue) + SHA-256 digest of immutable raw scanner fields.
    raw_finding_digest_version VARCHAR(32) NOT NULL DEFAULT 'raw_finding.v1'
        CHECK (BTRIM(raw_finding_digest_version) <> ''),
    raw_finding_digest CHAR(64) NOT NULL CHECK (raw_finding_digest ~ '^[0-9a-f]{64}$'),

    -- E7-T04-1 taxonomy & E7-T04-2 deterministic mapping metadata.
    taxonomy_version VARCHAR(32) NOT NULL CHECK (BTRIM(taxonomy_version) <> ''),
    registry_vulnerability_id VARCHAR(120) NULL,
    registry_matched BOOLEAN NOT NULL DEFAULT FALSE,
    registry_domain VARCHAR(64) NULL,
    mapping_status VARCHAR(32) NOT NULL
        CHECK (mapping_status IN (
            'UNMAPPED', 'MAPPED_DETERMINISTIC', 'NEEDS_VALIDATION',
            'CONFLICTING_TAXONOMY', 'INVALID_IDENTIFIER', 'FALSE_POSITIVE'
        )),

    -- Explicit 4-stage verification lifecycle (exact parity with secassessment).
    detection_status VARCHAR(24) NOT NULL DEFAULT 'DETECTED'
        CHECK (detection_status IN ('DETECTED')),
    ai_verification_status VARCHAR(32) NOT NULL
        CHECK (ai_verification_status IN (
            'PENDING', 'VERIFIED', 'NEEDS_VALIDATION', 'CONFLICTING',
            'REJECTED_HALLUCINATION', 'UNMAPPED', 'DEGRADED_FALLBACK', 'SKIPPED_NO_MODEL'
        )),
    evidence_validation_status VARCHAR(32) NOT NULL
        CHECK (evidence_validation_status IN (
            'NOT_VALIDATED', 'INSUFFICIENT_EVIDENCE', 'PARTIAL_EVIDENCE', 'EVIDENCE_VALIDATED'
        )),
    confirmation_status VARCHAR(24) NOT NULL
        CHECK (confirmation_status IN (
            'POTENTIAL', 'UNCONFIRMED', 'CONFIRMED', 'INCONCLUSIVE', 'FALSE_POSITIVE'
        )),

    -- Preserved evidence refs, structured provenance & demonstrated impact.
    evidence_refs JSONB NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(evidence_refs) = 'array'),
    mapped_identifiers JSONB NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(mapped_identifiers) = 'array'),
    invalid_identifiers JSONB NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(invalid_identifiers) = 'array'),
    taxonomy_conflicts JSONB NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(taxonomy_conflicts) = 'array'),
    demonstrated_impact TEXT NULL
        CHECK (demonstrated_impact IS NULL OR char_length(demonstrated_impact) <= 4000),

    -- AI identifier verification metadata (NEVER stores raw prompts, API keys, or secrets).
    ai_schema_version VARCHAR(64) NULL,
    ai_prompt_version VARCHAR(64) NULL,
    ai_verdict VARCHAR(24) NULL
        CHECK (ai_verdict IS NULL OR ai_verdict IN ('ACCEPT', 'REJECT', 'NEEDS_VALIDATION', 'UNMAPPED', 'CONFLICTING')),
    ai_accepted_identifiers JSONB NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(ai_accepted_identifiers) = 'array'),
    ai_rejected_identifiers JSONB NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(ai_rejected_identifiers) = 'array'),
    ai_taxonomy_matches BOOLEAN NULL,
    ai_confidence VARCHAR(20) NULL
        CHECK (ai_confidence IS NULL OR ai_confidence IN ('High', 'Medium', 'Low', 'Insufficient')),
    ai_confidence_score DOUBLE PRECISION NULL
        CHECK (ai_confidence_score IS NULL OR (ai_confidence_score >= 0.0 AND ai_confidence_score <= 1.0)),
    ai_rationale_redacted TEXT NULL
        CHECK (ai_rationale_redacted IS NULL OR char_length(ai_rationale_redacted) <= 4000),
    deterministic_fallback BOOLEAN NOT NULL DEFAULT FALSE,
    ai_fallback_reason TEXT NULL
        CHECK (ai_fallback_reason IS NULL OR char_length(ai_fallback_reason) <= 1000),
    ai_provider_used VARCHAR(64) NULL,
    ai_model_used VARCHAR(120) NULL,
    ai_tokens_in INTEGER NOT NULL DEFAULT 0 CHECK (ai_tokens_in >= 0),
    ai_tokens_out INTEGER NOT NULL DEFAULT 0 CHECK (ai_tokens_out >= 0),
    ai_attempts INTEGER NOT NULL DEFAULT 0 CHECK (ai_attempts BETWEEN 0 AND 3),

    -- Separated actor attribution (ON DELETE RESTRICT aligns with 00004 append-only audit integrity).
    verification_actor VARCHAR(80) NOT NULL CHECK (BTRIM(verification_actor) <> ''),
    requested_by_user_id UUID NULL REFERENCES users(id) ON DELETE RESTRICT,
    evidence_validated_by VARCHAR(80) NULL,
    evidence_validated_at TIMESTAMPTZ NULL,
    confirmed_by_identity VARCHAR(80) NULL,
    confirmed_by_user_id UUID NULL REFERENCES users(id) ON DELETE RESTRICT,
    confirmed_at TIMESTAMPTZ NULL,

    verified_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    -- Composite tenant-safe FKs referencing 00012 UNIQUE (id, project_id).
    CONSTRAINT fk_fiv_security_finding_same_project
        FOREIGN KEY (security_finding_id, project_id)
        REFERENCES security_findings(id, project_id) ON DELETE CASCADE,
    CONSTRAINT fk_fiv_source_audit_finding_same_project
        FOREIGN KEY (source_audit_finding_id, project_id)
        REFERENCES source_audit_findings(id, project_id) ON DELETE CASCADE,

    -- Exact-one parent finding matching source_table.
    CONSTRAINT chk_fiv_exact_one_parent CHECK (
        (source_table = 'security_findings' AND security_finding_id IS NOT NULL AND source_audit_finding_id IS NULL)
        OR (source_table = 'source_audit_findings' AND source_audit_finding_id IS NOT NULL AND security_finding_id IS NULL)
    ),

    -- Fail-closed confirmation invariant.
    CONSTRAINT chk_fiv_confirm_requires_validated_evidence CHECK (
        confirmation_status <> 'CONFIRMED'
        OR (
            evidence_validation_status = 'EVIDENCE_VALIDATED'
            AND jsonb_array_length(evidence_refs) > 0
            AND demonstrated_impact IS NOT NULL
            AND BTRIM(demonstrated_impact) <> ''
            AND confirmed_by_identity IS NOT NULL
            AND confirmed_at IS NOT NULL
            AND mapping_status NOT IN ('UNMAPPED', 'CONFLICTING_TAXONOMY', 'INVALID_IDENTIFIER')
        )
    ),

    CONSTRAINT chk_fiv_forbid_llm_confirmer CHECK (
        confirmed_by_identity IS NULL
        OR NOT is_forbidden_fiv_authority_actor(confirmed_by_identity)
    ),

    CONSTRAINT chk_fiv_confirm_actor_pairing CHECK (
        (confirmation_status = 'CONFIRMED'
            AND confirmed_by_identity IS NOT NULL
            AND confirmed_at IS NOT NULL)
        OR (confirmation_status <> 'CONFIRMED'
            AND confirmed_by_identity IS NULL
            AND confirmed_by_user_id IS NULL
            AND confirmed_at IS NULL)
    ),

    CONSTRAINT chk_fiv_evidence_validator_pairing CHECK (
        (evidence_validation_status IN ('NOT_VALIDATED', 'INSUFFICIENT_EVIDENCE')
            AND evidence_validated_by IS NULL
            AND evidence_validated_at IS NULL)
        OR (evidence_validation_status IN ('PARTIAL_EVIDENCE', 'EVIDENCE_VALIDATED')
            AND evidence_validated_by IS NOT NULL
            AND NOT is_forbidden_fiv_authority_actor(evidence_validated_by)
            AND evidence_validated_at IS NOT NULL)
    ),

    CONSTRAINT chk_fiv_evidence_validated_requires_refs CHECK (
        evidence_validation_status <> 'EVIDENCE_VALIDATED'
        OR jsonb_array_length(evidence_refs) > 0
    ),

    CONSTRAINT chk_fiv_human_confirm_actor CHECK (
        record_kind <> 'HUMAN_CONFIRMATION'
        OR (
            NOT is_forbidden_fiv_authority_actor(verification_actor)
            AND confirmed_by_user_id IS NOT NULL
            AND confirmation_status = 'CONFIRMED'
        )
    ),

    CONSTRAINT chk_fiv_status_override_actor CHECK (
        record_kind <> 'STATUS_OVERRIDE'
        OR (
            NOT is_forbidden_fiv_authority_actor(verification_actor)
            AND requested_by_user_id IS NOT NULL
            AND confirmation_status <> 'CONFIRMED'
        )
    ),

    CONSTRAINT chk_fiv_fallback_semantics CHECK (
        deterministic_fallback = FALSE
        OR (
            ai_verification_status IN ('DEGRADED_FALLBACK', 'SKIPPED_NO_MODEL')
            AND ai_fallback_reason IS NOT NULL
            AND BTRIM(ai_fallback_reason) <> ''
        )
    )
);

-- Monotonic sequence uniqueness per parent finding.
CREATE UNIQUE INDEX uq_fiv_sec_seq
    ON finding_intel_verifications (project_id, security_finding_id, verification_seq)
    WHERE security_finding_id IS NOT NULL;

CREATE UNIQUE INDEX uq_fiv_sa_seq
    ON finding_intel_verifications (project_id, source_audit_finding_id, verification_seq)
    WHERE source_audit_finding_id IS NOT NULL;

-- Idempotency uniqueness for Re-Verify retries.
CREATE UNIQUE INDEX uq_fiv_sec_idemp
    ON finding_intel_verifications (project_id, security_finding_id, idempotency_key)
    WHERE security_finding_id IS NOT NULL AND idempotency_key IS NOT NULL;

CREATE UNIQUE INDEX uq_fiv_sa_idemp
    ON finding_intel_verifications (project_id, source_audit_finding_id, idempotency_key)
    WHERE source_audit_finding_id IS NOT NULL AND idempotency_key IS NOT NULL;

-- Fast latest-record lookup indexes (LATERAL ... ORDER BY verification_seq DESC LIMIT 1).
CREATE INDEX idx_fiv_sec_latest
    ON finding_intel_verifications (project_id, security_finding_id, verification_seq DESC)
    WHERE security_finding_id IS NOT NULL;

CREATE INDEX idx_fiv_sa_latest
    ON finding_intel_verifications (project_id, source_audit_finding_id, verification_seq DESC)
    WHERE source_audit_finding_id IS NOT NULL;

CREATE INDEX idx_fiv_project_status
    ON finding_intel_verifications (project_id, ai_verification_status, mapping_status, verified_at DESC);

-- Trigger 1: Enforce strict monotonic sequence, lineage, evidence-validation separation,
-- and human-confirmation preservation across concurrent READ COMMITTED transactions.
CREATE FUNCTION enforce_fiv_confirmation_lineage() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
DECLARE
    v_prev finding_intel_verifications%ROWTYPE;
    v_has_prev BOOLEAN := FALSE;
BEGIN
    -- Explicit exact-one parent guard because BEFORE INSERT triggers run before CHECK constraints in PostgreSQL.
    IF NOT (
        (NEW.source_table = 'security_findings' AND NEW.security_finding_id IS NOT NULL AND NEW.source_audit_finding_id IS NULL)
        OR (NEW.source_table = 'source_audit_findings' AND NEW.source_audit_finding_id IS NOT NULL AND NEW.security_finding_id IS NULL)
    ) THEN
        RAISE EXCEPTION 'exactly one parent finding FK matching source_table=% is required', NEW.source_table
            USING ERRCODE = '23514';
    END IF;

    -- Non-mutating row lock serializes sequence and lineage checks per parent finding.
    IF NEW.source_table = 'security_findings' THEN
        PERFORM 1 FROM security_findings
         WHERE id = NEW.security_finding_id AND project_id = NEW.project_id
         FOR NO KEY UPDATE;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'parent security_finding not found in project %', NEW.project_id
                USING ERRCODE = '23503';
        END IF;
        SELECT * INTO v_prev
          FROM finding_intel_verifications
         WHERE project_id = NEW.project_id AND security_finding_id = NEW.security_finding_id
         ORDER BY verification_seq DESC
         LIMIT 1;
        v_has_prev := FOUND;
    ELSE
        PERFORM 1 FROM source_audit_findings
         WHERE id = NEW.source_audit_finding_id AND project_id = NEW.project_id
         FOR NO KEY UPDATE;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'parent source_audit_finding not found in project %', NEW.project_id
                USING ERRCODE = '23503';
        END IF;
        SELECT * INTO v_prev
          FROM finding_intel_verifications
         WHERE project_id = NEW.project_id AND source_audit_finding_id = NEW.source_audit_finding_id
         ORDER BY verification_seq DESC
         LIMIT 1;
        v_has_prev := FOUND;
    END IF;

    -- Enforce exact monotonic sequence parity.
    IF (NOT v_has_prev AND NEW.verification_seq <> 1)
       OR (v_has_prev AND NEW.verification_seq <> v_prev.verification_seq + 1) THEN
        RAISE EXCEPTION 'verification_seq must increment strictly monotonically'
            USING ERRCODE = '23514';
    END IF;

    -- Require prior_verification_seq to match previous latest head.
    IF (NOT v_has_prev AND NEW.prior_verification_seq IS NOT NULL)
       OR (v_has_prev AND NEW.prior_verification_seq IS DISTINCT FROM v_prev.verification_seq) THEN
        RAISE EXCEPTION 'prior_verification_seq must match previous latest verification_seq'
            USING ERRCODE = '23514';
    END IF;

    -- Rule 1: INITIAL_INGEST never validates evidence and never mints/erases CONFIRMED.
    IF NEW.record_kind = 'INITIAL_INGEST' THEN
        IF NEW.evidence_validation_status NOT IN ('NOT_VALIDATED', 'INSUFFICIENT_EVIDENCE')
           OR NEW.evidence_validated_by IS NOT NULL
           OR NEW.evidence_validated_at IS NOT NULL THEN
            RAISE EXCEPTION 'INITIAL_INGEST cannot set evidence_validation_status=%', NEW.evidence_validation_status
                USING ERRCODE = '23514';
        END IF;
        IF v_has_prev AND v_prev.confirmation_status = 'CONFIRMED' THEN
            IF NEW.confirmation_status <> 'CONFIRMED'
               OR NEW.demonstrated_impact IS DISTINCT FROM v_prev.demonstrated_impact
               OR NEW.confirmed_by_identity IS DISTINCT FROM v_prev.confirmed_by_identity
               OR NEW.confirmed_by_user_id IS DISTINCT FROM v_prev.confirmed_by_user_id
               OR NEW.confirmed_at IS DISTINCT FROM v_prev.confirmed_at THEN
                RAISE EXCEPTION 'INITIAL_INGEST cannot alter prior CONFIRMED state'
                    USING ERRCODE = '23514';
            END IF;
        ELSIF NEW.confirmation_status = 'CONFIRMED' THEN
            RAISE EXCEPTION 'INITIAL_INGEST cannot mint CONFIRMED status'
                USING ERRCODE = '23514';
        END IF;

    -- Rule 2: AI_REVERIFY cannot modify evidence validation OR mint/erase human confirmation.
    ELSIF NEW.record_kind = 'AI_REVERIFY' THEN
        IF v_has_prev THEN
            IF NEW.evidence_validation_status <> v_prev.evidence_validation_status
               OR NEW.evidence_validated_by IS DISTINCT FROM v_prev.evidence_validated_by
               OR NEW.evidence_validated_at IS DISTINCT FROM v_prev.evidence_validated_at THEN
                RAISE EXCEPTION 'AI_REVERIFY cannot modify evidence validation state'
                    USING ERRCODE = '23514';
            END IF;
        ELSIF NEW.evidence_validation_status NOT IN ('NOT_VALIDATED', 'INSUFFICIENT_EVIDENCE')
              OR NEW.evidence_validated_by IS NOT NULL
              OR NEW.evidence_validated_at IS NOT NULL THEN
            RAISE EXCEPTION 'AI_REVERIFY cannot originate validated evidence state'
                USING ERRCODE = '23514';
        END IF;

        IF v_has_prev AND v_prev.confirmation_status = 'CONFIRMED' THEN
            IF NEW.confirmation_status <> 'CONFIRMED'
               OR NEW.demonstrated_impact IS DISTINCT FROM v_prev.demonstrated_impact
               OR NEW.confirmed_by_identity IS DISTINCT FROM v_prev.confirmed_by_identity
               OR NEW.confirmed_by_user_id IS DISTINCT FROM v_prev.confirmed_by_user_id
               OR NEW.confirmed_at IS DISTINCT FROM v_prev.confirmed_at THEN
                RAISE EXCEPTION 'AI_REVERIFY cannot alter or erase prior human CONFIRMED state'
                    USING ERRCODE = '23514';
            END IF;
        ELSIF NEW.confirmation_status = 'CONFIRMED' THEN
            RAISE EXCEPTION 'AI_REVERIFY cannot mint CONFIRMED status'
                USING ERRCODE = '23514';
        END IF;

    -- Rule 3: ONLY EVIDENCE_VALIDATION may change evidence validation status;
    -- it cannot mint CONFIRMED and cannot downgrade evidence/confirmation on already-CONFIRMED findings.
    ELSIF NEW.record_kind = 'EVIDENCE_VALIDATION' THEN
        IF is_forbidden_fiv_authority_actor(NEW.verification_actor) THEN
            RAISE EXCEPTION 'EVIDENCE_VALIDATION requires authorized non-LLM/non-scanner actor'
                USING ERRCODE = '23514';
        END IF;
        IF v_has_prev AND v_prev.confirmation_status = 'CONFIRMED' THEN
            IF NEW.confirmation_status <> 'CONFIRMED'
               OR NEW.evidence_validation_status <> v_prev.evidence_validation_status
               OR NEW.demonstrated_impact IS DISTINCT FROM v_prev.demonstrated_impact
               OR NEW.confirmed_by_identity IS DISTINCT FROM v_prev.confirmed_by_identity
               OR NEW.confirmed_by_user_id IS DISTINCT FROM v_prev.confirmed_by_user_id
               OR NEW.confirmed_at IS DISTINCT FROM v_prev.confirmed_at THEN
                RAISE EXCEPTION 'EVIDENCE_VALIDATION cannot alter or downgrade prior human CONFIRMED state'
                    USING ERRCODE = '23514';
            END IF;
        ELSIF NEW.confirmation_status = 'CONFIRMED' THEN
            RAISE EXCEPTION 'EVIDENCE_VALIDATION cannot mint CONFIRMED status'
                USING ERRCODE = '23514';
        END IF;
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_fiv_confirmation_lineage
    BEFORE INSERT ON finding_intel_verifications
    FOR EACH ROW EXECUTE FUNCTION enforce_fiv_confirmation_lineage();

-- Trigger 2: Append-only immutability; forbids UPDATE unconditionally and forbids
-- direct DELETE while the parent finding still exists (permits parent ON DELETE CASCADE).
CREATE FUNCTION enforce_fiv_append_only() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        RAISE EXCEPTION 'finding_intel_verifications is append-only; UPDATE prohibited on id=%', OLD.id
            USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'DELETE' THEN
        IF OLD.source_table = 'security_findings' AND EXISTS (
            SELECT 1 FROM security_findings WHERE id = OLD.security_finding_id AND project_id = OLD.project_id
        ) THEN
            RAISE EXCEPTION 'finding_intel_verifications is append-only; direct DELETE prohibited while parent security_finding exists'
                USING ERRCODE = '55000';
        END IF;
        IF OLD.source_table = 'source_audit_findings' AND EXISTS (
            SELECT 1 FROM source_audit_findings WHERE id = OLD.source_audit_finding_id AND project_id = OLD.project_id
        ) THEN
            RAISE EXCEPTION 'finding_intel_verifications is append-only; direct DELETE prohibited while parent source_audit_finding exists'
                USING ERRCODE = '55000';
        END IF;
    END IF;
    RETURN OLD;
END;
$$;

CREATE TRIGGER trg_fiv_append_only
    BEFORE UPDATE OR DELETE ON finding_intel_verifications
    FOR EACH ROW EXECUTE FUNCTION enforce_fiv_append_only();

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
-- WARNING: Destructive rollback intended ONLY for ephemeral/disposable test DBs.

DROP TRIGGER IF EXISTS trg_fiv_append_only ON finding_intel_verifications;
DROP FUNCTION IF EXISTS enforce_fiv_append_only();

DROP TRIGGER IF EXISTS trg_fiv_confirmation_lineage ON finding_intel_verifications;
DROP FUNCTION IF EXISTS enforce_fiv_confirmation_lineage();

DROP INDEX IF EXISTS idx_fiv_project_status;
DROP INDEX IF EXISTS idx_fiv_sa_latest;
DROP INDEX IF EXISTS idx_fiv_sec_latest;
DROP INDEX IF EXISTS uq_fiv_sa_idemp;
DROP INDEX IF EXISTS uq_fiv_sec_idemp;
DROP INDEX IF EXISTS uq_fiv_sa_seq;
DROP INDEX IF EXISTS uq_fiv_sec_seq;
DROP TABLE IF EXISTS finding_intel_verifications;

DROP FUNCTION IF EXISTS is_forbidden_fiv_authority_actor(TEXT);

-- +goose StatementEnd
