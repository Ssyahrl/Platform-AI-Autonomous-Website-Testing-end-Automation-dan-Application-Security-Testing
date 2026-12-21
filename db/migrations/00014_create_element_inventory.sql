-- +goose Up
-- +goose StatementBegin

-- 1. Extend project_targets with monotonic target-scoped inventory generation authority (A4.4/A4.5).
ALTER TABLE project_targets
    ADD COLUMN next_inventory_generation BIGINT NOT NULL DEFAULT 1
        CHECK (next_inventory_generation >= 1),
    ADD COLUMN last_accepted_inventory_generation BIGINT NOT NULL DEFAULT 0
        CHECK (last_accepted_inventory_generation >= 0);

-- 2. Extend explorations with monotonic generation, partial state, and composite target binding.
ALTER TABLE explorations
    ADD COLUMN inventory_generation BIGINT NULL,
    ADD COLUMN is_partial BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN partial_reason_code VARCHAR(48) NULL,
    ADD COLUMN partial_reason_detail TEXT NULL,
    ADD COLUMN budget_stats JSONB NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(budget_stats) = 'object');

-- Backfill any pre-existing explorations deterministically per (project_id, target_id).
WITH ranked AS (
    SELECT id,
           ROW_NUMBER() OVER (PARTITION BY project_id, target_id ORDER BY created_at ASC, id ASC) AS gen
    FROM explorations
)
UPDATE explorations e
   SET inventory_generation = r.gen
  FROM ranked r
 WHERE e.id = r.id;

UPDATE project_targets pt
   SET next_inventory_generation = GREATEST(
       pt.next_inventory_generation,
       COALESCE((
           SELECT MAX(e.inventory_generation) + 1
           FROM explorations e
           WHERE e.project_id = pt.project_id AND e.target_id = pt.id
       ), 1)
   );

ALTER TABLE explorations
    ALTER COLUMN inventory_generation SET NOT NULL,
    ADD CONSTRAINT chk_explorations_inventory_gen_pos
        CHECK (inventory_generation >= 1),
    ADD CONSTRAINT uq_explorations_target_generation
        UNIQUE (project_id, target_id, inventory_generation),
    ADD CONSTRAINT uq_explorations_id_project_target
        UNIQUE (id, project_id, target_id),
    ADD CONSTRAINT chk_explorations_partial_strict CHECK (
        (is_partial = FALSE AND partial_reason_code IS NULL AND partial_reason_detail IS NULL)
        OR (
            is_partial = TRUE
            AND partial_reason_code IS NOT NULL
            AND partial_reason_code IN (
                'TOTAL_PAGES_LIMIT', 'TOTAL_ELEMENTS_LIMIT', 'EXPLORATION_TIMEOUT',
                'INVENTORY_SIZE_LIMIT', 'WORKER_INTERRUPTED', 'PAGE_LIMIT_REACHED'
            )
            AND partial_reason_detail IS NOT NULL
            AND partial_reason_detail ~ E'[^[:space:]\\x09\\x0A\\x0B\\x0C\\x0D\\x20]'
        )
    );

-- Atomically allocate monotonic non-reusable inventory_generation on INSERT (keeps legacy callers compatible).
CREATE FUNCTION assign_exploration_inventory_generation() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
DECLARE
    v_alloc BIGINT;
BEGIN
    IF NEW.inventory_generation IS NULL THEN
        UPDATE project_targets
           SET next_inventory_generation = next_inventory_generation + 1
         WHERE id = NEW.target_id AND project_id = NEW.project_id
        RETURNING next_inventory_generation - 1 INTO v_alloc;

        IF NOT FOUND THEN
            RAISE EXCEPTION 'target % not found in project % for generation allocation',
                NEW.target_id, NEW.project_id
                USING ERRCODE = '23503';
        END IF;
        NEW.inventory_generation := v_alloc;
    ELSE
        UPDATE project_targets
           SET next_inventory_generation = GREATEST(next_inventory_generation, NEW.inventory_generation + 1)
         WHERE id = NEW.target_id AND project_id = NEW.project_id;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_explorations_assign_generation
    BEFORE INSERT ON explorations
    FOR EACH ROW EXECUTE FUNCTION assign_exploration_inventory_generation();

-- 3. Extend test_cases.classification with 'Edge Case' (do NOT touch execution_results.outcome).
ALTER TABLE test_cases DROP CONSTRAINT IF EXISTS test_cases_classification_check;
ALTER TABLE test_cases
    ADD CONSTRAINT test_cases_classification_check
        CHECK (classification IN ('Positive', 'Negative', 'Boundary', 'Edge Case'));

-- 4. discovered_pages (canonical URL + state_hash + explicit inspection_status without DEFAULT 'COMPLETED').
CREATE TABLE discovered_pages (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    target_id UUID NOT NULL,
    first_exploration_id UUID NULL,
    last_exploration_id UUID NULL,
    canonical_url TEXT NOT NULL CHECK (canonical_url ~ E'[^[:space:]\\x09\\x0A\\x0B\\x0C\\x0D\\x20]'),
    raw_url_redacted TEXT NOT NULL DEFAULT '',
    query_fingerprint CHAR(64) NULL CHECK (query_fingerprint IS NULL OR query_fingerprint ~ '^[0-9a-f]{64}$'),
    state_hash CHAR(64) NOT NULL CHECK (state_hash ~ '^[0-9a-f]{64}$'),
    auth_context VARCHAR(64) NOT NULL DEFAULT 'public'
        CHECK (auth_context ~ E'[^[:space:]\\x09\\x0A\\x0B\\x0C\\x0D\\x20]'),
    page_title VARCHAR(250) NOT NULL DEFAULT '',
    http_status INTEGER NULL CHECK (http_status IS NULL OR http_status BETWEEN 100 AND 599),
    inspection_status VARCHAR(24) NOT NULL
        CHECK (inspection_status IN ('COMPLETED', 'PARTIAL', 'INACCESSIBLE', 'SKIPPED_OUT_OF_SCOPE')),
    scope_status VARCHAR(16) NOT NULL
        CHECK (scope_status IN ('IN_SCOPE', 'OUT_OF_SCOPE')),
    out_of_scope_reason_code VARCHAR(48) NULL,
    out_of_scope_reason TEXT NULL,
    discovery_status VARCHAR(16) NOT NULL DEFAULT 'ACTIVE'
        CHECK (discovery_status IN ('ACTIVE', 'STALE', 'ARCHIVED')),
    is_partial BOOLEAN NOT NULL DEFAULT FALSE,
    partial_reason_code VARCHAR(48) NULL,
    partial_reason_detail TEXT NULL,
    last_accepted_generation BIGINT NOT NULL DEFAULT 0 CHECK (last_accepted_generation >= 0),
    screenshot_evidence_id UUID NULL,
    dom_snapshot_evidence_id UUID NULL,
    ax_tree_evidence_id UUID NULL,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_disc_pages_target_same_project
        FOREIGN KEY (target_id, project_id) REFERENCES project_targets(id, project_id) ON DELETE CASCADE,
    CONSTRAINT fk_disc_pages_first_exp_same_project
        FOREIGN KEY (first_exploration_id, project_id) REFERENCES explorations(id, project_id)
        ON DELETE SET NULL (first_exploration_id),
    CONSTRAINT fk_disc_pages_last_exp_same_project
        FOREIGN KEY (last_exploration_id, project_id) REFERENCES explorations(id, project_id)
        ON DELETE SET NULL (last_exploration_id),
    CONSTRAINT fk_disc_pages_screenshot_same_project
        FOREIGN KEY (screenshot_evidence_id, project_id) REFERENCES evidence(id, project_id)
        ON DELETE SET NULL (screenshot_evidence_id),
    CONSTRAINT fk_disc_pages_dom_same_project
        FOREIGN KEY (dom_snapshot_evidence_id, project_id) REFERENCES evidence(id, project_id)
        ON DELETE SET NULL (dom_snapshot_evidence_id),
    CONSTRAINT fk_disc_pages_ax_same_project
        FOREIGN KEY (ax_tree_evidence_id, project_id) REFERENCES evidence(id, project_id)
        ON DELETE SET NULL (ax_tree_evidence_id),
    CONSTRAINT uq_disc_pages_id_project UNIQUE (id, project_id),
    CONSTRAINT uq_disc_pages_natural UNIQUE (project_id, target_id, canonical_url, state_hash, auth_context),
    CONSTRAINT chk_disc_pages_scope_strict CHECK (
        (scope_status = 'IN_SCOPE' AND out_of_scope_reason_code IS NULL AND out_of_scope_reason IS NULL)
        OR (
            scope_status = 'OUT_OF_SCOPE'
            AND out_of_scope_reason_code IS NOT NULL
            AND out_of_scope_reason_code IN (
                'HOST_NOT_ALLOWED', 'PATH_NOT_INCLUDED', 'PATH_EXCLUDED',
                'NON_HTTP_SCHEME', 'CROSS_ORIGIN_REDIRECT', 'CROSS_ORIGIN_IFRAME'
            )
            AND out_of_scope_reason IS NOT NULL
            AND out_of_scope_reason ~ E'[^[:space:]\\x09\\x0A\\x0B\\x0C\\x0D\\x20]'
        )
    ),
    CONSTRAINT chk_disc_pages_inspection_partial CHECK (
        (inspection_status = 'PARTIAL' AND is_partial = TRUE
            AND partial_reason_code IS NOT NULL
            AND partial_reason_code IN (
                'PAGE_ELEMENTS_LIMIT', 'DOM_SNAPSHOT_LIMIT',
                'AX_TREE_LIMIT', 'UI_EXPANSION_LIMIT'
            )
            AND partial_reason_detail IS NOT NULL
            AND partial_reason_detail ~ E'[^[:space:]\\x09\\x0A\\x0B\\x0C\\x0D\\x20]')
        OR (inspection_status <> 'PARTIAL' AND is_partial = FALSE
            AND partial_reason_code IS NULL AND partial_reason_detail IS NULL)
    )
);

CREATE INDEX idx_disc_pages_project_target_status
    ON discovered_pages (project_id, target_id, discovery_status, scope_status);
CREATE INDEX idx_disc_pages_last_exp
    ON discovered_pages (last_exploration_id) WHERE last_exploration_id IS NOT NULL;
CREATE INDEX idx_disc_pages_target_url
    ON discovered_pages (target_id, canonical_url);

-- 5. interactive_elements (separate discovery, disposition, and scope; NO TESTED/DISCOVERED/SCOPE_EXCLUDED).
CREATE TABLE interactive_elements (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    target_id UUID NOT NULL,
    page_id UUID NOT NULL,
    first_exploration_id UUID NULL,
    last_exploration_id UUID NULL,
    element_uid CHAR(64) NOT NULL CHECK (element_uid ~ '^[0-9a-f]{64}$'),
    element_type VARCHAR(40) NOT NULL CHECK (element_type ~ E'[^[:space:]\\x09\\x0A\\x0B\\x0C\\x0D\\x20]'),
    accessible_name VARCHAR(250) NOT NULL DEFAULT '',
    locator_strategy TEXT NOT NULL CHECK (locator_strategy ~ E'[^[:space:]\\x09\\x0A\\x0B\\x0C\\x0D\\x20]'),
    locator_fallbacks JSONB NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(locator_fallbacks) = 'array'),
    anchor_source VARCHAR(24) NOT NULL
        CHECK (anchor_source IN (
            'domain_key', 'test_id', 'stable_id', 'form_name',
            'accessible_name', 'canonical_href', 'structural_fallback'
        )),
    identity_confidence VARCHAR(20) NOT NULL
        CHECK (identity_confidence IN ('STABLE', 'FALLBACK_ORDINAL', 'AMBIGUOUS')),
    discovery_source VARCHAR(16) NOT NULL DEFAULT 'dom'
        CHECK (discovery_source IN ('dom', 'ax_tree', 'both')),
    parent_component VARCHAR(160) NOT NULL DEFAULT '',
    frame_path VARCHAR(200) NOT NULL DEFAULT '',
    shadow_host_chain VARCHAR(200) NOT NULL DEFAULT '',
    auth_context VARCHAR(64) NOT NULL DEFAULT 'public'
        CHECK (auth_context ~ E'[^[:space:]\\x09\\x0A\\x0B\\x0C\\x0D\\x20]'),
    associated_journey VARCHAR(120) NOT NULL DEFAULT '',
    is_visible BOOLEAN NOT NULL DEFAULT TRUE,
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    interaction_risk VARCHAR(24) NOT NULL DEFAULT 'read_only'
        CHECK (interaction_risk IN (
            'read_only', 'safe_ui_expand', 'form_mutation', 'destructive',
            'external_nav', 'auth_barrier', 'get_mutation_suspected'
        )),
    scope_status VARCHAR(16) NOT NULL
        CHECK (scope_status IN ('IN_SCOPE', 'OUT_OF_SCOPE')),
    out_of_scope_reason_code VARCHAR(48) NULL,
    out_of_scope_reason TEXT NULL,
    discovery_status VARCHAR(16) NOT NULL DEFAULT 'ACTIVE'
        CHECK (discovery_status IN ('ACTIVE', 'STALE', 'ARCHIVED')),
    disposition_status VARCHAR(24) NOT NULL DEFAULT 'PENDING'
        CHECK (disposition_status IN (
            'PENDING', 'HAS_TEST_CASE', 'BLOCKED', 'INACCESSIBLE', 'SKIPPED_WITH_REASON'
        )),
    disposition_reason_code VARCHAR(48) NULL,
    disposition_reason_detail TEXT NULL,
    evidence_id UUID NULL,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_ie_target_same_project
        FOREIGN KEY (target_id, project_id) REFERENCES project_targets(id, project_id) ON DELETE CASCADE,
    CONSTRAINT fk_ie_page_same_project
        FOREIGN KEY (page_id, project_id) REFERENCES discovered_pages(id, project_id) ON DELETE CASCADE,
    CONSTRAINT fk_ie_first_exp_same_project
        FOREIGN KEY (first_exploration_id, project_id) REFERENCES explorations(id, project_id)
        ON DELETE SET NULL (first_exploration_id),
    CONSTRAINT fk_ie_last_exp_same_project
        FOREIGN KEY (last_exploration_id, project_id) REFERENCES explorations(id, project_id)
        ON DELETE SET NULL (last_exploration_id),
    CONSTRAINT fk_ie_evidence_same_project
        FOREIGN KEY (evidence_id, project_id) REFERENCES evidence(id, project_id)
        ON DELETE SET NULL (evidence_id),
    CONSTRAINT uq_ie_id_project UNIQUE (id, project_id),
    CONSTRAINT uq_ie_natural UNIQUE (project_id, target_id, page_id, element_uid),
    CONSTRAINT chk_ie_scope_strict CHECK (
        (scope_status = 'IN_SCOPE' AND out_of_scope_reason_code IS NULL AND out_of_scope_reason IS NULL)
        OR (
            scope_status = 'OUT_OF_SCOPE'
            AND out_of_scope_reason_code IS NOT NULL
            AND out_of_scope_reason_code IN (
                'HOST_NOT_ALLOWED', 'PATH_NOT_INCLUDED', 'PATH_EXCLUDED',
                'NON_HTTP_SCHEME', 'CROSS_ORIGIN_REDIRECT', 'CROSS_ORIGIN_IFRAME'
            )
            AND out_of_scope_reason IS NOT NULL
            AND out_of_scope_reason ~ E'[^[:space:]\\x09\\x0A\\x0B\\x0C\\x0D\\x20]'
        )
    ),
    CONSTRAINT chk_ie_disposition_reason_strict CHECK (
        (disposition_status IN ('PENDING', 'HAS_TEST_CASE')
            AND disposition_reason_code IS NULL AND disposition_reason_detail IS NULL)
        OR (
            disposition_status = 'BLOCKED'
            AND disposition_reason_code IS NOT NULL
            AND disposition_reason_code IN ('CAPTCHA_BARRIER', 'OTP_BARRIER', 'AUTH_REQUIRED')
            AND disposition_reason_detail IS NOT NULL
            AND disposition_reason_detail ~ E'[^[:space:]\\x09\\x0A\\x0B\\x0C\\x0D\\x20]'
        )
        OR (
            disposition_status = 'INACCESSIBLE'
            AND disposition_reason_code IS NOT NULL
            AND disposition_reason_code IN ('CROSS_ORIGIN_FRAME', 'NAV_TIMEOUT', 'ELEMENT_DETACHED')
            AND disposition_reason_detail IS NOT NULL
            AND disposition_reason_detail ~ E'[^[:space:]\\x09\\x0A\\x0B\\x0C\\x0D\\x20]'
        )
        OR (
            disposition_status = 'SKIPPED_WITH_REASON'
            AND disposition_reason_code IS NOT NULL
            AND disposition_reason_code IN (
                'ELEMENT_DISABLED', 'ELEMENT_HIDDEN', 'DESTRUCTIVE_GUARD',
                'GET_MUTATION_GUARD', 'TARGET_POLICY_DENY', 'QA_MANUAL_SKIP'
            )
            AND disposition_reason_detail IS NOT NULL
            AND disposition_reason_detail ~ E'[^[:space:]\\x09\\x0A\\x0B\\x0C\\x0D\\x20]'
        )
    )
);

CREATE INDEX idx_ie_accounting
    ON interactive_elements (project_id, target_id, discovery_status, scope_status, disposition_status);
CREATE INDEX idx_ie_page_discovery
    ON interactive_elements (page_id, discovery_status);
CREATE INDEX idx_ie_last_exp
    ON interactive_elements (last_exploration_id) WHERE last_exploration_id IS NOT NULL;

-- 6. test_case_element_links (N:M mapping with composite tenant FKs).
CREATE TABLE test_case_element_links (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    test_case_id UUID NOT NULL,
    interactive_element_id UUID NOT NULL,
    link_source VARCHAR(20) NOT NULL DEFAULT 'manual'
        CHECK (link_source IN ('manual', 'qa_agent', 'explorer')),
    created_by UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_tc_elem_links_tc_same_project
        FOREIGN KEY (test_case_id, project_id) REFERENCES test_cases(id, project_id) ON DELETE CASCADE,
    CONSTRAINT fk_tc_elem_links_ie_same_project
        FOREIGN KEY (interactive_element_id, project_id) REFERENCES interactive_elements(id, project_id) ON DELETE CASCADE,
    CONSTRAINT uq_tc_elem_link UNIQUE (project_id, test_case_id, interactive_element_id)
);

CREATE INDEX idx_tc_elem_links_element
    ON test_case_element_links (project_id, interactive_element_id);
CREATE INDEX idx_tc_elem_links_case
    ON test_case_element_links (project_id, test_case_id);

-- Deferred constraint trigger enforcing EXISTS(link) == (disposition_status = 'HAS_TEST_CASE') at COMMIT.
CREATE FUNCTION enforce_ie_link_disposition_invariant() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
DECLARE
    v_proj_id UUID;
    v_el_id UUID;
    v_disp VARCHAR(24);
    v_has_link BOOLEAN;
    v_ids UUID[];
BEGIN
    IF TG_TABLE_NAME = 'interactive_elements' THEN
        v_proj_id := NEW.project_id;
        v_ids := ARRAY[NEW.id];
    ELSE
        IF TG_OP = 'INSERT' THEN
            v_proj_id := NEW.project_id;
            v_ids := ARRAY[NEW.interactive_element_id];
        ELSIF TG_OP = 'DELETE' THEN
            v_proj_id := OLD.project_id;
            v_ids := ARRAY[OLD.interactive_element_id];
        ELSE
            v_proj_id := NEW.project_id;
            IF OLD.interactive_element_id = NEW.interactive_element_id THEN
                v_ids := ARRAY[NEW.interactive_element_id];
            ELSIF OLD.interactive_element_id < NEW.interactive_element_id THEN
                v_ids := ARRAY[OLD.interactive_element_id, NEW.interactive_element_id];
            ELSE
                v_ids := ARRAY[NEW.interactive_element_id, OLD.interactive_element_id];
            END IF;
        END IF;
    END IF;

    FOREACH v_el_id IN ARRAY v_ids LOOP
        SELECT disposition_status
          INTO v_disp
          FROM interactive_elements
         WHERE id = v_el_id AND project_id = v_proj_id
         FOR UPDATE;

        -- Row already removed via parent ON DELETE CASCADE: skip cleanly.
        IF NOT FOUND THEN
            CONTINUE;
        END IF;

        SELECT EXISTS (
            SELECT 1
            FROM test_case_element_links
            WHERE project_id = v_proj_id AND interactive_element_id = v_el_id
        ) INTO v_has_link;

        IF v_disp = 'HAS_TEST_CASE' AND NOT v_has_link THEN
            RAISE EXCEPTION 'interactive_element % has disposition_status=HAS_TEST_CASE without any linked test_case',
                v_el_id
                USING ERRCODE = '23514';
        END IF;

        IF v_disp <> 'HAS_TEST_CASE' AND v_has_link THEN
            RAISE EXCEPTION 'interactive_element % has disposition_status=% which forbids linked test_cases',
                v_el_id, v_disp
                USING ERRCODE = '23514';
        END IF;
    END LOOP;

    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER trg_ie_link_consistency_links
    AFTER INSERT OR UPDATE OR DELETE ON test_case_element_links
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION enforce_ie_link_disposition_invariant();

CREATE CONSTRAINT TRIGGER trg_ie_link_consistency_elements
    AFTER INSERT OR UPDATE OF disposition_status ON interactive_elements
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION enforce_ie_link_disposition_invariant();

-- 7. pending_blob_reservations (durable PostgreSQL lease protecting promoted blobs from orphan reaper).
CREATE TABLE pending_blob_reservations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    execution_job_id UUID NOT NULL,
    attempt_number INTEGER NOT NULL CHECK (attempt_number BETWEEN 1 AND 2),
    storage_path TEXT NOT NULL
        CHECK (storage_path ~ '^blobs/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/[0-9a-f]{2}/[0-9a-f]{64}$'),
    sha256_digest CHAR(64) NOT NULL CHECK (sha256_digest ~ '^[0-9a-f]{64}$'),
    idempotency_key CHAR(64) NOT NULL CHECK (idempotency_key ~ '^[0-9a-f]{64}$'),
    status VARCHAR(16) NOT NULL DEFAULT 'RESERVED'
        CHECK (status IN ('RESERVED', 'PROMOTED', 'COMMITTED', 'EXPIRED', 'RELEASED')),
    lease_expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    committed_at TIMESTAMPTZ NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_blob_res_job_same_project
        FOREIGN KEY (execution_job_id, project_id) REFERENCES execution_jobs(id, project_id) ON DELETE CASCADE,
    CONSTRAINT uq_blob_res_idemp UNIQUE (project_id, storage_path, idempotency_key),
    CONSTRAINT chk_blob_res_committed_ts CHECK (
        status <> 'COMMITTED' OR committed_at IS NOT NULL
    )
);

CREATE INDEX idx_blob_res_active
    ON pending_blob_reservations (project_id, storage_path)
    WHERE status IN ('RESERVED', 'PROMOTED');
CREATE INDEX idx_blob_res_expiring
    ON pending_blob_reservations (lease_expires_at)
    WHERE status IN ('RESERVED', 'PROMOTED');

-- 8. exploration_inventory_receipts (exactly 1 final inventory receipt per target + generation).
CREATE TABLE exploration_inventory_receipts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    target_id UUID NOT NULL,
    exploration_id UUID NOT NULL,
    inventory_generation BIGINT NOT NULL CHECK (inventory_generation >= 1),
    worker_raw_digest CHAR(64) NOT NULL CHECK (worker_raw_digest ~ '^[0-9a-f]{64}$'),
    server_stored_redacted_digest CHAR(64) NOT NULL CHECK (server_stored_redacted_digest ~ '^[0-9a-f]{64}$'),
    evidence_id UUID NOT NULL,
    accepted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_inv_rcpt_target_same_project
        FOREIGN KEY (target_id, project_id) REFERENCES project_targets(id, project_id) ON DELETE CASCADE,
    CONSTRAINT fk_inv_rcpt_exp_same_target_project
        FOREIGN KEY (exploration_id, project_id, target_id) REFERENCES explorations(id, project_id, target_id) ON DELETE CASCADE,
    CONSTRAINT fk_inv_rcpt_evidence_same_project
        FOREIGN KEY (evidence_id, project_id) REFERENCES evidence(id, project_id) ON DELETE RESTRICT,
    CONSTRAINT uq_inv_rcpt_target_gen UNIQUE (project_id, target_id, inventory_generation)
);

CREATE INDEX idx_inv_rcpt_exploration
    ON exploration_inventory_receipts (exploration_id);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
-- WARNING: Destructive rollback intended ONLY for ephemeral CI test databases (never dev/prod).

DROP INDEX IF EXISTS idx_inv_rcpt_exploration;
DROP TABLE IF EXISTS exploration_inventory_receipts;

DROP INDEX IF EXISTS idx_blob_res_expiring;
DROP INDEX IF EXISTS idx_blob_res_active;
DROP TABLE IF EXISTS pending_blob_reservations;

DROP TRIGGER IF EXISTS trg_ie_link_consistency_elements ON interactive_elements;
DROP TRIGGER IF EXISTS trg_ie_link_consistency_links ON test_case_element_links;
DROP FUNCTION IF EXISTS enforce_ie_link_disposition_invariant();

DROP INDEX IF EXISTS idx_tc_elem_links_case;
DROP INDEX IF EXISTS idx_tc_elem_links_element;
DROP TABLE IF EXISTS test_case_element_links;

DROP INDEX IF EXISTS idx_ie_last_exp;
DROP INDEX IF EXISTS idx_ie_page_discovery;
DROP INDEX IF EXISTS idx_ie_accounting;
DROP TABLE IF EXISTS interactive_elements;

DROP INDEX IF EXISTS idx_disc_pages_target_url;
DROP INDEX IF EXISTS idx_disc_pages_last_exp;
DROP INDEX IF EXISTS idx_disc_pages_project_target_status;
DROP TABLE IF EXISTS discovered_pages;

ALTER TABLE test_cases DROP CONSTRAINT IF EXISTS test_cases_classification_check;
ALTER TABLE test_cases
    ADD CONSTRAINT test_cases_classification_check
        CHECK (classification IN ('Positive', 'Negative', 'Boundary'));

DROP TRIGGER IF EXISTS trg_explorations_assign_generation ON explorations;
DROP FUNCTION IF EXISTS assign_exploration_inventory_generation();

ALTER TABLE explorations
    DROP CONSTRAINT IF EXISTS chk_explorations_partial_strict,
    DROP CONSTRAINT IF EXISTS uq_explorations_id_project_target,
    DROP CONSTRAINT IF EXISTS uq_explorations_target_generation,
    DROP CONSTRAINT IF EXISTS chk_explorations_inventory_gen_pos,
    DROP COLUMN IF EXISTS budget_stats,
    DROP COLUMN IF EXISTS partial_reason_detail,
    DROP COLUMN IF EXISTS partial_reason_code,
    DROP COLUMN IF EXISTS is_partial,
    DROP COLUMN IF EXISTS inventory_generation;

ALTER TABLE project_targets
    DROP COLUMN IF EXISTS last_accepted_inventory_generation,
    DROP COLUMN IF EXISTS next_inventory_generation;

-- +goose StatementEnd
