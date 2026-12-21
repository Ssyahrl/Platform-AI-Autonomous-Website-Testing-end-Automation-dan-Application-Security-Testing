import type { JobSpec } from './types';

export type ExplorationPartialReasonCode =
  | 'TOTAL_PAGES_LIMIT'
  | 'TOTAL_ELEMENTS_LIMIT'
  | 'EXPLORATION_TIMEOUT'
  | 'INVENTORY_SIZE_LIMIT'
  | 'WORKER_INTERRUPTED'
  | 'PAGE_LIMIT_REACHED';

export type PagePartialReasonCode =
  | 'PAGE_ELEMENTS_LIMIT'
  | 'DOM_SNAPSHOT_LIMIT'
  | 'AX_TREE_LIMIT'
  | 'UI_EXPANSION_LIMIT';

export interface DiscoveryBudget {
  maxPages: number;
  maxElementsPerPage: number;
  maxTotalElements: number;
  maxUiExpansionsPerPage: number;
  maxDomSnapshotBytes: number;
  maxAxTreeBytes: number;
  maxJsonlRecordBytes: number;
  maxJsonlTotalBytes: number;
  pageNavTimeoutMs: number;
  explorationTimeoutMs: number;
  inventoryOffloadThresholdElements: number;
}

export interface BudgetStats {
  pages_visited: number;
  pages_partial: number;
  elements_discovered: number;
  elements_out_of_scope: number;
  ui_expansions_performed: number;
  duration_ms: number;
  limits_hit: string[];
}

export const DEFAULT_DISCOVERY_BUDGET: DiscoveryBudget = {
  maxPages: 50,
  maxElementsPerPage: 500,
  maxTotalElements: 2500,
  maxUiExpansionsPerPage: 20,
  maxDomSnapshotBytes: 2 * 1024 * 1024,
  maxAxTreeBytes: 1 * 1024 * 1024,
  maxJsonlRecordBytes: 256 * 1024,
  maxJsonlTotalBytes: 25 * 1024 * 1024,
  pageNavTimeoutMs: 15_000,
  explorationTimeoutMs: 300_000,
  inventoryOffloadThresholdElements: 250,
};

const HARD_CAPS = {
  maxPages: 200,
  maxElementsPerPage: 1000,
  maxTotalElements: 5000,
  maxUiExpansionsPerPage: 50,
  maxDomSnapshotBytes: 5 * 1024 * 1024,
  maxAxTreeBytes: 2 * 1024 * 1024,
  maxJsonlRecordBytes: 256 * 1024,
  maxJsonlTotalBytes: 25 * 1024 * 1024,
  pageNavTimeoutMs: 30_000,
  explorationTimeoutMs: 1_800_000,
};

function clampInt(raw: unknown, fallback: number, min: number, max: number): number {
  if (typeof raw !== 'number' || !Number.isFinite(raw)) {
    return fallback;
  }
  const n = Math.trunc(raw);
  if (n < min) return min;
  if (n > max) return max;
  return n;
}

export function resolveDiscoveryBudget(spec: JobSpec): DiscoveryBudget {
  const params = (spec.parameters ?? {}) as Record<string, unknown>;
  const raw = ((spec.discovery_budget ?? params.discovery_budget) ?? {}) as Record<string, unknown>;

  const marginMs = Math.min(8000, Math.max(4000, Math.floor(spec.timeout_seconds * 100)));
  const maxSafeExplorationMs = Math.max(5000, spec.timeout_seconds * 1000 - marginMs);

  return {
    maxPages: clampInt(raw.max_pages ?? params.max_pages, DEFAULT_DISCOVERY_BUDGET.maxPages, 1, HARD_CAPS.maxPages),
    maxElementsPerPage: clampInt(
      raw.max_elements_per_page,
      DEFAULT_DISCOVERY_BUDGET.maxElementsPerPage,
      1,
      HARD_CAPS.maxElementsPerPage,
    ),
    maxTotalElements: clampInt(
      raw.max_total_elements,
      DEFAULT_DISCOVERY_BUDGET.maxTotalElements,
      1,
      HARD_CAPS.maxTotalElements,
    ),
    maxUiExpansionsPerPage: clampInt(
      raw.max_ui_expansions_per_page,
      DEFAULT_DISCOVERY_BUDGET.maxUiExpansionsPerPage,
      0,
      HARD_CAPS.maxUiExpansionsPerPage,
    ),
    maxDomSnapshotBytes: clampInt(
      raw.max_dom_snapshot_bytes,
      DEFAULT_DISCOVERY_BUDGET.maxDomSnapshotBytes,
      1024,
      HARD_CAPS.maxDomSnapshotBytes,
    ),
    maxAxTreeBytes: clampInt(
      raw.max_ax_tree_bytes,
      DEFAULT_DISCOVERY_BUDGET.maxAxTreeBytes,
      1024,
      HARD_CAPS.maxAxTreeBytes,
    ),
    maxJsonlRecordBytes: HARD_CAPS.maxJsonlRecordBytes,
    maxJsonlTotalBytes: HARD_CAPS.maxJsonlTotalBytes,
    pageNavTimeoutMs: clampInt(
      typeof raw.page_nav_timeout_seconds === 'number' ? raw.page_nav_timeout_seconds * 1000 : params.navigation_timeout_ms,
      DEFAULT_DISCOVERY_BUDGET.pageNavTimeoutMs,
      1000,
      HARD_CAPS.pageNavTimeoutMs,
    ),
    explorationTimeoutMs: Math.min(
      maxSafeExplorationMs,
      clampInt(
        typeof raw.exploration_timeout_seconds === 'number'
          ? raw.exploration_timeout_seconds * 1000
          : params.exploration_timeout_ms,
        DEFAULT_DISCOVERY_BUDGET.explorationTimeoutMs,
        1000,
        HARD_CAPS.explorationTimeoutMs,
      ),
    ),
    inventoryOffloadThresholdElements: clampInt(
      params.inventory_offload_threshold_elements,
      DEFAULT_DISCOVERY_BUDGET.inventoryOffloadThresholdElements,
      1,
      HARD_CAPS.maxTotalElements,
    ),
  };
}

export class DiscoveryBudgetTracker {
  pagesVisited = 0;
  pagesPartial = 0;
  elementsDiscovered = 0;
  elementsOutOfScope = 0;
  uiExpansionsPerformed = 0;
  isPartial = false;
  partialReasonCode: ExplorationPartialReasonCode | null = null;
  partialReasonDetail: string | null = null;
  private readonly limitsHit = new Set<string>();
  private readonly startedAtMs: number;

  constructor(startedAtMs: number = Date.now()) {
    this.startedAtMs = startedAtMs;
  }

  markPartial(code: ExplorationPartialReasonCode, detail: string): void {
    this.limitsHit.add(code);
    this.isPartial = true;
    if (!this.partialReasonCode) {
      this.partialReasonCode = code;
      this.partialReasonDetail = detail.trim() || code;
    }
  }

  recordPagePartial(code: PagePartialReasonCode, detail: string): void {
    this.pagesPartial++;
    this.limitsHit.add(code);
    this.markPartial('PAGE_LIMIT_REACHED', detail);
  }

  snapshotStats(): BudgetStats {
    return {
      pages_visited: this.pagesVisited,
      pages_partial: this.pagesPartial,
      elements_discovered: this.elementsDiscovered,
      elements_out_of_scope: this.elementsOutOfScope,
      ui_expansions_performed: this.uiExpansionsPerformed,
      duration_ms: Math.max(0, Date.now() - this.startedAtMs),
      limits_hit: Array.from(this.limitsHit),
    };
  }
}
