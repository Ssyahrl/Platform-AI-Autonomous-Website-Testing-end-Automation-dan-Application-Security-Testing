import crypto from 'node:crypto';

export type AnchorSource =
  | 'domain_key'
  | 'test_id'
  | 'stable_id'
  | 'form_name'
  | 'accessible_name'
  | 'canonical_href'
  | 'structural_fallback';

export type IdentityConfidence = 'STABLE' | 'FALLBACK_ORDINAL' | 'AMBIGUOUS';
export type DiscoverySource = 'dom' | 'ax_tree' | 'both';

export interface ElementIdentityCandidate {
  normalizedPath: string;
  framePath: string;
  shadowHostChain: string;
  parentLandmark: string;
  elementType: string;
  role: string;
  accessibleName: string;
  domainKey?: string;
  testId?: string;
  idAttr?: string;
  nameAttr?: string;
  inputType?: string;
  canonicalHref?: string;
  cssPath?: string;
  discoverySource: 'dom' | 'ax_tree';
  backendDOMNodeId?: number;
  isVisible: boolean;
  isEnabled: boolean;
  isFormSubmit?: boolean;
  insideForm?: boolean;
  formMethod?: string;
  hrefRaw?: string;
  ariaExpanded?: string;
  hasPopup?: string;
  dataAttributes?: Record<string, string>;
  tagName?: string;
  locatorStrategy: string;
  locatorFallbacks: string[];
  rawPayload?: Record<string, unknown>;
}

export interface IdentifiedElement extends Omit<ElementIdentityCandidate, 'discoverySource'> {
  elementUid: string;
  anchorSource: AnchorSource;
  stableAnchor: string;
  identityConfidence: IdentityConfidence;
  discoverySource: DiscoverySource;
  scopedOrdinal: number;
  duplicateAnchorWarning: boolean;
}

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const LONG_HEX_REGEX = /^[0-9a-f]{12,}$/i;
const DYNAMIC_FRAMEWORK_ID_REGEX = /^(?::r[0-9a-z]+:|radix-|mui-|ember\d+|react-select-\d+|headlessui-|aria-|ng-)/i;
const TRAILING_RANDOM_DIGITS_REGEX = /\d{6,}$/;

export function isDynamicId(rawId: string | undefined | null): boolean {
  const id = (rawId ?? '').trim();
  if (!id) {
    return true;
  }
  if (UUID_REGEX.test(id) || LONG_HEX_REGEX.test(id)) {
    return true;
  }
  if (DYNAMIC_FRAMEWORK_ID_REGEX.test(id)) {
    return true;
  }
  if (TRAILING_RANDOM_DIGITS_REGEX.test(id)) {
    return true;
  }
  return false;
}

export function normalizeAccessibleName(raw: string | undefined | null): string {
  return (raw ?? '')
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase()
    .slice(0, 200);
}

export function pickStableAnchor(c: ElementIdentityCandidate): {
  anchorSource: AnchorSource;
  stableAnchor: string;
} {
  const domainKey = (c.domainKey ?? '').trim();
  if (domainKey) {
    return { anchorSource: 'domain_key', stableAnchor: domainKey };
  }
  const testId = (c.testId ?? '').trim();
  if (testId && !isDynamicId(testId)) {
    return { anchorSource: 'test_id', stableAnchor: testId };
  }
  const idAttr = (c.idAttr ?? '').trim();
  if (idAttr && !isDynamicId(idAttr)) {
    return { anchorSource: 'stable_id', stableAnchor: idAttr };
  }
  const nameAttr = (c.nameAttr ?? '').trim();
  if (nameAttr) {
    const typePart = (c.inputType ?? '').trim().toLowerCase();
    return {
      anchorSource: 'form_name',
      stableAnchor: typePart ? `${nameAttr}:${typePart}` : nameAttr,
    };
  }
  const normName = normalizeAccessibleName(c.accessibleName);
  const normRole = (c.role || c.elementType || '').trim().toLowerCase();
  if (normName && normRole) {
    return { anchorSource: 'accessible_name', stableAnchor: `${normRole}:${normName}` };
  }
  const href = (c.canonicalHref ?? '').trim();
  if (href) {
    return { anchorSource: 'canonical_href', stableAnchor: href };
  }
  const fallbackPath = (c.cssPath ?? '').trim() || c.elementType;
  return { anchorSource: 'structural_fallback', stableAnchor: fallbackPath };
}

export function hashElementUID(parts: {
  normalizedPath: string;
  framePath: string;
  shadowHostChain: string;
  parentLandmark: string;
  elementType: string;
  stableAnchor: string;
  disambiguator: string;
}): string {
  const raw = [
    parts.normalizedPath,
    parts.framePath,
    parts.shadowHostChain,
    parts.parentLandmark,
    parts.elementType,
    parts.stableAnchor,
    parts.disambiguator,
  ].join('|');
  return crypto.createHash('sha256').update(raw, 'utf8').digest('hex');
}

function axMatchKey(c: ElementIdentityCandidate): string | null {
  const name = normalizeAccessibleName(c.accessibleName);
  if (!name) {
    return null;
  }
  const role = (c.role || c.elementType || '').trim().toLowerCase();
  return `${c.framePath}|${c.shadowHostChain}|${role}|${name}`;
}

/**
 * Merges DOM and Accessibility Tree candidates without silently merging duplicate controls:
 * - DOM + AX Tree nodes matching by backendDOMNodeId or (frame, shadow, role, name) merge as discovery_source='both'.
 * - Duplicate non-fallback anchors inside the same page remain separate rows marked AMBIGUOUS with scoped_ordinal.
 * - Structural fallback controls are explicitly labeled FALLBACK_ORDINAL.
 */
export function deduplicateAndIdentifyElements(
  domCandidates: ElementIdentityCandidate[],
  axCandidates: ElementIdentityCandidate[],
): { elements: IdentifiedElement[]; duplicateAnchorWarnings: string[] } {
  const merged: Array<ElementIdentityCandidate & { source: DiscoverySource }> = domCandidates.map((c) => ({
    ...c,
    source: 'dom',
  }));

  const byBackendNode = new Map<number, number>();
  const byAXKey = new Map<string, number>();
  for (let i = 0; i < merged.length; i++) {
    const item = merged[i];
    if (typeof item.backendDOMNodeId === 'number' && item.backendDOMNodeId > 0) {
      byBackendNode.set(item.backendDOMNodeId, i);
    }
    const key = axMatchKey(item);
    if (key && !byAXKey.has(key)) {
      byAXKey.set(key, i);
    }
  }

  for (const ax of axCandidates) {
    let matchIdx: number | undefined;
    if (typeof ax.backendDOMNodeId === 'number' && ax.backendDOMNodeId > 0) {
      matchIdx = byBackendNode.get(ax.backendDOMNodeId);
    }
    if (matchIdx === undefined) {
      const key = axMatchKey(ax);
      if (key) {
        matchIdx = byAXKey.get(key);
      }
    }
    if (matchIdx !== undefined) {
      const target = merged[matchIdx];
      target.source = 'both';
      if (!target.accessibleName && ax.accessibleName) {
        target.accessibleName = ax.accessibleName;
      }
      if (!target.role && ax.role) {
        target.role = ax.role;
      }
      continue;
    }
    merged.push({ ...ax, source: 'ax_tree' });
  }

  // Group by anchor signature to detect duplicate anchors without silent merging.
  const groups = new Map<string, number[]>();
  const picked = merged.map((c) => pickStableAnchor(c));
  for (let i = 0; i < merged.length; i++) {
    const c = merged[i];
    const p = picked[i];
    const groupKey = [
      c.normalizedPath,
      c.framePath,
      c.shadowHostChain,
      c.parentLandmark,
      c.elementType,
      p.anchorSource,
      p.stableAnchor,
    ].join('|');
    const arr = groups.get(groupKey);
    if (arr) {
      arr.push(i);
    } else {
      groups.set(groupKey, [i]);
    }
  }

  const elements: IdentifiedElement[] = [];
  const duplicateAnchorWarnings: string[] = [];

  for (const [groupKey, indices] of groups.entries()) {
    const isDuplicate = indices.length > 1;
    const p0 = picked[indices[0]];
    if (isDuplicate && p0.anchorSource !== 'structural_fallback') {
      duplicateAnchorWarnings.push(
        `duplicate_anchor_detected count=${indices.length} source=${p0.anchorSource} key=${groupKey.slice(0, 140)}`,
      );
    }
    for (let ordinal = 0; ordinal < indices.length; ordinal++) {
      const idx = indices[ordinal];
      const c = merged[idx];
      const p = picked[idx];

      let identityConfidence: IdentityConfidence = 'STABLE';
      let disambiguator = '';
      let duplicateAnchorWarning = false;

      if (p.anchorSource === 'structural_fallback') {
        identityConfidence = 'FALLBACK_ORDINAL';
        disambiguator = `ord:${ordinal}`;
      } else if (isDuplicate) {
        identityConfidence = 'AMBIGUOUS';
        disambiguator = `dup:${ordinal}`;
        duplicateAnchorWarning = true;
      }

      const elementUid = hashElementUID({
        normalizedPath: c.normalizedPath,
        framePath: c.framePath,
        shadowHostChain: c.shadowHostChain,
        parentLandmark: c.parentLandmark,
        elementType: c.elementType,
        stableAnchor: p.stableAnchor,
        disambiguator,
      });

      elements.push({
        ...c,
        elementUid,
        anchorSource: p.anchorSource,
        stableAnchor: p.stableAnchor,
        identityConfidence,
        discoverySource: c.source,
        scopedOrdinal: ordinal,
        duplicateAnchorWarning,
      });
    }
  }

  return { elements, duplicateAnchorWarnings };
}
