import type { Page } from 'playwright-core';
import type { ExplorationObservation } from './types';
import type { SecretRedactor } from './redactor';
import type { ElementIdentityCandidate } from './element-identity';
import type { PagePartialReasonCode } from './discovery-budget';
import { assessInteractiveControlRisk } from './safety';
import { normalizeCrawlURL } from './crawl-controls';

export interface DiscoveredLink {
  rawHref: string;
  normalizedUrl: string;
  dedupKey: string;
  accessibleName: string;
  selectors: string[];
}

export interface InspectedFieldMeta {
  element_type: 'input' | 'textarea' | 'select' | 'checkbox' | 'radio';
  name: string;
  type: string;
  label?: string;
  accessible_name?: string;
  required: boolean;
  minlength?: number;
  maxlength?: number;
  min?: string;
  max?: string;
  step?: string;
  pattern?: string;
  readonly?: boolean;
  disabled?: boolean;
  multiple?: boolean;
  options_count?: number;
  selectors: string[];
}

export interface PageInspectionResult {
  title: string;
  headings: string[];
  discoveredLinks: DiscoveredLink[];
  formsCount: number;
  observations: ExplorationObservation[];
  hasBlockingRootBarrier: boolean;
  rootBarrierReason: string | null;
}

interface RawFieldData {
  tagName: string;
  type: string;
  name: string;
  id: string;
  testId: string;
  label: string;
  accessibleName: string;
  ariaLabel: string;
  placeholder: string;
  required: boolean;
  minLength: number | null;
  maxLength: number | null;
  min: string;
  max: string;
  step: string;
  pattern: string;
  readOnly: boolean;
  disabled: boolean;
  multiple: boolean;
  optionsCount: number;
}

interface RawFormData {
  id: string;
  testId: string;
  action: string;
  method: string;
  noValidate: boolean;
  ariaLabel: string;
  fields: RawFieldData[];
}

interface RawControlData {
  tagName: string;
  typeAttr: string;
  role: string;
  accessibleName: string;
  id: string;
  testId: string;
  nameAttr: string;
  href: string;
  disabled: boolean;
  insideForm: boolean;
  formMethod: string;
}

interface RawLinkData {
  href: string;
  text: string;
  ariaLabel: string;
  titleAttr: string;
  id: string;
  testId: string;
  inNav: boolean;
}

interface RawBarrierData {
  kind: 'captcha' | 'consent' | 'auth_wall';
  reason: string;
  selectors: string[];
}

interface RawDomInspection {
  title: string;
  headings: string[];
  links: RawLinkData[];
  forms: RawFormData[];
  controls: RawControlData[];
  validationAlerts: Array<{ text: string; selector: string }>;
  barriers: RawBarrierData[];
}

function escapeSelectorLiteral(val: string): string {
  return val.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

function isSemanticId(id: string): boolean {
  if (!id || id.length > 64) {
    return false;
  }
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-/i.test(id)) {
    return false;
  }
  return /^[a-zA-Z][a-zA-Z0-9_-]*$/.test(id);
}

function dedupeStrings(items: string[], max = 6): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of items) {
    const trimmed = item.trim();
    if (!trimmed || seen.has(trimmed)) {
      continue;
    }
    seen.add(trimmed);
    out.push(trimmed);
    if (out.length >= max) {
      break;
    }
  }
  return out;
}

function buildElementSelectorCandidates(spec: {
  role?: string;
  accessibleName?: string;
  label?: string;
  testId?: string;
  id?: string;
  tagName: string;
  nameAttr?: string;
  actionAttr?: string;
  hrefAttr?: string;
  typeAttr?: string;
}): string[] {
  const candidates: string[] = [];
  if (spec.role && spec.accessibleName && spec.accessibleName.length <= 80) {
    candidates.push(`role=${spec.role}[name="${escapeSelectorLiteral(spec.accessibleName)}"]`);
  }
  if (spec.label && spec.label.length <= 80) {
    candidates.push(`label=${spec.label}`);
  }
  if (spec.testId) {
    candidates.push(`[data-testid="${escapeSelectorLiteral(spec.testId)}"]`);
  }
  if (spec.id && isSemanticId(spec.id)) {
    candidates.push(`#${spec.id}`);
  }
  if (spec.actionAttr) {
    candidates.push(`form[action="${escapeSelectorLiteral(spec.actionAttr)}"]`);
  }
  if (spec.nameAttr) {
    candidates.push(`${spec.tagName}[name="${escapeSelectorLiteral(spec.nameAttr)}"]`);
  }
  if (spec.hrefAttr && spec.hrefAttr.length <= 140) {
    candidates.push(`${spec.tagName}[href="${escapeSelectorLiteral(spec.hrefAttr)}"]`);
  }
  if (spec.typeAttr) {
    candidates.push(`${spec.tagName}[type="${escapeSelectorLiteral(spec.typeAttr)}"]`);
  }
  return dedupeStrings(candidates, 5);
}

/**
 * Verifies primary Playwright locator candidate resolution without side effects, bounded by time.
 */
async function prioritizeVerifiedLocator(page: Page, candidates: string[]): Promise<string[]> {
  if (candidates.length <= 1) {
    return candidates;
  }
  const primary = candidates[0];
  if (primary.startsWith('label=')) {
    try {
      const labelText = primary.slice('label='.length);
      const count = await page.getByLabel(labelText, { exact: false }).count();
      if (count >= 1) {
        return candidates;
      }
    } catch {
      // Keep deterministic ordering on timeout/error.
    }
    return candidates;
  }

  try {
    const count = await page.locator(primary).count();
    if (count === 1) {
      return candidates;
    }
    if (count === 0 && candidates.length > 1) {
      // Demote unmatched first candidate behind semantic attribute selector.
      return [...candidates.slice(1), primary];
    }
  } catch {
    // Ignore locator check errors; return safe candidates.
  }
  return candidates;
}

function classifyFormKind(pageUrl: string, form: RawFormData, headings: string[]): 'register_flow' | 'auth_flow' | 'form' {
  let pathname = '';
  try {
    pathname = new URL(pageUrl).pathname.toLowerCase();
  } catch {
    pathname = pageUrl.toLowerCase();
  }
  const actionLower = (form.action || '').toLowerCase();
  const headingJoined = headings.join(' ').toLowerCase();
  const fieldNames = form.fields.map((f) => `${f.name} ${f.id} ${f.label}`.toLowerCase()).join(' ');
  const passwordFields = form.fields.filter((f) => f.type === 'password').length;

  const isRegisterPath =
    /\/(register|signup|sign-up|create-account|join)\b/i.test(pathname) ||
    /\/(register|signup|sign-up|create-account|join)\b/i.test(actionLower);
  const isRegisterSignals =
    passwordFields >= 2 ||
    /\bconfirm[_\s-]?password\b/.test(fieldNames) ||
    /\b(register|create\s+account|sign\s+up)\b/.test(headingJoined);

  if (isRegisterPath || (passwordFields >= 1 && isRegisterSignals)) {
    return 'register_flow';
  }

  const isAuthPath =
    /\/(login|signin|sign-in|auth|sso|logout)\b/i.test(pathname) ||
    /\/(login|signin|sign-in|auth|sso|logout)\b/i.test(actionLower);
  const isAuthSignals =
    (passwordFields >= 1 && /\b(user|username|email|identifier|login)\b/.test(fieldNames)) ||
    /\b(sign\s+in|log\s+in|authenticate)\b/.test(headingJoined);

  if (isAuthPath || isAuthSignals) {
    return 'auth_flow';
  }
  return 'form';
}

function mapElementType(field: RawFieldData): InspectedFieldMeta['element_type'] {
  if (field.tagName === 'textarea') {
    return 'textarea';
  }
  if (field.tagName === 'select') {
    return 'select';
  }
  if (field.type === 'checkbox') {
    return 'checkbox';
  }
  if (field.type === 'radio') {
    return 'radio';
  }
  return 'input';
}

function mapControlRole(ctrl: RawControlData): string {
  if (ctrl.role) {
    return ctrl.role;
  }
  if (ctrl.tagName === 'a') {
    return 'link';
  }
  if (ctrl.tagName === 'button' || (ctrl.tagName === 'input' && ['button', 'submit', 'reset'].includes(ctrl.typeAttr))) {
    return 'button';
  }
  return 'button';
}

export interface InspectPageOptions {
  requestedUrl: string;
  landedUrl: string;
  httpStatus: number;
  depth: number;
  screenshotRelPath: string | null;
  redactor: SecretRedactor;
  stripAllQueryParams: boolean;
  includeNavTargetKeys: Set<string>;
  skipDuplicateFormInspection?: boolean;
  maxControls?: number;
  maxLinks?: number;
}

/**
 * Performs read-only DOM & Playwright locator inspection on the currently loaded page
 * without submitting forms, mutating state, or leaking input/secret values.
 */
export async function inspectRenderedPage(
  page: Page,
  opts: InspectPageOptions,
): Promise<PageInspectionResult> {
  const {
    requestedUrl,
    landedUrl,
    httpStatus,
    depth,
    screenshotRelPath,
    redactor,
    stripAllQueryParams,
    includeNavTargetKeys,
  } = opts;

  const maxControlsLimit = opts.maxControls ?? 60;
  const maxLinksLimit = opts.maxLinks ?? 200;

  const rawDom: RawDomInspection = await page.evaluate(({ maxControls, maxLinks }) => {
    const cleanText = (s: string | null | undefined, max = 160): string =>
      (s || '').replace(/\s+/g, ' ').trim().slice(0, max);

    const getTestId = (el: Element): string =>
      el.getAttribute('data-testid') ||
      el.getAttribute('data-test-id') ||
      el.getAttribute('data-test') ||
      el.getAttribute('data-qa') ||
      '';

    const getLabelFor = (el: Element): string => {
      const id = el.getAttribute('id');
      if (id) {
        try {
          const escaped = typeof CSS !== 'undefined' && typeof CSS.escape === 'function' ? CSS.escape(id) : id;
          const lbl = document.querySelector(`label[for="${escaped}"]`);
          if (lbl) {
            return cleanText(lbl.textContent, 120);
          }
        } catch {
          // Ignore malformed id CSS escapes.
        }
      }
      const parentLabel = el.closest('label');
      if (parentLabel) {
        return cleanText(parentLabel.textContent, 120);
      }
      return '';
    };

    const title = cleanText(document.title, 250);

    const headings: string[] = [];
    for (const h of document.querySelectorAll('h1, h2, h3')) {
      const txt = cleanText(h.textContent, 140);
      if (txt) {
        headings.push(txt);
      }
      if (headings.length >= 12) {
        break;
      }
    }

    const links: RawLinkData[] = [];
    for (const a of document.querySelectorAll('a[href]')) {
      const href = a.getAttribute('href') || '';
      if (!href.trim()) {
        continue;
      }
      links.push({
        href: href.trim(),
        text: cleanText(a.textContent, 120),
        ariaLabel: cleanText(a.getAttribute('aria-label'), 120),
        titleAttr: cleanText(a.getAttribute('title'), 120),
        id: cleanText(a.getAttribute('id'), 80),
        testId: cleanText(getTestId(a), 80),
        inNav: Boolean(a.closest('nav, header, [role="navigation"]')),
      });
      if (links.length >= maxLinks) {
        break;
      }
    }

    const forms: RawFormData[] = [];
    for (const f of document.querySelectorAll('form')) {
      const formFields: RawFieldData[] = [];
      for (const el of f.querySelectorAll('input, textarea, select')) {
        const tag = el.tagName.toLowerCase();
        const typeAttr = (el.getAttribute('type') || (tag === 'input' ? 'text' : tag)).toLowerCase();
        if (typeAttr === 'submit' || typeAttr === 'button' || typeAttr === 'reset' || typeAttr === 'image') {
          continue;
        }
        const labelText = getLabelFor(el);
        const ariaLabel = cleanText(el.getAttribute('aria-label'), 120);
        const placeholder = cleanText(el.getAttribute('placeholder'), 80);
        const minLenRaw = el.getAttribute('minlength');
        const maxLenRaw = el.getAttribute('maxlength');
        const minLen = minLenRaw !== null && /^\d+$/.test(minLenRaw) ? Number(minLenRaw) : null;
        const maxLen = maxLenRaw !== null && /^\d+$/.test(maxLenRaw) ? Number(maxLenRaw) : null;
        const optionsCount = tag === 'select' ? el.querySelectorAll('option').length : 0;

        formFields.push({
          tagName: tag,
          type: typeAttr,
          name: cleanText(el.getAttribute('name'), 80),
          id: cleanText(el.getAttribute('id'), 80),
          testId: cleanText(getTestId(el), 80),
          label: labelText,
          accessibleName: labelText || ariaLabel || placeholder || cleanText(el.getAttribute('name'), 80),
          ariaLabel,
          placeholder,
          required: el.hasAttribute('required') || el.getAttribute('aria-required') === 'true',
          minLength: minLen,
          maxLength: maxLen,
          min: cleanText(el.getAttribute('min'), 40),
          max: cleanText(el.getAttribute('max'), 40),
          step: cleanText(el.getAttribute('step'), 40),
          pattern: cleanText(el.getAttribute('pattern'), 120),
          readOnly: el.hasAttribute('readonly'),
          disabled: el.hasAttribute('disabled'),
          multiple: el.hasAttribute('multiple'),
          optionsCount,
        });
      }

      forms.push({
        id: cleanText(f.getAttribute('id'), 80),
        testId: cleanText(getTestId(f), 80),
        action: cleanText(f.getAttribute('action'), 200),
        method: (f.getAttribute('method') || 'GET').toUpperCase(),
        noValidate: f.hasAttribute('novalidate'),
        ariaLabel: cleanText(f.getAttribute('aria-label'), 120),
        fields: formFields,
      });
    }

    const controls: RawControlData[] = [];
    for (const el of document.querySelectorAll(
      'button, input[type="button"], input[type="submit"], input[type="reset"], [role="button"], [role="tab"], [role="menuitem"]',
    )) {
      const tag = el.tagName.toLowerCase();
      const parentForm = el.closest('form');
      const accessibleName = cleanText(
        el.getAttribute('aria-label') ||
          (el as HTMLInputElement).value ||
          el.textContent ||
          el.getAttribute('title'),
        120,
      );
      controls.push({
        tagName: tag,
        typeAttr: (el.getAttribute('type') || '').toLowerCase(),
        role: cleanText(el.getAttribute('role'), 40),
        accessibleName,
        id: cleanText(el.getAttribute('id'), 80),
        testId: cleanText(getTestId(el), 80),
        nameAttr: cleanText(el.getAttribute('name'), 80),
        href: cleanText(el.getAttribute('href'), 200),
        disabled: el.hasAttribute('disabled') || el.getAttribute('aria-disabled') === 'true',
        insideForm: Boolean(parentForm),
        formMethod: parentForm ? (parentForm.getAttribute('method') || 'GET').toUpperCase() : '',
      });
      if (controls.length >= maxControls) {
        break;
      }
    }

    const validationAlerts: Array<{ text: string; selector: string }> = [];
    for (const el of document.querySelectorAll('[role="alert"], .alert-error, [aria-invalid="true"]')) {
      const txt = cleanText(el.textContent, 200);
      if (!txt) {
        continue;
      }
      const tid = getTestId(el);
      const sel = tid ? `[data-testid="${tid}"]` : el.getAttribute('role') === 'alert' ? '[role="alert"]' : '.alert-error';
      validationAlerts.push({ text: txt, selector: sel });
    }

    const barriers: RawBarrierData[] = [];
    const captchaEl = document.querySelector(
      '[data-captcha-provider], .g-recaptcha, .h-captcha, .cf-turnstile, [data-sitekey], [data-testid="captcha-challenge"], [data-testid="mock-captcha"], [data-testid="captcha-blocked"]',
    );
    const mainElText = cleanText((document.querySelector('main')?.textContent || document.body?.innerText || ''), 4000).toLowerCase();
    const captchaTextSignal =
      mainElText.includes('verify you are human') ||
      mainElText.includes('challenge_required') ||
      mainElText.includes('i am not a robot') ||
      mainElText.includes('complete the captcha');

    if (captchaEl || captchaTextSignal) {
      const sels: string[] = [];
      if (captchaEl) {
        const tid = getTestId(captchaEl);
        if (tid) {
          sels.push(`[data-testid="${tid}"]`);
        }
        if (captchaEl.classList.contains('g-recaptcha')) {
          sels.push('.g-recaptcha');
        }
        if (captchaEl.hasAttribute('data-captcha-provider')) {
          sels.push(`[data-captcha-provider="${captchaEl.getAttribute('data-captcha-provider')}"]`);
        }
      }
      const pageMarker = document.querySelector('[data-testid="mock-captcha"]');
      if (pageMarker) {
        sels.push('[data-testid="mock-captcha"]');
      }
      barriers.push({
        kind: 'captcha',
        reason: 'CAPTCHA or anti-bot verification barrier detected; automated bypass is prohibited',
        selectors: sels.length > 0 ? sels : ['form'],
      });
    }

    const consentEl = document.querySelector(
      '[id*="cookie-consent"], [class*="cookie-banner"], [data-testid*="consent"]',
    );
    if (consentEl) {
      const cTid = getTestId(consentEl);
      barriers.push({
        kind: 'consent',
        reason: 'Consent or cookie banner detected on page',
        selectors: cTid ? [`[data-testid="${cTid}"]`] : ['[role="dialog"]'],
      });
    }

    return {
      title,
      headings,
      links,
      forms,
      controls,
      validationAlerts,
      barriers,
    };
  }, { maxControls: maxControlsLimit, maxLinks: maxLinksLimit });

  const observedAt = new Date().toISOString();
  const safeTitle = redactor.redact(rawDom.title, 250);
  const safeLandedUrl = redactor.redact(landedUrl, 4096);
  const safeRequestedUrl = redactor.redact(requestedUrl, 4096);
  const observations: ExplorationObservation[] = [];

  // Normalize discovered links safely and preserve order.
  const discoveredLinks: DiscoveredLink[] = [];
  const seenLinkOnPage = new Set<string>();
  for (const link of rawDom.links) {
    const norm = normalizeCrawlURL(link.href, landedUrl, redactor, stripAllQueryParams);
    if (!norm || seenLinkOnPage.has(norm.dedupKey)) {
      continue;
    }
    seenLinkOnPage.add(norm.dedupKey);
    const accName = redactor.redact(link.ariaLabel || link.text || link.titleAttr, 120);
    const selectors = buildElementSelectorCandidates({
      role: 'link',
      accessibleName: accName,
      testId: link.testId,
      id: link.id,
      tagName: 'a',
      hrefAttr: link.href,
    });
    discoveredLinks.push({
      rawHref: link.href,
      normalizedUrl: norm.canonicalUrl,
      dedupKey: norm.dedupKey,
      accessibleName: accName,
      selectors,
    });
  }

  // Primary route observation for the requested/landed page.
  const routeSelectors = await prioritizeVerifiedLocator(
    page,
    dedupeStrings(
      [
        rawDom.headings.length > 0 ? `role=heading[name="${escapeSelectorLiteral(rawDom.headings[0].slice(0, 80))}"]` : '',
        'main',
        'h1',
        'body',
      ],
      4,
    ),
  );

  const safeHeadings = rawDom.headings.map((h) => redactor.redact(h, 120)).slice(0, 6);
  observations.push({
    observation_type: 'route',
    observed_url: safeLandedUrl,
    page_title: safeTitle,
    dom_selector_candidates: routeSelectors,
    form_fields: [],
    observation_notes: redactor.redact(
      `element_type=page; http_status=${httpStatus}; depth=${depth}; headings=${JSON.stringify(safeHeadings)}; links=${discoveredLinks.length}; forms=${rawDom.forms.length}; controls=${rawDom.controls.length}`,
      2000,
    ),
    observed_at: observedAt,
    ...(screenshotRelPath ? { screenshot_relative_path: screenshotRelPath } : {}),
  });

  // Record global/page navigation links (deduped across pages by normalized target URL so header links don't bloat observations).
  for (const link of discoveredLinks) {
    if (includeNavTargetKeys.has(link.dedupKey)) {
      continue;
    }
    includeNavTargetKeys.add(link.dedupKey);
    const verifiedLinkSelectors =
      discoveredLinks.indexOf(link) < 10
        ? await prioritizeVerifiedLocator(page, link.selectors)
        : link.selectors;
    observations.push({
      observation_type: 'nav',
      observed_url: safeLandedUrl,
      page_title: safeTitle,
      dom_selector_candidates: verifiedLinkSelectors,
      form_fields: [],
      observation_notes: redactor.redact(
        `element_type=link; accessible_name=${JSON.stringify(link.accessibleName)}; target_url=${link.normalizedUrl}`,
        1000,
      ),
      observed_at: observedAt,
      ...(screenshotRelPath ? { screenshot_relative_path: screenshotRelPath } : {}),
    });
  }

  // Inspect forms, fields, auth_flow / register_flow indicators, and observable HTML validations without submitting.
  let formsDetectedOnPage = 0;
  if (!opts.skipDuplicateFormInspection) {
    for (const form of rawDom.forms) {
    formsDetectedOnPage++;
    const formSelectors = await prioritizeVerifiedLocator(
      page,
      buildElementSelectorCandidates({
        role: 'form',
        accessibleName: form.ariaLabel,
        testId: form.testId,
        id: form.id,
        tagName: 'form',
        actionAttr: form.action,
      }),
    );

    const mappedFields: InspectedFieldMeta[] = [];
    const validationSummary: string[] = [];

    for (const f of form.fields) {
      const fSelectors = buildElementSelectorCandidates({
        role: mapElementType(f) === 'checkbox' ? 'checkbox' : mapElementType(f) === 'radio' ? 'radio' : mapElementType(f) === 'select' ? 'combobox' : 'textbox',
        accessibleName: f.accessibleName,
        label: f.label,
        testId: f.testId,
        id: f.id,
        tagName: f.tagName,
        nameAttr: f.name,
        typeAttr: f.type,
      });

      const meta: InspectedFieldMeta = {
        element_type: mapElementType(f),
        name: redactor.redact(f.name, 80),
        type: f.type,
        ...(f.label ? { label: redactor.redact(f.label, 120) } : {}),
        ...(f.accessibleName ? { accessible_name: redactor.redact(f.accessibleName, 120) } : {}),
        required: f.required,
        ...(f.minLength !== null ? { minlength: f.minLength } : {}),
        ...(f.maxLength !== null ? { maxlength: f.maxLength } : {}),
        ...(f.min ? { min: redactor.redact(f.min, 40) } : {}),
        ...(f.max ? { max: redactor.redact(f.max, 40) } : {}),
        ...(f.step ? { step: redactor.redact(f.step, 40) } : {}),
        ...(f.pattern ? { pattern: redactor.redact(f.pattern, 120) } : {}),
        ...(f.readOnly ? { readonly: true } : {}),
        ...(f.disabled ? { disabled: true } : {}),
        ...(f.multiple ? { multiple: true } : {}),
        ...(f.tagName === 'select' ? { options_count: f.optionsCount } : {}),
        selectors: fSelectors,
      };
      mappedFields.push(meta);

      const rules: string[] = [];
      if (f.required) rules.push('required');
      if (['email', 'url', 'number', 'password', 'tel', 'date'].includes(f.type)) rules.push(`type=${f.type}`);
      if (f.minLength !== null) rules.push(`minlength=${f.minLength}`);
      if (f.maxLength !== null) rules.push(`maxlength=${f.maxLength}`);
      if (f.min) rules.push(`min=${f.min}`);
      if (f.max) rules.push(`max=${f.max}`);
      if (f.pattern) rules.push(`pattern`);
      if (rules.length > 0) {
        validationSummary.push(`${meta.name || meta.type}: [${rules.join(', ')}]`);
      }
    }

    const formNote = redactor.redact(
      `element_type=form; method=${form.method}; action=${form.action || '(current)'}; novalidate=${form.noValidate}; fields=${mappedFields.length}; inspected_without_submit=true`,
      1500,
    );

    observations.push({
      observation_type: 'form',
      observed_url: safeLandedUrl,
      page_title: safeTitle,
      dom_selector_candidates: formSelectors,
      form_fields: mappedFields,
      observation_notes: formNote,
      observed_at: observedAt,
      ...(screenshotRelPath ? { screenshot_relative_path: screenshotRelPath } : {}),
    });

    const flowKind = classifyFormKind(landedUrl, form, rawDom.headings);
    if (flowKind === 'auth_flow' || flowKind === 'register_flow') {
      observations.push({
        observation_type: flowKind,
        observed_url: safeLandedUrl,
        page_title: safeTitle,
        dom_selector_candidates: formSelectors,
        form_fields: mappedFields,
        observation_notes: redactor.redact(
          `element_type=form; flow=${flowKind}; action=${form.action || '(current)'}; fields=${mappedFields.map((x) => `${x.name}:${x.type}`).join(', ')}; not_submitted=true`,
          1500,
        ),
        observed_at: observedAt,
        ...(screenshotRelPath ? { screenshot_relative_path: screenshotRelPath } : {}),
      });
    }

    if (form.noValidate || validationSummary.length > 0 || rawDom.validationAlerts.length > 0) {
      const alertNotes = rawDom.validationAlerts.map((a) => redactor.redact(a.text, 120));
      observations.push({
        observation_type: 'validation',
        observed_url: safeLandedUrl,
        page_title: safeTitle,
        dom_selector_candidates: dedupeStrings([
          ...formSelectors,
          ...rawDom.validationAlerts.map((a) => a.selector),
        ]),
        form_fields: mappedFields.filter(
          (mf) => mf.required || ['email', 'url', 'number', 'password'].includes(mf.type) || mf.minlength !== undefined || mf.pattern !== undefined,
        ),
        observation_notes: redactor.redact(
          `element_type=validation; novalidate=${form.noValidate}; field_constraints=[${validationSummary.join('; ')}]${alertNotes.length ? `; alerts=${JSON.stringify(alertNotes)}` : ''}`,
          1500,
        ),
        observed_at: observedAt,
        ...(screenshotRelPath ? { screenshot_relative_path: screenshotRelPath } : {}),
      });
    }
    }

    // Interactive controls (buttons, tabs, menuitems) inspected non-destructively.
    for (let i = 0; i < rawDom.controls.length; i++) {
      const ctrl = rawDom.controls[i];
      const accName = redactor.redact(ctrl.accessibleName, 120);
      const baseSelectors = buildElementSelectorCandidates({
        role: mapControlRole(ctrl),
        accessibleName: accName,
        testId: ctrl.testId,
        id: ctrl.id,
        tagName: ctrl.tagName,
        nameAttr: ctrl.nameAttr,
        typeAttr: ctrl.typeAttr,
        hrefAttr: ctrl.href,
      });
      const verifiedSelectors = i < 6 ? await prioritizeVerifiedLocator(page, baseSelectors) : baseSelectors;
      const risk = assessInteractiveControlRisk({
        tagName: ctrl.tagName,
        typeAttr: ctrl.typeAttr,
        roleAttr: ctrl.role,
        accessibleName: accName,
        href: ctrl.href,
        insideForm: ctrl.insideForm,
        formMethod: ctrl.formMethod,
      });

      observations.push({
        observation_type: 'interactive_element',
        observed_url: safeLandedUrl,
        page_title: safeTitle,
        dom_selector_candidates: verifiedSelectors,
        form_fields: [],
        observation_notes: redactor.redact(
          `element_type=${ctrl.tagName === 'input' ? `input[${ctrl.typeAttr || 'button'}]` : ctrl.role || ctrl.tagName}; accessible_name=${JSON.stringify(accName)}; disabled=${ctrl.disabled}; activated=false; safety=${risk.potentiallyStateChanging ? `skipped_state_changing(${risk.reason})` : risk.reason}`,
          1000,
        ),
        observed_at: observedAt,
        ...(screenshotRelPath ? { screenshot_relative_path: screenshotRelPath } : {}),
      });
    }
  }

  // Detect barriers: authentication redirect, HTTP 401/403/429/404/5xx, CAPTCHA, consent banners.
  let hasBlockingRootBarrier = false;
  let rootBarrierReason: string | null = null;

  const reqNorm = normalizeCrawlURL(requestedUrl, requestedUrl, redactor, true);
  const landedNorm = normalizeCrawlURL(landedUrl, landedUrl, redactor, true);
  const redirectedToAuth =
    Boolean(reqNorm && landedNorm && reqNorm.pathname !== landedNorm.pathname) &&
    (/\/(login|signin|sign-in|auth)\b/i.test(landedNorm?.pathname || '') || landedUrl.includes('expired=1'));

  if (redirectedToAuth) {
    const authSelectors = rawDom.forms.length > 0
      ? buildElementSelectorCandidates({
          testId: rawDom.forms[0].testId,
          id: rawDom.forms[0].id,
          tagName: 'form',
          actionAttr: rawDom.forms[0].action,
        })
      : ['form'];
    const note = `Authentication barrier: navigating ${safeRequestedUrl} redirected unauthenticated session to ${safeLandedUrl}`;
    observations.push({
      observation_type: 'barrier',
      observed_url: safeRequestedUrl,
      page_title: safeTitle,
      dom_selector_candidates: authSelectors,
      form_fields: [],
      observation_notes: redactor.redact(note, 1000),
      observed_at: observedAt,
      ...(screenshotRelPath ? { screenshot_relative_path: screenshotRelPath } : {}),
    });
    if (depth === 0 && discoveredLinks.length === 0) {
      hasBlockingRootBarrier = true;
      rootBarrierReason = note;
    }
  }

  if (httpStatus === 401 || httpStatus === 403 || httpStatus === 429 || httpStatus >= 400) {
    const note = `HTTP ${httpStatus} exploration barrier encountered on ${safeLandedUrl}`;
    observations.push({
      observation_type: 'barrier',
      observed_url: safeLandedUrl,
      page_title: safeTitle,
      dom_selector_candidates: ['body'],
      form_fields: [],
      observation_notes: redactor.redact(note, 1000),
      observed_at: observedAt,
      ...(screenshotRelPath ? { screenshot_relative_path: screenshotRelPath } : {}),
    });
    if (depth === 0 && (httpStatus === 401 || httpStatus === 403 || httpStatus === 429)) {
      hasBlockingRootBarrier = true;
      rootBarrierReason = note;
    }
  }

  for (const b of rawDom.barriers) {
    observations.push({
      observation_type: 'barrier',
      observed_url: safeLandedUrl,
      page_title: safeTitle,
      dom_selector_candidates: dedupeStrings(b.selectors, 5),
      form_fields: [],
      observation_notes: redactor.redact(`element_type=barrier; kind=${b.kind}; ${b.reason}`, 1000),
      observed_at: observedAt,
      ...(screenshotRelPath ? { screenshot_relative_path: screenshotRelPath } : {}),
    });
    // If entry target itself is a CAPTCHA barrier with no bypassable sub-navigation, surface BLOCKED status cleanly.
    if (depth === 0 && b.kind === 'captcha') {
      hasBlockingRootBarrier = true;
      rootBarrierReason = b.reason;
    }
  }

  return {
    title: safeTitle,
    headings: safeHeadings,
    discoveredLinks,
    formsCount: formsDetectedOnPage,
    observations,
    hasBlockingRootBarrier,
    rootBarrierReason,
  };
}

// --- E6-T02b-B2: Comprehensive DOM + Accessibility Tree Page Inspection ---

export interface ComprehensivePageInspectionOptions {
  canonicalUrl: string;
  normalizedPath: string;
  authorizedOrigin: string;
  maxElementsPerPage: number;
  maxDomSnapshotBytes: number;
  maxAxTreeBytes: number;
  redactor: SecretRedactor;
}

export interface ComprehensivePageInspectionResult {
  title: string;
  domCandidates: ElementIdentityCandidate[];
  axCandidates: ElementIdentityCandidate[];
  discoveredLinkUrls: string[];
  activeTabIds: string[];
  openDialogNames: string[];
  expandedAccordionIds: string[];
  hasCaptcha: boolean;
  hasOtpWall: boolean;
  isPartial: boolean;
  partialReasonCode: PagePartialReasonCode | null;
  partialReasonDetail: string | null;
  domBytesEstimate: number;
  axBytesEstimate: number;
}

const INTERACTIVE_AX_ROLES = new Set([
  'button',
  'link',
  'textbox',
  'searchbox',
  'combobox',
  'listbox',
  'checkbox',
  'radio',
  'switch',
  'tab',
  'menuitem',
  'menuitemcheckbox',
  'menuitemradio',
  'slider',
  'spinbutton',
]);

function mapAxRoleToElementType(role: string): string {
  switch (role) {
    case 'textbox':
      return 'input';
    case 'searchbox':
      return 'search';
    case 'combobox':
    case 'listbox':
      return 'select';
    case 'menuitem':
    case 'menuitemcheckbox':
    case 'menuitemradio':
      return 'button';
    case 'switch':
      return 'checkbox';
    case 'spinbutton':
      return 'input';
    case 'slider':
      return 'custom_interactive';
    default:
      return role;
  }
}

function walkAriaSnapshotNode(
  node: unknown,
  normalizedPath: string,
  out: ElementIdentityCandidate[],
  maxNodes: number,
  landmark: string,
  framePath: string,
): void {
  if (out.length >= maxNodes || node === null || node === undefined) {
    return;
  }
  if (Array.isArray(node)) {
    for (const child of node) {
      walkAriaSnapshotNode(child, normalizedPath, out, maxNodes, landmark, framePath);
      if (out.length >= maxNodes) return;
    }
    return;
  }
  if (typeof node === 'string') {
    return;
  }
  if (typeof node !== 'object') {
    return;
  }

  const obj = node as Record<string, unknown>;
  const roleRaw = typeof obj.role === 'string' ? obj.role.toLowerCase().trim() : '';
  const nameRaw = typeof obj.name === 'string' ? obj.name.trim() : '';
  const nextLandmark = ['main', 'navigation', 'nav', 'header', 'banner', 'footer', 'contentinfo', 'dialog', 'region', 'form'].includes(roleRaw)
    ? roleRaw
    : landmark;

  if (roleRaw && INTERACTIVE_AX_ROLES.has(roleRaw)) {
    const elementType = mapAxRoleToElementType(roleRaw);
    const disabled = obj.disabled === true;
    const expanded = typeof obj.expanded === 'boolean' ? String(obj.expanded) : undefined;
    out.push({
      normalizedPath,
      framePath,
      shadowHostChain: '',
      parentLandmark: nextLandmark,
      elementType,
      role: roleRaw,
      accessibleName: nameRaw.slice(0, 160),
      discoverySource: 'ax_tree',
      isVisible: true,
      isEnabled: !disabled,
      ariaExpanded: expanded,
      locatorStrategy: nameRaw
        ? `role=${roleRaw}[name="${escapeSelectorLiteral(nameRaw.slice(0, 80))}"]`
        : `role=${roleRaw}`,
      locatorFallbacks: [],
    });
  }

  if (Array.isArray(obj.children)) {
    for (const child of obj.children) {
      walkAriaSnapshotNode(child, normalizedPath, out, maxNodes, nextLandmark, framePath);
      if (out.length >= maxNodes) return;
    }
  }
}

/**
 * Inspects a rendered page using BOTH DOM (including open Shadow DOM + iframe metadata)
 * and Playwright's Accessibility Tree (ariaSnapshotJSON).
 * Never mutates target state, never exceeds configured element/byte budgets silently,
 * and never enters cross-origin iframes.
 */
export async function inspectComprehensivePage(
  page: Page,
  opts: ComprehensivePageInspectionOptions,
): Promise<ComprehensivePageInspectionResult> {
  const {
    canonicalUrl,
    normalizedPath,
    authorizedOrigin,
    maxElementsPerPage,
    maxDomSnapshotBytes,
    maxAxTreeBytes,
    redactor,
  } = opts;

  const domResult = await page.evaluate(
    ({ normPath, authOrigin, maxEls, maxDomBytes }) => {
      const cleanText = (s: string | null | undefined, max = 160): string =>
        (s || '').replace(/\s+/g, ' ').trim().slice(0, max);

      const getTestId = (el: Element): string =>
        el.getAttribute('data-testid') ||
        el.getAttribute('data-test-id') ||
        el.getAttribute('data-test') ||
        el.getAttribute('data-qa') ||
        '';

      const getDomainKey = (el: Element): string => {
        const attrs = ['data-item-id', 'data-sentriq-id', 'data-product-id', 'data-row-key', 'data-entity-id'];
        for (const attr of attrs) {
          const val = (el.getAttribute(attr) || '').trim();
          if (val) return `${attr}=${val}`;
        }
        return '';
      };

      const getLandmark = (el: Element): string => {
        const lm = el.closest('main, nav, header, footer, aside, [role="dialog"], [role="main"], [role="navigation"], [role="region"], form');
        if (!lm) return 'document';
        const r = lm.getAttribute('role');
        if (r) return r.toLowerCase();
        return lm.tagName.toLowerCase();
      };

      const getLabelFor = (el: Element, root: Document | ShadowRoot): string => {
        const id = el.getAttribute('id');
        if (id) {
          try {
            const escaped = typeof CSS !== 'undefined' && typeof CSS.escape === 'function' ? CSS.escape(id) : id;
            const lbl = root.querySelector(`label[for="${escaped}"]`);
            if (lbl) return cleanText(lbl.textContent, 120);
          } catch {
            // ignore bad CSS id
          }
        }
        const parentLbl = el.closest('label');
        if (parentLbl) return cleanText(parentLbl.textContent, 120);
        return '';
      };

      const isElVisible = (el: Element): boolean => {
        if ((el as HTMLElement).hidden) return false;
        const style = window.getComputedStyle(el);
        if (style.display === 'none' || style.visibility === 'hidden' || Number(style.opacity) === 0) {
          return false;
        }
        if (el.getAttribute('aria-hidden') === 'true') {
          return false;
        }
        const rect = el.getBoundingClientRect();
        return rect.width > 0 || rect.height > 0;
      };

      const isElEnabled = (el: Element): boolean => {
        if (el.hasAttribute('disabled')) return false;
        if (el.getAttribute('aria-disabled') === 'true') return false;
        return true;
      };

      const buildCssPath = (el: Element): string => {
        const parts: string[] = [];
        let cur: Element | null = el;
        let depth = 0;
        while (cur && cur.nodeType === 1 && depth < 6) {
          let seg = cur.tagName.toLowerCase();
          const parent: Element | null = cur.parentElement;
          if (parent) {
            const sameTag = Array.from(parent.children).filter((c) => c.tagName === cur!.tagName);
            if (sameTag.length > 1) {
              seg += `:nth-of-type(${sameTag.indexOf(cur) + 1})`;
            }
          }
          parts.unshift(seg);
          cur = parent;
          depth++;
        }
        return parts.join('>');
      };

      const classifyElementTypeAndRole = (el: Element): { elementType: string; role: string; isFormSubmit: boolean } => {
        const tag = el.tagName.toLowerCase();
        const typeAttr = (el.getAttribute('type') || '').toLowerCase();
        const roleAttr = (el.getAttribute('role') || '').toLowerCase();
        const hasPopup = (el.getAttribute('aria-haspopup') || '').toLowerCase();
        const ariaExpanded = el.getAttribute('aria-expanded');

        if (tag === 'iframe') {
          return { elementType: 'custom_interactive', role: 'iframe', isFormSubmit: false };
        }
        if (tag === 'a') {
          return { elementType: 'link', role: roleAttr || 'link', isFormSubmit: false };
        }
        if (tag === 'select') {
          return { elementType: 'select', role: roleAttr || 'combobox', isFormSubmit: false };
        }
        if (tag === 'textarea') {
          return { elementType: 'input', role: roleAttr || 'textbox', isFormSubmit: false };
        }
        if (tag === 'summary') {
          return { elementType: 'accordion', role: roleAttr || 'button', isFormSubmit: false };
        }
        if (tag === 'input') {
          if (typeAttr === 'password') return { elementType: 'password', role: roleAttr || 'textbox', isFormSubmit: false };
          if (typeAttr === 'checkbox') return { elementType: 'checkbox', role: roleAttr || 'checkbox', isFormSubmit: false };
          if (typeAttr === 'radio') return { elementType: 'radio', role: roleAttr || 'radio', isFormSubmit: false };
          if (typeAttr === 'file') return { elementType: 'file_upload', role: roleAttr || 'button', isFormSubmit: false };
          if (typeAttr === 'date' || typeAttr === 'datetime-local' || typeAttr === 'time') {
            return { elementType: 'date_picker', role: roleAttr || 'textbox', isFormSubmit: false };
          }
          if (typeAttr === 'search') return { elementType: 'search', role: roleAttr || 'searchbox', isFormSubmit: false };
          if (typeAttr === 'submit') return { elementType: 'button', role: roleAttr || 'button', isFormSubmit: true };
          if (typeAttr === 'button' || typeAttr === 'reset') {
            return { elementType: 'button', role: roleAttr || 'button', isFormSubmit: false };
          }
          return { elementType: 'input', role: roleAttr || 'textbox', isFormSubmit: false };
        }
        if (roleAttr === 'tab') {
          return { elementType: 'tab', role: 'tab', isFormSubmit: false };
        }
        if (hasPopup === 'dialog' || el.hasAttribute('data-modal-trigger')) {
          return { elementType: 'modal_trigger', role: roleAttr || 'button', isFormSubmit: false };
        }
        if (ariaExpanded !== null && !el.closest('nav') && (el.hasAttribute('aria-controls') || el.getAttribute('data-accordion') !== null || (getTestId(el) || '').toLowerCase().includes('accordion'))) {
          return { elementType: 'accordion', role: roleAttr || 'button', isFormSubmit: false };
        }
        if (tag === 'button' || roleAttr === 'button' || roleAttr === 'menuitem') {
          const isSubmit = tag === 'button' && typeAttr === 'submit';
          return { elementType: 'button', role: roleAttr || 'button', isFormSubmit: isSubmit };
        }
        if (el.hasAttribute('data-tooltip') || (el.hasAttribute('aria-describedby') && el.getAttribute('tabindex') === '0')) {
          return { elementType: 'tooltip_trigger', role: roleAttr || 'button', isFormSubmit: false };
        }
        if (roleAttr === 'checkbox' || roleAttr === 'switch') {
          return { elementType: 'checkbox', role: roleAttr, isFormSubmit: false };
        }
        if (roleAttr === 'radio') {
          return { elementType: 'radio', role: 'radio', isFormSubmit: false };
        }
        if (roleAttr === 'combobox' || roleAttr === 'listbox') {
          return { elementType: 'select', role: roleAttr, isFormSubmit: false };
        }
        return { elementType: 'custom_interactive', role: roleAttr || 'generic', isFormSubmit: false };
      };

      const INTERACTIVE_SELECTOR = [
        'a[href]',
        'button',
        'input:not([type="hidden"])',
        'textarea',
        'select',
        'summary',
        'iframe[src]',
        '[role="button"]',
        '[role="link"]',
        '[role="tab"]',
        '[role="menuitem"]',
        '[role="checkbox"]',
        '[role="radio"]',
        '[role="combobox"]',
        '[role="switch"]',
        '[role="slider"]',
        '[role="searchbox"]',
        '[aria-expanded]',
        '[aria-haspopup]',
        '[data-tooltip][tabindex]',
        '[tabindex="0"]',
      ].join(',');

      const candidates: Array<{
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
        hrefRaw?: string;
        cssPath?: string;
        isVisible: boolean;
        isEnabled: boolean;
        isFormSubmit: boolean;
        insideForm: boolean;
        formMethod: string;
        ariaExpanded?: string;
        hasPopup?: string;
        tagName: string;
        locatorStrategy: string;
        locatorFallbacks: string[];
      }> = [];

      const linkUrls: string[] = [];
      let approxBytes = 0;
      let isPartial = false;
      let partialReasonCode: 'PAGE_ELEMENTS_LIMIT' | 'DOM_SNAPSHOT_LIMIT' | null = null;
      let partialReasonDetail: string | null = null;

      const activeTabIds: string[] = [];
      const openDialogNames: string[] = [];
      const expandedAccordionIds: string[] = [];

      for (const tab of document.querySelectorAll('[role="tab"][aria-selected="true"]')) {
        activeTabIds.push(cleanText(tab.getAttribute('id') || tab.textContent, 64));
      }
      for (const dlg of document.querySelectorAll('[role="dialog"], dialog[open]')) {
        if (isElVisible(dlg)) {
          openDialogNames.push(cleanText(dlg.getAttribute('aria-label') || dlg.getAttribute('id') || 'dialog', 64));
        }
      }
      for (const acc of document.querySelectorAll('[aria-expanded="true"]')) {
        expandedAccordionIds.push(cleanText(acc.getAttribute('id') || getTestId(acc) || acc.textContent, 64));
      }

      const escapeLit = (v: string): string => v.replace(/\\/g, '\\\\').replace(/"/g, '\\"');

      const walkRoot = (root: Document | ShadowRoot, shadowHostChain: string): void => {
        if (isPartial) return;
        const matched = root.querySelectorAll(INTERACTIVE_SELECTOR);
        for (const el of matched) {
          if (candidates.length >= maxEls) {
            isPartial = true;
            partialReasonCode = 'PAGE_ELEMENTS_LIMIT';
            partialReasonDetail = `page exceeded maxElementsPerPage=${maxEls}`;
            return;
          }
          if (approxBytes >= maxDomBytes) {
            isPartial = true;
            partialReasonCode = 'DOM_SNAPSHOT_LIMIT';
            partialReasonDetail = `page DOM inspection payload exceeded maxDomSnapshotBytes=${maxDomBytes}`;
            return;
          }

          const tag = el.tagName.toLowerCase();
          // Skip purely decorative aria-hidden elements unless they are disabled/hidden test controls or form inputs.
          if (el.getAttribute('aria-hidden') === 'true' && tag !== 'button' && tag !== 'input' && tag !== 'a' && !getTestId(el)) {
            continue;
          }

          let framePath = 'main';
          let hrefRaw = '';
          if (tag === 'iframe') {
            const src = (el.getAttribute('src') || '').trim();
            hrefRaw = src;
            try {
              const u = new URL(src, window.location.href);
              if (u.origin !== authOrigin) {
                framePath = `cross-origin:${u.origin}`;
              } else {
                framePath = `iframe:${u.pathname}`;
              }
            } catch {
              framePath = 'cross-origin:invalid';
            }
          } else if (tag === 'a') {
            hrefRaw = (el.getAttribute('href') || '').trim();
            if (hrefRaw) {
              linkUrls.push(hrefRaw);
            }
          }

          const { elementType, role, isFormSubmit } = classifyElementTypeAndRole(el);
          const testId = cleanText(getTestId(el), 80);
          const domainKey = cleanText(getDomainKey(el), 120);
          const idAttr = cleanText(el.getAttribute('id'), 80);
          const nameAttr = cleanText(el.getAttribute('name'), 80);
          const inputType = tag === 'input' ? (el.getAttribute('type') || 'text').toLowerCase() : undefined;
          const labelTxt = getLabelFor(el, root);
          const accessibleName = cleanText(
            el.getAttribute('aria-label') ||
              labelTxt ||
              (tag === 'input' ? (el as HTMLInputElement).placeholder || (el as HTMLInputElement).value : el.textContent) ||
              el.getAttribute('title'),
            160,
          );

          const fallbacks: string[] = [];
          if (testId) fallbacks.push(`[data-testid="${escapeLit(testId)}"]`);
          if (role && accessibleName) fallbacks.push(`role=${role}[name="${escapeLit(accessibleName.slice(0, 80))}"]`);
          if (nameAttr) fallbacks.push(`${tag}[name="${escapeLit(nameAttr)}"]`);
          if (hrefRaw && tag === 'a') fallbacks.push(`a[href="${escapeLit(hrefRaw.slice(0, 140))}"]`);
          const primaryLocator = fallbacks[0] || buildCssPath(el);

          const parentForm = el.closest('form');
          const rec = {
            normalizedPath: normPath,
            framePath,
            shadowHostChain,
            parentLandmark: getLandmark(el),
            elementType,
            role,
            accessibleName,
            ...(domainKey ? { domainKey } : {}),
            ...(testId ? { testId } : {}),
            ...(idAttr ? { idAttr } : {}),
            ...(nameAttr ? { nameAttr } : {}),
            ...(inputType ? { inputType } : {}),
            ...(hrefRaw ? { hrefRaw, canonicalHref: hrefRaw } : {}),
            cssPath: buildCssPath(el),
            isVisible: isElVisible(el),
            isEnabled: isElEnabled(el),
            isFormSubmit,
            insideForm: Boolean(parentForm),
            formMethod: parentForm ? (parentForm.getAttribute('method') || 'GET').toUpperCase() : '',
            ...(el.getAttribute('aria-expanded') !== null ? { ariaExpanded: el.getAttribute('aria-expanded') || '' } : {}),
            ...(el.getAttribute('aria-haspopup') !== null ? { hasPopup: el.getAttribute('aria-haspopup') || '' } : {}),
            tagName: tag,
            locatorStrategy: primaryLocator,
            locatorFallbacks: fallbacks.slice(1, 5),
          };
          approxBytes += JSON.stringify(rec).length;
          candidates.push(rec);
        }

        // Recurse into open Shadow DOM hosts within this root.
        for (const host of root.querySelectorAll('*')) {
          if (host.shadowRoot) {
            const hostLabel = cleanText(host.getAttribute('data-testid') || host.getAttribute('id') || host.tagName.toLowerCase(), 64);
            const nextChain = shadowHostChain ? `${shadowHostChain}>>${hostLabel}` : hostLabel;
            walkRoot(host.shadowRoot, nextChain);
            if (isPartial) return;
          }
        }
      };

      walkRoot(document, '');

      const hasCaptcha = Boolean(
        document.querySelector(
          '[data-captcha-provider], .g-recaptcha, .h-captcha, .cf-turnstile, [data-sitekey], [data-testid="captcha-challenge"], [data-testid="mock-captcha"], [data-testid="captcha-blocked"]',
        ),
      );
      const bodyLower = cleanText(document.body?.innerText || '', 3000).toLowerCase();
      const hasOtpWall =
        bodyLower.includes('enter verification code') ||
        bodyLower.includes('one-time password') ||
        Boolean(document.querySelector('input[autocomplete="one-time-code"]'));

      return {
        title: cleanText(document.title, 250),
        candidates,
        linkUrls,
        activeTabIds,
        openDialogNames,
        expandedAccordionIds,
        hasCaptcha,
        hasOtpWall,
        isPartial,
        partialReasonCode,
        partialReasonDetail,
        approxBytes,
      };
    },
    {
      normPath: normalizedPath,
      authOrigin: authorizedOrigin,
      maxEls: maxElementsPerPage,
      maxDomBytes: maxDomSnapshotBytes,
    },
  );

  // Extract Accessibility Tree candidates using Playwright 1.65.2 structured ariaSnapshotJSON().
  const axCandidates: ElementIdentityCandidate[] = [];
  let axBytesEstimate = 0;
  let isPartial = domResult.isPartial;
  let partialReasonCode: PagePartialReasonCode | null = domResult.partialReasonCode;
  let partialReasonDetail: string | null = domResult.partialReasonDetail;

  try {
    if (typeof (page as unknown as { ariaSnapshotJSON?: unknown }).ariaSnapshotJSON === 'function') {
      const snap = await page.ariaSnapshotJSON({ mode: 'default' });
      const rawJson = JSON.stringify(snap ?? {});
      axBytesEstimate = Buffer.byteLength(rawJson, 'utf8');
      if (axBytesEstimate > maxAxTreeBytes) {
        isPartial = true;
        if (!partialReasonCode) {
          partialReasonCode = 'AX_TREE_LIMIT';
          partialReasonDetail = `accessibility tree (${axBytesEstimate} bytes) exceeded maxAxTreeBytes=${maxAxTreeBytes}`;
        }
      } else {
        walkAriaSnapshotNode(snap, normalizedPath, axCandidates, maxElementsPerPage, 'document', 'main');
      }
    }
  } catch {
    // Non-fatal: DOM candidates remain intact if AX snapshot API is unavailable or times out.
  }

  const domCandidates: ElementIdentityCandidate[] = domResult.candidates.map((c) => ({
    ...c,
    accessibleName: redactor.redact(c.accessibleName, 160),
    discoverySource: 'dom' as const,
  }));

  // Suppress unused variable warning for canonicalUrl if needed by future extensions.
  void canonicalUrl;

  return {
    title: redactor.redact(domResult.title, 250),
    domCandidates,
    axCandidates: axCandidates.map((c) => ({
      ...c,
      accessibleName: redactor.redact(c.accessibleName, 160),
    })),
    discoveredLinkUrls: domResult.linkUrls,
    activeTabIds: domResult.activeTabIds,
    openDialogNames: domResult.openDialogNames,
    expandedAccordionIds: domResult.expandedAccordionIds,
    hasCaptcha: domResult.hasCaptcha,
    hasOtpWall: domResult.hasOtpWall,
    isPartial,
    partialReasonCode,
    partialReasonDetail,
    domBytesEstimate: domResult.approxBytes,
    axBytesEstimate,
  };
}
