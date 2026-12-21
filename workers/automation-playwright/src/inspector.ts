import type { Page } from 'playwright-core';
import type { ExplorationObservation } from './types';
import type { SecretRedactor } from './redactor';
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

  const rawDom: RawDomInspection = await page.evaluate(() => {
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
      if (links.length >= 200) {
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
      if (controls.length >= 60) {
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
  });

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
