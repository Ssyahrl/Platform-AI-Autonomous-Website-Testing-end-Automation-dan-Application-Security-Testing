const DESTRUCTIVE_ACTION_PATTERN =
  /\b(delete|remove|destroy|drop|purge|erase|wipe|reset|submit|register|sign\s*up|create\s*account|sign\s*in|log\s*in|login|sign\s*out|log\s*out|logout|buy|pay|purchase|checkout|place\s*order|confirm|save|update|upload|download|attempt\s*verification|verify|send)\b/i;

export interface ControlRiskAssessment {
  potentiallyStateChanging: boolean;
  reason: string;
}

/**
 * Classifies whether activating an interactive UI control could submit a form or mutate remote state.
 * During Safe Exploration, state-changing controls are recorded as observations WITHOUT clicking them.
 */
export function assessInteractiveControlRisk(input: {
  tagName: string;
  typeAttr?: string;
  roleAttr?: string;
  accessibleName?: string;
  href?: string;
  insideForm?: boolean;
  formMethod?: string;
}): ControlRiskAssessment {
  const tag = input.tagName.toLowerCase();
  const typeAttr = (input.typeAttr || '').toLowerCase();
  const name = (input.accessibleName || '').trim();
  const formMethod = (input.formMethod || '').toUpperCase();

  if (typeAttr === 'submit' || typeAttr === 'reset') {
    return { potentiallyStateChanging: true, reason: `input/button type="${typeAttr}"` };
  }
  if (tag === 'button' && input.insideForm && typeAttr !== 'button') {
    // HTML <button> defaults to type="submit" inside <form>
    return {
      potentiallyStateChanging: true,
      reason: `implicit form submit button${formMethod ? ` (${formMethod})` : ''}`,
    };
  }
  if (input.href) {
    const lowerHref = input.href.toLowerCase();
    if (lowerHref.includes('logout') || lowerHref.includes('delete') || lowerHref.includes('reset')) {
      return { potentiallyStateChanging: true, reason: `href contains state-changing path` };
    }
  }
  if (DESTRUCTIVE_ACTION_PATTERN.test(name)) {
    return { potentiallyStateChanging: true, reason: `label "${name}" indicates state-changing action` };
  }
  return { potentiallyStateChanging: false, reason: 'non-destructive observation only' };
}
