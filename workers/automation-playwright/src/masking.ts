import type { Page } from 'playwright-core';

/**
 * Temporarily masks password fields, sensitive credential inputs, and any visible secret literals
 * inside the active DOM before capturing a viewport screenshot or live JPEG frame.
 * Call `restoreMaskedElements(page)` inside `finally` after screenshot capture so live form values
 * (e.g., filled passwords before submit) are never corrupted.
 */
export async function maskSensitiveElements(page: Page, secretLiterals: readonly string[]): Promise<void> {
  const boundedSecrets = secretLiterals.slice(0, 64);

  await page.evaluate((secrets: string[]) => {
    const win = window as unknown as { __sentriqMaskUndoStack?: Array<Array<() => void>> };
    const undoFns: Array<() => void> = [];

    const sensitiveNamePattern =
      /(pass(word|wd)?|secret|token|api[-_]?key|auth|bearer|cookie|session|otp|pin|credit[-_]?card|cvv|ssn)/i;

    const inputs = document.querySelectorAll('input, textarea');
    for (const el of inputs) {
      const htmlEl = el as HTMLInputElement | HTMLTextAreaElement;
      const typeAttr = (htmlEl.getAttribute('type') || '').toLowerCase();
      if (typeAttr === 'hidden') {
        continue;
      }
      const nameAttr = htmlEl.getAttribute('name') || '';
      const idAttr = htmlEl.getAttribute('id') || '';
      const acAttr = htmlEl.getAttribute('autocomplete') || '';
      const isSensitive =
        typeAttr === 'password' ||
        el.hasAttribute('data-sensitive') ||
        el.hasAttribute('data-secret') ||
        sensitiveNamePattern.test(nameAttr) ||
        sensitiveNamePattern.test(idAttr) ||
        sensitiveNamePattern.test(acAttr);

      if (isSensitive) {
        const hadValue = Boolean(htmlEl.value);
        const origValue = htmlEl.value;
        const origFilter = htmlEl.style.filter;
        const origColor = htmlEl.style.color;
        const origTextShadow = htmlEl.style.textShadow;
        const prevMaskedAttr = htmlEl.getAttribute('data-sentriq-masked');

        if (hadValue) {
          htmlEl.value = '********';
        }
        htmlEl.style.filter = 'blur(8px)';
        htmlEl.style.color = 'transparent';
        htmlEl.style.textShadow = '0 0 8px rgba(148, 163, 184, 0.85)';
        htmlEl.setAttribute('data-sentriq-masked', 'true');

        undoFns.push(() => {
          if (hadValue) {
            htmlEl.value = origValue;
          }
          htmlEl.style.filter = origFilter;
          htmlEl.style.color = origColor;
          htmlEl.style.textShadow = origTextShadow;
          if (prevMaskedAttr === null) {
            htmlEl.removeAttribute('data-sentriq-masked');
          } else {
            htmlEl.setAttribute('data-sentriq-masked', prevMaskedAttr);
          }
        });
      }
    }

    const explicitlyMarked = document.querySelectorAll('[data-sensitive], [data-secret]');
    for (const el of explicitlyMarked) {
      const htmlEl = el as HTMLElement;
      const origFilter = htmlEl.style.filter;
      const prevMaskedAttr = htmlEl.getAttribute('data-sentriq-masked');
      htmlEl.style.filter = 'blur(8px)';
      htmlEl.setAttribute('data-sentriq-masked', 'true');
      undoFns.push(() => {
        htmlEl.style.filter = origFilter;
        if (prevMaskedAttr === null) {
          htmlEl.removeAttribute('data-sentriq-masked');
        } else {
          htmlEl.setAttribute('data-sentriq-masked', prevMaskedAttr);
        }
      });
    }

    if (secrets.length > 0 && document.body) {
      const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
      let node: Node | null = walker.nextNode();
      while (node) {
        const text = node.nodeValue;
        if (text) {
          let updated = text;
          for (const secret of secrets) {
            if (secret.length >= 4 && updated.includes(secret)) {
              updated = updated.split(secret).join('[REDACTED]');
            }
          }
          if (updated !== text) {
            const targetNode = node;
            targetNode.nodeValue = updated;
            undoFns.push(() => {
              targetNode.nodeValue = text;
            });
          }
        }
        node = walker.nextNode();
      }
    }

    if (!Array.isArray(win.__sentriqMaskUndoStack)) {
      win.__sentriqMaskUndoStack = [];
    }
    win.__sentriqMaskUndoStack.push(undoFns);
  }, boundedSecrets);
}

/**
 * Restores DOM input values, inline styles, and text nodes modified by the most recent
 * `maskSensitiveElements` call without transporting secret values back over CDP.
 */
export async function restoreMaskedElements(page: Page): Promise<void> {
  try {
    await page.evaluate(() => {
      const win = window as unknown as { __sentriqMaskUndoStack?: Array<Array<() => void>> };
      const stack = win.__sentriqMaskUndoStack;
      if (!Array.isArray(stack) || stack.length === 0) {
        return;
      }
      const undoFns = stack.pop() ?? [];
      for (let i = undoFns.length - 1; i >= 0; i--) {
        try {
          undoFns[i]();
        } catch {
          // Ignore nodes detached after navigation.
        }
      }
    });
  } catch {
    // Page/context may navigate or close concurrently; safe to ignore.
  }
}
