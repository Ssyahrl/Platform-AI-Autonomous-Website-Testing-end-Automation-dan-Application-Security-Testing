import { chromium, type Browser, type BrowserContext, type Page } from 'playwright-core';
import type { ProxyCredentials } from './types';
import { LiveFrameWriter, MAX_LIVE_FRAME_BYTES, writeFileAtomicNoSymlink } from './ipc';
import { maskSensitiveElements, restoreMaskedElements } from './masking';
import { SecretRedactor } from './redactor';

export const CHROMIUM_CONTAINER_ARGS: readonly string[] = [
  // Container isolation (--cap-drop=ALL, --read-only, no-new-privileges) drops CAP_SYS_ADMIN/userns
  // required by Chromium's inner namespace sandbox; outer Docker isolation enforces kernel boundaries.
  '--no-sandbox',
  '--disable-setuid-sandbox',
  '--disable-dev-shm-usage',
  '--disable-gpu',
  '--no-first-run',
  '--disable-background-networking',
  '--disable-component-update',
  '--disable-sync',
];

export interface BrowserSession {
  browser: Browser;
  context: BrowserContext;
  page: Page;
  browserVersion: string;
  close(): Promise<void>;
}

export async function launchIsolatedChromium(proxy: ProxyCredentials): Promise<BrowserSession> {
  const browser = await chromium.launch({
    headless: true,
    chromiumSandbox: false,
    args: [...CHROMIUM_CONTAINER_ARGS],
    proxy: {
      server: proxy.server,
      username: proxy.username,
      password: proxy.password,
      bypass: proxy.bypass,
    },
  });

  const browserVersion = `chromium-${browser.version()}`;
  const context = await browser.newContext({
    viewport: { width: 1280, height: 720 },
    serviceWorkers: 'block',
    acceptDownloads: false,
  });

  const page = await context.newPage();
  page.on('dialog', (dialog) => {
    void dialog.dismiss().catch(() => {});
  });

  const close = async (): Promise<void> => {
    try {
      await context.close();
    } catch {
      // Ignore already closed context during shutdown.
    }
    try {
      await browser.close();
    } catch {
      // Ignore already closed browser during shutdown.
    }
  };

  return {
    browser,
    context,
    page,
    browserVersion,
    close,
  };
}

export async function captureMaskedLiveFrame(
  page: Page,
  redactor: SecretRedactor,
  frameWriter: LiveFrameWriter,
): Promise<boolean> {
  await maskSensitiveElements(page, redactor.getSecrets());
  try {
    let buf = await page.screenshot({ type: 'jpeg', quality: 65 });
    if (buf.length > MAX_LIVE_FRAME_BYTES) {
      buf = await page.screenshot({ type: 'jpeg', quality: 45 });
    }
    return frameWriter.writeJpegFrame(buf);
  } finally {
    await restoreMaskedElements(page);
  }
}

/**
 * Masks sensitive DOM inputs/secrets and writes a PNG screenshot atomically without following symlinks.
 */
export async function captureMaskedScreenshot(
  page: Page,
  redactor: SecretRedactor,
  screenshotFilePath: string,
): Promise<void> {
  await maskSensitiveElements(page, redactor.getSecrets());
  try {
    const pngBuf = await page.screenshot({ type: 'png', fullPage: false });
    writeFileAtomicNoSymlink(screenshotFilePath, pngBuf);
  } finally {
    await restoreMaskedElements(page);
  }
}
