import fs from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { chromium } = require('/app/node_modules/playwright-core');

const args = process.argv.slice(2);
const inIdx = args.indexOf('--in');
const outIdx = args.indexOf('--out');
if (inIdx < 0 || outIdx < 0 || !args[inIdx + 1] || !args[outIdx + 1]) {
  process.stderr.write('usage: node render.mjs --in <input.html> --out <output.pdf>\n');
  process.exit(2);
}

const inputPath = args[inIdx + 1];
const outputPath = args[outIdx + 1];
const html = fs.readFileSync(inputPath, 'utf8');

const browser = await chromium.launch({
  headless: true,
  args: ['--no-sandbox', '--disable-dev-shm-usage', '--disable-gpu', '--disable-extensions'],
});

try {
  const context = await browser.newContext({
    javaScriptEnabled: false,
    offline: true,
  });
  const page = await context.newPage();
  await page.route('**/*', (route) => route.abort('blockedbyclient'));
  await page.setContent(html, { waitUntil: 'load', timeout: 15000 });
  const pdf = await page.pdf({
    format: 'A4',
    printBackground: true,
    margin: { top: '16mm', bottom: '16mm', left: '14mm', right: '14mm' },
  });
  fs.writeFileSync(outputPath, pdf);
  await context.close();
} finally {
  await browser.close();
}
