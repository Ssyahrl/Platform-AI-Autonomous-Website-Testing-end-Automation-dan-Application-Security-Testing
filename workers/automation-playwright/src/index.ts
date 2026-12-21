import { runPlaywrightRuntime } from './runtime';
import { SecretRedactor } from './redactor';

function parseSpecArg(argv: string[]): string {
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--spec' && i + 1 < argv.length) {
      return argv[i + 1];
    }
    if (argv[i].startsWith('--spec=')) {
      return argv[i].slice('--spec='.length);
    }
  }
  return '/work/spec.json';
}

async function main(): Promise<void> {
  const specPath = parseSpecArg(process.argv.slice(2));
  const redactor = new SecretRedactor();

  let aborted = false;
  const abortHandlers: Array<() => Promise<void>> = [];

  const handleSignal = (sig: NodeJS.Signals): void => {
    if (aborted) {
      return;
    }
    aborted = true;
    process.stderr.write(`received ${sig}, shutting down Playwright runtime gracefully\n`);
    const forceExitTimer = setTimeout(() => {
      process.exit(143);
    }, 2000);
    forceExitTimer.unref();

    void Promise.allSettled(abortHandlers.map((fn) => fn())).finally(() => {
      clearTimeout(forceExitTimer);
      process.exit(143);
    });
  };

  process.on('SIGTERM', handleSignal);
  process.on('SIGINT', handleSignal);

  try {
    const outcome = await runPlaywrightRuntime(
      { specPath },
      {
        isAborted: () => aborted,
        onAbort: (fn) => abortHandlers.push(fn),
      },
    );
    process.exit(outcome.exitCode);
  } catch (err) {
    const rawMsg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`playwright worker fatal error: ${redactor.redact(rawMsg, 1024)}\n`);
    process.exit(1);
  }
}

void main();
