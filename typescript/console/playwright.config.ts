import { randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { defineConfig, devices } from '@playwright/test';

// Browser scenarios against the built console served by `vite preview` with the production
// security headers. Backends are scripted per test (page.route); the Java services' own
// enforcement is proven by the real-PostgreSQL ConsoleApiIT. Full browser-to-Java runs: E2.
//
// Evidence: every invocation gets a fresh test-results/runs/<run>/ allocated here, before
// Playwright starts. Its outputDir (which Playwright empties automatically) and its JUnit report
// live only inside that directory, so earlier results and the rest of test-results/ are never
// removed or overwritten. The run id passes to worker processes through the environment; an
// explicit FUZEGATE_PLAYWRIGHT_RUN naming an existing directory is refused.
const RUN_ENV = 'FUZEGATE_PLAYWRIGHT_RUN';
const isWorker = process.env['TEST_WORKER_INDEX'] !== undefined;
const run =
  process.env[RUN_ENV] ??
  `run-${new Date().toISOString().replace(/[^0-9]/g, '')}-${process.pid}-${randomUUID().slice(0, 8)}`;
if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$/.test(run)) {
  throw new Error(`${RUN_ENV} must be a plain identifier`);
}
export const RUN_DIR = join('test-results', 'runs', run);
if (!isWorker && existsSync(RUN_DIR)) {
  throw new Error(`refusing to reuse an existing evidence directory: ${RUN_DIR}`);
}
process.env[RUN_ENV] = run;

export default defineConfig({
  testDir: 'e2e',
  testMatch: 'console.spec.ts',
  outputDir: join(RUN_DIR, 'artifacts'),
  fullyParallel: false,
  forbidOnly: true,
  retries: 0,
  workers: 1,
  timeout: 30_000,
  reporter: [
    ['list'],
    ['junit', { outputFile: join(RUN_DIR, 'junit.xml') }],
    ['./e2e/evidence-manifest-reporter.ts', { runDir: RUN_DIR }],
  ],
  use: {
    baseURL: 'http://127.0.0.1:4173',
    trace: 'off',
    serviceWorkers: 'block',
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
  webServer: {
    command: 'npm run build && npm run preview',
    url: 'http://127.0.0.1:4173',
    reuseExistingServer: false,
    timeout: 120_000,
  },
});
