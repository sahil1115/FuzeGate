import { defineConfig, devices } from '@playwright/test';

// Local demo walkthrough (DEMO-02) only: the RUNNING demo console at 127.0.0.1:4173 with the real
// Java control gateway and supervisor behind its proxy. No web server is started here, no request
// is routed or substituted, retries are off, and every run writes into the fresh directory the
// caller names (create-new evidence; the Checkpoint E config is not reused).
const results = process.env['FUZEGATE_DEMO_RESULTS'];
if (results === undefined || results === '') {
  throw new Error('FUZEGATE_DEMO_RESULTS must name a fresh results directory');
}

export default defineConfig({
  testDir: 'e2e',
  testMatch: 'demo.spec.ts',
  fullyParallel: false,
  forbidOnly: true,
  retries: 0,
  workers: 1,
  timeout: 90_000,
  outputDir: `${results}/artifacts`,
  reporter: [['list'], ['junit', { outputFile: `${results}/junit.xml` }]],
  use: { baseURL: 'http://127.0.0.1:4173', trace: 'off', screenshot: 'off', serviceWorkers: 'block' },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
});
