import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { MANIFEST, writeManifest } from '../../e2e/evidence-manifest-reporter';

type Config = { outputDir: string; reporter: [string, Record<string, string>?][] };

const ENV = 'FUZEGATE_PLAYWRIGHT_RUN';
let cwd: string;
let scratch: string;

beforeEach(() => {
  cwd = process.cwd();
  scratch = mkdtempSync(join(tmpdir(), 'fg-evidence-'));
  process.chdir(scratch); // disposable directory only; never the real test-results
  Reflect.deleteProperty(process.env, ENV);
  Reflect.deleteProperty(process.env, 'TEST_WORKER_INDEX');
});

afterEach(() => {
  process.chdir(cwd);
  Reflect.deleteProperty(process.env, ENV);
  Reflect.deleteProperty(process.env, 'TEST_WORKER_INDEX');
});

async function loadConfig(): Promise<{ config: Config; runDir: string }> {
  vi.resetModules();
  const mod = (await import('../../playwright.config.ts')) as unknown as { default: Config; RUN_DIR: string };
  return { config: mod.default, runDir: mod.RUN_DIR };
}

describe('console Playwright evidence paths', () => {
  it('[AT-EVID-11] each invocation gets a fresh run directory holding outputDir and JUnit; reuse is refused', async () => {
    const first = await loadConfig();
    Reflect.deleteProperty(process.env, ENV);
    const second = await loadConfig();
    expect(first.runDir).not.toBe(second.runDir);
    for (const { config, runDir } of [first, second]) {
      expect(runDir.replace(/\\/g, '/')).toMatch(/^test-results\/runs\/run-\d+-\d+-[0-9a-f]{8}$/);
      expect(config.outputDir).toBe(join(runDir, 'artifacts'));
      const junit = config.reporter.find(([name]) => name === 'junit');
      expect(junit?.[1]?.['outputFile']).toBe(join(runDir, 'junit.xml'));
      // The former shared directory itself is never the output directory.
      expect(config.outputDir).not.toBe('test-results');
    }
    // A worker inherits its parent's run id; an explicit id naming an existing run is refused.
    mkdirSync(join('test-results', 'runs', 'taken'), { recursive: true });
    process.env[ENV] = 'taken';
    await expect(loadConfig()).rejects.toThrow(/refusing to reuse/);
    process.env['TEST_WORKER_INDEX'] = '0';
    await expect(loadConfig()).resolves.toMatchObject({ runDir: join('test-results', 'runs', 'taken') });
    // Four fresh imports of the Playwright config: ~1 s alone, but over the 5 s default when the
    // whole suite runs in parallel on a bind-mounted volume. Only the time limit is raised.
  }, 20_000);

  it('[AT-EVID-12] the manifest records every file and a second write cannot replace it', () => {
    const run = join(scratch, 'run');
    mkdirSync(join(run, 'artifacts'), { recursive: true });
    writeFileSync(join(run, 'junit.xml'), '<testsuites/>');
    writeFileSync(join(run, 'artifacts', 'trace.txt'), 'browser artifact');
    writeManifest(run, 'passed');
    const bytes = readFileSync(join(run, MANIFEST));
    const manifest = JSON.parse(bytes.toString()) as { status: string; files: { path: string; bytes: number; sha256: string }[] };
    expect(manifest.status).toBe('COMPLETE');
    expect(manifest.files).toEqual([
      { path: 'artifacts/trace.txt', bytes: 16, sha256: createHash('sha256').update('browser artifact').digest('hex') },
      { path: 'junit.xml', bytes: 13, sha256: createHash('sha256').update('<testsuites/>').digest('hex') },
    ]);
    expect(() => {
      writeManifest(run, 'failed');
    }).toThrow(/EEXIST/);
    expect(readFileSync(join(run, MANIFEST))).toEqual(bytes);
  });

  it('[AT-EVID-13] failed, interrupted or unfinished runs are visibly partial', () => {
    for (const status of ['failed', 'interrupted', 'timedout', undefined] as const) {
      const run = join(scratch, `run-${status ?? 'none'}`);
      mkdirSync(run);
      writeFileSync(join(run, 'junit.xml'), '<testsuites/>');
      writeManifest(run, status);
      const m = JSON.parse(readFileSync(join(run, MANIFEST), 'utf8')) as { status: string; reason: string };
      expect(m.status).toBe('PARTIAL');
      expect(m.reason).toContain(status ?? 'unknown');
    }
    // A run killed before the reporter's exit hook leaves no manifest at all.
    const killed = join(scratch, 'killed');
    mkdirSync(killed);
    writeFileSync(join(killed, 'junit.xml'), '<testsuites/>');
    expect(existsSync(join(killed, MANIFEST))).toBe(false);
  });
});
