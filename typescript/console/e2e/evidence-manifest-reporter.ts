import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import type { FullResult, Reporter } from '@playwright/test/reporter';

/** Same file name and shape as scripts/evidence_archive.py, so `verify` checks a run directory. */
export const MANIFEST = 'archive-manifest.json';

function files(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...files(path));
    else if (entry.isFile()) out.push(path);
  }
  return out.sort();
}

/**
 * Writes the run's manifest (relative path, bytes, SHA-256 of every file) with exclusive create.
 * COMPLETE only when Playwright reported "passed"; any other status is PARTIAL with the reason.
 * A run that never reaches this point (killed) has no manifest and is therefore visibly partial.
 * Hashes show byte consistency of the retained files only, not external custody.
 */
export function writeManifest(runDir: string, status: FullResult['status'] | undefined): void {
  const entries = files(runDir)
    .filter((f) => relative(runDir, f) !== MANIFEST)
    .map((f) => {
      const bytes = readFileSync(f);
      return {
        path: relative(runDir, f).split(sep).join('/'),
        bytes: statSync(f).size,
        sha256: createHash('sha256').update(bytes).digest('hex'),
      };
    });
  const complete = status === 'passed';
  const manifest = {
    status: complete ? 'COMPLETE' : 'PARTIAL',
    reason: complete ? null : `playwright status ${status ?? 'unknown (no end-of-run result)'}`,
    sources: { playwright: runDir },
    missing_sources: [],
    note: 'SHA-256 shows byte consistency of the retained copy, not external custody',
    files: entries,
  };
  writeFileSync(join(runDir, MANIFEST), `${JSON.stringify(manifest, null, 1)}\n`, { flag: 'wx' });
}

/** Playwright reporter: records the end status, then seals the run directory when the run exits. */
export default class EvidenceManifestReporter implements Reporter {
  private status: FullResult['status'] | undefined;

  constructor(private readonly options: { runDir: string }) {}

  printsToStdio(): boolean {
    return false;
  }

  onEnd(result: FullResult): void {
    this.status = result.status;
  }

  onExit(): Promise<void> {
    // After the JUnit reporter's onEnd and Playwright's own end-of-run files.
    writeManifest(this.options.runDir, this.status);
    return Promise.resolve();
  }
}
