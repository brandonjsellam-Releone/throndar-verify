// Batch limits must reject before any proof is parsed or verified.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const cli = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'throndar-verify.mjs');
const scratch = mkdtempSync(path.join(tmpdir(), 'throndar-batch-limit-'));
const run = (...args) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8' });

try {
  const proofs = path.join(scratch, 'proofs');
  mkdirSync(proofs);
  const files = Array.from({ length: 65 }, (_, n) => {
    const file = path.join(proofs, `proof-${String(n).padStart(2, '0')}.json`);
    writeFileSync(file, '{}');
    return file;
  });
  for (const args of [[proofs], files]) {
    const result = run(...args);
    assert.equal(result.status, 2);
    assert.match(result.stderr, /too many bundle files/);
    assert.equal(result.stdout, '');
  }

  const atLimit = run('--json', ...files.slice(0, 64));
  assert.equal(atLimit.status, 1); // all 64 were read; placeholders are not proofs
  assert.equal(JSON.parse(atLimit.stdout).total, 64);

  const entries = path.join(scratch, 'entries');
  mkdirSync(entries);
  for (let n = 0; n < 4_097; n++) writeFileSync(path.join(entries, `entry-${n}.txt`), '');
  writeFileSync(path.join(entries, 'proof.json'), '{}');
  const oversized = run(entries);
  assert.equal(oversized.status, 2);
  assert.match(oversized.stderr, /too many bundle files or directory entries/);
  assert.equal(oversized.stdout, '');
  console.log('batch limit regression passed');
} finally {
  const relative = path.relative(path.resolve(tmpdir()), path.resolve(scratch));
  if (!relative || relative.startsWith('..') || path.isAbsolute(relative)) {
    throw new Error('refusing to remove a directory outside the test temp root');
  }
  rmSync(scratch, { recursive: true, force: true });
}
