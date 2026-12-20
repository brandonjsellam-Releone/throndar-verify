// A pipe with no EOF must still be rejected once the verifier reads past its cap.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const cli = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'throndar-verify.mjs');
const child = spawn(process.execPath, [cli, '--json'], { stdio: ['pipe', 'pipe', 'pipe'] });
child.stdin.on('error', () => {}); // Expected when the verifier closes an oversized pipe.
let output = '';
child.stdout.on('data', (chunk) => { output += chunk.toString('utf8'); });

const finished = new Promise((resolve, reject) => {
  const timer = setTimeout(() => {
    child.kill();
    reject(new Error('verifier waited for EOF after exceeding its input cap'));
  }, 8_000);
  child.on('error', (error) => { clearTimeout(timer); reject(error); });
  child.on('close', (code) => { clearTimeout(timer); resolve(code); });
});

child.stdin.write(Buffer.alloc(4_000_001, 120));
assert.equal(await finished, 1);
assert.match(JSON.parse(output).results[0].error, /input too large/);
console.log('bounded input regression passed');
