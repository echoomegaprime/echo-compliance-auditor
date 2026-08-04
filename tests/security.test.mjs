import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

const sourceUrl = new URL('../src/index.ts', import.meta.url);
const source = await readFile(sourceUrl, 'utf8');

test('worker authentication fails closed when configuration is absent', () => {
  assert.match(source, /if \(!c\.env\.ECHO_API_KEY\) return false;/);
  assert.match(source, /Boolean\(key\) && constantTimeTokenEqual\(key, c\.env\.ECHO_API_KEY\)/);
});

test('worker has no non-empty credential fallback literals', () => {
  const fallbackPattern =
    /env\.[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL|AUTH)[A-Z0-9_]*\s*(?:\|\||\?\?)\s*['\"][^'\"]+['\"]/g;
  assert.deepEqual([...source.matchAll(fallbackPattern)].map((match) => match.index), []);
});
