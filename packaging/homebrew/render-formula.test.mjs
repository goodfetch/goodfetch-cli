import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { renderFormula } from './render-formula.mjs';

test('renderFormula embeds exact SHA-256 digests and emits syntactically valid Ruby', (t) => {
  const sums = [
    `${'a'.repeat(64)}  goodfetch-macos-arm64.tar.gz`,
    `${'b'.repeat(64)}  goodfetch-macos-x64.tar.gz`,
    `${'c'.repeat(64)}  goodfetch-linux-arm64.tar.gz`,
    `${'d'.repeat(64)}  goodfetch-linux-x64.tar.gz`,
    `${'e'.repeat(64)}  goodfetch-windows-x64.zip`,
  ].join('\n');

  const rendered = renderFormula('v1.2.3', sums);
  assert.match(rendered, /version "1\.2\.3"/);
  assert.match(rendered, new RegExp(`sha256 "${'a'.repeat(64)}"`));
  assert.match(rendered, new RegExp(`sha256 "${'b'.repeat(64)}"`));
  assert.match(rendered, new RegExp(`sha256 "${'c'.repeat(64)}"`));
  assert.match(rendered, new RegExp(`sha256 "${'d'.repeat(64)}"`));
  assert.match(rendered, /bin\.install "goodfetch"/);

  const rubyCheck = spawnSync('ruby', ['-v'], { encoding: 'utf8' });
  if (rubyCheck.status === 0) {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'goodfetch-rb-'));
    t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
    const rbFile = path.join(tmpDir, 'goodfetch.rb');
    fs.writeFileSync(rbFile, rendered, 'utf8');
    const syntax = spawnSync('ruby', ['-c', rbFile], { encoding: 'utf8' });
    assert.equal(syntax.status, 0, syntax.stderr);
  }
});

test('renderFormula fails closed when a required platform checksum is missing', () => {
  assert.throws(
    () => renderFormula('1.0.0', `${'a'.repeat(64)}  goodfetch-macos-arm64.tar.gz\n`),
    /Missing SHA-256 checksum for goodfetch-macos-x64\.tar\.gz/,
  );
});
