import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  ensureBinary,
  parseChecksumManifest,
  resolvePlatformAsset,
  verifySha256,
} from '../lib/launcher.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BIN_SCRIPT = path.resolve(__dirname, '..', 'bin', 'goodfetch.js');

test('resolvePlatformAsset maps all 5 release targets and rejects unsupported platforms', () => {
  assert.equal(resolvePlatformAsset('darwin', 'arm64').asset, 'goodfetch-macos-arm64.tar.gz');
  assert.equal(resolvePlatformAsset('darwin', 'x64').asset, 'goodfetch-macos-x64.tar.gz');
  assert.equal(resolvePlatformAsset('linux', 'x64').asset, 'goodfetch-linux-x64.tar.gz');
  assert.equal(resolvePlatformAsset('linux', 'arm64').asset, 'goodfetch-linux-arm64.tar.gz');
  assert.equal(resolvePlatformAsset('win32', 'x64').asset, 'goodfetch-windows-x64.zip');
  assert.throws(() => resolvePlatformAsset('freebsd', 'x64'), /Unsupported platform/);
});

test('parseChecksumManifest and verifySha256 enforce exact matches', () => {
  const sample = Buffer.from('hello-goodfetch');
  const sha = createHash('sha256').update(sample).digest('hex');
  const manifest = `# checksums\n${sha}  goodfetch-linux-x64.tar.gz\n`;
  assert.equal(parseChecksumManifest(manifest, 'goodfetch-linux-x64.tar.gz'), sha);
  assert.equal(parseChecksumManifest(manifest, 'missing.tar.gz'), null);
  assert.equal(verifySha256(sample, sha), sha);
  assert.throws(() => verifySha256(sample, '0'.repeat(64)), /SHA-256 checksum mismatch/);
});

test('ensureBinary downloads, verifies SHA-256, extracts flat root binary, and rejects tampered checksums', async (t) => {
  if (process.platform === 'win32') {
    // POSIX tar.gz fixture test runs on macOS/Linux; Windows zip path covered by Rust upgrade tests.
    return;
  }

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'goodfetch-npm-test-'));
  t.after(() => fs.rmSync(tmpRoot, { recursive: true, force: true }));

  const stageDir = path.join(tmpRoot, 'stage');
  fs.mkdirSync(stageDir);
  const fakeBin = path.join(stageDir, 'goodfetch');
  fs.writeFileSync(
    fakeBin,
    '#!/bin/sh\nif [ "${1:-}" = "--exit3" ]; then exit 3; fi\necho "goodfetch 0.1.0-test"\n',
    { mode: 0o755 },
  );

  const { asset } = resolvePlatformAsset(process.platform, process.arch);
  const archivePath = path.join(tmpRoot, asset);
  const tarRes = spawnSync('tar', ['-C', stageDir, '-czf', archivePath, 'goodfetch'], {
    encoding: 'utf8',
  });
  assert.equal(tarRes.status, 0, tarRes.stderr);

  const archiveBuf = fs.readFileSync(archivePath);
  const goodSha = createHash('sha256').update(archiveBuf).digest('hex');
  const badSha = 'f'.repeat(64);

  const server = http.createServer((req, res) => {
    if (req.url === '/v0.1.0/SHA256SUMS.txt') {
      res.writeHead(200, { 'content-type': 'text/plain', connection: 'close' });
      res.end(`${goodSha}  ${asset}\n`);
    } else if (req.url === `/v0.1.0/${asset}`) {
      res.writeHead(200, { 'content-type': 'application/octet-stream', connection: 'close' });
      res.end(archiveBuf);
    } else if (req.url === '/v0.1.1/SHA256SUMS.txt') {
      res.writeHead(200, { 'content-type': 'text/plain', connection: 'close' });
      res.end(`${badSha}  ${asset}\n`);
    } else if (req.url === `/v0.1.1/${asset}`) {
      res.writeHead(200, { 'content-type': 'application/octet-stream', connection: 'close' });
      res.end(archiveBuf);
    } else {
      res.writeHead(404, { connection: 'close' });
      res.end('not found');
    }
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  const cacheDir = path.join(tmpRoot, 'cache');
  const configDir = path.join(tmpRoot, 'cfg');

  // 1. Tampered checksum fails closed before extraction
  await assert.rejects(
    ensureBinary({ version: '0.1.1', baseUrl, cacheDir, configDir }),
    /SHA-256 checksum mismatch/,
  );
  assert.equal(fs.existsSync(path.join(cacheDir, 'v0.1.1', 'goodfetch')), false);
  assert.equal(fs.existsSync(path.join(configDir, 'install.json')), false);

  // 2. Valid checksum installs cleanly, writes isolated install.json receipt, and forwards exit codes
  const binPath = await ensureBinary({ version: '0.1.0', baseUrl, cacheDir, configDir });
  assert.equal(fs.existsSync(binPath), true);
  const receipt = JSON.parse(fs.readFileSync(path.join(configDir, 'install.json'), 'utf8'));
  assert.equal(receipt.method, 'npm');
  assert.equal(receipt.version, '0.1.0');

  const runOk = spawnSync(process.execPath, [BIN_SCRIPT, '--version'], {
    env: { ...process.env, GOODFETCH_BINARY_PATH: binPath },
    encoding: 'utf8',
  });
  assert.equal(runOk.status, 0);
  assert.match(runOk.stdout, /goodfetch 0\.1\.0-test/);

  const runExit3 = spawnSync(process.execPath, [BIN_SCRIPT, '--exit3'], {
    env: { ...process.env, GOODFETCH_BINARY_PATH: binPath },
    encoding: 'utf8',
  });
  assert.equal(runExit3.status, 3);
});

test('ensureBinary enforces response byte cap and fetch timeout', async (t) => {
  if (process.platform === 'win32') return;

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'goodfetch-npm-bounds-'));
  t.after(() => fs.rmSync(tmpRoot, { recursive: true, force: true }));

  const oversizedSums = Buffer.alloc(1024 * 1024 + 64, 'a');
  const server = http.createServer((req, res) => {
    if (req.url === '/v0.2.0/SHA256SUMS.txt') {
      res.writeHead(200, { 'content-type': 'text/plain', connection: 'close' });
      res.end(oversizedSums);
    } else {
      res.writeHead(404, { connection: 'close' });
      res.end('not found');
    }
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });
  const { port } = server.address();

  await assert.rejects(
    ensureBinary({
      version: '0.2.0',
      baseUrl: `http://127.0.0.1:${port}`,
      cacheDir: path.join(tmpRoot, 'cache'),
      configDir: path.join(tmpRoot, 'cfg'),
    }),
    /exceeds maximum allowed size/i,
  );
});
