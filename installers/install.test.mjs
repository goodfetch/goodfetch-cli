import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const INSTALL_SH = path.resolve(__dirname, 'install.sh');

function currentAsset() {
  const osName =
    process.platform === 'darwin' ? 'macos' : process.platform === 'linux' ? 'linux' : null;
  const archName = process.arch === 'arm64' ? 'arm64' : process.arch === 'x64' ? 'x64' : null;
  if (!osName || !archName) return null;
  return `goodfetch-${osName}-${archName}.tar.gz`;
}

function runAsync(cmd, args, options) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { ...options, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => {
      stdout += chunk.toString('utf8');
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk.toString('utf8');
    });
    child.on('error', reject);
    child.on('close', (status) => resolve({ status, stdout, stderr }));
  });
}

test('install.sh verifies SHA-256, extracts flat root binary atomically, records receipt, and rejects tampered archives', async (t) => {
  const asset = currentAsset();
  if (!asset) return;

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'goodfetch-sh-test-'));
  t.after(() => fs.rmSync(tmpRoot, { recursive: true, force: true }));

  const stageDir = path.join(tmpRoot, 'stage');
  fs.mkdirSync(stageDir);
  fs.writeFileSync(
    path.join(stageDir, 'goodfetch'),
    '#!/bin/sh\necho "goodfetch 1.2.3"\n',
    { mode: 0o755 },
  );

  const archivePath = path.join(tmpRoot, asset);
  const tarRes = spawnSync('tar', ['-C', stageDir, '-czf', archivePath, 'goodfetch'], {
    encoding: 'utf8',
  });
  assert.equal(tarRes.status, 0, tarRes.stderr);

  const archiveBuf = fs.readFileSync(archivePath);
  const goodSha = createHash('sha256').update(archiveBuf).digest('hex');
  const badSha = 'a'.repeat(64);

  let mode = 'good';
  const server = http.createServer((req, res) => {
    if (req.url === '/SHA256SUMS.txt') {
      res.writeHead(200, { 'content-type': 'text/plain', connection: 'close' });
      res.end(`${mode === 'good' ? goodSha : badSha}  ${asset}\n`);
    } else if (req.url === `/${asset}`) {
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

  // 1. Tampered SHA-256 fails closed without installing
  mode = 'bad';
  const badInstallDir = path.join(tmpRoot, 'bad-bin');
  const badCfgDir = path.join(tmpRoot, 'bad-cfg');
  const badRes = await runAsync('sh', [INSTALL_SH], {
    env: {
      ...process.env,
      GOODFETCH_INSTALL_BASE_URL: baseUrl,
      GOODFETCH_INSTALL_DIR: badInstallDir,
      GOODFETCH_CONFIG_DIR: badCfgDir,
    },
  });
  assert.notEqual(badRes.status, 0);
  assert.match(badRes.stderr, /SHA-256 checksum mismatch/);
  assert.equal(fs.existsSync(path.join(badInstallDir, 'goodfetch')), false);

  // 2. Valid SHA-256 installs binary, writes install.json receipt and optional telemetry hint
  mode = 'good';
  const okInstallDir = path.join(tmpRoot, 'ok-bin');
  const okCfgDir = path.join(tmpRoot, 'ok-cfg');
  const okRes = await runAsync('sh', [INSTALL_SH], {
    env: {
      ...process.env,
      GOODFETCH_INSTALL_BASE_URL: baseUrl,
      GOODFETCH_INSTALL_DIR: okInstallDir,
      GOODFETCH_CONFIG_DIR: okCfgDir,
      GOODFETCH_TELEMETRY_MODE: 'opt-in',
    },
  });
  assert.equal(okRes.status, 0, okRes.stderr);
  const installedBin = path.join(okInstallDir, 'goodfetch');
  assert.equal(fs.existsSync(installedBin), true);

  const verOut = spawnSync(installedBin, ['--version'], { encoding: 'utf8' });
  assert.equal(verOut.status, 0);
  assert.match(verOut.stdout, /goodfetch 1\.2\.3/);

  const receipt = JSON.parse(fs.readFileSync(path.join(okCfgDir, 'install.json'), 'utf8'));
  assert.equal(receipt.method, 'standalone');
  assert.equal(receipt.version, '1.2.3');

  const telem = JSON.parse(fs.readFileSync(path.join(okCfgDir, 'telemetry.json'), 'utf8'));
  assert.equal(telem.region_mode, 'opt-in');
  assert.equal(telem.consent, 'unset');
});
