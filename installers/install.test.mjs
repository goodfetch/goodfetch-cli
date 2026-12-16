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
const INSTALL_PS1 = path.resolve(__dirname, 'install.ps1');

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
  assert.equal(
    telem.install_id_rotated_at,
    '1970-01-01T00:00:00Z',
    'placeholder install_id must carry epoch timestamp so CLI rotates immediately',
  );
});

test('install.sh validates GOODFETCH_VERSION and falls back cleanly when --version fails', async (t) => {
  const asset = currentAsset();
  if (!asset) return;

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'goodfetch-sh-edge-'));
  t.after(() => fs.rmSync(tmpRoot, { recursive: true, force: true }));

  // 1. Reject malicious/invalid GOODFETCH_VERSION before making any network call
  for (const badVer of ['../evil', '0.1.0";echo pwned', 'v1.0.0/../../x']) {
    const res = await runAsync('sh', [INSTALL_SH], {
      env: {
        ...process.env,
        GOODFETCH_VERSION: badVer,
        GOODFETCH_INSTALL_DIR: path.join(tmpRoot, 'badver-bin'),
        GOODFETCH_CONFIG_DIR: path.join(tmpRoot, 'badver-cfg'),
      },
    });
    assert.notEqual(res.status, 0, `expected failure for invalid version ${badVer}`);
    assert.match(res.stderr, /invalid GOODFETCH_VERSION/i);
  }

  // 2. When installed binary fails --version (empty stdout, exit 1), receipt falls back to VERSION
  const stageDir = path.join(tmpRoot, 'stage');
  fs.mkdirSync(stageDir);
  fs.writeFileSync(path.join(stageDir, 'goodfetch'), '#!/bin/sh\nexit 1\n', { mode: 0o755 });
  const archivePath = path.join(tmpRoot, asset);
  const tarRes = spawnSync('tar', ['-C', stageDir, '-czf', archivePath, 'goodfetch'], {
    encoding: 'utf8',
  });
  assert.equal(tarRes.status, 0, tarRes.stderr);

  const archiveBuf = fs.readFileSync(archivePath);
  const goodSha = createHash('sha256').update(archiveBuf).digest('hex');

  const server = http.createServer((req, res) => {
    if (req.url === '/SHA256SUMS.txt') {
      res.writeHead(200, { 'content-type': 'text/plain', connection: 'close' });
      res.end(`${goodSha}  ${asset}\n`);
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

  const fbInstallDir = path.join(tmpRoot, 'fb-bin');
  const fbCfgDir = path.join(tmpRoot, 'fb-cfg');
  const fbRes = await runAsync('sh', [INSTALL_SH], {
    env: {
      ...process.env,
      GOODFETCH_VERSION: 'v2.3.4',
      GOODFETCH_INSTALL_BASE_URL: `http://127.0.0.1:${port}`,
      GOODFETCH_INSTALL_DIR: fbInstallDir,
      GOODFETCH_CONFIG_DIR: fbCfgDir,
    },
  });
  assert.equal(fbRes.status, 0, fbRes.stderr);
  const receipt = JSON.parse(fs.readFileSync(path.join(fbCfgDir, 'install.json'), 'utf8'));
  assert.equal(receipt.method, 'standalone');
  assert.equal(receipt.version, '2.3.4');
});

test('install.ps1 passes PowerShell 5.1 syntax, SHA-256 verification, and writes BOM-free UTF-8 JSON', async (t) => {
  if (process.platform !== 'win32') return;

  const psExe = 'powershell.exe';
  const parseCmd = `$errs = $null; [void][System.Management.Automation.Language.Parser]::ParseFile('${INSTALL_PS1.replace(/'/g, "''")}', [ref]$null, [ref]$errs); if ($errs.Count -gt 0) { $errs | ForEach-Object { Write-Error $_.Message }; exit 1 }`;
  const syntaxRes = spawnSync(psExe, ['-NoProfile', '-NonInteractive', '-Command', parseCmd], {
    encoding: 'utf8',
  });
  assert.equal(syntaxRes.status, 0, `PowerShell 5.1 parse error: ${syntaxRes.stderr}`);

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'goodfetch-ps1-test-'));
  t.after(() => fs.rmSync(tmpRoot, { recursive: true, force: true }));

  // 1. Reject invalid GOODFETCH_VERSION before downloading
  const badVerRes = await runAsync(
    psExe,
    ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', INSTALL_PS1],
    {
      env: {
        ...process.env,
        GOODFETCH_VERSION: '../evil',
        GOODFETCH_INSTALL_DIR: path.join(tmpRoot, 'badver-bin'),
        GOODFETCH_CONFIG_DIR: path.join(tmpRoot, 'badver-cfg'),
      },
    },
  );
  assert.notEqual(badVerRes.status, 0);
  assert.match(badVerRes.stderr, /Invalid GOODFETCH_VERSION/i);

  // 2. Package real built goodfetch.exe (when present) or a test fixture into flat zip
  const repoRoot = path.resolve(__dirname, '..');
  const compiledExe = path.join(repoRoot, 'target', 'debug', 'goodfetch.exe');
  const hasCompiledExe = fs.existsSync(compiledExe);
  const stageDir = path.join(tmpRoot, 'stage');
  fs.mkdirSync(stageDir);
  const stagedSource = path.join(stageDir, 'goodfetch.exe');
  if (hasCompiledExe) {
    fs.copyFileSync(compiledExe, stagedSource);
  } else {
    fs.writeFileSync(stagedSource, 'dummy-exe-bytes');
  }

  const asset = 'goodfetch-windows-x64.zip';
  const archivePath = path.join(tmpRoot, asset);
  const zipCmd = `Compress-Archive -LiteralPath '${stagedSource.replace(/'/g, "''")}' -DestinationPath '${archivePath.replace(/'/g, "''")}' -Force`;
  const zipRes = spawnSync(psExe, ['-NoProfile', '-NonInteractive', '-Command', zipCmd], {
    encoding: 'utf8',
  });
  assert.equal(zipRes.status, 0, zipRes.stderr);

  const archiveBuf = fs.readFileSync(archivePath);
  const goodSha = createHash('sha256').update(archiveBuf).digest('hex');
  const badSha = 'b'.repeat(64);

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

  // 3. Tampered SHA-256 fails closed without installing
  mode = 'bad';
  const badInstallDir = path.join(tmpRoot, 'bad-bin');
  const badCfgDir = path.join(tmpRoot, 'bad-cfg');
  const badRes = await runAsync(
    psExe,
    ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', INSTALL_PS1],
    {
      env: {
        ...process.env,
        GOODFETCH_INSTALL_BASE_URL: baseUrl,
        GOODFETCH_INSTALL_DIR: badInstallDir,
        GOODFETCH_CONFIG_DIR: badCfgDir,
      },
    },
  );
  assert.notEqual(badRes.status, 0);
  assert.match(badRes.stderr, /SHA-256 checksum mismatch/);
  assert.equal(fs.existsSync(path.join(badInstallDir, 'goodfetch.exe')), false);

  // 4. Valid SHA-256 installs binary and writes BOM-free UTF-8 install.json & telemetry.json
  mode = 'good';
  const okInstallDir = path.join(tmpRoot, 'ok-bin');
  const okCfgDir = path.join(tmpRoot, 'ok-cfg');
  const okRes = await runAsync(
    psExe,
    ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', INSTALL_PS1],
    {
      env: {
        ...process.env,
        GOODFETCH_VERSION: 'v0.1.0',
        GOODFETCH_INSTALL_BASE_URL: baseUrl,
        GOODFETCH_INSTALL_DIR: okInstallDir,
        GOODFETCH_CONFIG_DIR: okCfgDir,
        GOODFETCH_TELEMETRY_MODE: 'opt-in',
      },
    },
  );
  assert.equal(okRes.status, 0, okRes.stderr);

  const installedExe = path.join(okInstallDir, 'goodfetch.exe');
  assert.equal(fs.existsSync(installedExe), true);

  for (const name of ['install.json', 'telemetry.json']) {
    const raw = fs.readFileSync(path.join(okCfgDir, name));
    assert.equal(
      raw.length >= 3 && raw[0] === 0xef && raw[1] === 0xbb && raw[2] === 0xbf,
      false,
      `${name} written by PowerShell 5.1 must NOT contain a UTF-8 BOM`,
    );
  }

  const receipt = JSON.parse(fs.readFileSync(path.join(okCfgDir, 'install.json'), 'utf8'));
  assert.equal(receipt.method, 'standalone');
  const telem = JSON.parse(fs.readFileSync(path.join(okCfgDir, 'telemetry.json'), 'utf8'));
  assert.equal(telem.region_mode, 'opt-in');
  assert.equal(telem.consent, 'unset');

  if (hasCompiledExe) {
    const statusRes = spawnSync(installedExe, ['telemetry', 'status', '--json'], {
      env: { ...process.env, GOODFETCH_CONFIG_DIR: okCfgDir, DO_NOT_TRACK: '1' },
      encoding: 'utf8',
    });
    assert.equal(statusRes.status, 0, statusRes.stderr);
    const statusJson = JSON.parse(statusRes.stdout);
    assert.equal(statusJson.region_mode, 'opt-in');
  }
});
