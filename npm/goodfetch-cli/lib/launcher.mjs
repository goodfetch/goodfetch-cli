import { createHash, timingSafeEqual } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const DEFAULT_DOWNLOAD_BASE_URL =
  'https://github.com/goodfetch/goodfetch-cli/releases/download';

const FETCH_TIMEOUT_MS = 30_000;
const MAX_MANIFEST_BYTES = 1024 * 1024;
const MAX_ARCHIVE_BYTES = 150 * 1024 * 1024;

/**
 * Maps Node.js process.platform + process.arch to the exact GitHub Release asset filename.
 */
export function resolvePlatformAsset(platform = process.platform, arch = process.arch) {
  if (platform === 'darwin' && arch === 'arm64') {
    return { asset: 'goodfetch-macos-arm64.tar.gz', binaryName: 'goodfetch', format: 'tar.gz' };
  }
  if (platform === 'darwin' && arch === 'x64') {
    return { asset: 'goodfetch-macos-x64.tar.gz', binaryName: 'goodfetch', format: 'tar.gz' };
  }
  if (platform === 'linux' && arch === 'x64') {
    return { asset: 'goodfetch-linux-x64.tar.gz', binaryName: 'goodfetch', format: 'tar.gz' };
  }
  if (platform === 'linux' && arch === 'arm64') {
    return { asset: 'goodfetch-linux-arm64.tar.gz', binaryName: 'goodfetch', format: 'tar.gz' };
  }
  if (platform === 'win32' && arch === 'x64') {
    return { asset: 'goodfetch-windows-x64.zip', binaryName: 'goodfetch.exe', format: 'zip' };
  }
  throw new Error(`Unsupported platform for @goodfetch/cli: ${platform}/${arch}`);
}

/**
 * Parses a standard SHA256SUMS.txt manifest and returns the 64-char lowercase hex hash for assetName.
 */
export function parseChecksumManifest(manifestText, assetName) {
  for (const rawLine of manifestText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const parts = line.split(/\s+/);
    if (parts.length < 2) continue;
    const hash = parts[0].toLowerCase();
    const name = parts[1].replace(/^\*/, '').replace(/^\.\//, '');
    if (name === assetName && /^[0-9a-f]{64}$/.test(hash)) {
      return hash;
    }
  }
  return null;
}

/**
 * Verifies SHA-256 digest of buffer against expectedHex using constant-time comparison.
 */
export function verifySha256(buffer, expectedHex) {
  const actualHex = createHash('sha256').update(buffer).digest('hex');
  const expectedBuf = Buffer.from(expectedHex.toLowerCase(), 'utf8');
  const actualBuf = Buffer.from(actualHex, 'utf8');
  if (expectedBuf.length !== actualBuf.length || !timingSafeEqual(expectedBuf, actualBuf)) {
    throw new Error(
      `SHA-256 checksum mismatch (expected ${expectedHex.toLowerCase()}, got ${actualHex})`,
    );
  }
  return actualHex;
}

export function defaultCacheDir() {
  if (process.env.GOODFETCH_CACHE_DIR) {
    return process.env.GOODFETCH_CACHE_DIR;
  }
  if (process.platform === 'win32') {
    const base = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
    return path.join(base, 'goodfetch', 'npm-cache');
  }
  const base = process.env.XDG_CACHE_HOME || path.join(os.homedir(), '.cache');
  return path.join(base, 'goodfetch', 'npm-cache');
}

export function resolveConfigDir() {
  if (process.env.GOODFETCH_CONFIG_DIR) {
    return process.env.GOODFETCH_CONFIG_DIR;
  }
  if (process.platform === 'win32') {
    const base = process.env.APPDATA || path.join(os.homedir(), '.config');
    return path.join(base, 'goodfetch');
  }
  const base = process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config');
  return path.join(base, 'goodfetch');
}

function writeNpmInstallReceipt(version, cfgDir = resolveConfigDir()) {
  const receiptPath = path.join(cfgDir, 'install.json');
  if (fs.existsSync(receiptPath)) {
    return;
  }
  fs.mkdirSync(cfgDir, { recursive: true });
  const tmpPath = path.join(cfgDir, `.install.json.tmp.${process.pid}`);
  try {
    fs.writeFileSync(tmpPath, JSON.stringify({ method: 'npm', version }, null, 2) + '\n', 'utf8');
    fs.renameSync(tmpPath, receiptPath);
  } catch (err) {
    try {
      fs.rmSync(tmpPath, { force: true });
    } catch {
      // Ignore cleanup errors
    }
    throw err;
  }
}

async function fetchBuffer(url, maxBytes, timeoutMs = FETCH_TIMEOUT_MS) {
  const response = await fetch(url, {
    headers: { 'user-agent': 'goodfetch-npm-launcher' },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!response.ok) {
    throw new Error(`Failed to fetch ${url}: HTTP ${response.status}`);
  }
  const contentLengthHeader = response.headers.get('content-length');
  if (contentLengthHeader) {
    const declared = Number(contentLengthHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      await response.body?.cancel().catch(() => {});
      throw new Error(`Response for ${url} exceeds maximum allowed size (${maxBytes} bytes)`);
    }
  }
  if (!response.body) {
    return Buffer.alloc(0);
  }
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new Error(`Response for ${url} exceeds maximum allowed size (${maxBytes} bytes)`);
      }
      chunks.push(Buffer.from(value.buffer, value.byteOffset, value.byteLength));
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, total);
}

function extractFlatArchive(archivePath, extractDir, format, binaryName) {
  fs.mkdirSync(extractDir, { recursive: true });
  if (format === 'tar.gz') {
    const res = spawnSync('tar', ['-xzf', archivePath, '-C', extractDir], {
      stdio: 'pipe',
      encoding: 'utf8',
    });
    if (res.status !== 0) {
      throw new Error(`Failed to extract tar.gz archive: ${res.stderr || res.error?.message}`);
    }
  } else if (format === 'zip') {
    const ps = spawnSync(
      'powershell',
      [
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        `Expand-Archive -LiteralPath '${archivePath.replace(/'/g, "''")}' -DestinationPath '${extractDir.replace(/'/g, "''")}' -Force`,
      ],
      { stdio: 'pipe', encoding: 'utf8' },
    );
    if (ps.status !== 0) {
      throw new Error(`Failed to extract zip archive: ${ps.stderr || ps.error?.message}`);
    }
  } else {
    throw new Error(`Unsupported archive format: ${format}`);
  }

  const extracted = path.join(extractDir, binaryName);
  if (!fs.existsSync(extracted)) {
    throw new Error(`Archive did not contain flat '${binaryName}' binary at root`);
  }
  return extracted;
}

/**
 * Ensures the native goodfetch binary for the requested version & platform is cached and verified.
 */
export async function ensureBinary({
  version,
  platform = process.platform,
  arch = process.arch,
  baseUrl = process.env.GOODFETCH_DOWNLOAD_BASE_URL || DEFAULT_DOWNLOAD_BASE_URL,
  cacheDir = defaultCacheDir(),
  configDir = resolveConfigDir(),
  binaryPathOverride = process.env.GOODFETCH_BINARY_PATH || '',
} = {}) {
  if (binaryPathOverride) {
    return binaryPathOverride;
  }
  if (!version) {
    throw new Error('Missing package version for @goodfetch/cli');
  }

  const { asset, binaryName, format } = resolvePlatformAsset(platform, arch);
  const tag = version.startsWith('v') ? version : `v${version}`;
  const versionDir = path.join(cacheDir, tag);
  const targetPath = path.join(versionDir, binaryName);

  if (fs.existsSync(targetPath)) {
    return targetPath;
  }

  const releaseBase = `${baseUrl.replace(/\/$/, '')}/${tag}`;
  const sumsBuf = await fetchBuffer(`${releaseBase}/SHA256SUMS.txt`, MAX_MANIFEST_BYTES);
  const expectedSha = parseChecksumManifest(sumsBuf.toString('utf8'), asset);
  if (!expectedSha) {
    throw new Error(`SHA256SUMS.txt missing checksum entry for ${asset}`);
  }

  const archiveBuf = await fetchBuffer(`${releaseBase}/${asset}`, MAX_ARCHIVE_BYTES);
  verifySha256(archiveBuf, expectedSha);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'goodfetch-npm-'));
  let stagedPath = null;
  try {
    const archivePath = path.join(tmpDir, asset);
    fs.writeFileSync(archivePath, archiveBuf);
    const extractedPath = extractFlatArchive(
      archivePath,
      path.join(tmpDir, 'extract'),
      format,
      binaryName,
    );

    fs.mkdirSync(versionDir, { recursive: true });
    stagedPath = path.join(versionDir, `.${binaryName}.tmp.${process.pid}`);
    fs.copyFileSync(extractedPath, stagedPath);
    if (platform !== 'win32') {
      fs.chmodSync(stagedPath, 0o755);
    }
    fs.renameSync(stagedPath, targetPath);
    stagedPath = null;
  } finally {
    if (stagedPath) {
      fs.rmSync(stagedPath, { force: true });
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  try {
    writeNpmInstallReceipt(version.replace(/^v/, ''), configDir);
  } catch {
    // Best-effort install receipt; never fail execution if config dir is read-only.
  }

  return targetPath;
}
