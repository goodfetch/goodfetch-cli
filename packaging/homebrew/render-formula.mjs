#!/usr/bin/env node
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

const REQUIRED_ASSETS = [
  'goodfetch-macos-arm64.tar.gz',
  'goodfetch-macos-x64.tar.gz',
  'goodfetch-linux-arm64.tar.gz',
  'goodfetch-linux-x64.tar.gz',
];

export function parseChecksums(text) {
  const map = new Map();
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const parts = line.split(/\s+/);
    if (parts.length < 2) continue;
    const hash = parts[0].toLowerCase();
    const name = parts[1].replace(/^\*/, '').replace(/^\.\//, '');
    if (/^[0-9a-f]{64}$/.test(hash)) {
      map.set(name, hash);
    }
  }
  return map;
}

export function renderFormula(rawVersion, checksumsText) {
  const version = rawVersion.trim().replace(/^v/, '');
  if (!/^[0-9A-Za-z.+-]+$/.test(version)) {
    throw new Error(`Invalid version: ${rawVersion}`);
  }
  const sums = parseChecksums(checksumsText);
  for (const asset of REQUIRED_ASSETS) {
    if (!sums.has(asset)) {
      throw new Error(`Missing SHA-256 checksum for ${asset}`);
    }
  }

  return `class Goodfetch < Formula
  desc "Standalone open-source CLI for Goodfetch"
  homepage "https://goodfetch.dev"
  version "${version}"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    on_arm do
      url "https://github.com/goodfetch/goodfetch-cli/releases/download/v#{version}/goodfetch-macos-arm64.tar.gz"
      sha256 "${sums.get('goodfetch-macos-arm64.tar.gz')}"
    end

    on_intel do
      url "https://github.com/goodfetch/goodfetch-cli/releases/download/v#{version}/goodfetch-macos-x64.tar.gz"
      sha256 "${sums.get('goodfetch-macos-x64.tar.gz')}"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/goodfetch/goodfetch-cli/releases/download/v#{version}/goodfetch-linux-arm64.tar.gz"
      sha256 "${sums.get('goodfetch-linux-arm64.tar.gz')}"
    end

    on_intel do
      url "https://github.com/goodfetch/goodfetch-cli/releases/download/v#{version}/goodfetch-linux-x64.tar.gz"
      sha256 "${sums.get('goodfetch-linux-x64.tar.gz')}"
    end
  end

  def install
    bin.install "goodfetch"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/goodfetch --version")
  end
end
`;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const args = process.argv.slice(2);
  let version = '';
  let checksumsPath = '';
  let outputPath = '';
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--version' && args[i + 1]) {
      version = args[i + 1];
      i += 1;
    } else if (args[i] === '--checksums' && args[i + 1]) {
      checksumsPath = args[i + 1];
      i += 1;
    } else if (args[i] === '--output' && args[i + 1]) {
      outputPath = args[i + 1];
      i += 1;
    }
  }
  if (!version || !checksumsPath) {
    console.error('Usage: render-formula.mjs --version <version> --checksums <SHA256SUMS.txt> [--output <path>]');
    process.exit(2);
  }
  const rendered = renderFormula(version, fs.readFileSync(checksumsPath, 'utf8'));
  if (outputPath) {
    fs.writeFileSync(outputPath, rendered, 'utf8');
  } else {
    process.stdout.write(rendered);
  }
}
