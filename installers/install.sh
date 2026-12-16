#!/bin/sh
set -eu

# Goodfetch CLI standalone installer (POSIX sh).
# Downloads a release archive, verifies its SHA-256 digest against SHA256SUMS.txt
# before extracting, and installs atomically without performing any pre-consent
# geolocation or telemetry network calls.

REPO="goodfetch/goodfetch-cli"
INSTALL_DIR="${GOODFETCH_INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${GOODFETCH_VERSION:-latest}"
BASE_URL="${GOODFETCH_INSTALL_BASE_URL:-}"
TELEMETRY_MODE_HINT="${GOODFETCH_TELEMETRY_MODE:-}"

fail() {
  printf 'error: %s\n' "$1" >&2
  exit 1
}

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    fail "required command '$1' was not found on PATH"
  fi
}

detect_platform() {
  os_raw="$(uname -s)"
  arch_raw="$(uname -m)"

  case "$os_raw" in
    Darwin) os_name="macos" ;;
    Linux) os_name="linux" ;;
    *) fail "unsupported operating system: $os_raw" ;;
  esac

  case "$arch_raw" in
    arm64 | aarch64) arch_name="arm64" ;;
    x86_64 | amd64) arch_name="x64" ;;
    *) fail "unsupported CPU architecture: $arch_raw" ;;
  esac

  ASSET="goodfetch-${os_name}-${arch_name}.tar.gz"
}

download_file() {
  src_url="$1"
  dst_path="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$src_url" -o "$dst_path"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dst_path" "$src_url"
  else
    fail "either 'curl' or 'wget' is required to download Goodfetch CLI"
  fi
}

sha256_file() {
  target="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$target" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$target" | awk '{print tolower($1)}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$target" | awk '{print tolower($NF)}'
  else
    fail "no SHA-256 verification tool found (expected sha256sum, shasum, or openssl)"
  fi
}

lookup_checksum() {
  sums_file="$1"
  asset_name="$2"
  awk -v target="$asset_name" '
    $0 ~ /^[[:space:]]*#/ || NF < 2 { next }
    {
      name = $2
      sub(/^\*/, "", name)
      sub(/^\.\//, "", name)
      if (name == target) {
        print tolower($1)
        exit 0
      }
    }
  ' "$sums_file"
}

resolve_config_dir() {
  if [ -n "${GOODFETCH_CONFIG_DIR:-}" ]; then
    printf '%s' "$GOODFETCH_CONFIG_DIR"
  elif [ -n "${XDG_CONFIG_HOME:-}" ]; then
    printf '%s/goodfetch' "$XDG_CONFIG_HOME"
  else
    printf '%s/.config/goodfetch' "$HOME"
  fi
}

write_install_receipt() {
  cfg_dir="$(resolve_config_dir)"
  mkdir -p "$cfg_dir"
  installed_version="$1"
  receipt_tmp="$cfg_dir/.install.json.tmp.$$"
  printf '{\n  "method": "standalone",\n  "version": "%s"\n}\n' "$installed_version" >"$receipt_tmp"
  mv "$receipt_tmp" "$cfg_dir/install.json"

  case "$TELEMETRY_MODE_HINT" in
    opt-in | opt-out)
      if [ ! -f "$cfg_dir/telemetry.json" ]; then
        telem_tmp="$cfg_dir/.telemetry.json.tmp.$$"
        # Use a placeholder install_id only if telemetry.json does not exist; CLI rotates/validates on load.
        now_utc="$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || printf '1970-01-01T00:00:00Z')"
        printf '{\n  "install_id": "00000000-0000-4000-8000-000000000000",\n  "install_id_rotated_at": "%s",\n  "region_mode": "%s",\n  "consent": "unset",\n  "notice_shown": false\n}\n' "$now_utc" "$TELEMETRY_MODE_HINT" >"$telem_tmp"
        mv "$telem_tmp" "$cfg_dir/telemetry.json"
      fi
      ;;
    *) ;;
  esac
}

main() {
  need_cmd tar
  need_cmd mktemp
  need_cmd awk
  detect_platform

  if [ -n "$BASE_URL" ]; then
    download_base="${BASE_URL%/}"
  elif [ "$VERSION" = "latest" ]; then
    download_base="https://github.com/${REPO}/releases/latest/download"
  else
    case "$VERSION" in
      v*) tag="$VERSION" ;;
      *) tag="v${VERSION}" ;;
    esac
    download_base="https://github.com/${REPO}/releases/download/${tag}"
  fi

  tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/goodfetch-install.XXXXXX")"
  cleanup() {
    rm -rf "$tmpdir"
  }
  trap cleanup EXIT INT TERM

  sums_path="$tmpdir/SHA256SUMS.txt"
  archive_path="$tmpdir/$ASSET"

  download_file "${download_base}/SHA256SUMS.txt" "$sums_path"
  expected_sha="$(lookup_checksum "$sums_path" "$ASSET")"
  if [ -z "$expected_sha" ]; then
    fail "SHA256SUMS.txt did not contain an entry for ${ASSET}"
  fi

  download_file "${download_base}/${ASSET}" "$archive_path"
  actual_sha="$(sha256_file "$archive_path")"
  if [ "$actual_sha" != "$expected_sha" ]; then
    fail "SHA-256 checksum mismatch for ${ASSET} (expected ${expected_sha}, got ${actual_sha})"
  fi

  extract_dir="$tmpdir/extract"
  mkdir -p "$extract_dir"
  tar -xzf "$archive_path" -C "$extract_dir"
  if [ ! -f "$extract_dir/goodfetch" ]; then
    fail "release archive did not contain flat 'goodfetch' binary at archive root"
  fi

  mkdir -p "$INSTALL_DIR"
  staged="$INSTALL_DIR/.goodfetch.tmp.$$"
  cp "$extract_dir/goodfetch" "$staged"
  chmod 0755 "$staged"
  mv "$staged" "$INSTALL_DIR/goodfetch"

  reported_ver="$("$INSTALL_DIR/goodfetch" --version 2>/dev/null | awk '{print $NF}' || printf '%s' "$VERSION")"
  write_install_receipt "$reported_ver"

  printf 'Installed goodfetch (%s) to %s/goodfetch\n' "$reported_ver" "$INSTALL_DIR"
  case ":$PATH:" in
    *":$INSTALL_DIR:"*) ;;
    *)
      printf 'Add %s to your PATH to invoke goodfetch directly.\n' "$INSTALL_DIR"
      ;;
  esac
}

main "$@"
