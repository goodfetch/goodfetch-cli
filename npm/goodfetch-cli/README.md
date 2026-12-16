# @goodfetch/cli

Thin npm launcher for the standalone Rust [Goodfetch CLI](https://github.com/goodfetch/goodfetch-cli).

On first run, it downloads the native `goodfetch` binary for your platform from GitHub Releases, verifies its SHA-256 checksum against `SHA256SUMS.txt` before extracting, caches it locally, and forwards all arguments and exit codes directly to the native binary.
