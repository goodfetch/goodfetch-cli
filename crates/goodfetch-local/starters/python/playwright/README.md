# Playwright (Python)

Built on [Playwright](https://playwright.dev/).

Goodfetch tests this Starter every day. The framework belongs to its authors.

## Defaults

- Obeys `robots.txt`
- One request at a time (sequential single-page crawl), one second apart (`SAME_DOMAIN_DELAY_SECONDS = 1.0`)
- Stops at 20 pages on the sample input (`input.sample.json`)
- Targets Goodfetch's Proving ground first (`https://proving-ground.goodfetch.dev/`)
- No proxy code; identifies itself with Playwright's name
- Keeps Chromium's sandbox on and ships a digest-pinned, non-root `Dockerfile` (unused when running locally without Docker)
- Smallest tested machine size: 1024 MiB (`run.memory_mib` in `goodfetch-cloud.toml`)

## Usage

```bash
uv sync --frozen
uv run playwright install chromium
uv run pytest
uv run python main.py
```

Results are written to the Output directory (`GOODFETCH_OUTPUT_DIR`, defaulting to `./output`) in `results.jsonl`.
