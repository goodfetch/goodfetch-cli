# Crawlee with Playwright (TypeScript)

Built on [Crawlee](https://crawlee.dev/) and [Playwright](https://playwright.dev/).

Goodfetch tests this Starter every day. The framework belongs to its authors.

## Defaults

- Obeys `robots.txt`
- One request at a time (`MAX_CONCURRENCY = 1`), one second apart (`SAME_DOMAIN_DELAY_SECONDS = 1`)
- Stops at 20 pages on the sample input (`input.sample.json`)
- Targets Goodfetch's Proving ground first (`https://proving-ground.goodfetch.dev/`)
- No proxy code; identifies itself with Crawlee's name (browser fingerprinting off)
- Keeps Chromium's sandbox on and ships a digest-pinned, non-root `Dockerfile` (unused when running locally without Docker)
- Smallest tested machine size: 1024 MiB (`run.memory_mib` in `goodfetch-cloud.toml`)
- Keeps Crawlee's storage at start (`purgeOnStart: false`) so a Restart resumes from the saved queue

## Usage

```bash
npm ci
npx playwright install chromium
npm test
npm start
```

Results are written to the Output directory (`CRAWLEE_STORAGE_DIR` or `GOODFETCH_OUTPUT_DIR`, defaulting to `./storage`) under `datasets/default/`.
