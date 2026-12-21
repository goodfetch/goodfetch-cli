# The runtime's fetch with Cheerio (TypeScript)

Built on [Node.js](https://nodejs.org/) `fetch` and [Cheerio](https://cheerio.js.org/).

Goodfetch tests this Starter every day. The framework belongs to its authors.

## Defaults

- Obeys `robots.txt` before fetching the page
- Targets Goodfetch's Proving ground first (`https://proving-ground.goodfetch.dev/`)
- No proxy code; identifies itself with Node's `fetch` and Cheerio
- Smallest tested machine size: 256 MiB (`run.memory_mib` in `goodfetch-cloud.toml`)

## Usage

```bash
npm ci
npm test
npm start
```

Results are written to the Output directory (`GOODFETCH_OUTPUT_DIR`, defaulting to `./output`) as `result.json`.
