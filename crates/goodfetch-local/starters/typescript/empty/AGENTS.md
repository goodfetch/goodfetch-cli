# empty (TypeScript)

## Running and testing

- Install from the lockfile (no dependencies): `npm ci`
- Run the program locally: `npm start` (reads `GOODFETCH_INPUT_FILE` or the sample default in `src/main.ts`)
- Run the test suite: `npm test`

## Where results go

Results go into the Output directory (`GOODFETCH_OUTPUT_DIR`, defaulting to `./output`) as `result.json`.

## Rules before changing this Recipe

- Keep any requests you add polite by default (obey `robots.txt`, one request at a time, one second apart) unless the person asks otherwise.
- Ask the person before adding a proxy or adding or changing a Dockerfile.
- Do not add the Apify SDK (`apify`).
