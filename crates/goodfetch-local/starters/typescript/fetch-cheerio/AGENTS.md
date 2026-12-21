# fetch-cheerio

## Running and testing

- Install dependencies from the lockfile: `npm ci`
- Run the program locally: `npm start` (reads `GOODFETCH_INPUT_FILE` or the sample default in `src/main.ts`)
- Run the test suite: `npm test`
- Type-check: `npm run typecheck`

## Where results go

Results go into the Output directory (`GOODFETCH_OUTPUT_DIR`, defaulting to `./output`) as `result.json`.

## Rules before changing this Recipe

- Keep the polite settings in `src/main.ts` (`OBEY_ROBOTS_TXT`, `REQUEST_TIMEOUT_MS`, and the framework `USER_AGENT`) unless the person asks otherwise.
- Ask the person before adding a proxy or adding or changing a Dockerfile.
- Do not add the Apify SDK (`apify`).
