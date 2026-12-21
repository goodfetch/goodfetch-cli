# crawlee-cheerio

## Running and testing

- Install dependencies from the lockfile: `npm ci`
- Run the program locally: `npm start` (reads `GOODFETCH_INPUT_FILE`, `key_value_stores/default/INPUT.json`, or the sample defaults in `src/main.ts`)
- Run the test suite: `npm test`
- Type-check: `npm run typecheck`

## Where results go

Results go into the Output directory (`CRAWLEE_STORAGE_DIR` or `GOODFETCH_OUTPUT_DIR`, defaulting to `./storage`) using Crawlee's layout:

- Extracted rows are written as JSON files under `datasets/default/`.
- Crawlee's request queue lives under `request_queues/default/` and is preserved across a Restart (`purgeOnStart: false`).

## Rules before changing this Recipe

- Keep the polite settings in `src/main.ts` (`OBEY_ROBOTS_TXT`, `MAX_CONCURRENCY`, `SAME_DOMAIN_DELAY_SECONDS`, `DEFAULT_MAX_PAGES`, and the framework `USER_AGENT`) unless the person asks otherwise.
- Ask the person before adding a proxy or adding or changing a Dockerfile.
- Do not add the Apify SDK (`apify`).
