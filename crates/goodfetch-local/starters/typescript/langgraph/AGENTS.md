# langgraph

## Before a first run

This Starter needs a model's key before a first run against a real model: add `OPENAI_API_KEY` as a Secret (or use `"model": "local-stub"` as in `input.sample.json` for an offline run with no paid model).

## Running and testing

- Install dependencies from the lockfile: `npm ci`
- Run the program locally: `npm start` (reads `GOODFETCH_INPUT_FILE` or the sample defaults in `src/main.ts`)
- Run the test suite (calls no paid model): `npm test`
- Type-check: `npm run typecheck`

## Where results go

Results go into the Output directory (`GOODFETCH_OUTPUT_DIR`, defaulting to `./output`) as `result.json`.

## Rules before changing this Recipe

- Keep the polite settings in `src/main.ts` (`OBEY_ROBOTS_TXT`, `SAME_DOMAIN_DELAY_SECONDS`, `REQUEST_TIMEOUT_MS`, `DISABLE_LANGSMITH_TRACING`, and the framework `USER_AGENT`) unless the person asks otherwise.
- Ask the person before adding a proxy or adding or changing a Dockerfile.
- Do not add the Apify SDK (`apify`).
