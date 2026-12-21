# scrapy

## Running and testing

- Install dependencies from the lockfile: `uv sync --frozen`
- Run the program locally: `uv run python main.py` (reads `GOODFETCH_INPUT_FILE`, `key_value_stores/default/INPUT.json`, or the sample defaults in `main.py`)
- Run the test suite: `uv run pytest`

## Where results go

Results go into the Output directory (`GOODFETCH_OUTPUT_DIR`, defaulting to `./storage`):

- Extracted rows are written as numbered JSON files under `datasets/default/`.
- Scrapy's persisted job state (`JOBDIR`) lives under `request_queues/scrapy/` so a Restart resumes from the saved queue without re-fetching completed pages.

## Rules before changing this Recipe

- Keep the polite settings in `main.py` (`ROBOTSTXT_OBEY`, `CONCURRENT_REQUESTS`, `CONCURRENT_REQUESTS_PER_DOMAIN`, `DOWNLOAD_DELAY`, `DOWNLOAD_DELAY_JITTER`, `DEFAULT_MAX_PAGES`, and `USER_AGENT`) unless the person asks otherwise.
- Ask the person before adding a proxy or adding or changing a Dockerfile.
- Do not add the Apify SDK (`apify`).
