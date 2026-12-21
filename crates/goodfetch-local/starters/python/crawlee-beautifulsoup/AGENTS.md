# crawlee-beautifulsoup

## Running and testing

- Install dependencies from the lockfile: `uv sync --frozen`
- Run the program locally: `uv run python main.py` (reads `GOODFETCH_INPUT_FILE`, `key_value_stores/default/INPUT.json`, or the sample defaults in `main.py`)
- Run the test suite: `uv run pytest`

## Where results go

Results go into the Output directory (`CRAWLEE_STORAGE_DIR` or `GOODFETCH_OUTPUT_DIR`, defaulting to `./storage`) using Crawlee's layout:

- Extracted rows are written as JSON files under `datasets/default/`.
- Crawlee's request queue lives under `request_queues/default/` and is preserved across a Restart (`purge_on_start=False`).

## Rules before changing this Recipe

- Keep the polite settings in `main.py` (`OBEY_ROBOTS_TXT`, `MAX_CONCURRENCY`, `SAME_DOMAIN_DELAY_SECONDS`, `DEFAULT_MAX_PAGES`, and the framework `USER_AGENT`) unless the person asks otherwise.
- Ask the person before adding a proxy or adding or changing a Dockerfile.
- Do not add the Apify SDK (`apify`).
