# requests-beautifulsoup

## Running and testing

- Install dependencies from the lockfile: `uv sync --frozen`
- Run the program locally: `uv run python main.py` (reads `GOODFETCH_INPUT_FILE` or the sample default in `main.py`)
- Run the test suite: `uv run pytest`

## Where results go

Results go into the Output directory (`GOODFETCH_OUTPUT_DIR`, defaulting to `./output`) as `result.json`.

## Rules before changing this Recipe

- Keep the polite settings in `main.py` (`OBEY_ROBOTS_TXT`, `REQUEST_TIMEOUT_SECONDS`, and the framework `USER_AGENT`) unless the person asks otherwise.
- Ask the person before adding a proxy or adding or changing a Dockerfile.
- Do not add the Apify SDK (`apify`).
