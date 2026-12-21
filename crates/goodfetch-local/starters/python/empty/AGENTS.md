# empty (Python)

## Running and testing

- Sync the environment from the lockfile (no dependencies): `uv sync --frozen`
- Run the program locally: `uv run python main.py` (reads `GOODFETCH_INPUT_FILE` or the sample default in `main.py`)
- Run the test suite: `uv run python -m unittest discover -v`

## Where results go

Results go into the Output directory (`GOODFETCH_OUTPUT_DIR`, defaulting to `./output`) as `result.json`.

## Rules before changing this Recipe

- Keep any requests you add polite by default (obey `robots.txt`, one request at a time, one second apart) unless the person asks otherwise.
- Ask the person before adding a proxy or adding or changing a Dockerfile.
- Do not add the Apify SDK (`apify`).
