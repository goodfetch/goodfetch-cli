# playwright

## Running and testing

- Install dependencies from the lockfile: `uv sync --frozen`
- Install Chromium once on your machine: `uv run playwright install chromium`
- Run the program locally: `uv run python main.py` (reads `GOODFETCH_INPUT_FILE`, or the sample defaults in `main.py`)
- Run the test suite: `uv run pytest`

Locally via Goodfetch CLI (`goodfetch run`) or directly on your machine, this Starter runs as a local process without Docker (`Dockerfile` is unused unless you pass `--docker`/`--podman`).

## Where results go

Results go into the Output directory (`GOODFETCH_OUTPUT_DIR`, defaulting to `./output`) as newline-delimited JSON in `results.jsonl`.

## Rules before changing this Recipe

- Keep the polite settings in `main.py` (`OBEY_ROBOTS_TXT`, sequential one-page-at-a-time crawling, `SAME_DOMAIN_DELAY_SECONDS`, `DEFAULT_MAX_PAGES`, and the framework `USER_AGENT`) unless the person asks otherwise.
- Keep Chromium's sandbox enabled (never `--no-sandbox` or `chromium_sandbox=False`) and keep the `Dockerfile` pinned by digest and running as the non-root `app` user.
- Ask the person before adding a proxy or changing the Dockerfile.
- Do not add the Apify SDK (`apify`).
