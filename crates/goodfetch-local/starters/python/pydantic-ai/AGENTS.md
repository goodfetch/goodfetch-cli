# pydantic-ai

## Before a first run

This Starter needs a model's key before a first run against a real model: add `OPENAI_API_KEY` as a Secret (or use `"model": "local-stub"` as in `input.sample.json` for an offline run with no paid model).

## Running and testing

- Install dependencies from the lockfile: `uv sync --frozen`
- Run the program locally: `uv run python main.py` (reads `GOODFETCH_INPUT_FILE` or the sample defaults in `main.py`)
- Run the test suite (calls no paid model): `uv run pytest`

## Where results go

Results go into the Output directory (`GOODFETCH_OUTPUT_DIR`, defaulting to `./output`) as `result.json`.

## Rules before changing this Recipe

- Keep the polite settings in `main.py` (`OBEY_ROBOTS_TXT`, `SAME_DOMAIN_DELAY_SECONDS`, `REQUEST_TIMEOUT_SECONDS`, `DISABLE_TELEMETRY`, and the framework `USER_AGENT`) unless the person asks otherwise.
- Ask the person before adding a proxy or adding or changing a Dockerfile.
- Do not add the Apify SDK (`apify`).
