# Crawlee with BeautifulSoup (Python)

Built on [Crawlee](https://crawlee.dev/python) and [Beautiful Soup](https://www.crummy.com/software/BeautifulSoup/bs4/).

Goodfetch tests this Starter every day. The framework belongs to its authors.

## Defaults

- Obeys `robots.txt`
- One request at a time (`MAX_CONCURRENCY = 1`), one second apart (`SAME_DOMAIN_DELAY_SECONDS = 1.0`)
- Stops at 20 pages on the sample input (`input.sample.json`)
- Targets Goodfetch's Proving ground first (`https://proving-ground.goodfetch.dev/`)
- No proxy code; identifies itself with Crawlee's name (browser impersonation off)
- Smallest tested machine size: 256 MiB (`run.memory_mib` in `goodfetch-cloud.toml`)
- Keeps Crawlee's storage at start (`purge_on_start=False`) so a Restart resumes from the saved queue

## Usage

```bash
uv sync --frozen
uv run pytest
uv run python main.py
```

Results are written to the Output directory (`CRAWLEE_STORAGE_DIR` or `GOODFETCH_OUTPUT_DIR`, defaulting to `./storage`) under `datasets/default/`.
