# Scrapy (Python)

Built on [Scrapy](https://scrapy.org/).

Goodfetch tests this Starter every day. The framework belongs to its authors.

Scrapy is a trademark of Zyte Group Limited.

## Defaults

- Obeys `robots.txt` (`ROBOTSTXT_OBEY = True`)
- One request at a time (`CONCURRENT_REQUESTS = 1`, `CONCURRENT_REQUESTS_PER_DOMAIN = 1`), one second apart (`DOWNLOAD_DELAY = 1.0`, `DOWNLOAD_DELAY_JITTER = 0.0`)
- Stops at 20 pages on the sample input (`input.sample.json`)
- Targets Goodfetch's Proving ground first (`https://proving-ground.goodfetch.dev/`)
- No proxy code; identifies itself with Scrapy's name (`USER_AGENT`)
- Smallest tested machine size: 256 MiB (`run.memory_mib` in `goodfetch-cloud.toml`)
- Persists Scrapy's job queue (`JOBDIR`) under `request_queues/scrapy/` so a Restart resumes from the saved queue

## Usage

```bash
uv sync --frozen
uv run pytest
uv run python main.py
```

Results are written to the Output directory (`GOODFETCH_OUTPUT_DIR`, defaulting to `./storage`) under `datasets/default/`.
