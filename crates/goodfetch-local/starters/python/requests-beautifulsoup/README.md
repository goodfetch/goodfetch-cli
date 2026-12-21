# requests with BeautifulSoup (Python)

Built on [Requests](https://requests.readthedocs.io/) and [Beautiful Soup](https://www.crummy.com/software/BeautifulSoup/bs4/).

Goodfetch tests this Starter every day. The framework belongs to its authors.

## Defaults

- Obeys `robots.txt` before fetching the page
- Targets Goodfetch's Proving ground first (`https://proving-ground.goodfetch.dev/`)
- No proxy code; identifies itself with `python-requests` and BeautifulSoup
- Smallest tested machine size: 256 MiB (`run.memory_mib` in `goodfetch-cloud.toml`)

## Usage

```bash
uv sync --frozen
uv run pytest
uv run python main.py
```

Results are written to the Output directory (`GOODFETCH_OUTPUT_DIR`, defaulting to `./output`) as `result.json`.
