# Python alone

Built on [Python](https://www.python.org/) with no external dependencies.

Goodfetch tests this Starter every day. The framework belongs to its authors.

## Defaults

- Zero runtime or dev dependencies; uses only the Python standard library
- No outbound requests and no proxy code
- Smallest tested machine size: 256 MiB (`run.memory_mib` in `goodfetch-cloud.toml`)

## Usage

```bash
uv sync --frozen
uv run python -m unittest discover -v
uv run python main.py
```

Results are written to the Output directory (`GOODFETCH_OUTPUT_DIR`, defaulting to `./output`) as `result.json`.
