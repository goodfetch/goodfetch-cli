# PydanticAI (Python)

Built on [PydanticAI](https://ai.pydantic.dev/).

Goodfetch tests this Starter every day. The framework belongs to its authors.

## Before a first run

Needs a model's key before a first run (`OPENAI_API_KEY` handed as a Secret). The sample input (`input.sample.json`) and test suite use `"model": "local-stub"` via PydanticAI's `FunctionModel` so tests call no paid model.

## Defaults

- Obeys `robots.txt`, runs `fetch_page` one request at a time (`sequential=True`), and spaces repeated requests to the same host one second apart (`SAME_DOMAIN_DELAY_SECONDS = 1.0`)
- Targets Goodfetch's Proving ground first (`https://proving-ground.goodfetch.dev/`)
- No proxy code; identifies itself with PydanticAI's name
- Publisher telemetry and banners switched off by default (`DISABLE_TELEMETRY = True`: `Agent.instrument_all(False)`, `LOGFIRE_SEND_TO_LOGFIRE=false`, `OTEL_SDK_DISABLED=true`, `PYDANTIC_AI_NO_BANNER=1`, `pydantic_ai.BANNER_ENABLED = False`)
- Smallest tested machine size: 256 MiB (`run.memory_mib` in `goodfetch-cloud.toml`)

## Usage

```bash
uv sync --frozen
uv run pytest
uv run python main.py
```

Results are written to the Output directory (`GOODFETCH_OUTPUT_DIR`, defaulting to `./output`) as `result.json`.
