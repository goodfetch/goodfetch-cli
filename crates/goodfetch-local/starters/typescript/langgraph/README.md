# LangGraph (TypeScript)

Built on [LangGraph](https://github.com/langchain-ai/langgraphjs).

Goodfetch tests this Starter every day. The framework belongs to its authors.

## Before a first run

Needs a model's key before a first run (`OPENAI_API_KEY` handed as a Secret). The sample input (`input.sample.json`) and test suite use `"model": "local-stub"` inside the compiled LangGraph `StateGraph` so tests call no paid model.

## Defaults

- Obeys `robots.txt`, runs tool calls sequentially one request at a time, and spaces repeated requests to the same host one second apart (`SAME_DOMAIN_DELAY_SECONDS = 1`)
- Targets Goodfetch's Proving ground first (`https://proving-ground.goodfetch.dev/`)
- No proxy code; identifies itself with LangGraph's name
- LangSmith tracing switched off by default (`DISABLE_LANGSMITH_TRACING = true`: sets `LANGSMITH_TRACING`, `LANGSMITH_TRACING_V2`, `LANGCHAIN_TRACING`, `LANGCHAIN_TRACING_V2`, and `LANGCHAIN_CALLBACKS_BACKGROUND` to `"false"`)
- Smallest tested machine size: 256 MiB (`run.memory_mib` in `goodfetch-cloud.toml`)

## Usage

```bash
npm ci
npm test
npm start
```

Results are written to the Output directory (`GOODFETCH_OUTPUT_DIR`, defaulting to `./output`) as `result.json`.
