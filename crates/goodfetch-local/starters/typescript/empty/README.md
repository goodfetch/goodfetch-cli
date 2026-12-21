# TypeScript alone

Built on [Node.js](https://nodejs.org/) and [TypeScript](https://www.typescriptlang.org/) with no external dependencies.

Goodfetch tests this Starter every day. The framework belongs to its authors.

## Defaults

- Zero runtime or dev dependencies; runs directly with Node's native TypeScript support
- No outbound requests and no proxy code
- Smallest tested machine size: 256 MiB (`run.memory_mib` in `goodfetch-cloud.toml`)

## Usage

```bash
npm ci
npm test
npm start
```

Results are written to the Output directory (`GOODFETCH_OUTPUT_DIR`, defaulting to `./output`) as `result.json`.
