# Goodfetch CLI Agent Skill

Use `goodfetch` to scaffold, validate, run, test, and publish Goodfetch Recipes from any terminal or coding agent.

## Global Machine-Readable Contract

- Pass `--json` on any command to receive strictly valid JSON on `stdout`. All human text, progress lines, notices, and child process output route to `stderr`.
- Semantic exit codes across every command:
  - `0` — success
  - `1` — run, build, or general failure
  - `2` — authentication or permission failure
  - `3` — invalid manifest, input, argument, or schema
  - `4` — timeout or user-aborted operation
  - `5` — requested resource, Recipe, version, or file not found

## Commands Overview

### Local Development & Diagnostics (Offline)
- `goodfetch init [DIR] [--template <name>] [--language <typescript|python|rust>] [--name <slug>] [--list]`
  - Scaffolds one of the 12 offline Starters in order: `browser` (default, Collie), `crawl` (Foxhound), `crawlee-cheerio`, `crawlee-beautifulsoup`, `scrapy`, `fetch-cheerio`, `requests-beautifulsoup`, `crawlee-playwright`, `playwright`, `pydantic-ai`, `langgraph`, and `empty` (`typescript`, `python`).
  - Generates polite-by-default code (`robots.txt`, 1 req/s, 20-page sample, `proving-ground.goodfetch.dev`, zero proxy) with `AGENTS.md`, pinned lockfile, test file, `input.sample.json` and `README.md` (third-party Starters) or `input.schema.json` (engine Starters), and `storage/` in `.goodfetchignore`.
  - Never overwrites existing files.
- `goodfetch validate [DIR] [--json]`
  - Validates `goodfetch-recipe.toml` and/or `goodfetch-cloud.toml` (against Draft 2020-12 `goodfetch-cloud.schema.json`), `input.schema.json`, Dataset JSON Schemas and `field_rules`, directory-pruned `.goodfetchignore` / `ALWAYS_IGNORED` preview, and the deterministic `#1664` SHA-256 tree digest offline.
- `goodfetch run [DIR] [OPTIONS] [-- ARGS...]`
  - Runs a Recipe locally on the host or inside `--docker` / `--podman` (host-orchestrated; uses `Dockerfile` or falls back to a runtime Standard Dockerfile with `WORKDIR /recipe`; never mounts `/var/run/docker.sock`, never passes secret values on container argv, and binds `--debug [PORT]` strictly to `127.0.0.1`).
  - Fail-fast pre-flight validation (manifests, input schema, Secrets, proxy config, engine/command) runs before `--purge` touches `./storage/`.
  - Storage defaults to `./storage/`. `--purge` defaults to `true`, clearing datasets, queues, and non-input key-value store entries while preserving `./storage/key_value_stores/default/INPUT.json` safely without following symlinks. Pass `--no-purge` to retain prior storage.
  - Pass run inputs safely without clobbering `INPUT.json` using `--input '<json>'`, `--input-file <path|->`, or non-blocking piped stdin. Inputs (including empty `{}` when none are supplied) validate against `input.schema.json` when present.
  - Injects `GOODFETCH_OUTPUT_DIR`, `CRAWLEE_STORAGE_DIR`, and `APIFY_LOCAL_STORAGE_DIR` (omitting `APIFY_IS_AT_HOME` unless `--cloud-sim` is active).
  - For Collie/Foxhound Recipes (`product = "collie" | "foxhound"`), honors an already-configured `GOODFETCH_URL` + `GOODFETCH_TOKEN` daemon or spawns and cleanly stops an ephemeral loopback daemon (or runs `entry.crawl` directly). Third-party code Recipes never check for, download, or spawn Collie/Foxhound.
  - Resolves declared Secrets offline in precedence order: process environment -> `--env-file <path>` -> encrypted local vault (`Namespace::Secrets`). Pass `--allow-missing-secrets` to skip missing Secrets.
  - Automatically masks every resolved Secret, `--pass-token` Cloud token, `secret_value` input, `--cloud-sim` token, ephemeral engine token, and proxy credential (`>= 8` bytes) in captured child logs.
  - Strips `GOODFETCH_CLOUD_TOKEN` (unless `--pass-token`) and `GOODFETCH_AGE_*` from child and container tool environments.
  - Evaluates emitted dataset rows streaming in memory (supporting both `crawlee` and `files` output layouts) against declared Dataset JSON Schemas and `field_rules` to report local Verdict parity (`verified`, `rejected`, or `not_checked`).
  - Opt-in `--proxy <PROFILE>` resolves local proxy settings offline and starts a strictly loopback (`127.0.0.1`) zero-TLS-termination HTTP/CONNECT proxy bridge.
  - Container flags: `--docker` / `--podman`, `--dev`, `--debug [PORT]`, `--memory <MIB>`, `--cpus <N>`, `--timeout <SECONDS>`, `--proxy <PROFILE>`, `--headed`.
- `goodfetch run --cloud-sim`
  - Starts a loopback storage simulator bound strictly to `127.0.0.1` with an ephemeral per-run Run token (`APIFY_IS_AT_HOME=1`, `APIFY_API_BASE_URL`, `APIFY_TOKEN`, Dataset/KV/Queue + events WebSocket, and `SIGINT`/`SIGTERM` 30 s `migrating` / `persistState` graceful-stop rehearsal).
- `goodfetch actor <get-input|push-data|get-value|set-value>`
  - Interacts with local `./storage/` or a live `--cloud-sim` server.
- `goodfetch doctor [--json]`
  - Read-only inspection of OS/arch, auth/profile readiness, installed runtimes (`node`, `python3`, `python`, `docker`, `podman`, etc.), optional local Collie/Foxhound binary presence (never auto-downloaded), Relay link status, and credential-store reachability.
- `goodfetch help --skill`
  - Prints this bundled offline guide.

### Cloud & Registry Workflows
- `goodfetch login` / `goodfetch logout` / `goodfetch whoami` / `goodfetch auth`
- `goodfetch secret set|list|rm`
- `goodfetch push` / `goodfetch pull` / `goodfetch versions` / `goodfetch api`
- `goodfetch telemetry status|enable|disable|log`
- `goodfetch upgrade [--check]`

## Manifest & Package Rules

1. **Split manifests:**
   - `goodfetch-recipe.toml` is the strict 7-key framework manifest (`version`, `name`, `product`, `entry`, `runtime`, `settings`, `expose`) for Collie and Foxhound Recipes.
   - `goodfetch-cloud.toml` is the strict 15-key manifest used standalone for third-party code Recipes and step-list Recipes (`format = "1"`, `product = "collie" | "foxhound"`, `entry = "steps.json"`), or as a companion alongside `goodfetch-recipe.toml`.
2. **Product discriminator:**
   - Collie or Foxhound is required **if and only if** `product = "collie" | "foxhound"` is declared in either `goodfetch-recipe.toml` or `goodfetch-cloud.toml`.
   - Third-party code Recipes without `product` never check for, download, or spawn Collie or Foxhound.
3. **Ignore rules & `#1664` tree digest:**
   - Package digests apply `.goodfetchignore` plus 10 unconditionally ignored entries (`.git/`, `.env`, `.env.*`, `node_modules/`, `.venv/`, `venv/`, `__pycache__/`, `target/`, `dist/`, `build/`). `.gitignore` is ignored for package hashing.
   - Symbolic links and non-portable or case-colliding paths are refused.
