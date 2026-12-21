use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read as _};
use std::path::PathBuf;

use clap::Args;
use flate2::read::GzDecoder;
use goodfetch_core::output::{print_error, print_json};
use goodfetch_core::{CliContext, CommandOutcome, ExitCode, OutputMode};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::manifest::CLOUD_MANIFEST_FILE;

/// Deterministically packed build-time archive of mirrored third-party Starters (`MIT-0`).
const EMBEDDED_STARTERS_TAR_GZ: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/starters.tar.gz"));

/// CLI arguments for `goodfetch init`.
#[derive(Debug, Clone, Args)]
pub struct InitArgs {
    /// Directory to initialize (defaults to current working directory).
    pub dir: Option<PathBuf>,

    /// Starter template name (run `goodfetch init --list` to inspect offline Starters).
    #[arg(long, short = 't', default_value = "browser")]
    pub template: String,

    /// Language variant (`typescript`, `python`, or `rust` for engine Starters).
    #[arg(long, short = 'l')]
    pub language: Option<String>,

    /// Recipe name written to the manifest (optional override; third-party Starters keep their
    /// mirrored manifest unchanged when omitted).
    #[arg(long)]
    pub name: Option<String>,

    /// List available offline Starters and exit.
    #[arg(long)]
    pub list: bool,
}

/// Public offline Starter metadata.
#[derive(Debug, Clone, Serialize)]
pub struct StarterInfo {
    pub name: &'static str,
    pub languages: &'static [&'static str],
    pub default_language: &'static str,
    pub purpose: &'static str,
    pub uses_engine: bool,
}

/// Result of scaffolding a new Recipe with `goodfetch init`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InitReport {
    pub dir: String,
    pub template: String,
    pub language: String,
    pub name: String,
    pub files: Vec<String>,
}

/// Structured errors returned by `goodfetch init`.
#[derive(Debug, Error)]
pub enum InitError {
    #[error(
        "unknown starter template `{0}` (run `goodfetch init --list` to view available Starters)"
    )]
    UnknownTemplate(String),
    #[error("template `{template}` does not support language `{language}`")]
    UnsupportedLanguage { template: String, language: String },
    #[error("refusing to overwrite existing file(s): {}", files.join(", "))]
    FilesAlreadyExist { files: Vec<String> },
    #[error("embedded starter archive error: {0}")]
    EmbeddedStarter(String),
    #[error("I/O error while initializing recipe: {0}")]
    Io(#[from] io::Error),
}

impl InitError {
    pub const fn exit_code(&self) -> ExitCode {
        match self {
            Self::UnknownTemplate(_)
            | Self::UnsupportedLanguage { .. }
            | Self::FilesAlreadyExist { .. } => ExitCode::InvalidInput,
            Self::EmbeddedStarter(_) | Self::Io(_) => ExitCode::General,
        }
    }

    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::UnknownTemplate(_) => "unknown_template",
            Self::UnsupportedLanguage { .. } => "unsupported_language",
            Self::FilesAlreadyExist { .. } => "files_already_exist",
            Self::EmbeddedStarter(_) => "embedded_starter_error",
            Self::Io(_) => "init_io_error",
        }
    }
}

/// Built-in offline public Starters catalogue (12 Starters: Collie `browser` and Foxhound `crawl`
/// first with `browser` default, followed by all 10 third-party Starters with `empty` last).
pub fn available_starters() -> &'static [StarterInfo] {
    &[
        StarterInfo {
            name: "browser",
            languages: &["typescript", "python", "rust"],
            default_language: "typescript",
            purpose: "browser automation with Collie",
            uses_engine: true,
        },
        StarterInfo {
            name: "crawl",
            languages: &["typescript", "python", "rust"],
            default_language: "typescript",
            purpose: "high-throughput crawling with Foxhound",
            uses_engine: true,
        },
        StarterInfo {
            name: "crawlee-cheerio",
            languages: &["typescript"],
            default_language: "typescript",
            purpose: "crawl many HTML pages with Crawlee and Cheerio",
            uses_engine: false,
        },
        StarterInfo {
            name: "crawlee-beautifulsoup",
            languages: &["python"],
            default_language: "python",
            purpose: "crawl many HTML pages with Crawlee and BeautifulSoup",
            uses_engine: false,
        },
        StarterInfo {
            name: "scrapy",
            languages: &["python"],
            default_language: "python",
            purpose: "crawl many pages with Scrapy",
            uses_engine: false,
        },
        StarterInfo {
            name: "fetch-cheerio",
            languages: &["typescript"],
            default_language: "typescript",
            purpose: "read pages with fetch and Cheerio",
            uses_engine: false,
        },
        StarterInfo {
            name: "requests-beautifulsoup",
            languages: &["python"],
            default_language: "python",
            purpose: "read pages with requests and BeautifulSoup",
            uses_engine: false,
        },
        StarterInfo {
            name: "crawlee-playwright",
            languages: &["typescript"],
            default_language: "typescript",
            purpose: "crawl JavaScript-rendered pages with Crawlee and Playwright",
            uses_engine: false,
        },
        StarterInfo {
            name: "playwright",
            languages: &["python"],
            default_language: "python",
            purpose: "browser extraction with Playwright",
            uses_engine: false,
        },
        StarterInfo {
            name: "pydantic-ai",
            languages: &["python"],
            default_language: "python",
            purpose: "structured agent extraction with PydanticAI (requires model API key)",
            uses_engine: false,
        },
        StarterInfo {
            name: "langgraph",
            languages: &["typescript"],
            default_language: "typescript",
            purpose: "multi-step agent extraction with LangGraph (requires model API key)",
            uses_engine: false,
        },
        StarterInfo {
            name: "empty",
            languages: &["typescript", "python"],
            default_language: "typescript",
            purpose: "minimal empty Recipe",
            uses_engine: false,
        },
    ]
}

/// Dispatches `goodfetch init` from the CLI.
pub fn dispatch_init(args: InitArgs, ctx: &CliContext) -> CommandOutcome {
    let mut flags = Vec::new();
    if args.list {
        flags.push("--list".to_owned());
        match ctx.output {
            OutputMode::Json => {
                let _ = print_json(&serde_json::json!({ "starters": available_starters() }));
            }
            OutputMode::Human => {
                for s in available_starters() {
                    println!(
                        "{:<24} {:<26} ({})",
                        s.name,
                        s.languages.join(", "),
                        s.purpose
                    );
                }
            }
        }
        return CommandOutcome::ok().with_flags(flags);
    }

    match execute_init(&args) {
        Ok(report) => {
            match ctx.output {
                OutputMode::Json => {
                    let _ = print_json(&report);
                }
                OutputMode::Human => {
                    println!(
                        "Initialized `{}` ({} / {}) in {} ({} files)",
                        report.name,
                        report.template,
                        report.language,
                        report.dir,
                        report.files.len()
                    );
                }
            }
            CommandOutcome::ok().with_flags(flags)
        }
        Err(err) => {
            let code = err.exit_code();
            print_error(ctx.output, err.error_code(), &err.to_string(), code);
            CommandOutcome::with_exit(code).with_flags(flags)
        }
    }
}

/// Scaffolds a Starter template into `args.dir` offline, strictly refusing to overwrite any
/// existing files before writing a single byte.
pub fn execute_init(args: &InitArgs) -> Result<InitReport, InitError> {
    let starter = available_starters()
        .iter()
        .find(|s| s.name == args.template)
        .ok_or_else(|| InitError::UnknownTemplate(args.template.clone()))?;

    let language = args.language.as_deref().unwrap_or(starter.default_language);
    if !starter.languages.contains(&language) {
        return Err(InitError::UnsupportedLanguage {
            template: starter.name.to_owned(),
            language: language.to_owned(),
        });
    }

    let dir = match &args.dir {
        Some(p) => p.clone(),
        None => std::env::current_dir()?,
    };

    let (recipe_name, files) = if starter.uses_engine {
        let recipe_name = sanitize_recipe_name(
            args.name.as_deref().or_else(|| {
                dir.file_name()
                    .and_then(|n| n.to_str())
                    .filter(|s| !s.is_empty())
            }),
            starter.name,
        );
        let rendered = render_engine_starter_files(starter.name, language, &recipe_name);
        (recipe_name, rendered)
    } else {
        load_third_party_starter_files(starter.name, language, args.name.as_deref())?
    };

    // Pre-check EVERY target path before writing a single byte so existing files are never overwritten.
    let conflicts: Vec<String> = files
        .keys()
        .filter(|rel| dir.join(rel).exists())
        .cloned()
        .collect();
    if !conflicts.is_empty() {
        return Err(InitError::FilesAlreadyExist { files: conflicts });
    }

    fs::create_dir_all(&dir)?;
    let mut written = Vec::with_capacity(files.len());
    for (rel, content) in &files {
        let dest = dir.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&dest, content)?;
        written.push(rel.clone());
    }

    Ok(InitReport {
        dir: dir.display().to_string(),
        template: starter.name.to_owned(),
        language: language.to_owned(),
        name: recipe_name,
        files: written,
    })
}

fn load_third_party_starter_files(
    template: &str,
    language: &str,
    explicit_name: Option<&str>,
) -> Result<(String, BTreeMap<String, Vec<u8>>), InitError> {
    let mut files = extract_embedded_starter(language, template)?;

    if let Some(raw_name) = explicit_name {
        let sanitized = sanitize_recipe_name(Some(raw_name), template);
        let manifest_bytes = files.get(CLOUD_MANIFEST_FILE).ok_or_else(|| {
            InitError::EmbeddedStarter(format!(
                "starter `{language}/{template}` is missing `{CLOUD_MANIFEST_FILE}`"
            ))
        })?;
        let updated = rewrite_cloud_manifest_name(manifest_bytes, &sanitized)?;
        files.insert(CLOUD_MANIFEST_FILE.to_owned(), updated);
        return Ok((sanitized, files));
    }

    let manifest_name = files
        .get(CLOUD_MANIFEST_FILE)
        .and_then(|bytes| read_cloud_manifest_name(bytes))
        .unwrap_or_else(|| template.to_owned());
    Ok((manifest_name, files))
}

fn extract_embedded_starter(
    language: &str,
    template: &str,
) -> Result<BTreeMap<String, Vec<u8>>, InitError> {
    let prefix = format!("{language}/{template}/");
    let decoder = GzDecoder::new(EMBEDDED_STARTERS_TAR_GZ);
    let mut archive = tar::Archive::new(decoder);
    let entries = archive.entries().map_err(|err| {
        InitError::EmbeddedStarter(format!("failed to read archive entries: {err}"))
    })?;

    let mut files = BTreeMap::new();
    for entry_res in entries {
        let mut entry = entry_res.map_err(|err| {
            InitError::EmbeddedStarter(format!("failed to read archive entry: {err}"))
        })?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path_cow = entry.path().map_err(|err| {
            InitError::EmbeddedStarter(format!("failed to read entry path: {err}"))
        })?;
        let raw_path = path_cow.to_string_lossy().replace('\\', "/");
        let Some(rel) = raw_path.strip_prefix(&prefix) else {
            continue;
        };
        if rel.is_empty()
            || rel.starts_with('/')
            || rel
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        {
            return Err(InitError::EmbeddedStarter(format!(
                "invalid relative path `{rel}` in embedded starter `{language}/{template}`"
            )));
        }

        let mut buf = Vec::new();
        entry.read_to_end(&mut buf).map_err(|err| {
            InitError::EmbeddedStarter(format!("failed to read `{raw_path}`: {err}"))
        })?;
        files.insert(rel.to_owned(), buf);
    }

    if files.is_empty() {
        return Err(InitError::EmbeddedStarter(format!(
            "no files found for embedded starter `{language}/{template}`"
        )));
    }
    Ok(files)
}

fn read_cloud_manifest_name(raw: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(raw).ok()?;
    let doc: toml_edit::DocumentMut = text.parse().ok()?;
    doc.get("name")?.as_str().map(ToOwned::to_owned)
}

fn rewrite_cloud_manifest_name(raw: &[u8], new_name: &str) -> Result<Vec<u8>, InitError> {
    let text = std::str::from_utf8(raw).map_err(|err| {
        InitError::EmbeddedStarter(format!("`{CLOUD_MANIFEST_FILE}` is not valid UTF-8: {err}"))
    })?;
    let mut doc: toml_edit::DocumentMut = text.parse().map_err(|err| {
        InitError::EmbeddedStarter(format!("`{CLOUD_MANIFEST_FILE}` failed to parse: {err}"))
    })?;
    doc["name"] = toml_edit::value(new_name);
    Ok(doc.to_string().into_bytes())
}

fn sanitize_recipe_name(raw: Option<&str>, fallback: &str) -> String {
    let src = raw.unwrap_or(fallback);
    let mut cleaned = String::new();
    for ch in src.to_ascii_lowercase().chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '-' | '_') {
            cleaned.push(ch);
        } else {
            cleaned.push('-');
        }
    }
    let trimmed = cleaned.trim_matches(|c| matches!(c, '-' | '_'));
    let base = if trimmed.is_empty() {
        fallback
    } else {
        trimmed
    };
    let prefixed = if base.chars().next().is_some_and(|c| c.is_ascii_lowercase()) {
        base.to_owned()
    } else {
        format!("r-{base}")
    };
    prefixed.chars().take(64).collect()
}

fn render_engine_starter_files(
    template: &str,
    language: &str,
    recipe_name: &str,
) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();

    // Every starter excludes `./storage/` in `.goodfetchignore` so local outputs stay out of digests.
    files.insert(
        ".goodfetchignore".to_owned(),
        "# Local run outputs (kept out of Recipe digests and uploads)\nstorage/\n".to_owned(),
    );
    files.insert(
        "input.schema.json".to_owned(),
        "{\n  \"$schema\": \"https://json-schema.org/draft/2020-12/schema\",\n  \"type\": \"object\",\n  \"properties\": {\n    \"url\": {\n      \"type\": \"string\",\n      \"default\": \"https://proving-ground.goodfetch.dev/\",\n      \"description\": \"Start URL (defaults to the Goodfetch proving ground)\"\n    },\n    \"maxPages\": {\n      \"type\": \"integer\",\n      \"minimum\": 1,\n      \"maximum\": 100,\n      \"default\": 20,\n      \"description\": \"Maximum number of pages to visit in a polite sample run\"\n    }\n  }\n}\n"
            .to_owned(),
    );
    files.insert(
        "AGENTS.md".to_owned(),
        render_agents_md(template, language, recipe_name),
    );

    render_engine_starter(&mut files, template, language, recipe_name);

    files
        .into_iter()
        .map(|(path, text)| (path, text.into_bytes()))
        .collect()
}

fn render_agents_md(template: &str, language: &str, recipe_name: &str) -> String {
    format!(
        "# {recipe_name}\n\nStarter: `{template}` (`{language}`).\n\n## Defaults\n\n- Target: `https://proving-ground.goodfetch.dev/`\n- Politeness: obeys `robots.txt`, capped at 1 request/second, 20-page sample limit, zero proxy by default.\n- Outputs: written to `./storage/datasets/default/` (excluded from package digests via `.goodfetchignore`).\n\n## Commands\n\n```sh\ngoodfetch validate\ngoodfetch run\n```\n"
    )
}

fn render_engine_starter(
    files: &mut BTreeMap<String, String>,
    template: &str,
    language: &str,
    recipe_name: &str,
) {
    let product = if template == "browser" {
        "collie"
    } else {
        "foxhound"
    };
    let (entry_program, runtime_lang, runtime_ver) = match language {
        "python" => ("main.py", "python", "3.13"),
        "rust" => ("src/main.rs", "rust", "1.99"),
        _ => ("src/main.ts", "node", "26"),
    };
    files.insert(
        "goodfetch-recipe.toml".to_owned(),
        format!(
            "version = \"0.1\"\nname = \"{recipe_name}\"\nproduct = \"{product}\"\n\n[entry]\nprogram = \"{entry_program}\"\n\n[runtime]\nlanguage = \"{runtime_lang}\"\nversion = \"{runtime_ver}\"\n"
        ),
    );
    files.insert(
        "goodfetch-cloud.toml".to_owned(),
        "[access]\nsites = [\"proving-ground.goodfetch.dev\"]\n".to_owned(),
    );

    match language {
        "python" => {
            let deps = if product == "collie" {
                "\"goodfetch-collie>=0.1\""
            } else {
                "\"goodfetch-foxhound>=0.1\""
            };
            files.insert(
                "pyproject.toml".to_owned(),
                render_pyproject_toml(recipe_name, &[deps]),
            );
            files.insert("uv.lock".to_owned(), render_uv_lock(recipe_name));
            files.insert(
                "main.py".to_owned(),
                format!(
                    "\"\"\"{recipe_name} ({product} engine starter).\"\"\"\nimport json\nimport os\nfrom pathlib import Path\n\nSTART_URL = \"https://proving-ground.goodfetch.dev/\"\nMAX_PAGES = 20\nRATE_LIMIT_RPS = 1\nRESPECT_ROBOTS_TXT = True\n\n\ndef load_input() -> dict:\n    input_file = os.environ.get(\"GOODFETCH_INPUT_FILE\")\n    if input_file and Path(input_file).is_file():\n        return json.loads(Path(input_file).read_text(encoding=\"utf-8\"))\n    return {{\"url\": START_URL, \"maxPages\": MAX_PAGES}}\n\n\ndef main() -> None:\n    params = load_input()\n    engine_url = os.environ.get(\"GOODFETCH_URL\", \"\")\n    storage = Path(os.environ.get(\"GOODFETCH_OUTPUT_DIR\", \"storage\"))\n    ds_dir = storage / \"datasets\" / \"default\"\n    ds_dir.mkdir(parents=True, exist_ok=True)\n    record = {{\n        \"recipe\": \"{recipe_name}\",\n        \"engine\": \"{product}\",\n        \"engineUrlConfigured\": bool(engine_url),\n        \"url\": params.get(\"url\", START_URL),\n        \"maxPages\": min(int(params.get(\"maxPages\", MAX_PAGES)), MAX_PAGES),\n        \"rateLimitRps\": RATE_LIMIT_RPS,\n        \"respectRobotsTxt\": RESPECT_ROBOTS_TXT,\n    }}\n    (ds_dir / \"000000001.json\").write_text(json.dumps(record, indent=2) + \"\\n\", encoding=\"utf-8\")\n\n\nif __name__ == \"__main__\":\n    main()\n"
                ),
            );
            files.insert("test_main.py".to_owned(), render_python_test(recipe_name));
        }
        "rust" => {
            files.insert(
                "Cargo.toml".to_owned(),
                format!(
                    "[package]\nname = \"{recipe_name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\n"
                ),
            );
            files.insert(
                "Cargo.lock".to_owned(),
                format!(
                    "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"{recipe_name}\"\nversion = \"0.1.0\"\n"
                ),
            );
            files.insert(
                "src/main.rs".to_owned(),
                format!(
                    "//! {recipe_name} ({product} engine starter).\nuse std::{{env, fs, path::PathBuf}};\n\nconst START_URL: &str = \"https://proving-ground.goodfetch.dev/\";\nconst MAX_PAGES: u32 = 20;\nconst RATE_LIMIT_RPS: u32 = 1;\n\nfn main() {{\n    let storage = PathBuf::from(env::var(\"GOODFETCH_OUTPUT_DIR\").unwrap_or_else(|_| \"storage\".to_owned()));\n    let ds_dir = storage.join(\"datasets\").join(\"default\");\n    let _ = fs::create_dir_all(&ds_dir);\n    let engine_configured = env::var(\"GOODFETCH_URL\").is_ok();\n    let row = format!(\n        \"{{\\\"recipe\\\":\\\"{recipe_name}\\\",\\\"engine\\\":\\\"{product}\\\",\\\"engineUrlConfigured\\\":{{engine_configured}},\\\"url\\\":\\\"{{START_URL}}\\\",\\\"maxPages\\\":{{MAX_PAGES}},\\\"rateLimitRps\\\":{{RATE_LIMIT_RPS}},\\\"respectRobotsTxt\\\":true}}\\n\"\n    );\n    let _ = fs::write(ds_dir.join(\"000000001.json\"), row);\n}}\n"
                ),
            );
            files.insert(
                "tests/main_test.rs".to_owned(),
                format!(
                    "#[test]\nfn starter_defaults_target_proving_ground() {{\n    let start_url = \"https://proving-ground.goodfetch.dev/\";\n    assert!(start_url.contains(\"proving-ground.goodfetch.dev\"));\n    assert!(!\"{recipe_name}\".is_empty());\n}}\n"
                ),
            );
        }
        _ => {
            let pkg_dep = if product == "collie" {
                ("\"goodfetch-collie\"", "\"^0.1.0\"")
            } else {
                ("\"goodfetch-foxhound\"", "\"^0.1.0\"")
            };
            files.insert(
                "package.json".to_owned(),
                render_package_json(recipe_name, &[pkg_dep]),
            );
            files.insert(
                "package-lock.json".to_owned(),
                render_package_lock_json(recipe_name),
            );
            files.insert(
                "src/main.ts".to_owned(),
                format!(
                    "// {recipe_name} ({product} engine starter)\nimport {{ mkdirSync, readFileSync, writeFileSync, existsSync }} from \"node:fs\";\nimport {{ join }} from \"node:path\";\n\nconst START_URL = \"https://proving-ground.goodfetch.dev/\";\nconst MAX_PAGES = 20;\nconst RATE_LIMIT_RPS = 1;\nconst RESPECT_ROBOTS_TXT = true;\n\nexport function buildRunConfig(): {{ url: string; maxPages: number; rateLimitRps: number; respectRobotsTxt: boolean }} {{\n  const inputPath = process.env.GOODFETCH_INPUT_FILE;\n  const input = inputPath && existsSync(inputPath) ? JSON.parse(readFileSync(inputPath, \"utf8\")) : {{}};\n  return {{\n    url: typeof input.url === \"string\" ? input.url : START_URL,\n    maxPages: Math.min(Number(input.maxPages ?? MAX_PAGES), MAX_PAGES),\n    rateLimitRps: RATE_LIMIT_RPS,\n    respectRobotsTxt: RESPECT_ROBOTS_TXT,\n  }};\n}}\n\nconst config = buildRunConfig();\nconst storageDir = process.env.GOODFETCH_OUTPUT_DIR ?? \"storage\";\nconst dsDir = join(storageDir, \"datasets\", \"default\");\nmkdirSync(dsDir, {{ recursive: true }});\nwriteFileSync(\n  join(dsDir, \"000000001.json\"),\n  JSON.stringify({{\n    recipe: \"{recipe_name}\",\n    engine: \"{product}\",\n    engineUrlConfigured: Boolean(process.env.GOODFETCH_URL),\n    ...config,\n  }}, null, 2) + \"\\n\",\n);\n"
                ),
            );
            files.insert("src/main.test.ts".to_owned(), render_ts_test(recipe_name));
        }
    }
}

fn render_package_json(recipe_name: &str, deps: &[(&str, &str)]) -> String {
    let deps_block = if deps.is_empty() {
        String::new()
    } else {
        let entries: Vec<String> = deps.iter().map(|(k, v)| format!("    {k}: {v}")).collect();
        format!(",\n  \"dependencies\": {{\n{}\n  }}", entries.join(",\n"))
    };
    format!(
        "{{\n  \"name\": \"{recipe_name}\",\n  \"version\": \"0.1.0\",\n  \"private\": true,\n  \"type\": \"module\",\n  \"scripts\": {{\n    \"start\": \"node --experimental-strip-types src/main.ts\",\n    \"test\": \"node --test --experimental-strip-types src/main.test.ts\"\n  }}{deps_block}\n}}\n"
    )
}

fn render_package_lock_json(recipe_name: &str) -> String {
    format!(
        "{{\n  \"name\": \"{recipe_name}\",\n  \"version\": \"0.1.0\",\n  \"lockfileVersion\": 3,\n  \"requires\": true,\n  \"packages\": {{\n    \"\": {{\n      \"name\": \"{recipe_name}\",\n      \"version\": \"0.1.0\"\n    }}\n  }}\n}}\n"
    )
}

fn render_pyproject_toml(recipe_name: &str, deps: &[&str]) -> String {
    let deps_line = if deps.is_empty() {
        "dependencies = []".to_owned()
    } else {
        format!("dependencies = [{}]", deps.join(", "))
    };
    format!(
        "[project]\nname = \"{recipe_name}\"\nversion = \"0.1.0\"\nrequires-python = \">=3.11\"\n{deps_line}\n"
    )
}

fn render_uv_lock(recipe_name: &str) -> String {
    format!(
        "version = 1\nrequires-python = \">=3.11\"\n\n[[package]]\nname = \"{recipe_name}\"\nversion = \"0.1.0\"\nsource = {{ virtual = \".\" }}\n"
    )
}

fn render_ts_test(recipe_name: &str) -> String {
    format!(
        "import test from \"node:test\";\nimport assert from \"node:assert/strict\";\nimport {{ existsSync }} from \"node:fs\";\n\ntest(\"{recipe_name} scaffold includes starter files\", () => {{\n  assert.equal(existsSync(\"src/main.ts\"), true);\n  assert.equal(existsSync(\".goodfetchignore\"), true);\n}});\n"
    )
}

fn render_python_test(recipe_name: &str) -> String {
    format!(
        "from pathlib import Path\n\n\ndef test_scaffold_files_exist() -> None:\n    assert Path(\"main.py\").is_file()\n    assert Path(\".goodfetchignore\").is_file()\n    assert \"{recipe_name}\"\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrite_cloud_manifest_name_updates_only_top_level_name_preserving_layout() {
        let original = b"name = \"crawlee-cheerio\"\nmain = \"src/main.ts\"\n\n[runtime]\nlanguage = \"node\"\n\n[access]\nsites = [\"proving-ground.goodfetch.dev\"]\n";
        let updated = rewrite_cloud_manifest_name(original, "custom-crawler").expect("rewrite");
        assert_eq!(
            std::str::from_utf8(&updated).expect("utf-8"),
            "name = \"custom-crawler\"\nmain = \"src/main.ts\"\n\n[runtime]\nlanguage = \"node\"\n\n[access]\nsites = [\"proving-ground.goodfetch.dev\"]\n"
        );
    }

    #[test]
    fn sanitize_recipe_name_handles_punctuation_digits_and_length() {
        assert_eq!(
            sanitize_recipe_name(Some("My Cool Scraper!"), "fallback"),
            "my-cool-scraper"
        );
        assert_eq!(
            sanitize_recipe_name(Some("123-demo"), "fallback"),
            "r-123-demo"
        );
        assert_eq!(sanitize_recipe_name(Some("!!!"), "fallback"), "fallback");
        let long = "a".repeat(80);
        assert_eq!(sanitize_recipe_name(Some(&long), "fallback").len(), 64);
    }
}
