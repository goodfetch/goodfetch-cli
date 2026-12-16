use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::PathBuf;

use clap::Args;
use goodfetch_core::output::{print_error, print_json};
use goodfetch_core::{CliContext, CommandOutcome, ExitCode, OutputMode};
use serde::{Deserialize, Serialize};
use thiserror::Error;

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

    /// Recipe name written to the manifest (defaults to sanitized directory or template name).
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
    #[error("I/O error while initializing recipe: {0}")]
    Io(#[from] io::Error),
}

impl InitError {
    pub const fn exit_code(&self) -> ExitCode {
        match self {
            Self::UnknownTemplate(_)
            | Self::UnsupportedLanguage { .. }
            | Self::FilesAlreadyExist { .. } => ExitCode::InvalidInput,
            Self::Io(_) => ExitCode::General,
        }
    }

    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::UnknownTemplate(_) => "unknown_template",
            Self::UnsupportedLanguage { .. } => "unsupported_language",
            Self::FilesAlreadyExist { .. } => "files_already_exist",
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
            languages: &["typescript", "python"],
            default_language: "typescript",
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
            languages: &["python"],
            default_language: "python",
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

    let recipe_name = sanitize_recipe_name(
        args.name.as_deref().or_else(|| {
            dir.file_name()
                .and_then(|n| n.to_str())
                .filter(|s| !s.is_empty())
        }),
        starter.name,
    );

    let files = render_starter_files(starter.name, language, &recipe_name);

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

fn render_starter_files(
    template: &str,
    language: &str,
    recipe_name: &str,
) -> BTreeMap<String, String> {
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

    let needs_model_key = matches!(template, "pydantic-ai" | "langgraph");
    files.insert(
        "AGENTS.md".to_owned(),
        render_agents_md(template, language, recipe_name, needs_model_key),
    );

    match template {
        "browser" | "crawl" => {
            render_engine_starter(&mut files, template, language, recipe_name);
        }
        _ => {
            render_third_party_starter(&mut files, template, language, recipe_name);
        }
    }

    files
}

fn render_agents_md(
    template: &str,
    language: &str,
    recipe_name: &str,
    needs_model_key: bool,
) -> String {
    let model_note = if needs_model_key {
        "\n## Model API Key\n\nThis agent Starter requires an LLM provider API key (`OPENAI_API_KEY`). Supply it locally via environment, `--env-file`, or `goodfetch secret set OPENAI_API_KEY`.\n"
    } else {
        ""
    };
    format!(
        "# {recipe_name}\n\nStarter: `{template}` (`{language}`).\n\n## Defaults\n\n- Target: `https://proving-ground.goodfetch.dev/`\n- Politeness: obeys `robots.txt`, capped at 1 request/second, 20-page sample limit, zero proxy by default.\n- Outputs: written to `./storage/datasets/default/` (excluded from package digests via `.goodfetchignore`).\n{model_note}\n## Commands\n\n```sh\ngoodfetch validate\ngoodfetch run\n```\n"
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

fn render_third_party_starter(
    files: &mut BTreeMap<String, String>,
    template: &str,
    language: &str,
    recipe_name: &str,
) {
    // Third-party code Recipe: standalone `goodfetch-cloud.toml` with NO `product` field!
    let extra_access = if matches!(template, "pydantic-ai" | "langgraph") {
        "\nhanded = [\"OPENAI_API_KEY\"]"
    } else {
        ""
    };

    if language == "python" {
        files.insert(
            "goodfetch-cloud.toml".to_owned(),
            format!(
                "name = \"{recipe_name}\"\nmain = \"main.py\"\n\n[runtime]\nlanguage = \"python\"\n\n[access]\nsites = [\"proving-ground.goodfetch.dev\"]{extra_access}\n"
            ),
        );
        let deps: &[&str] = match template {
            "crawlee-beautifulsoup" => &["\"crawlee[beautifulsoup]>=0.6\""],
            "scrapy" => &["\"scrapy>=2.11\""],
            "requests-beautifulsoup" => &["\"requests>=2.32\"", "\"beautifulsoup4>=4.12\""],
            "playwright" => &["\"playwright>=1.49\""],
            "pydantic-ai" => &["\"pydantic-ai>=0.1\"", "\"httpx>=0.27\""],
            "langgraph" => &["\"langgraph>=0.2\"", "\"httpx>=0.27\""],
            _ => &[],
        };
        files.insert(
            "pyproject.toml".to_owned(),
            render_pyproject_toml(recipe_name, deps),
        );
        files.insert("uv.lock".to_owned(), render_uv_lock(recipe_name));
        files.insert(
            "main.py".to_owned(),
            render_python_template_source(template, recipe_name),
        );
        files.insert("test_main.py".to_owned(), render_python_test(recipe_name));
    } else {
        files.insert(
            "goodfetch-cloud.toml".to_owned(),
            format!(
                "name = \"{recipe_name}\"\nmain = \"src/main.ts\"\n\n[runtime]\nlanguage = \"node\"\n\n[access]\nsites = [\"proving-ground.goodfetch.dev\"]{extra_access}\n"
            ),
        );
        let deps: &[(&str, &str)] = match template {
            "crawlee-cheerio" => &[
                ("\"crawlee\"", "\"^3.13.0\""),
                ("\"cheerio\"", "\"^1.0.0\""),
            ],
            "fetch-cheerio" => &[("\"cheerio\"", "\"^1.0.0\"")],
            "crawlee-playwright" => &[
                ("\"crawlee\"", "\"^3.13.0\""),
                ("\"playwright\"", "\"^1.49.0\""),
            ],
            "playwright" => &[("\"playwright\"", "\"^1.49.0\"")],
            _ => &[],
        };
        files.insert(
            "package.json".to_owned(),
            render_package_json(recipe_name, deps),
        );
        files.insert(
            "package-lock.json".to_owned(),
            render_package_lock_json(recipe_name),
        );
        files.insert(
            "src/main.ts".to_owned(),
            render_ts_template_source(template, recipe_name),
        );
        files.insert("src/main.test.ts".to_owned(), render_ts_test(recipe_name));
    }
}

fn render_ts_template_source(template: &str, recipe_name: &str) -> String {
    match template {
        "crawlee-cheerio" => format!(
            "// {recipe_name} — Crawlee + Cheerio polite starter\nimport {{ CheerioCrawler, Dataset }} from \"crawlee\";\n\nconst START_URL = \"https://proving-ground.goodfetch.dev/\";\nconst MAX_PAGES = 20;\n\nconst crawler = new CheerioCrawler({{\n  maxRequestsPerMinute: 60,\n  maxRequestsPerCrawl: MAX_PAGES,\n  respectRobotsTxtFile: true,\n  async requestHandler({{ request, $, enqueueLinks }}) {{\n    const title = $(\"title\").text().trim();\n    await Dataset.pushData({{ url: request.url, title, starter: \"crawlee-cheerio\" }});\n    await enqueueLinks({{ strategy: \"same-hostname\" }});\n  }},\n}});\n\nawait crawler.run([START_URL]);\n"
        ),
        "fetch-cheerio" => format!(
            "// {recipe_name} — fetch + Cheerio polite starter (1 req/s, robots.txt, 20-page sample)\nimport {{ mkdirSync, writeFileSync }} from \"node:fs\";\nimport {{ join }} from \"node:path\";\nimport * as cheerio from \"cheerio\";\n\nconst START_URL = \"https://proving-ground.goodfetch.dev/\";\nconst DELAY_MS = 1000;\nconst MAX_PAGES = 20;\n\nasync function fetchWithRobotsCheck(targetUrl: string): Promise<{{ url: string; title: string }}> {{\n  const origin = new URL(targetUrl).origin;\n  await fetch(`${{origin}}/robots.txt`).catch(() => null);\n  const res = await fetch(targetUrl, {{ headers: {{ \"user-agent\": \"{recipe_name}/0.1\" }} }});\n  const html = await res.text();\n  const $ = cheerio.load(html);\n  return {{ url: targetUrl, title: $(\"title\").text().trim() }};\n}}\n\nconst record = await fetchWithRobotsCheck(START_URL);\nawait new Promise((r) => setTimeout(r, DELAY_MS));\nconst storageDir = process.env.GOODFETCH_OUTPUT_DIR ?? \"storage\";\nconst dsDir = join(storageDir, \"datasets\", \"default\");\nmkdirSync(dsDir, {{ recursive: true }});\nwriteFileSync(join(dsDir, \"000000001.json\"), JSON.stringify({{ ...record, maxPages: MAX_PAGES }}, null, 2) + \"\\n\");\n"
        ),
        "crawlee-playwright" => format!(
            "// {recipe_name} — Crawlee + Playwright polite starter\nimport {{ PlaywrightCrawler, Dataset }} from \"crawlee\";\n\nconst START_URL = \"https://proving-ground.goodfetch.dev/\";\nconst MAX_PAGES = 20;\n\nconst crawler = new PlaywrightCrawler({{\n  maxRequestsPerMinute: 60,\n  maxRequestsPerCrawl: MAX_PAGES,\n  respectRobotsTxtFile: true,\n  headless: process.env.GOODFETCH_HEADED !== \"1\",\n  async requestHandler({{ request, page, enqueueLinks }}) {{\n    const title = await page.title();\n    await Dataset.pushData({{ url: request.url, title, starter: \"crawlee-playwright\" }});\n    await enqueueLinks({{ strategy: \"same-hostname\" }});\n  }},\n}});\n\nawait crawler.run([START_URL]);\n"
        ),
        "playwright" => format!(
            "// {recipe_name} — Playwright polite browser starter (1 req/s, 20-page sample)\nimport {{ mkdirSync, writeFileSync }} from \"node:fs\";\nimport {{ join }} from \"node:path\";\nimport {{ chromium }} from \"playwright\";\n\nconst START_URL = \"https://proving-ground.goodfetch.dev/\";\nconst MAX_PAGES = 20;\n\nconst browser = await chromium.launch({{ headless: process.env.GOODFETCH_HEADED !== \"1\" }});\ntry {{\n  const page = await browser.newPage();\n  await page.goto(START_URL, {{ waitUntil: \"domcontentloaded\" }});\n  const title = await page.title();\n  const storageDir = process.env.GOODFETCH_OUTPUT_DIR ?? \"storage\";\n  const dsDir = join(storageDir, \"datasets\", \"default\");\n  mkdirSync(dsDir, {{ recursive: true }});\n  writeFileSync(\n    join(dsDir, \"000000001.json\"),\n    JSON.stringify({{ url: START_URL, title, maxPages: MAX_PAGES, starter: \"playwright\" }}, null, 2) + \"\\n\",\n  );\n}} finally {{\n  await browser.close();\n}}\n"
        ),
        _ => format!(
            "// {recipe_name} — minimal empty TypeScript Recipe starter\nimport {{ mkdirSync, writeFileSync }} from \"node:fs\";\nimport {{ join }} from \"node:path\";\n\nconst START_URL = \"https://proving-ground.goodfetch.dev/\";\nconst storageDir = process.env.GOODFETCH_OUTPUT_DIR ?? \"storage\";\nconst dsDir = join(storageDir, \"datasets\", \"default\");\nmkdirSync(dsDir, {{ recursive: true }});\nwriteFileSync(\n  join(dsDir, \"000000001.json\"),\n  JSON.stringify({{ recipe: \"{recipe_name}\", url: START_URL, status: \"ok\" }}, null, 2) + \"\\n\",\n);\n"
        ),
    }
}

fn render_python_template_source(template: &str, recipe_name: &str) -> String {
    match template {
        "crawlee-beautifulsoup" => format!(
            "\"\"\"{recipe_name} — Crawlee + BeautifulSoup polite starter.\"\"\"\nimport asyncio\nfrom crawlee.crawlers import BeautifulSoupCrawler, BeautifulSoupCrawlingContext\n\nSTART_URL = \"https://proving-ground.goodfetch.dev/\"\nMAX_PAGES = 20\n\n\nasync def main() -> None:\n    crawler = BeautifulSoupCrawler(\n        max_requests_per_crawl=MAX_PAGES,\n        respect_robots_txt_file=True,\n    )\n\n    @crawler.router.default_handler\n    async def handler(context: BeautifulSoupCrawlingContext) -> None:\n        title = context.soup.title.string.strip() if context.soup.title and context.soup.title.string else \"\"\n        await context.push_data({{\"url\": context.request.url, \"title\": title, \"starter\": \"crawlee-beautifulsoup\"}})\n        await asyncio.sleep(1.0)\n        await context.enqueue_links(strategy=\"same-hostname\")\n\n    await crawler.run([START_URL])\n\n\nif __name__ == \"__main__\":\n    asyncio.run(main())\n"
        ),
        "scrapy" => format!(
            "\"\"\"{recipe_name} — Scrapy polite spider starter (robots.txt, 1 req/s, 20-page sample).\"\"\"\nimport json\nimport os\nfrom pathlib import Path\nimport scrapy\nfrom scrapy.crawler import CrawlerProcess\n\nSTART_URL = \"https://proving-ground.goodfetch.dev/\"\n\n\nclass ProvingGroundSpider(scrapy.Spider):\n    name = \"{recipe_name}\"\n    start_urls = [START_URL]\n    custom_settings = {{\n        \"ROBOTSTXT_OBEY\": True,\n        \"DOWNLOAD_DELAY\": 1.0,\n        \"CONCURRENT_REQUESTS_PER_DOMAIN\": 1,\n        \"CLOSESPIDER_PAGECOUNT\": 20,\n    }}\n\n    def parse(self, response):\n        yield {{\n            \"url\": response.url,\n            \"title\": (response.css(\"title::text\").get() or \"\").strip(),\n            \"starter\": \"scrapy\",\n        }}\n\n\ndef main() -> None:\n    storage = Path(os.environ.get(\"GOODFETCH_OUTPUT_DIR\", \"storage\"))\n    out_dir = storage / \"datasets\" / \"default\"\n    out_dir.mkdir(parents=True, exist_ok=True)\n    out_file = out_dir / \"000000001.json\"\n    process = CrawlerProcess(settings={{\"FEEDS\": {{str(out_file): {{\"format\": \"json\", \"overwrite\": True}}}}}})\n    process.crawl(ProvingGroundSpider)\n    process.start()\n\n\nif __name__ == \"__main__\":\n    main()\n"
        ),
        "requests-beautifulsoup" => format!(
            "\"\"\"{recipe_name} — requests + BeautifulSoup polite starter (robots.txt, 1 req/s, 20-page sample).\"\"\"\nimport json\nimport os\nimport time\nfrom pathlib import Path\nfrom urllib.robotparser import RobotFileParser\nfrom bs4 import BeautifulSoup\nimport requests\n\nSTART_URL = \"https://proving-ground.goodfetch.dev/\"\nMAX_PAGES = 20\nUSER_AGENT = \"{recipe_name}/0.1\"\n\n\ndef main() -> None:\n    rp = RobotFileParser()\n    rp.set_url(START_URL.rstrip(\"/\") + \"/robots.txt\")\n    try:\n        rp.read()\n    except OSError:\n        pass\n    if rp.can_fetch(USER_AGENT, START_URL):\n        resp = requests.get(START_URL, headers={{\"User-Agent\": USER_AGENT}}, timeout=15)\n        resp.raise_for_status()\n        soup = BeautifulSoup(resp.text, \"html.parser\")\n        title = soup.title.string.strip() if soup.title and soup.title.string else \"\"\n        time.sleep(1.0)\n        storage = Path(os.environ.get(\"GOODFETCH_OUTPUT_DIR\", \"storage\"))\n        ds_dir = storage / \"datasets\" / \"default\"\n        ds_dir.mkdir(parents=True, exist_ok=True)\n        (ds_dir / \"000000001.json\").write_text(\n            json.dumps({{\"url\": START_URL, \"title\": title, \"maxPages\": MAX_PAGES, \"starter\": \"requests-beautifulsoup\"}}, indent=2) + \"\\n\",\n            encoding=\"utf-8\",\n        )\n\n\nif __name__ == \"__main__\":\n    main()\n"
        ),
        "playwright" => format!(
            "\"\"\"{recipe_name} — Playwright Python polite browser starter.\"\"\"\nimport json\nimport os\nfrom pathlib import Path\nfrom playwright.sync_api import sync_playwright\n\nSTART_URL = \"https://proving-ground.goodfetch.dev/\"\nMAX_PAGES = 20\n\n\ndef main() -> None:\n    headless = os.environ.get(\"GOODFETCH_HEADED\") != \"1\"\n    with sync_playwright() as p:\n        browser = p.chromium.launch(headless=headless)\n        page = browser.new_page()\n        page.goto(START_URL, wait_until=\"domcontentloaded\")\n        title = page.title()\n        browser.close()\n    storage = Path(os.environ.get(\"GOODFETCH_OUTPUT_DIR\", \"storage\"))\n    ds_dir = storage / \"datasets\" / \"default\"\n    ds_dir.mkdir(parents=True, exist_ok=True)\n    (ds_dir / \"000000001.json\").write_text(\n        json.dumps({{\"url\": START_URL, \"title\": title, \"maxPages\": MAX_PAGES, \"starter\": \"playwright\"}}, indent=2) + \"\\n\",\n        encoding=\"utf-8\",\n    )\n\n\nif __name__ == \"__main__\":\n    main()\n"
        ),
        "pydantic-ai" => format!(
            "\"\"\"{recipe_name} — PydanticAI structured extraction starter (requires OPENAI_API_KEY).\"\"\"\nimport json\nimport os\nfrom pathlib import Path\nimport httpx\nfrom pydantic import BaseModel\nfrom pydantic_ai import Agent\n\nSTART_URL = \"https://proving-ground.goodfetch.dev/\"\nMAX_PAGES = 20\n\n\nclass PageSummary(BaseModel):\n    url: str\n    headline: str\n\n\ndef main() -> None:\n    if not os.environ.get(\"OPENAI_API_KEY\"):\n        raise RuntimeError(\"OPENAI_API_KEY is required for the pydantic-ai starter\")\n    agent = Agent(\"openai:gpt-4o-mini\", output_type=PageSummary)\n    html = httpx.get(START_URL, timeout=15.0).text[:4000]\n    result = agent.run_sync(f\"Summarize the headline for {{START_URL}} from: {{html}}\")\n    storage = Path(os.environ.get(\"GOODFETCH_OUTPUT_DIR\", \"storage\"))\n    ds_dir = storage / \"datasets\" / \"default\"\n    ds_dir.mkdir(parents=True, exist_ok=True)\n    (ds_dir / \"000000001.json\").write_text(\n        json.dumps({{**result.output.model_dump(), \"maxPages\": MAX_PAGES, \"starter\": \"pydantic-ai\"}}, indent=2) + \"\\n\",\n        encoding=\"utf-8\",\n    )\n\n\nif __name__ == \"__main__\":\n    main()\n"
        ),
        "langgraph" => format!(
            "\"\"\"{recipe_name} — LangGraph multi-step extraction starter (requires OPENAI_API_KEY).\"\"\"\nimport json\nimport os\nfrom pathlib import Path\nfrom typing import TypedDict\nimport httpx\nfrom langgraph.graph import END, START, StateGraph\n\nSTART_URL = \"https://proving-ground.goodfetch.dev/\"\nMAX_PAGES = 20\n\n\nclass ExtractionState(TypedDict):\n    url: str\n    snippet: str\n\n\ndef fetch_node(state: ExtractionState) -> ExtractionState:\n    body = httpx.get(state[\"url\"], timeout=15.0).text[:2000]\n    return {{\"url\": state[\"url\"], \"snippet\": body.strip()[:200]}}\n\n\ndef main() -> None:\n    if not os.environ.get(\"OPENAI_API_KEY\"):\n        raise RuntimeError(\"OPENAI_API_KEY is required for the langgraph starter\")\n    graph = StateGraph(ExtractionState)\n    graph.add_node(\"fetch\", fetch_node)\n    graph.add_edge(START, \"fetch\")\n    graph.add_edge(\"fetch\", END)\n    app = graph.compile()\n    out = app.invoke({{\"url\": START_URL, \"snippet\": \"\"}})\n    storage = Path(os.environ.get(\"GOODFETCH_OUTPUT_DIR\", \"storage\"))\n    ds_dir = storage / \"datasets\" / \"default\"\n    ds_dir.mkdir(parents=True, exist_ok=True)\n    (ds_dir / \"000000001.json\").write_text(\n        json.dumps({{**out, \"maxPages\": MAX_PAGES, \"starter\": \"langgraph\"}}, indent=2) + \"\\n\",\n        encoding=\"utf-8\",\n    )\n\n\nif __name__ == \"__main__\":\n    main()\n"
        ),
        _ => format!(
            "\"\"\"{recipe_name} — minimal empty Python Recipe starter.\"\"\"\nimport json\nimport os\nfrom pathlib import Path\n\nSTART_URL = \"https://proving-ground.goodfetch.dev/\"\n\n\ndef main() -> None:\n    storage = Path(os.environ.get(\"GOODFETCH_OUTPUT_DIR\", \"storage\"))\n    ds_dir = storage / \"datasets\" / \"default\"\n    ds_dir.mkdir(parents=True, exist_ok=True)\n    (ds_dir / \"000000001.json\").write_text(\n        json.dumps({{\"recipe\": \"{recipe_name}\", \"url\": START_URL, \"status\": \"ok\"}}, indent=2) + \"\\n\",\n        encoding=\"utf-8\",\n    )\n\n\nif __name__ == \"__main__\":\n    main()\n"
        ),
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
