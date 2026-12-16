use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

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
    #[arg(long, short = 't', default_value = "crawlee-cheerio")]
    pub template: String,

    /// Language variant (`typescript`, `python`, or `rust`) for multi-language Starters.
    #[arg(long, short = 'l')]
    pub language: Option<String>,

    /// Recipe name written to the manifest (defaults to sanitized directory or template name).
    #[arg(long)]
    pub name: Option<String>,

    /// Allow overwriting existing files (refused by default).
    #[arg(long)]
    pub force: bool,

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
    #[error(
        "refusing to overwrite existing file(s) without `--force`: {}",
        files.join(", ")
    )]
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

/// Built-in offline public Starters catalogue.
pub fn available_starters() -> &'static [StarterInfo] {
    &[
        StarterInfo {
            name: "crawlee-cheerio",
            languages: &["typescript"],
            default_language: "typescript",
            purpose: "crawl many pages",
            uses_engine: false,
        },
        StarterInfo {
            name: "crawlee-beautifulsoup",
            languages: &["python"],
            default_language: "python",
            purpose: "crawl many pages",
            uses_engine: false,
        },
        StarterInfo {
            name: "fetch-cheerio",
            languages: &["typescript"],
            default_language: "typescript",
            purpose: "read one page",
            uses_engine: false,
        },
        StarterInfo {
            name: "requests-beautifulsoup",
            languages: &["python"],
            default_language: "python",
            purpose: "read one page",
            uses_engine: false,
        },
        StarterInfo {
            name: "empty",
            languages: &["typescript", "python", "rust"],
            default_language: "typescript",
            purpose: "empty",
            uses_engine: false,
        },
        StarterInfo {
            name: "browser",
            languages: &["typescript", "python"],
            default_language: "typescript",
            purpose: "with the engine",
            uses_engine: true,
        },
        StarterInfo {
            name: "crawl",
            languages: &["typescript", "python"],
            default_language: "typescript",
            purpose: "with the engine",
            uses_engine: true,
        },
    ]
}

/// Dispatches `goodfetch init` from the CLI.
pub fn dispatch_init(args: InitArgs, ctx: &CliContext) -> CommandOutcome {
    let mut flags = Vec::new();
    if args.force {
        flags.push("--force".to_owned());
    }
    if args.list {
        flags.push("--list".to_owned());
        match ctx.output {
            OutputMode::Json => {
                let _ = print_json(&serde_json::json!({ "starters": available_starters() }));
            }
            OutputMode::Human => {
                for s in available_starters() {
                    println!(
                        "{:<24} {:<24} ({})",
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

/// Scaffolds a Starter template into `args.dir` offline without overwriting existing files
/// unless `args.force` is true.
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

    // Pre-check EVERY target path before writing a single byte so partial overwrites never happen.
    if !args.force {
        let conflicts: Vec<String> = files
            .keys()
            .filter(|rel| dir.join(rel).exists())
            .cloned()
            .collect();
        if !conflicts.is_empty() {
            return Err(InitError::FilesAlreadyExist { files: conflicts });
        }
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

    // Every starter ignores `./storage/` in `.goodfetchignore` so local run outputs stay out of archives.
    files.insert(
        ".goodfetchignore".to_owned(),
        "# Local run outputs (kept out of Recipe digests and uploads)\nstorage/\n".to_owned(),
    );
    files.insert(
        "input.schema.json".to_owned(),
        "{\n  \"$schema\": \"https://json-schema.org/draft/2020-12/schema\",\n  \"type\": \"object\",\n  \"properties\": {\n    \"url\": {\n      \"type\": \"string\",\n      \"description\": \"Target page URL\"\n    }\n  }\n}\n"
            .to_owned(),
    );

    match template {
        "browser" | "crawl" => {
            let product = if template == "browser" {
                "collie"
            } else {
                "foxhound"
            };
            let (entry_program, runtime_lang, runtime_ver) = if language == "python" {
                ("main.py", "python", "3.13")
            } else {
                ("src/main.ts", "node", "26")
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
            if language == "python" {
                files.insert(
                    "main.py".to_owned(),
                    format!("# {recipe_name} ({product} starter)\nprint(\"{recipe_name}\")\n"),
                );
            } else {
                files.insert(
                    "src/main.ts".to_owned(),
                    format!(
                        "// {recipe_name} ({product} starter)\nconsole.log(\"{recipe_name}\");\n"
                    ),
                );
                files.insert(
                    "package.json".to_owned(),
                    format!(
                        "{{\n  \"name\": \"{recipe_name}\",\n  \"private\": true,\n  \"type\": \"module\",\n  \"scripts\": {{\n    \"start\": \"node --experimental-strip-types src/main.ts\"\n  }}\n}}\n"
                    ),
                );
            }
        }
        _ => {
            // Third-party code Recipe: `goodfetch-cloud.toml` alone with NO `product` field!
            match language {
                "python" => {
                    files.insert(
                        "goodfetch-cloud.toml".to_owned(),
                        format!(
                            "name = \"{recipe_name}\"\nmain = \"main.py\"\n\n[runtime]\nlanguage = \"python\"\n\n[access]\nsites = [\"proving-ground.goodfetch.dev\"]\n"
                        ),
                    );
                    files.insert(
                        "main.py".to_owned(),
                        format!(
                            "import json\nimport os\nfrom pathlib import Path\n\n\ndef main() -> None:\n    storage = Path(os.environ.get(\"GOODFETCH_OUTPUT_DIR\", \"storage\"))\n    ds_dir = storage / \"datasets\" / \"default\"\n    ds_dir.mkdir(parents=True, exist_ok=True)\n    (ds_dir / \"000000001.json\").write_text(\n        json.dumps({{\"recipe\": \"{recipe_name}\", \"status\": \"ok\"}}),\n        encoding=\"utf-8\",\n    )\n\n\nif __name__ == \"__main__\":\n    main()\n"
                        ),
                    );
                    files.insert(
                        "pyproject.toml".to_owned(),
                        format!(
                            "[project]\nname = \"{recipe_name}\"\nversion = \"0.1.0\"\nrequires-python = \">=3.11\"\n"
                        ),
                    );
                }
                "rust" => {
                    files.insert(
                        "goodfetch-cloud.toml".to_owned(),
                        format!(
                            "name = \"{recipe_name}\"\nmain = \"src/main.rs\"\n\n[runtime]\nlanguage = \"rust\"\n\n[access]\nsites = [\"proving-ground.goodfetch.dev\"]\n"
                        ),
                    );
                    files.insert(
                        "Cargo.toml".to_owned(),
                        format!(
                            "[package]\nname = \"{recipe_name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"
                        ),
                    );
                    files.insert(
                        "src/main.rs".to_owned(),
                        format!("fn main() {{\n    println!(\"{recipe_name}\");\n}}\n"),
                    );
                }
                _ => {
                    files.insert(
                        "goodfetch-cloud.toml".to_owned(),
                        format!(
                            "name = \"{recipe_name}\"\nmain = \"src/main.ts\"\n\n[runtime]\nlanguage = \"node\"\n\n[access]\nsites = [\"proving-ground.goodfetch.dev\"]\n"
                        ),
                    );
                    files.insert(
                        "package.json".to_owned(),
                        format!(
                            "{{\n  \"name\": \"{recipe_name}\",\n  \"private\": true,\n  \"type\": \"module\",\n  \"scripts\": {{\n    \"start\": \"node --experimental-strip-types src/main.ts\"\n  }}\n}}\n"
                        ),
                    );
                    files.insert(
                        "src/main.ts".to_owned(),
                        format!(
                            "import {{ mkdirSync, writeFileSync }} from \"node:fs\";\nimport {{ join }} from \"node:path\";\n\nconst storageDir = process.env.GOODFETCH_OUTPUT_DIR ?? \"storage\";\nconst dsDir = join(storageDir, \"datasets\", \"default\");\nmkdirSync(dsDir, {{ recursive: true }});\nwriteFileSync(\n  join(dsDir, \"000000001.json\"),\n  JSON.stringify({{ recipe: \"{recipe_name}\", status: \"ok\" }}) + \"\\n\",\n);\n"
                        ),
                    );
                }
            }
        }
    }

    files.insert(
        "README.md".to_owned(),
        format!(
            "# {recipe_name}\n\nStarter: `{template}` ({language}).\n\n```sh\ngoodfetch validate\ngoodfetch run\n```\n"
        ),
    );

    files
}

/// Helper used by tests or callers inspecting whether a starter writes `storage/` ignore.
pub fn has_storage_ignore(dir: &Path) -> bool {
    fs::read_to_string(dir.join(".goodfetchignore"))
        .ok()
        .is_some_and(|text| {
            text.lines()
                .any(|line| matches!(line.trim(), "storage/" | "storage" | "/storage/"))
        })
}
