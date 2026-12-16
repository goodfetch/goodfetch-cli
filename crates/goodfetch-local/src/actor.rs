use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use goodfetch_core::output::{print_error, print_json};
use goodfetch_core::paths::write_atomic;
use goodfetch_core::{CliContext, CommandOutcome, ExitCode, OutputMode};
use serde_json::{Value, json};
use thiserror::Error;

/// CLI arguments for `goodfetch actor`.
#[derive(Debug, Clone, Args)]
pub struct ActorArgs {
    #[command(subcommand)]
    pub action: ActorSubcommand,
}

/// Actor storage helper subcommands working against `./storage/` or live `--cloud-sim`.
#[derive(Debug, Clone, Subcommand)]
pub enum ActorSubcommand {
    /// Read the active Run input (`GOODFETCH_INPUT_FILE`, `--cloud-sim`, or `./storage/`).
    GetInput {
        /// Override local storage directory (defaults to `CRAWLEE_STORAGE_DIR` / `./storage`).
        #[arg(long)]
        storage_dir: Option<PathBuf>,
    },
    /// Push one JSON record or an array of JSON records to a Dataset.
    PushData {
        /// Inline JSON object or array (omit to read from `--file` or stdin).
        data: Option<String>,
        /// Path to a JSON file containing a record or array of records.
        #[arg(long)]
        file: Option<PathBuf>,
        /// Target Dataset name (defaults to `APIFY_DEFAULT_DATASET_ID` or `"default"`).
        #[arg(long)]
        dataset: Option<String>,
        /// Override local storage directory.
        #[arg(long)]
        storage_dir: Option<PathBuf>,
    },
    /// Read a record by key from a Key-Value Store.
    GetValue {
        /// Key name to read.
        key: String,
        /// Target Key-Value Store name (defaults to `APIFY_DEFAULT_KEY_VALUE_STORE_ID` or `"default"`).
        #[arg(long)]
        store: Option<String>,
        /// Override local storage directory.
        #[arg(long)]
        storage_dir: Option<PathBuf>,
    },
    /// Write a record by key to a Key-Value Store.
    SetValue {
        /// Key name to write.
        key: String,
        /// Inline value (omit to read from `--file` or stdin).
        value: Option<String>,
        /// Path to a file whose bytes will be stored under `key`.
        #[arg(long)]
        file: Option<PathBuf>,
        /// Target Key-Value Store name (defaults to `APIFY_DEFAULT_KEY_VALUE_STORE_ID` or `"default"`).
        #[arg(long)]
        store: Option<String>,
        /// Override local storage directory.
        #[arg(long)]
        storage_dir: Option<PathBuf>,
    },
}

/// Structured errors returned by `goodfetch actor` helpers.
#[derive(Debug, Error)]
pub enum ActorError {
    #[error("invalid storage or key identifier `{0}`")]
    InvalidIdentifier(String),
    #[error("invalid JSON payload: {0}")]
    InvalidJson(String),
    #[error("record `{0}` was not found")]
    NotFound(String),
    #[error("cloud-sim HTTP request failed: {0}")]
    Http(String),
    #[error("storage I/O error: {0}")]
    Io(#[from] io::Error),
}

impl ActorError {
    pub const fn exit_code(&self) -> ExitCode {
        match self {
            Self::InvalidIdentifier(_) | Self::InvalidJson(_) => ExitCode::InvalidInput,
            Self::NotFound(_) => ExitCode::NotFound,
            Self::Http(_) | Self::Io(_) => ExitCode::General,
        }
    }

    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::InvalidIdentifier(_) => "invalid_identifier",
            Self::InvalidJson(_) => "invalid_json",
            Self::NotFound(_) => "not_found",
            Self::Http(_) => "cloud_sim_http_error",
            Self::Io(_) => "storage_io_error",
        }
    }
}

struct CloudSimClientConfig {
    base_url: String,
    token: String,
}

fn detect_cloud_sim(env: &BTreeMap<String, String>) -> Option<CloudSimClientConfig> {
    if env.get("APIFY_IS_AT_HOME").map(String::as_str) != Some("1") {
        return None;
    }
    let base_url = env.get("APIFY_API_BASE_URL")?.trim().trim_end_matches('/');
    let token = env.get("APIFY_TOKEN")?.trim();
    if base_url.is_empty() || token.is_empty() {
        return None;
    }
    Some(CloudSimClientConfig {
        base_url: base_url.to_owned(),
        token: token.to_owned(),
    })
}

fn resolve_storage_dir(override_dir: Option<&Path>, env: &BTreeMap<String, String>) -> PathBuf {
    if let Some(dir) = override_dir {
        return dir.to_path_buf();
    }
    for key in [
        "CRAWLEE_STORAGE_DIR",
        "APIFY_LOCAL_STORAGE_DIR",
        "GOODFETCH_OUTPUT_DIR",
    ] {
        if let Some(val) = env.get(key)
            && !val.trim().is_empty()
        {
            return PathBuf::from(val);
        }
    }
    PathBuf::from("storage")
}

fn validate_segment(seg: &str) -> Result<(), ActorError> {
    if seg.is_empty()
        || seg.len() > 128
        || seg == "."
        || seg == ".."
        || seg.contains('/')
        || seg.contains('\\')
        || seg.contains('\0')
        || seg.chars().any(char::is_control)
    {
        return Err(ActorError::InvalidIdentifier(seg.to_owned()));
    }
    Ok(())
}

fn read_payload_bytes(inline: Option<&str>, file: Option<&Path>) -> Result<Vec<u8>, ActorError> {
    if let Some(text) = inline {
        return Ok(text.as_bytes().to_vec());
    }
    if let Some(path) = file {
        return Ok(fs::read(path)?);
    }
    let mut buf = Vec::new();
    io::stdin().read_to_end(&mut buf)?;
    Ok(buf)
}

/// Dispatches `goodfetch actor` subcommands from the CLI.
pub async fn dispatch_actor(args: ActorArgs, ctx: &CliContext) -> CommandOutcome {
    let env: BTreeMap<String, String> = std::env::vars().collect();
    match execute_actor(&args, &env).await {
        Ok(value) => {
            match ctx.output {
                OutputMode::Json => {
                    let _ = print_json(&value);
                }
                OutputMode::Human => match value {
                    Value::String(s) => println!("{s}"),
                    other => {
                        if let Ok(pretty) = serde_json::to_string_pretty(&other) {
                            println!("{pretty}");
                        }
                    }
                },
            }
            CommandOutcome::ok()
        }
        Err(err) => {
            let code = err.exit_code();
            print_error(ctx.output, err.error_code(), &err.to_string(), code);
            CommandOutcome::with_exit(code)
        }
    }
}

/// Executes one `goodfetch actor` helper action against local `./storage/` or `--cloud-sim`.
pub async fn execute_actor(
    args: &ActorArgs,
    env: &BTreeMap<String, String>,
) -> Result<Value, ActorError> {
    let sim = detect_cloud_sim(env);

    match &args.action {
        ActorSubcommand::GetInput { storage_dir } => {
            // 1. Prefer explicit non-clobbering temporary input file when set.
            if let Some(input_file) = env.get("GOODFETCH_INPUT_FILE")
                && !input_file.trim().is_empty()
            {
                let path = Path::new(input_file);
                if path.is_file() {
                    let bytes = fs::read(path)?;
                    return serde_json::from_slice(&bytes)
                        .map_err(|err| ActorError::InvalidJson(err.to_string()));
                }
            }

            let input_key = env
                .get("ACTOR_INPUT_KEY")
                .map(String::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("INPUT");
            validate_segment(input_key)?;
            let store = env
                .get("APIFY_DEFAULT_KEY_VALUE_STORE_ID")
                .map(String::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("default");
            validate_segment(store)?;

            if let Some(cfg) = sim {
                let client = reqwest::Client::new();
                let resp = client
                    .get(format!(
                        "{}/v2/key-value-stores/{store}/records/{input_key}",
                        cfg.base_url
                    ))
                    .bearer_auth(&cfg.token)
                    .send()
                    .await
                    .map_err(|err| ActorError::Http(err.to_string()))?;
                if resp.status() == reqwest::StatusCode::NOT_FOUND {
                    return Ok(Value::Null);
                }
                if !resp.status().is_success() {
                    return Err(ActorError::Http(format!("status {}", resp.status())));
                }
                let bytes = resp
                    .bytes()
                    .await
                    .map_err(|err| ActorError::Http(err.to_string()))?;
                return serde_json::from_slice(&bytes)
                    .map_err(|err| ActorError::InvalidJson(err.to_string()));
            }

            let root = resolve_storage_dir(storage_dir.as_deref(), env);
            let kvs_dir = root.join("key_value_stores").join(store);
            let candidate = find_local_kvs_file(&kvs_dir, input_key);
            match candidate {
                Some(path) => {
                    let bytes = fs::read(path)?;
                    serde_json::from_slice(&bytes)
                        .map_err(|err| ActorError::InvalidJson(err.to_string()))
                }
                None => Ok(Value::Null),
            }
        }

        ActorSubcommand::PushData {
            data,
            file,
            dataset,
            storage_dir,
        } => {
            let ds = dataset
                .as_deref()
                .or_else(|| {
                    env.get("APIFY_DEFAULT_DATASET_ID")
                        .map(String::as_str)
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or("default");
            validate_segment(ds)?;

            let raw = read_payload_bytes(data.as_deref(), file.as_deref())?;
            let parsed: Value = serde_json::from_slice(&raw)
                .map_err(|err| ActorError::InvalidJson(err.to_string()))?;
            let items: Vec<Value> = match parsed {
                Value::Array(arr) => {
                    if arr.iter().any(|item| !item.is_object()) {
                        return Err(ActorError::InvalidJson(
                            "dataset array elements must be JSON objects".to_owned(),
                        ));
                    }
                    arr
                }
                Value::Object(_) => vec![parsed],
                _ => {
                    return Err(ActorError::InvalidJson(
                        "dataset payload must be a JSON object or array of objects".to_owned(),
                    ));
                }
            };

            if let Some(cfg) = sim {
                let client = reqwest::Client::new();
                let resp = client
                    .post(format!("{}/v2/datasets/{ds}/items", cfg.base_url))
                    .bearer_auth(&cfg.token)
                    .json(&items)
                    .send()
                    .await
                    .map_err(|err| ActorError::Http(err.to_string()))?;
                if !resp.status().is_success() {
                    return Err(ActorError::Http(format!("status {}", resp.status())));
                }
                return Ok(json!({ "pushed": items.len(), "dataset": ds }));
            }

            let root = resolve_storage_dir(storage_dir.as_deref(), env);
            let ds_dir = root.join("datasets").join(ds);
            fs::create_dir_all(&ds_dir)?;
            for (seq, item) in (next_local_dataset_seq(&ds_dir)..).zip(items.iter()) {
                let encoded = serde_json::to_vec_pretty(item)
                    .map_err(|err| ActorError::InvalidJson(err.to_string()))?;
                let file_path = ds_dir.join(format!("{seq:09}.json"));
                write_atomic(&file_path, &encoded, false)?;
            }
            Ok(json!({ "pushed": items.len(), "dataset": ds }))
        }

        ActorSubcommand::GetValue {
            key,
            store,
            storage_dir,
        } => {
            validate_segment(key)?;
            let store_name = store
                .as_deref()
                .or_else(|| {
                    env.get("APIFY_DEFAULT_KEY_VALUE_STORE_ID")
                        .map(String::as_str)
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or("default");
            validate_segment(store_name)?;

            if let Some(cfg) = sim {
                let client = reqwest::Client::new();
                let resp = client
                    .get(format!(
                        "{}/v2/key-value-stores/{store_name}/records/{key}",
                        cfg.base_url
                    ))
                    .bearer_auth(&cfg.token)
                    .send()
                    .await
                    .map_err(|err| ActorError::Http(err.to_string()))?;
                if resp.status() == reqwest::StatusCode::NOT_FOUND {
                    return Err(ActorError::NotFound(key.clone()));
                }
                if !resp.status().is_success() {
                    return Err(ActorError::Http(format!("status {}", resp.status())));
                }
                let bytes = resp
                    .bytes()
                    .await
                    .map_err(|err| ActorError::Http(err.to_string()))?;
                return Ok(decode_value_bytes(&bytes));
            }

            let root = resolve_storage_dir(storage_dir.as_deref(), env);
            let kvs_dir = root.join("key_value_stores").join(store_name);
            let Some(path) = find_local_kvs_file(&kvs_dir, key) else {
                return Err(ActorError::NotFound(key.clone()));
            };
            let bytes = fs::read(path)?;
            Ok(decode_value_bytes(&bytes))
        }

        ActorSubcommand::SetValue {
            key,
            value,
            file,
            store,
            storage_dir,
        } => {
            validate_segment(key)?;
            let store_name = store
                .as_deref()
                .or_else(|| {
                    env.get("APIFY_DEFAULT_KEY_VALUE_STORE_ID")
                        .map(String::as_str)
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or("default");
            validate_segment(store_name)?;

            let bytes = read_payload_bytes(value.as_deref(), file.as_deref())?;
            let is_json = serde_json::from_slice::<Value>(&bytes).is_ok();

            if let Some(cfg) = sim {
                let client = reqwest::Client::new();
                let content_type = if is_json {
                    "application/json"
                } else {
                    "text/plain; charset=utf-8"
                };
                let resp = client
                    .put(format!(
                        "{}/v2/key-value-stores/{store_name}/records/{key}",
                        cfg.base_url
                    ))
                    .bearer_auth(&cfg.token)
                    .header(reqwest::header::CONTENT_TYPE, content_type)
                    .body(bytes)
                    .send()
                    .await
                    .map_err(|err| ActorError::Http(err.to_string()))?;
                if !resp.status().is_success() {
                    return Err(ActorError::Http(format!("status {}", resp.status())));
                }
                return Ok(json!({ "key": key, "store": store_name, "saved": true }));
            }

            let root = resolve_storage_dir(storage_dir.as_deref(), env);
            let kvs_dir = root.join("key_value_stores").join(store_name);
            fs::create_dir_all(&kvs_dir)?;
            let filename = if !key.contains('.') && is_json {
                format!("{key}.json")
            } else {
                key.clone()
            };
            write_atomic(&kvs_dir.join(filename), &bytes, false)?;
            Ok(json!({ "key": key, "store": store_name, "saved": true }))
        }
    }
}

fn find_local_kvs_file(kvs_dir: &Path, key: &str) -> Option<PathBuf> {
    let direct = kvs_dir.join(key);
    if direct.is_file() {
        return Some(direct);
    }
    if !key.contains('.') {
        let with_json = kvs_dir.join(format!("{key}.json"));
        if with_json.is_file() {
            return Some(with_json);
        }
    }
    None
}

fn next_local_dataset_seq(ds_dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(ds_dir) else {
        return 1;
    };
    let mut max_seq = 0u64;
    for entry in entries.flatten() {
        let name = entry.file_name();
        if let Some(stem) = name.to_str().and_then(|s| s.strip_suffix(".json"))
            && let Ok(n) = stem.parse::<u64>()
        {
            max_seq = max_seq.max(n);
        }
    }
    max_seq + 1
}

fn decode_value_bytes(bytes: &[u8]) -> Value {
    if let Ok(val) = serde_json::from_slice::<Value>(bytes) {
        val
    } else {
        Value::String(String::from_utf8_lossy(bytes).into_owned())
    }
}
