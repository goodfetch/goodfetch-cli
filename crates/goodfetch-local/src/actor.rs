use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Args, Subcommand};
use goodfetch_core::output::{print_error, print_json};
use goodfetch_core::paths::write_atomic;
use goodfetch_core::{CliContext, CommandOutcome, ExitCode, OutputMode};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Value, json};
use thiserror::Error;

use crate::secrets::get_env_var;
use crate::storage::{
    build_sim_url, next_dataset_sequence, resolve_kvs_read_path, validate_storage_segment,
    write_kvs_record,
};

const CLOUD_SIM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const CLOUD_SIM_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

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
    token: SecretString,
}

fn detect_cloud_sim(env: &BTreeMap<String, String>) -> Option<CloudSimClientConfig> {
    if get_env_var(env, "APIFY_IS_AT_HOME") != Some("1") {
        return None;
    }
    let base_url = get_env_var(env, "APIFY_API_BASE_URL")?
        .trim()
        .trim_end_matches('/');
    let token = get_env_var(env, "APIFY_TOKEN")?.trim();
    if base_url.is_empty() || token.is_empty() {
        return None;
    }
    Some(CloudSimClientConfig {
        base_url: base_url.to_owned(),
        token: SecretString::from(token.to_owned()),
    })
}

fn build_cloud_sim_client() -> Result<reqwest::Client, ActorError> {
    reqwest::Client::builder()
        .connect_timeout(CLOUD_SIM_CONNECT_TIMEOUT)
        .timeout(CLOUD_SIM_REQUEST_TIMEOUT)
        .build()
        .map_err(|err| ActorError::Http(err.to_string()))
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
        if let Some(val) = get_env_var(env, key)
            && !val.trim().is_empty()
        {
            return PathBuf::from(val);
        }
    }
    PathBuf::from("storage")
}

fn validate_segment(seg: &str) -> Result<String, ActorError> {
    validate_storage_segment(seg).map_err(|_| ActorError::InvalidIdentifier(seg.to_owned()))
}

async fn read_payload_bytes(
    inline: Option<String>,
    file: Option<PathBuf>,
) -> Result<Vec<u8>, ActorError> {
    if let Some(text) = inline {
        return Ok(text.into_bytes());
    }
    if let Some(path) = file {
        return tokio::task::spawn_blocking(move || fs::read(&path))
            .await
            .map_err(|err| ActorError::Io(io::Error::other(err.to_string())))?
            .map_err(ActorError::Io);
    }
    tokio::task::spawn_blocking(|| {
        let mut buf = Vec::new();
        io::stdin().read_to_end(&mut buf)?;
        Ok(buf)
    })
    .await
    .map_err(|err| ActorError::Io(io::Error::other(err.to_string())))?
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
            if let Some(input_file) = get_env_var(env, "GOODFETCH_INPUT_FILE")
                && !input_file.trim().is_empty()
            {
                let path = PathBuf::from(input_file);
                let maybe_bytes = tokio::task::spawn_blocking(move || {
                    if path.is_file() {
                        fs::read(&path).map(Some)
                    } else {
                        Ok(None)
                    }
                })
                .await
                .map_err(|err| ActorError::Io(io::Error::other(err.to_string())))??;
                if let Some(bytes) = maybe_bytes {
                    return serde_json::from_slice(&bytes)
                        .map_err(|err| ActorError::InvalidJson(err.to_string()));
                }
            }

            let input_key = get_env_var(env, "ACTOR_INPUT_KEY")
                .filter(|s| !s.is_empty())
                .unwrap_or("INPUT");
            let input_key = validate_segment(input_key)?;
            let store = get_env_var(env, "APIFY_DEFAULT_KEY_VALUE_STORE_ID")
                .filter(|s| !s.is_empty())
                .unwrap_or("default");
            let store = validate_segment(store)?;

            if let Some(cfg) = sim {
                let client = build_cloud_sim_client()?;
                let url = build_sim_url(
                    &cfg.base_url,
                    &["v2", "key-value-stores", &store, "records", &input_key],
                )
                .map_err(ActorError::Http)?;
                let resp = client
                    .get(url)
                    .bearer_auth(cfg.token.expose_secret())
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
            let kvs_dir = root.join("key_value_stores").join(&store);
            let read_res = tokio::task::spawn_blocking(move || {
                match resolve_kvs_read_path(&kvs_dir, &input_key) {
                    Some(path) => fs::read(path).map(Some),
                    None => Ok(None),
                }
            })
            .await
            .map_err(|err| ActorError::Io(io::Error::other(err.to_string())))??;

            match read_res {
                Some(bytes) => serde_json::from_slice(&bytes)
                    .map_err(|err| ActorError::InvalidJson(err.to_string())),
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
                .or_else(|| get_env_var(env, "APIFY_DEFAULT_DATASET_ID").filter(|s| !s.is_empty()))
                .unwrap_or("default");
            let ds = validate_segment(ds)?;

            let raw = read_payload_bytes(data.clone(), file.clone()).await?;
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
                let client = build_cloud_sim_client()?;
                let url = build_sim_url(&cfg.base_url, &["v2", "datasets", &ds, "items"])
                    .map_err(ActorError::Http)?;
                let resp = client
                    .post(url)
                    .bearer_auth(cfg.token.expose_secret())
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
            let ds_dir = root.join("datasets").join(&ds);
            let pushed_count = items.len();
            tokio::task::spawn_blocking(move || -> Result<(), ActorError> {
                fs::create_dir_all(&ds_dir)?;
                for (seq, item) in (next_dataset_sequence(&ds_dir)..).zip(items.iter()) {
                    let encoded = serde_json::to_vec_pretty(item)
                        .map_err(|err| ActorError::InvalidJson(err.to_string()))?;
                    let file_path = ds_dir.join(format!("{seq:09}.json"));
                    write_atomic(&file_path, &encoded, false)?;
                }
                Ok(())
            })
            .await
            .map_err(|err| ActorError::Io(io::Error::other(err.to_string())))??;

            Ok(json!({ "pushed": pushed_count, "dataset": ds }))
        }

        ActorSubcommand::GetValue {
            key,
            store,
            storage_dir,
        } => {
            let key = validate_segment(key)?;
            let store_name = store
                .as_deref()
                .or_else(|| {
                    get_env_var(env, "APIFY_DEFAULT_KEY_VALUE_STORE_ID").filter(|s| !s.is_empty())
                })
                .unwrap_or("default");
            let store_name = validate_segment(store_name)?;

            if let Some(cfg) = sim {
                let client = build_cloud_sim_client()?;
                let url = build_sim_url(
                    &cfg.base_url,
                    &["v2", "key-value-stores", &store_name, "records", &key],
                )
                .map_err(ActorError::Http)?;
                let resp = client
                    .get(url)
                    .bearer_auth(cfg.token.expose_secret())
                    .send()
                    .await
                    .map_err(|err| ActorError::Http(err.to_string()))?;
                if resp.status() == reqwest::StatusCode::NOT_FOUND {
                    return Err(ActorError::NotFound(key));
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
            let kvs_dir = root.join("key_value_stores").join(&store_name);
            let key_for_fs = key.clone();
            let maybe_bytes = tokio::task::spawn_blocking(move || {
                match resolve_kvs_read_path(&kvs_dir, &key_for_fs) {
                    Some(path) => fs::read(path).map(Some),
                    None => Ok(None),
                }
            })
            .await
            .map_err(|err| ActorError::Io(io::Error::other(err.to_string())))??;

            let Some(bytes) = maybe_bytes else {
                return Err(ActorError::NotFound(key));
            };
            Ok(decode_value_bytes(&bytes))
        }

        ActorSubcommand::SetValue {
            key,
            value,
            file,
            store,
            storage_dir,
        } => {
            let key = validate_segment(key)?;
            let store_name = store
                .as_deref()
                .or_else(|| {
                    get_env_var(env, "APIFY_DEFAULT_KEY_VALUE_STORE_ID").filter(|s| !s.is_empty())
                })
                .unwrap_or("default");
            let store_name = validate_segment(store_name)?;

            let bytes = read_payload_bytes(value.clone(), file.clone()).await?;
            let is_json = serde_json::from_slice::<Value>(&bytes).is_ok();

            if let Some(cfg) = sim {
                let client = build_cloud_sim_client()?;
                let url = build_sim_url(
                    &cfg.base_url,
                    &["v2", "key-value-stores", &store_name, "records", &key],
                )
                .map_err(ActorError::Http)?;
                let content_type = if is_json {
                    "application/json"
                } else {
                    "text/plain; charset=utf-8"
                };
                let resp = client
                    .put(url)
                    .bearer_auth(cfg.token.expose_secret())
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
            let kvs_dir = root.join("key_value_stores").join(&store_name);
            let key_for_fs = key.clone();
            tokio::task::spawn_blocking(move || {
                write_kvs_record(&kvs_dir, &key_for_fs, &bytes, is_json).map(|_| ())
            })
            .await
            .map_err(|err| ActorError::Io(io::Error::other(err.to_string())))??;

            Ok(json!({ "key": key, "store": store_name, "saved": true }))
        }
    }
}

fn decode_value_bytes(bytes: &[u8]) -> Value {
    if let Ok(val) = serde_json::from_slice::<Value>(bytes) {
        val
    } else {
        Value::String(String::from_utf8_lossy(bytes).into_owned())
    }
}
