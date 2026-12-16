use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::io;
use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use toml_edit::{DocumentMut, Item, Value};
use url::Url;

use crate::field_rules::validate_dataset_schema_toml;
use crate::step_list::STEPS_ENTRY_FILE;

/// The framework's strict 7-key manifest file for Collie and Foxhound Recipes.
pub const RECIPE_MANIFEST_FILE: &str = "goodfetch-recipe.toml";

/// The platform's strict 15-key manifest file for Goodfetch Cloud and Goodfetch CLI.
pub const CLOUD_MANIFEST_FILE: &str = "goodfetch-cloud.toml";

/// Optional companion JSON Schema declaring a Recipe's inputs.
pub const INPUT_SCHEMA_FILE: &str = "input.schema.json";

/// Embedded canonical JSON Schema (Draft 2020-12) for `goodfetch-cloud.toml`.
pub const EMBEDDED_CLOUD_SCHEMA_JSON: &str = include_str!("../schemas/goodfetch-cloud.schema.json");

/// Keys forbidden in `goodfetch-cloud.toml` whenever `goodfetch-recipe.toml` is also present.
pub const CLOUD_KEYS_REFUSED_WITH_RECIPE: [&str; 7] = [
    "name", "product", "entry", "runtime", "settings", "main", "command",
];

const MOST_DATASETS: usize = 20;
const MOST_RULES: usize = 100;
const MOST_INPUTS: usize = 100;
const MOST_ACCESS_ITEMS: usize = 100;
const RULE_FORMATS: [&str; 5] = ["number", "integer", "date", "url", "email"];
const RUNTIMES: [&str; 3] = ["node", "python", "rust"];
const MIN_SAFE_JSON_INT: i64 = -9_007_199_254_740_991;
const MAX_SAFE_JSON_INT: i64 = 9_007_199_254_740_991;

/// Engine Product declared by a Recipe manifest (`"collie"` or `"foxhound"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Product {
    Collie,
    Foxhound,
}

impl Product {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Collie => "collie",
            Self::Foxhound => "foxhound",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "collie" => Some(Self::Collie),
            "foxhound" => Some(Self::Foxhound),
            _ => None,
        }
    }
}

/// Whether a Recipe package is made of data (`steps.json` or `entry.crawl`) or code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MadeOf {
    Data,
    Code,
}

impl MadeOf {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Data => "data",
            Self::Code => "code",
        }
    }
}

/// Supported runtime language identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuntimeLanguage {
    Node,
    Python,
    Rust,
}

impl RuntimeLanguage {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Node => "node",
            Self::Python => "python",
            Self::Rust => "rust",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "node" => Some(Self::Node),
            "python" => Some(Self::Python),
            "rust" => Some(Self::Rust),
            _ => None,
        }
    }
}

/// Formats accepted by a `format` field rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleFormat {
    Number,
    Integer,
    Date,
    Url,
    Email,
}

impl RuleFormat {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "number" => Some(Self::Number),
            "integer" => Some(Self::Integer),
            "date" => Some(Self::Date),
            "url" => Some(Self::Url),
            "email" => Some(Self::Email),
            _ => None,
        }
    }
}

/// One data-quality rule declared in `goodfetch-cloud.toml` (`[[field_rules]]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "rule", rename_all = "snake_case")]
pub enum CloudFieldRule {
    Required {
        dataset: Option<String>,
        field: String,
    },
    Filled {
        dataset: Option<String>,
        field: String,
        at_least: u8,
    },
    Format {
        dataset: Option<String>,
        field: String,
        format: RuleFormat,
    },
    Range {
        dataset: Option<String>,
        field: String,
        min: Option<f64>,
        max: Option<f64>,
    },
    RowCount {
        dataset: Option<String>,
        min: Option<u64>,
        max: Option<u64>,
    },
}

impl CloudFieldRule {
    pub fn dataset(&self) -> Option<&str> {
        match self {
            Self::Required { dataset, .. }
            | Self::Filled { dataset, .. }
            | Self::Format { dataset, .. }
            | Self::Range { dataset, .. }
            | Self::RowCount { dataset, .. } => dataset.as_deref(),
        }
    }

    pub fn field(&self) -> Option<&str> {
        match self {
            Self::Required { field, .. }
            | Self::Filled { field, .. }
            | Self::Format { field, .. }
            | Self::Range { field, .. } => Some(field.as_str()),
            Self::RowCount { .. } => None,
        }
    }
}

/// One declared Dataset in `goodfetch-cloud.toml` (`[[datasets]]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DatasetDeclaration {
    pub name: String,
    pub schema: Option<serde_json::Value>,
    pub key: Vec<String>,
}

/// Declared `[runtime]` table in `goodfetch-cloud.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudRuntime {
    pub language: RuntimeLanguage,
    pub version: Option<String>,
}

/// Supported POSIX graceful stop signals declared in `[run].stop_signal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StopSignal {
    #[serde(rename = "SIGTERM")]
    SigTerm,
    #[serde(rename = "SIGINT")]
    SigInt,
    #[serde(rename = "SIGQUIT")]
    SigQuit,
    #[serde(rename = "SIGHUP")]
    SigHup,
    #[serde(rename = "SIGUSR1")]
    SigUsr1,
    #[serde(rename = "SIGUSR2")]
    SigUsr2,
}

impl StopSignal {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "SIGTERM" => Some(Self::SigTerm),
            "SIGINT" => Some(Self::SigInt),
            "SIGQUIT" => Some(Self::SigQuit),
            "SIGHUP" => Some(Self::SigHup),
            "SIGUSR1" => Some(Self::SigUsr1),
            "SIGUSR2" => Some(Self::SigUsr2),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SigTerm => "SIGTERM",
            Self::SigInt => "SIGINT",
            Self::SigQuit => "SIGQUIT",
            Self::SigHup => "SIGHUP",
            Self::SigUsr1 => "SIGUSR1",
            Self::SigUsr2 => "SIGUSR2",
        }
    }

    /// Short POSIX signal name suitable for `kill -s <NAME>` (e.g. `TERM`, `INT`).
    pub const fn kill_signal_name(self) -> &'static str {
        match self {
            Self::SigTerm => "TERM",
            Self::SigInt => "INT",
            Self::SigQuit => "QUIT",
            Self::SigHup => "HUP",
            Self::SigUsr1 => "USR1",
            Self::SigUsr2 => "USR2",
        }
    }
}

/// Supported dataset output layout modes declared in `[run].output_layout`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutputLayout {
    Files,
    Crawlee,
}

impl OutputLayout {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "files" => Some(Self::Files),
            "crawlee" => Some(Self::Crawlee),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Files => "files",
            Self::Crawlee => "crawlee",
        }
    }
}

/// Supported typed input kinds declared in `[[inputs]].type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudInputKind {
    Text,
    Url,
    Integer,
    Number,
    Boolean,
    Choice,
    List,
    Secret,
    SecretValue,
}

impl CloudInputKind {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "text" => Some(Self::Text),
            "url" => Some(Self::Url),
            "integer" => Some(Self::Integer),
            "number" => Some(Self::Number),
            "boolean" => Some(Self::Boolean),
            "choice" => Some(Self::Choice),
            "list" => Some(Self::List),
            "secret" => Some(Self::Secret),
            "secret_value" => Some(Self::SecretValue),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Url => "url",
            Self::Integer => "integer",
            Self::Number => "number",
            Self::Boolean => "boolean",
            Self::Choice => "choice",
            Self::List => "list",
            Self::Secret => "secret",
            Self::SecretValue => "secret_value",
        }
    }
}

/// Raw `format` header observed in a step-list manifest (`entry = "steps.json"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawStepListFormat {
    Missing,
    Str(String),
    NonString(String),
}

/// Manifest files loaded from a Recipe directory on disk.
#[derive(Debug, Clone)]
pub struct LoadedManifestFiles {
    pub files: BTreeMap<String, String>,
    pub has_recipe: bool,
    pub has_cloud: bool,
    pub has_input_schema: bool,
    pub step_list_header: Option<RawStepListFormat>,
}

/// Loads `goodfetch-recipe.toml`, `goodfetch-cloud.toml`, and `input.schema.json` from `dir`
/// along with any pre-checked step-list `format` header.
pub fn load_manifest_files(dir: &Path) -> io::Result<LoadedManifestFiles> {
    let mut files = BTreeMap::new();
    let recipe_path = dir.join(RECIPE_MANIFEST_FILE);
    let cloud_path = dir.join(CLOUD_MANIFEST_FILE);
    let input_schema_path = dir.join(INPUT_SCHEMA_FILE);

    let has_recipe = recipe_path.is_file();
    if has_recipe {
        files.insert(
            RECIPE_MANIFEST_FILE.to_owned(),
            fs::read_to_string(&recipe_path)?,
        );
    }

    let has_cloud = cloud_path.is_file();
    let mut step_list_header = None;
    if has_cloud {
        let raw_cloud = fs::read_to_string(&cloud_path)?;
        step_list_header = inspect_raw_step_list_header(&raw_cloud);
        files.insert(CLOUD_MANIFEST_FILE.to_owned(), raw_cloud);
    }

    let has_input_schema = input_schema_path.is_file();
    if has_input_schema {
        files.insert(
            INPUT_SCHEMA_FILE.to_owned(),
            fs::read_to_string(&input_schema_path)?,
        );
    }

    Ok(LoadedManifestFiles {
        files,
        has_recipe,
        has_cloud,
        has_input_schema,
        step_list_header,
    })
}

/// Formats one or more manifest validation issues into a single human-readable diagnostic string.
pub fn format_manifest_issues(issues: &[ManifestIssue]) -> String {
    issues
        .iter()
        .map(|i| {
            if i.path.is_empty() {
                format!("{}: {}", i.file, i.message)
            } else {
                format!("{}:{}: {}", i.file, i.path, i.message)
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Declared `[run]` table in `goodfetch-cloud.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudRun {
    pub memory_mib: Option<u32>,
    pub max_duration_seconds: Option<u64>,
    pub restart: Option<bool>,
    pub stop_signal: Option<StopSignal>,
    pub output_layout: Option<OutputLayout>,
}

/// Declared `[access]` table in `goodfetch-cloud.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudAccess {
    pub sites: Vec<String>,
    pub secrets: Vec<String>,
    pub handed: Vec<String>,
    pub typed_secrets: Vec<String>,
    pub saved_identities: Vec<String>,
    pub login_pages: Vec<String>,
    pub plugins: Vec<String>,
}

/// Parsed typed input declaration from `goodfetch-cloud.toml` (`[[inputs]]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudInputDecl {
    pub name: String,
    pub label: String,
    pub kind: CloudInputKind,
    pub required: bool,
    pub domains: Vec<String>,
}

/// Validated strict 7-key `goodfetch-recipe.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipeManifest {
    pub version: String,
    pub name: String,
    pub product: Product,
    pub entry_program: Option<String>,
    pub entry_crawl: Option<String>,
    pub runtime_language: Option<RuntimeLanguage>,
    pub runtime_version: Option<String>,
}

/// Validated strict 15-key `goodfetch-cloud.toml`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CloudManifest {
    pub name: Option<String>,
    pub format: Option<String>,
    pub product: Option<Product>,
    pub entry: Option<String>,
    pub runtime: Option<CloudRuntime>,
    pub main: Option<String>,
    pub command: Option<Vec<String>>,
    #[serde(default)]
    pub settings: serde_json::Map<String, serde_json::Value>,
    pub inputs: Vec<CloudInputDecl>,
    pub apify_input_schema: Option<String>,
    pub run: Option<CloudRun>,
    pub access: Option<CloudAccess>,
    pub datasets: Vec<DatasetDeclaration>,
    pub primary_dataset: Option<String>,
    pub field_rules: Vec<CloudFieldRule>,
}

/// Validated split manifests with resolved product discriminator.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SplitManifests {
    pub recipe: Option<RecipeManifest>,
    pub cloud: Option<CloudManifest>,
    pub made_of: MadeOf,
    pub product: Option<Product>,
    /// True iff `product = "collie" | "foxhound"` is declared in either manifest.
    pub needs_engine: bool,
    pub name: Option<String>,
}

impl SplitManifests {
    /// Collects all unique Secret names declared in `goodfetch-cloud.toml` (`access.handed`,
    /// `access.secrets`, `access.typed_secrets`, and `[[inputs]]` of type `secret`).
    pub fn declared_secret_names(&self) -> Vec<String> {
        let mut names = BTreeSet::new();
        if let Some(cloud) = &self.cloud {
            if let Some(access) = &cloud.access {
                for s in &access.handed {
                    names.insert(s.clone());
                }
                for s in &access.secrets {
                    names.insert(s.clone());
                }
                for s in &access.typed_secrets {
                    names.insert(s.clone());
                }
            }
            for input in &cloud.inputs {
                if input.kind == CloudInputKind::Secret {
                    names.insert(input.name.clone());
                }
            }
        }
        names.into_iter().collect()
    }

    /// Collects all unique `secret_value` input field names declared in `goodfetch-cloud.toml`
    /// so their supplied input values are masked in captured Run logs.
    pub fn secret_value_input_names(&self) -> Vec<String> {
        let mut names = BTreeSet::new();
        if let Some(cloud) = &self.cloud {
            for input in &cloud.inputs {
                if input.kind == CloudInputKind::SecretValue {
                    names.insert(input.name.clone());
                }
            }
        }
        names.into_iter().collect()
    }
}

/// One structured validation issue in a manifest or companion schema file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestIssue {
    pub file: String,
    pub path: String,
    pub message: String,
}

/// Lossless TOML value representation preserving `inf`/`nan`, `Int` vs `Float`, and `Datetime`.
#[derive(Debug, Clone)]
pub(crate) enum TomlVal {
    Str(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    Datetime,
    Array(Vec<TomlVal>),
    Table(BTreeMap<String, TomlVal>),
}

impl TomlVal {
    pub(crate) const fn kind_label(&self) -> &'static str {
        match self {
            Self::Str(_) => "string",
            Self::Int(_) => "integer",
            Self::Float(_) => "float",
            Self::Bool(_) => "boolean",
            Self::Datetime => "datetime",
            Self::Array(_) => "array",
            Self::Table(_) => "table",
        }
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub(crate) fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub(crate) fn as_finite_number(&self) -> Option<f64> {
        match self {
            Self::Int(n) => Some(*n as f64),
            Self::Float(f) if f.is_finite() => Some(*f),
            _ => None,
        }
    }

    pub(crate) fn as_array(&self) -> Option<&[TomlVal]> {
        match self {
            Self::Array(arr) => Some(arr.as_slice()),
            _ => None,
        }
    }

    pub(crate) fn as_table(&self) -> Option<&BTreeMap<String, TomlVal>> {
        match self {
            Self::Table(map) => Some(map),
            _ => None,
        }
    }

    pub(crate) fn to_json(&self) -> Result<serde_json::Value, String> {
        match self {
            Self::Str(s) => Ok(serde_json::Value::String(s.clone())),
            Self::Int(n) => Ok(serde_json::Value::Number(serde_json::Number::from(*n))),
            Self::Float(f) => serde_json::Number::from_f64(*f)
                .map(serde_json::Value::Number)
                .ok_or_else(|| "non-finite TOML float cannot be represented as JSON".to_owned()),
            Self::Bool(b) => Ok(serde_json::Value::Bool(*b)),
            Self::Datetime => Err("TOML datetime is not a plain JSON value".to_owned()),
            Self::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(item.to_json()?);
                }
                Ok(serde_json::Value::Array(out))
            }
            Self::Table(map) => {
                let mut out = serde_json::Map::with_capacity(map.len());
                for (k, v) in map {
                    out.insert(k.clone(), v.to_json()?);
                }
                Ok(serde_json::Value::Object(out))
            }
        }
    }
}

fn convert_toml_value(val: &Value) -> TomlVal {
    match val {
        Value::String(s) => TomlVal::Str(s.value().clone()),
        Value::Integer(i) => TomlVal::Int(*i.value()),
        Value::Float(f) => TomlVal::Float(*f.value()),
        Value::Boolean(b) => TomlVal::Bool(*b.value()),
        Value::Datetime(_) => TomlVal::Datetime,
        Value::Array(arr) => TomlVal::Array(arr.iter().map(convert_toml_value).collect()),
        Value::InlineTable(tbl) => {
            let mut map = BTreeMap::new();
            for (k, v) in tbl.iter() {
                map.insert(k.to_owned(), convert_toml_value(v));
            }
            TomlVal::Table(map)
        }
    }
}

fn convert_toml_item(item: &Item) -> Option<TomlVal> {
    match item {
        Item::None => None,
        Item::Value(v) => Some(convert_toml_value(v)),
        Item::Table(t) => {
            let mut map = BTreeMap::new();
            for (k, v) in t.iter() {
                if let Some(converted) = convert_toml_item(v) {
                    map.insert(k.to_owned(), converted);
                }
            }
            Some(TomlVal::Table(map))
        }
        Item::ArrayOfTables(aot) => {
            let mut out = Vec::new();
            for tbl in aot.iter() {
                let mut map = BTreeMap::new();
                for (k, v) in tbl.iter() {
                    if let Some(converted) = convert_toml_item(v) {
                        map.insert(k.to_owned(), converted);
                    }
                }
                out.push(TomlVal::Table(map));
            }
            Some(TomlVal::Array(out))
        }
    }
}

fn parse_toml_table(source: &str) -> Result<BTreeMap<String, TomlVal>, String> {
    let doc: DocumentMut = source.parse().map_err(|err| format!("{err}"))?;
    let mut map = BTreeMap::new();
    for (k, v) in doc.as_table().iter() {
        if let Some(converted) = convert_toml_item(v) {
            map.insert(k.to_owned(), converted);
        }
    }
    Ok(map)
}

/// Parses a TOML document into a `serde_json::Value` object.
pub fn parse_toml_to_json(source: &str) -> Result<serde_json::Value, String> {
    let table = parse_toml_table(source)?;
    TomlVal::Table(table).to_json()
}

/// Inspects raw `goodfetch-cloud.toml` TOML before full schema validation to detect step-list
/// manifests (`entry = "steps.json"`) and return their raw `format` field representation.
///
/// Returns `Some(RawStepListFormat)` when `entry = "steps.json"` is present, or `None` otherwise.
pub fn inspect_raw_step_list_header(cloud_toml: &str) -> Option<RawStepListFormat> {
    let table = parse_toml_table(cloud_toml).ok()?;
    if table.get("entry").and_then(TomlVal::as_str) != Some(STEPS_ENTRY_FILE) {
        return None;
    }
    let format = match table.get("format") {
        None => RawStepListFormat::Missing,
        Some(TomlVal::Str(s)) => RawStepListFormat::Str(s.clone()),
        Some(other) => RawStepListFormat::NonString(other.kind_label().to_owned()),
    };
    Some(format)
}

fn cloud_schema_validator() -> Result<&'static jsonschema::Validator, String> {
    static VALIDATOR: OnceLock<Result<jsonschema::Validator, String>> = OnceLock::new();
    let res = VALIDATOR.get_or_init(|| {
        let schema: serde_json::Value =
            serde_json::from_str(EMBEDDED_CLOUD_SCHEMA_JSON).map_err(|err| {
                format!("embedded goodfetch-cloud.schema.json is invalid JSON: {err}")
            })?;
        jsonschema::draft202012::new(&schema)
            .map_err(|err| format!("failed to compile embedded goodfetch-cloud.schema.json: {err}"))
    });
    match res {
        Ok(v) => Ok(v),
        Err(msg) => Err(msg.clone()),
    }
}

/// Validates a JSON representation of `goodfetch-cloud.toml` directly against the embedded
/// Draft 2020-12 `goodfetch-cloud.schema.json` (compiled once offline).
pub fn validate_cloud_json_against_schema(value: &serde_json::Value) -> Result<(), Vec<String>> {
    match validate_cloud_json_against_schema_structured(value) {
        Ok(()) => Ok(()),
        Err(errs) => Err(errs
            .into_iter()
            .map(|(path, msg)| {
                if path.is_empty() {
                    format!(": {msg}")
                } else {
                    format!("/{}: {msg}", path.replace('.', "/"))
                }
            })
            .collect()),
    }
}

fn validate_cloud_json_against_schema_structured(
    value: &serde_json::Value,
) -> Result<(), Vec<(String, String)>> {
    let validator = cloud_schema_validator().map_err(|err| vec![(String::new(), err)])?;
    let errors: Vec<(String, String)> = validator
        .iter_errors(value)
        .map(|err| {
            let dot_path = json_pointer_to_dot_path(&err.instance_path().to_string());
            (dot_path, err.to_string())
        })
        .collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn json_pointer_to_dot_path(pointer: &str) -> String {
    let trimmed = pointer.trim_start_matches('/');
    if trimmed.is_empty() {
        return String::new();
    }
    trimmed
        .split('/')
        .map(|seg| seg.replace("~1", "/").replace("~0", "~"))
        .collect::<Vec<_>>()
        .join(".")
}

fn push_issue(
    issues: &mut Vec<ManifestIssue>,
    file: &str,
    path: &[&str],
    message: impl Into<String>,
) {
    issues.push(ManifestIssue {
        file: file.to_owned(),
        path: path.join("."),
        message: message.into(),
    });
}

fn is_valid_package_path(path: &str) -> bool {
    if path.is_empty() || path.len() > 500 || path.contains('\0') {
        return false;
    }
    if path.starts_with('/') || path.contains('\\') || path.contains(':') {
        return false;
    }
    path.split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

fn is_valid_framework_recipe_name(name: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| match Regex::new(r"^[a-z][a-z0-9_-]{0,63}$") {
        Ok(r) => r,
        Err(_) => unreachable!("static regex"),
    });
    re.is_match(name)
}

fn is_valid_cloud_recipe_name(name: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(
        || match Regex::new(r"^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$") {
            Ok(r) => r,
            Err(_) => unreachable!("static regex"),
        },
    );
    !name.is_empty() && name.len() <= 100 && re.is_match(name)
}

fn is_valid_dataset_name(name: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| match Regex::new(r"^[a-z][a-z0-9_-]*$") {
        Ok(r) => r,
        Err(_) => unreachable!("static regex"),
    });
    !name.is_empty() && name.len() <= 100 && re.is_match(name)
}

fn is_valid_secret_name(name: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| match Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*$") {
        Ok(r) => r,
        Err(_) => unreachable!("static regex"),
    });
    !name.is_empty() && name.len() <= 64 && re.is_match(name)
}

fn is_valid_input_field_name(name: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| match Regex::new(r"^[a-z][A-Za-z0-9_]*$") {
        Ok(r) => r,
        Err(_) => unreachable!("static regex"),
    });
    !name.is_empty() && name.len() <= 64 && re.is_match(name)
}

fn is_valid_host(host: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        match Regex::new(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$") {
            Ok(r) => r,
            Err(_) => unreachable!("static regex"),
        }
    });
    !host.is_empty() && host.len() <= 253 && re.is_match(host)
}

fn is_valid_major_minor(version: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(
        || match Regex::new(r"^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$") {
            Ok(r) => r,
            Err(_) => unreachable!("static regex"),
        },
    );
    re.is_match(version)
}

fn allowed_framework_runtime_versions(language: RuntimeLanguage) -> &'static [&'static str] {
    match language {
        RuntimeLanguage::Node => &["24", "26"],
        RuntimeLanguage::Python => &["3.11", "3.12", "3.13", "3.14"],
        RuntimeLanguage::Rust => &["1.97", "1.98", "1.99"],
    }
}

fn validate_recipe_toml_table(
    table: &BTreeMap<String, TomlVal>,
    issues: &mut Vec<ManifestIssue>,
) -> Option<RecipeManifest> {
    const ALLOWED_KEYS: [&str; 7] = [
        "version", "name", "product", "entry", "runtime", "settings", "expose",
    ];
    let start_issues = issues.len();

    for key in table.keys() {
        if !ALLOWED_KEYS.contains(&key.as_str()) {
            push_issue(
                issues,
                RECIPE_MANIFEST_FILE,
                &[key.as_str()],
                format!("Unknown key `{key}` in {RECIPE_MANIFEST_FILE}."),
            );
        }
    }

    let version = match table.get("version").and_then(TomlVal::as_str) {
        Some(v) if is_valid_major_minor(v) => Some(v.to_owned()),
        _ => {
            push_issue(
                issues,
                RECIPE_MANIFEST_FILE,
                &["version"],
                "Expected a major.minor version such as \"0.1\".",
            );
            None
        }
    };

    let name = match table.get("name").and_then(TomlVal::as_str) {
        Some(n) if is_valid_framework_recipe_name(n) => Some(n.to_owned()),
        _ => {
            push_issue(
                issues,
                RECIPE_MANIFEST_FILE,
                &["name"],
                "Use lowercase ASCII letters, digits, '-' and '_', starting with a letter, at most 64 characters.",
            );
            None
        }
    };

    let product = match table
        .get("product")
        .and_then(TomlVal::as_str)
        .and_then(Product::parse)
    {
        Some(p) => Some(p),
        None => {
            push_issue(
                issues,
                RECIPE_MANIFEST_FILE,
                &["product"],
                "product must be \"collie\" or \"foxhound\".",
            );
            None
        }
    };

    let mut entry_program: Option<String> = None;
    let mut entry_crawl: Option<String> = None;
    match table.get("entry").and_then(TomlVal::as_table) {
        Some(entry_tbl) => {
            for key in entry_tbl.keys() {
                if key == "steps" {
                    push_issue(
                        issues,
                        RECIPE_MANIFEST_FILE,
                        &["entry", "steps"],
                        "entry.steps is refused in goodfetch-recipe.toml: step-list Recipes use goodfetch-cloud.toml with entry = \"steps.json\".",
                    );
                } else if !matches!(key.as_str(), "program" | "crawl") {
                    push_issue(
                        issues,
                        RECIPE_MANIFEST_FILE,
                        &["entry", key.as_str()],
                        format!("Unknown entry key `{key}`."),
                    );
                }
            }
            if let Some(prog) = entry_tbl.get("program") {
                match prog.as_str() {
                    Some(p) if is_valid_package_path(p) => entry_program = Some(p.to_owned()),
                    _ => push_issue(
                        issues,
                        RECIPE_MANIFEST_FILE,
                        &["entry", "program"],
                        "entry.program must be a relative package path.",
                    ),
                }
            }
            if let Some(crawl) = entry_tbl.get("crawl") {
                match crawl.as_str() {
                    Some(c) if is_valid_package_path(c) => entry_crawl = Some(c.to_owned()),
                    _ => push_issue(
                        issues,
                        RECIPE_MANIFEST_FILE,
                        &["entry", "crawl"],
                        "entry.crawl must be a relative package path.",
                    ),
                }
            }
            if !entry_tbl.contains_key("steps") && entry_program.is_some() == entry_crawl.is_some()
            {
                push_issue(
                    issues,
                    RECIPE_MANIFEST_FILE,
                    &["entry"],
                    if entry_program.is_some() {
                        "entry must name exactly one of program or crawl, not both."
                    } else {
                        "entry must name either program or crawl."
                    },
                );
            }
        }
        None => {
            push_issue(
                issues,
                RECIPE_MANIFEST_FILE,
                &["entry"],
                "entry table is required.",
            );
        }
    }

    let mut runtime_language: Option<RuntimeLanguage> = None;
    let mut runtime_version: Option<String> = None;
    if let Some(rt_val) = table.get("runtime") {
        match rt_val.as_table() {
            Some(rt) => {
                for key in rt.keys() {
                    if !matches!(key.as_str(), "language" | "version") {
                        push_issue(
                            issues,
                            RECIPE_MANIFEST_FILE,
                            &["runtime", key.as_str()],
                            format!("Unknown runtime key `{key}`."),
                        );
                    }
                }
                match rt
                    .get("language")
                    .and_then(TomlVal::as_str)
                    .and_then(RuntimeLanguage::parse)
                {
                    Some(lang) => runtime_language = Some(lang),
                    None => push_issue(
                        issues,
                        RECIPE_MANIFEST_FILE,
                        &["runtime", "language"],
                        "runtime.language must be node, python, or rust.",
                    ),
                }
                match rt.get("version").and_then(TomlVal::as_str) {
                    Some(v) if !v.is_empty() && v.len() <= 64 => {
                        runtime_version = Some(v.to_owned());
                    }
                    _ => push_issue(
                        issues,
                        RECIPE_MANIFEST_FILE,
                        &["runtime", "version"],
                        "runtime.version must be a non-empty string (<= 64 chars).",
                    ),
                }
            }
            None => push_issue(
                issues,
                RECIPE_MANIFEST_FILE,
                &["runtime"],
                "runtime must be a table.",
            ),
        }
    }

    if let Some(settings) = table.get("settings")
        && settings.as_table().is_none()
    {
        push_issue(
            issues,
            RECIPE_MANIFEST_FILE,
            &["settings"],
            "settings must be a table.",
        );
    }

    if let Some(expose) = table.get("expose") {
        match expose.as_table() {
            Some(map) => {
                for (setting_key, entry) in map {
                    match entry.as_table() {
                        Some(exp) => {
                            for k in exp.keys() {
                                if !matches!(k.as_str(), "minimum" | "maximum" | "one_of") {
                                    push_issue(
                                        issues,
                                        RECIPE_MANIFEST_FILE,
                                        &["expose", setting_key.as_str(), k.as_str()],
                                        format!("Unknown expose key `{k}`."),
                                    );
                                }
                            }
                            let min = match exp.get("minimum") {
                                Some(v) => match v.as_int() {
                                    Some(n) if n >= 0 => Some(n),
                                    _ => {
                                        push_issue(
                                            issues,
                                            RECIPE_MANIFEST_FILE,
                                            &["expose", setting_key.as_str(), "minimum"],
                                            "minimum must be a non-negative integer.",
                                        );
                                        None
                                    }
                                },
                                None => None,
                            };
                            let max = match exp.get("maximum") {
                                Some(v) => match v.as_int() {
                                    Some(n) if n >= 0 => Some(n),
                                    _ => {
                                        push_issue(
                                            issues,
                                            RECIPE_MANIFEST_FILE,
                                            &["expose", setting_key.as_str(), "maximum"],
                                            "maximum must be a non-negative integer.",
                                        );
                                        None
                                    }
                                },
                                None => None,
                            };
                            if let (Some(lo), Some(hi)) = (min, max)
                                && lo > hi
                            {
                                push_issue(
                                    issues,
                                    RECIPE_MANIFEST_FILE,
                                    &["expose", setting_key.as_str(), "minimum"],
                                    "minimum must be at most maximum.",
                                );
                            }
                            if let Some(one_of) = exp.get("one_of")
                                && one_of.as_array().is_none()
                            {
                                push_issue(
                                    issues,
                                    RECIPE_MANIFEST_FILE,
                                    &["expose", setting_key.as_str(), "one_of"],
                                    "one_of must be an array.",
                                );
                            }
                        }
                        None => push_issue(
                            issues,
                            RECIPE_MANIFEST_FILE,
                            &["expose", setting_key.as_str()],
                            "expose entry must be a table.",
                        ),
                    }
                }
            }
            None => push_issue(
                issues,
                RECIPE_MANIFEST_FILE,
                &["expose"],
                "expose must be a table.",
            ),
        }
    }

    if entry_crawl.is_some() {
        if product != Some(Product::Foxhound) {
            push_issue(
                issues,
                RECIPE_MANIFEST_FILE,
                &["entry", "crawl"],
                "A CrawlDeclaration (entry.crawl) requires product = \"foxhound\".",
            );
        }
        if table.contains_key("runtime") {
            push_issue(
                issues,
                RECIPE_MANIFEST_FILE,
                &["runtime"],
                "A crawl entry runs without a program, so [runtime] must be omitted.",
            );
        }
    } else if entry_program.is_some() {
        if !table.contains_key("runtime") {
            push_issue(
                issues,
                RECIPE_MANIFEST_FILE,
                &["runtime"],
                "A program entry requires [runtime] with language and version.",
            );
        } else if let (Some(lang), Some(ver)) = (runtime_language, runtime_version.as_deref()) {
            let allowed = allowed_framework_runtime_versions(lang);
            if !allowed.contains(&ver) {
                push_issue(
                    issues,
                    RECIPE_MANIFEST_FILE,
                    &["runtime", "version"],
                    format!(
                        "{ver} is not a supported {} version ({}).",
                        lang.as_str(),
                        allowed.join(", ")
                    ),
                );
            }
        }
    }

    if issues.len() > start_issues {
        return None;
    }

    Some(RecipeManifest {
        version: version?,
        name: name?,
        product: product?,
        entry_program,
        entry_crawl,
        runtime_language,
        runtime_version,
    })
}

fn parse_access_names(
    table: &BTreeMap<String, TomlVal>,
    key: &str,
    secret_grammar: bool,
    issues: &mut Vec<ManifestIssue>,
) -> Vec<String> {
    let Some(val) = table.get(key) else {
        return Vec::new();
    };
    let Some(arr) = val.as_array() else {
        push_issue(
            issues,
            CLOUD_MANIFEST_FILE,
            &["access", key],
            format!("access.{key} must be an array of strings."),
        );
        return Vec::new();
    };
    if arr.len() > MOST_ACCESS_ITEMS {
        push_issue(
            issues,
            CLOUD_MANIFEST_FILE,
            &["access", key],
            format!("access.{key} may contain at most {MOST_ACCESS_ITEMS} items."),
        );
        return Vec::new();
    }
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let idx_str = idx.to_string();
        match item.as_str() {
            Some(s) if !s.is_empty() && s.len() <= 253 => {
                if secret_grammar && !is_valid_secret_name(s) {
                    push_issue(
                        issues,
                        CLOUD_MANIFEST_FILE,
                        &["access", key, idx_str.as_str()],
                        format!("`{s}` is not a valid Secret name."),
                    );
                } else {
                    out.push(s.to_owned());
                }
            }
            _ => push_issue(
                issues,
                CLOUD_MANIFEST_FILE,
                &["access", key, idx_str.as_str()],
                format!("access.{key}[{idx}] must be a non-empty string (<= 253 chars)."),
            ),
        }
    }
    out
}

fn validate_storage_declarations(val: &TomlVal, issues: &mut Vec<ManifestIssue>) {
    let Some(arr) = val.as_array() else {
        push_issue(
            issues,
            CLOUD_MANIFEST_FILE,
            &["access", "storages"],
            "access.storages must be an array of storage declarations.",
        );
        return;
    };
    if arr.len() > MOST_ACCESS_ITEMS {
        push_issue(
            issues,
            CLOUD_MANIFEST_FILE,
            &["access", "storages"],
            format!("access.storages may contain at most {MOST_ACCESS_ITEMS} items."),
        );
        return;
    }
    static EXACT_RE: OnceLock<Regex> = OnceLock::new();
    static PREFIX_RE: OnceLock<Regex> = OnceLock::new();
    let exact_re =
        EXACT_RE.get_or_init(|| match Regex::new(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$") {
            Ok(r) => r,
            Err(_) => unreachable!("static regex"),
        });
    let prefix_re = PREFIX_RE.get_or_init(|| match Regex::new(r"^[a-z0-9][a-z0-9-]{0,61}\*$") {
        Ok(r) => r,
        Err(_) => unreachable!("static regex"),
    });

    for (idx, entry) in arr.iter().enumerate() {
        let idx_str = idx.to_string();
        let Some(tbl) = entry.as_table() else {
            push_issue(
                issues,
                CLOUD_MANIFEST_FILE,
                &["access", "storages", idx_str.as_str()],
                "storage declaration must be a table.",
            );
            continue;
        };
        for key in tbl.keys() {
            if !matches!(key.as_str(), "target" | "mode" | "kind") {
                push_issue(
                    issues,
                    CLOUD_MANIFEST_FILE,
                    &["access", "storages", idx_str.as_str(), key.as_str()],
                    format!("Unknown storage declaration key `{key}`."),
                );
            }
        }
        if !matches!(
            tbl.get("mode").and_then(TomlVal::as_str),
            Some("read" | "read-write")
        ) {
            push_issue(
                issues,
                CLOUD_MANIFEST_FILE,
                &["access", "storages", idx_str.as_str(), "mode"],
                "storage mode must be \"read\" or \"read-write\".",
            );
        }
        if let Some(kind_val) = tbl.get("kind")
            && !matches!(
                kind_val.as_str(),
                Some("dataset" | "key_value_store" | "request_queue")
            )
        {
            push_issue(
                issues,
                CLOUD_MANIFEST_FILE,
                &["access", "storages", idx_str.as_str(), "kind"],
                "storage kind must be dataset, key_value_store, or request_queue.",
            );
        }
        match tbl.get("target").and_then(TomlVal::as_table) {
            Some(target) => match target.get("kind").and_then(TomlVal::as_str) {
                Some("exact") => {
                    for k in target.keys() {
                        if !matches!(k.as_str(), "kind" | "name") {
                            push_issue(
                                issues,
                                CLOUD_MANIFEST_FILE,
                                &["access", "storages", idx_str.as_str(), "target", k.as_str()],
                                format!("Unknown storage target key `{k}`."),
                            );
                        }
                    }
                    if target
                        .get("name")
                        .and_then(TomlVal::as_str)
                        .is_none_or(|n| n.is_empty() || n.len() > 63 || !exact_re.is_match(n))
                    {
                        push_issue(
                            issues,
                            CLOUD_MANIFEST_FILE,
                            &["access", "storages", idx_str.as_str(), "target", "name"],
                            "exact storage target name is invalid.",
                        );
                    }
                }
                Some("prefix") => {
                    for k in target.keys() {
                        if !matches!(k.as_str(), "kind" | "prefix") {
                            push_issue(
                                issues,
                                CLOUD_MANIFEST_FILE,
                                &["access", "storages", idx_str.as_str(), "target", k.as_str()],
                                format!("Unknown storage target key `{k}`."),
                            );
                        }
                    }
                    if target
                        .get("prefix")
                        .and_then(TomlVal::as_str)
                        .is_none_or(|p| !prefix_re.is_match(p))
                    {
                        push_issue(
                            issues,
                            CLOUD_MANIFEST_FILE,
                            &["access", "storages", idx_str.as_str(), "target", "prefix"],
                            "prefix storage target must match `^[a-z0-9][a-z0-9-]{0,61}\\*$`.",
                        );
                    }
                }
                _ => push_issue(
                    issues,
                    CLOUD_MANIFEST_FILE,
                    &["access", "storages", idx_str.as_str(), "target", "kind"],
                    "storage target kind must be \"exact\" or \"prefix\".",
                ),
            },
            None => push_issue(
                issues,
                CLOUD_MANIFEST_FILE,
                &["access", "storages", idx_str.as_str(), "target"],
                "storage declaration requires a target table.",
            ),
        }
    }
}

fn parse_cloud_access(val: &TomlVal, issues: &mut Vec<ManifestIssue>) -> CloudAccess {
    const ALLOWED_KEYS: [&str; 8] = [
        "sites",
        "secrets",
        "handed",
        "typed_secrets",
        "saved_identities",
        "login_pages",
        "plugins",
        "storages",
    ];
    let Some(table) = val.as_table() else {
        push_issue(
            issues,
            CLOUD_MANIFEST_FILE,
            &["access"],
            "access must be a table.",
        );
        return CloudAccess::default();
    };
    for key in table.keys() {
        if !ALLOWED_KEYS.contains(&key.as_str()) {
            push_issue(
                issues,
                CLOUD_MANIFEST_FILE,
                &["access", key.as_str()],
                format!("Unknown access key `{key}`."),
            );
        }
    }
    if let Some(storages) = table.get("storages") {
        validate_storage_declarations(storages, issues);
    }
    CloudAccess {
        sites: parse_access_names(table, "sites", false, issues),
        secrets: parse_access_names(table, "secrets", false, issues),
        handed: parse_access_names(table, "handed", true, issues),
        typed_secrets: parse_access_names(table, "typed_secrets", false, issues),
        saved_identities: parse_access_names(table, "saved_identities", false, issues),
        login_pages: parse_access_names(table, "login_pages", false, issues),
        plugins: parse_access_names(table, "plugins", false, issues),
    }
}

fn validate_http_url_against_domains(raw: &str, domains: &[String]) -> Result<(), String> {
    let parsed = Url::parse(raw).map_err(|_| "must be a valid http(s) URL.".to_owned())?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("URL must use http or https scheme.".to_owned());
    }
    let Some(host) = parsed.host_str() else {
        return Err("URL must include a host.".to_owned());
    };
    if !domains.is_empty() {
        let host_lower = host.to_ascii_lowercase();
        let allowed = domains
            .iter()
            .any(|d| host_lower == *d || host_lower.ends_with(&format!(".{d}")));
        if !allowed {
            return Err(format!(
                "URL host `{host_lower}` is not within declared domains ({}).",
                domains.join(", ")
            ));
        }
    }
    Ok(())
}

fn parse_cloud_inputs(val: &TomlVal, issues: &mut Vec<ManifestIssue>) -> Vec<CloudInputDecl> {
    let Some(arr) = val.as_array() else {
        push_issue(
            issues,
            CLOUD_MANIFEST_FILE,
            &["inputs"],
            "inputs must be an array of input declarations.",
        );
        return Vec::new();
    };
    if arr.len() > MOST_INPUTS {
        push_issue(
            issues,
            CLOUD_MANIFEST_FILE,
            &["inputs"],
            format!("inputs may declare at most {MOST_INPUTS} items."),
        );
        return Vec::new();
    }
    let mut out = Vec::with_capacity(arr.len());
    let mut seen_names = HashSet::new();
    for (idx, item) in arr.iter().enumerate() {
        let idx_str = idx.to_string();
        let Some(tbl) = item.as_table() else {
            push_issue(
                issues,
                CLOUD_MANIFEST_FILE,
                &["inputs", idx_str.as_str()],
                "input declaration must be a table.",
            );
            continue;
        };
        let name = match tbl.get("name").and_then(TomlVal::as_str) {
            Some(n) if is_valid_input_field_name(n) => {
                if !seen_names.insert(n.to_owned()) {
                    push_issue(
                        issues,
                        CLOUD_MANIFEST_FILE,
                        &["inputs", idx_str.as_str(), "name"],
                        format!("Duplicate input name `{n}`."),
                    );
                }
                n.to_owned()
            }
            _ => {
                push_issue(
                    issues,
                    CLOUD_MANIFEST_FILE,
                    &["inputs", idx_str.as_str(), "name"],
                    "input name must match `^[a-z][A-Za-z0-9_]*$` (<= 64 chars).",
                );
                continue;
            }
        };
        let label = match tbl.get("label").and_then(TomlVal::as_str) {
            Some(l) if !l.is_empty() && l.len() <= 100 => l.to_owned(),
            _ => {
                push_issue(
                    issues,
                    CLOUD_MANIFEST_FILE,
                    &["inputs", idx_str.as_str(), "label"],
                    "input label must be a non-empty string (<= 100 chars).",
                );
                continue;
            }
        };
        let kind = match tbl
            .get("type")
            .and_then(TomlVal::as_str)
            .and_then(CloudInputKind::parse)
        {
            Some(k) => k,
            None => {
                push_issue(
                    issues,
                    CLOUD_MANIFEST_FILE,
                    &["inputs", idx_str.as_str(), "type"],
                    "input type is invalid.",
                );
                continue;
            }
        };
        let required = tbl
            .get("required")
            .and_then(TomlVal::as_bool)
            .unwrap_or(false);
        let mut domains = Vec::new();
        if let Some(dom_val) = tbl.get("domains") {
            match dom_val.as_array() {
                Some(arr) if !arr.is_empty() && arr.len() <= 20 => {
                    for (d_idx, d) in arr.iter().enumerate() {
                        let d_str = d_idx.to_string();
                        match d.as_str() {
                            Some(h) if is_valid_host(h) => domains.push(h.to_owned()),
                            _ => push_issue(
                                issues,
                                CLOUD_MANIFEST_FILE,
                                &["inputs", idx_str.as_str(), "domains", d_str.as_str()],
                                "domains entries must be valid lowercase host names.",
                            ),
                        }
                    }
                }
                _ => push_issue(
                    issues,
                    CLOUD_MANIFEST_FILE,
                    &["inputs", idx_str.as_str(), "domains"],
                    "domains must contain 1..=20 host names.",
                ),
            }
        } else if kind == CloudInputKind::Secret {
            push_issue(
                issues,
                CLOUD_MANIFEST_FILE,
                &["inputs", idx_str.as_str(), "domains"],
                "secret input requires domains.",
            );
        }

        validate_cloud_input_bounds(tbl, kind, &idx_str, &domains, issues);

        out.push(CloudInputDecl {
            name,
            label,
            kind,
            required,
            domains,
        });
    }
    out
}

fn validate_cloud_input_bounds(
    tbl: &BTreeMap<String, TomlVal>,
    kind: CloudInputKind,
    idx_str: &str,
    domains: &[String],
    issues: &mut Vec<ManifestIssue>,
) {
    match kind {
        CloudInputKind::Text => {
            let max_length = tbl.get("max_length").and_then(|v| match v.as_int() {
                Some(n) if (1..=10_000).contains(&n) => usize::try_from(n).ok(),
                _ => {
                    push_issue(
                        issues,
                        CLOUD_MANIFEST_FILE,
                        &["inputs", idx_str, "max_length"],
                        "max_length must be an integer in 1..=10000.",
                    );
                    None
                }
            });
            let limit = max_length.unwrap_or(10_000);
            if let Some(def) = tbl.get("default") {
                match def.as_str() {
                    Some(s) if s.chars().count() <= limit => {}
                    Some(_) => push_issue(
                        issues,
                        CLOUD_MANIFEST_FILE,
                        &["inputs", idx_str, "default"],
                        format!("default exceeds maximum length of {limit}."),
                    ),
                    None => push_issue(
                        issues,
                        CLOUD_MANIFEST_FILE,
                        &["inputs", idx_str, "default"],
                        "text input default must be a string.",
                    ),
                }
            }
            if let Some(ex) = tbl.get("examples") {
                match ex.as_array() {
                    Some(items) if items.len() <= 5 => {
                        for (e_idx, item) in items.iter().enumerate() {
                            let e_str = e_idx.to_string();
                            match item.as_str() {
                                Some(s) if s.chars().count() <= limit => {}
                                Some(_) => push_issue(
                                    issues,
                                    CLOUD_MANIFEST_FILE,
                                    &["inputs", idx_str, "examples", e_str.as_str()],
                                    format!("example exceeds maximum length of {limit}."),
                                ),
                                None => push_issue(
                                    issues,
                                    CLOUD_MANIFEST_FILE,
                                    &["inputs", idx_str, "examples", e_str.as_str()],
                                    "text input examples must be strings.",
                                ),
                            }
                        }
                    }
                    _ => push_issue(
                        issues,
                        CLOUD_MANIFEST_FILE,
                        &["inputs", idx_str, "examples"],
                        "examples must be an array of at most 5 items.",
                    ),
                }
            }
        }
        CloudInputKind::Url => {
            if let Some(def) = tbl.get("default") {
                match def.as_str() {
                    Some(raw) => {
                        if let Err(msg) = validate_http_url_against_domains(raw, domains) {
                            push_issue(
                                issues,
                                CLOUD_MANIFEST_FILE,
                                &["inputs", idx_str, "default"],
                                format!("default {msg}"),
                            );
                        }
                    }
                    None => push_issue(
                        issues,
                        CLOUD_MANIFEST_FILE,
                        &["inputs", idx_str, "default"],
                        "url input default must be a string.",
                    ),
                }
            }
            if let Some(ex) = tbl.get("examples") {
                match ex.as_array() {
                    Some(items) if items.len() <= 5 => {
                        for (e_idx, item) in items.iter().enumerate() {
                            let e_str = e_idx.to_string();
                            match item.as_str() {
                                Some(raw) => {
                                    if let Err(msg) =
                                        validate_http_url_against_domains(raw, domains)
                                    {
                                        push_issue(
                                            issues,
                                            CLOUD_MANIFEST_FILE,
                                            &["inputs", idx_str, "examples", e_str.as_str()],
                                            format!("example {msg}"),
                                        );
                                    }
                                }
                                None => push_issue(
                                    issues,
                                    CLOUD_MANIFEST_FILE,
                                    &["inputs", idx_str, "examples", e_str.as_str()],
                                    "url input examples must be strings.",
                                ),
                            }
                        }
                    }
                    _ => push_issue(
                        issues,
                        CLOUD_MANIFEST_FILE,
                        &["inputs", idx_str, "examples"],
                        "examples must be an array of at most 5 items.",
                    ),
                }
            }
        }
        CloudInputKind::Integer => {
            let minimum = tbl.get("minimum").and_then(|v| match v.as_int() {
                Some(n) if (MIN_SAFE_JSON_INT..=MAX_SAFE_JSON_INT).contains(&n) => Some(n),
                _ => {
                    push_issue(
                        issues,
                        CLOUD_MANIFEST_FILE,
                        &["inputs", idx_str, "minimum"],
                        "integer input minimum must be a safe JSON integer.",
                    );
                    None
                }
            });
            let maximum = tbl.get("maximum").and_then(|v| match v.as_int() {
                Some(n) if (MIN_SAFE_JSON_INT..=MAX_SAFE_JSON_INT).contains(&n) => Some(n),
                _ => {
                    push_issue(
                        issues,
                        CLOUD_MANIFEST_FILE,
                        &["inputs", idx_str, "maximum"],
                        "integer input maximum must be a safe JSON integer.",
                    );
                    None
                }
            });
            if let (Some(lo), Some(hi)) = (minimum, maximum)
                && lo > hi
            {
                push_issue(
                    issues,
                    CLOUD_MANIFEST_FILE,
                    &["inputs", idx_str, "minimum"],
                    "minimum must not exceed maximum.",
                );
            }
            if let Some(def) = tbl.get("default") {
                match def.as_int() {
                    Some(n)
                        if (MIN_SAFE_JSON_INT..=MAX_SAFE_JSON_INT).contains(&n)
                            && minimum.is_none_or(|lo| n >= lo)
                            && maximum.is_none_or(|hi| n <= hi) => {}
                    Some(_) => push_issue(
                        issues,
                        CLOUD_MANIFEST_FILE,
                        &["inputs", idx_str, "default"],
                        "integer default is out of declared minimum/maximum bounds.",
                    ),
                    None => push_issue(
                        issues,
                        CLOUD_MANIFEST_FILE,
                        &["inputs", idx_str, "default"],
                        "integer input default must be an integer.",
                    ),
                }
            }
            if let Some(ex) = tbl.get("examples") {
                match ex.as_array() {
                    Some(items) if items.len() <= 5 => {
                        for (e_idx, item) in items.iter().enumerate() {
                            let e_str = e_idx.to_string();
                            match item.as_int() {
                                Some(n)
                                    if (MIN_SAFE_JSON_INT..=MAX_SAFE_JSON_INT).contains(&n)
                                        && minimum.is_none_or(|lo| n >= lo)
                                        && maximum.is_none_or(|hi| n <= hi) => {}
                                Some(_) => push_issue(
                                    issues,
                                    CLOUD_MANIFEST_FILE,
                                    &["inputs", idx_str, "examples", e_str.as_str()],
                                    "integer example is out of declared minimum/maximum bounds.",
                                ),
                                None => push_issue(
                                    issues,
                                    CLOUD_MANIFEST_FILE,
                                    &["inputs", idx_str, "examples", e_str.as_str()],
                                    "integer input examples must be integers.",
                                ),
                            }
                        }
                    }
                    _ => push_issue(
                        issues,
                        CLOUD_MANIFEST_FILE,
                        &["inputs", idx_str, "examples"],
                        "examples must be an array of at most 5 items.",
                    ),
                }
            }
        }
        CloudInputKind::Number => {
            let minimum = tbl.get("minimum").and_then(|v| match v.as_finite_number() {
                Some(n) => Some(n),
                None => {
                    push_issue(
                        issues,
                        CLOUD_MANIFEST_FILE,
                        &["inputs", idx_str, "minimum"],
                        "number input minimum must be a finite number.",
                    );
                    None
                }
            });
            let maximum = tbl.get("maximum").and_then(|v| match v.as_finite_number() {
                Some(n) => Some(n),
                None => {
                    push_issue(
                        issues,
                        CLOUD_MANIFEST_FILE,
                        &["inputs", idx_str, "maximum"],
                        "number input maximum must be a finite number.",
                    );
                    None
                }
            });
            if let (Some(lo), Some(hi)) = (minimum, maximum)
                && lo > hi
            {
                push_issue(
                    issues,
                    CLOUD_MANIFEST_FILE,
                    &["inputs", idx_str, "minimum"],
                    "minimum must not exceed maximum.",
                );
            }
            if let Some(def) = tbl.get("default") {
                match def.as_finite_number() {
                    Some(n)
                        if minimum.is_none_or(|lo| n >= lo) && maximum.is_none_or(|hi| n <= hi) => {
                    }
                    Some(_) => push_issue(
                        issues,
                        CLOUD_MANIFEST_FILE,
                        &["inputs", idx_str, "default"],
                        "number default is out of declared minimum/maximum bounds.",
                    ),
                    None => push_issue(
                        issues,
                        CLOUD_MANIFEST_FILE,
                        &["inputs", idx_str, "default"],
                        "number input default must be a finite number.",
                    ),
                }
            }
            if let Some(ex) = tbl.get("examples") {
                match ex.as_array() {
                    Some(items) if items.len() <= 5 => {
                        for (e_idx, item) in items.iter().enumerate() {
                            let e_str = e_idx.to_string();
                            match item.as_finite_number() {
                                Some(n)
                                    if minimum.is_none_or(|lo| n >= lo)
                                        && maximum.is_none_or(|hi| n <= hi) => {}
                                Some(_) => push_issue(
                                    issues,
                                    CLOUD_MANIFEST_FILE,
                                    &["inputs", idx_str, "examples", e_str.as_str()],
                                    "number example is out of declared minimum/maximum bounds.",
                                ),
                                None => push_issue(
                                    issues,
                                    CLOUD_MANIFEST_FILE,
                                    &["inputs", idx_str, "examples", e_str.as_str()],
                                    "number input examples must be finite numbers.",
                                ),
                            }
                        }
                    }
                    _ => push_issue(
                        issues,
                        CLOUD_MANIFEST_FILE,
                        &["inputs", idx_str, "examples"],
                        "examples must be an array of at most 5 items.",
                    ),
                }
            }
        }
        CloudInputKind::Boolean => {
            if let Some(def) = tbl.get("default")
                && def.as_bool().is_none()
            {
                push_issue(
                    issues,
                    CLOUD_MANIFEST_FILE,
                    &["inputs", idx_str, "default"],
                    "boolean input default must be a boolean.",
                );
            }
        }
        CloudInputKind::Choice => {
            let mut choices = Vec::new();
            match tbl.get("choices").and_then(TomlVal::as_array) {
                Some(items) if !items.is_empty() && items.len() <= 50 => {
                    for (c_idx, item) in items.iter().enumerate() {
                        let c_str = c_idx.to_string();
                        match item.as_str() {
                            Some(s) if !s.is_empty() && s.len() <= 100 => {
                                choices.push(s.to_owned())
                            }
                            _ => push_issue(
                                issues,
                                CLOUD_MANIFEST_FILE,
                                &["inputs", idx_str, "choices", c_str.as_str()],
                                "choice entries must be non-empty strings (<= 100 chars).",
                            ),
                        }
                    }
                }
                _ => push_issue(
                    issues,
                    CLOUD_MANIFEST_FILE,
                    &["inputs", idx_str, "choices"],
                    "choice input requires 1..=50 non-empty string choices.",
                ),
            }
            if let Some(def) = tbl.get("default") {
                match def.as_str() {
                    Some(s) if choices.iter().any(|c| c == s) => {}
                    Some(_) => push_issue(
                        issues,
                        CLOUD_MANIFEST_FILE,
                        &["inputs", idx_str, "default"],
                        "choice default must be one of the declared choices.",
                    ),
                    None => push_issue(
                        issues,
                        CLOUD_MANIFEST_FILE,
                        &["inputs", idx_str, "default"],
                        "choice input default must be a string.",
                    ),
                }
            }
            if let Some(ex) = tbl.get("examples") {
                match ex.as_array() {
                    Some(items) if items.len() <= 5 => {
                        for (e_idx, item) in items.iter().enumerate() {
                            let e_str = e_idx.to_string();
                            match item.as_str() {
                                Some(s) if choices.iter().any(|c| c == s) => {}
                                Some(_) => push_issue(
                                    issues,
                                    CLOUD_MANIFEST_FILE,
                                    &["inputs", idx_str, "examples", e_str.as_str()],
                                    "choice example must be one of the declared choices.",
                                ),
                                None => push_issue(
                                    issues,
                                    CLOUD_MANIFEST_FILE,
                                    &["inputs", idx_str, "examples", e_str.as_str()],
                                    "choice input examples must be strings.",
                                ),
                            }
                        }
                    }
                    _ => push_issue(
                        issues,
                        CLOUD_MANIFEST_FILE,
                        &["inputs", idx_str, "examples"],
                        "examples must be an array of at most 5 items.",
                    ),
                }
            }
        }
        CloudInputKind::List => {
            if let Some(def) = tbl.get("default") {
                match def.as_array() {
                    Some(items) if items.len() <= 1000 => {
                        for (d_idx, item) in items.iter().enumerate() {
                            let d_str = d_idx.to_string();
                            match item.as_str() {
                                Some(s) if s.chars().count() <= 10_000 => {
                                    if !domains.is_empty()
                                        && let Err(msg) =
                                            validate_http_url_against_domains(s, domains)
                                    {
                                        push_issue(
                                            issues,
                                            CLOUD_MANIFEST_FILE,
                                            &["inputs", idx_str, "default", d_str.as_str()],
                                            format!("default item {msg}"),
                                        );
                                    }
                                }
                                _ => push_issue(
                                    issues,
                                    CLOUD_MANIFEST_FILE,
                                    &["inputs", idx_str, "default", d_str.as_str()],
                                    "list default entries must be strings (<= 10000 chars).",
                                ),
                            }
                        }
                    }
                    _ => push_issue(
                        issues,
                        CLOUD_MANIFEST_FILE,
                        &["inputs", idx_str, "default"],
                        "list default must be an array of at most 1000 strings.",
                    ),
                }
            }
            if let Some(ex) = tbl.get("examples") {
                match ex.as_array() {
                    Some(outer) if outer.len() <= 5 => {
                        for (e_idx, sub) in outer.iter().enumerate() {
                            let e_str = e_idx.to_string();
                            match sub.as_array() {
                                Some(items) if items.len() <= 20 => {
                                    for (s_idx, item) in items.iter().enumerate() {
                                        let s_str = s_idx.to_string();
                                        match item.as_str() {
                                            Some(s) if s.chars().count() <= 10_000 => {
                                                if !domains.is_empty()
                                                    && let Err(msg) =
                                                        validate_http_url_against_domains(
                                                            s, domains,
                                                        )
                                                {
                                                    push_issue(
                                                        issues,
                                                        CLOUD_MANIFEST_FILE,
                                                        &[
                                                            "inputs",
                                                            idx_str,
                                                            "examples",
                                                            e_str.as_str(),
                                                            s_str.as_str(),
                                                        ],
                                                        format!("example item {msg}"),
                                                    );
                                                }
                                            }
                                            _ => push_issue(
                                                issues,
                                                CLOUD_MANIFEST_FILE,
                                                &[
                                                    "inputs",
                                                    idx_str,
                                                    "examples",
                                                    e_str.as_str(),
                                                    s_str.as_str(),
                                                ],
                                                "list example entries must be strings (<= 10000 chars).",
                                            ),
                                        }
                                    }
                                }
                                _ => push_issue(
                                    issues,
                                    CLOUD_MANIFEST_FILE,
                                    &["inputs", idx_str, "examples", e_str.as_str()],
                                    "list example must be an array of at most 20 strings.",
                                ),
                            }
                        }
                    }
                    _ => push_issue(
                        issues,
                        CLOUD_MANIFEST_FILE,
                        &["inputs", idx_str, "examples"],
                        "examples must be an array of at most 5 items.",
                    ),
                }
            }
        }
        CloudInputKind::Secret => {}
        CloudInputKind::SecretValue => {
            if let Some(v) = tbl.get("max_length")
                && !v.as_int().is_some_and(|n| (1..=10_000).contains(&n))
            {
                push_issue(
                    issues,
                    CLOUD_MANIFEST_FILE,
                    &["inputs", idx_str, "max_length"],
                    "max_length must be an integer in 1..=10000.",
                );
            }
        }
    }
}

fn parse_cloud_field_rule(
    val: &TomlVal,
    idx: usize,
    declared_datasets: &HashSet<String>,
    issues: &mut Vec<ManifestIssue>,
) -> Option<CloudFieldRule> {
    let idx_str = idx.to_string();
    let Some(rule_map) = val.as_table() else {
        push_issue(
            issues,
            CLOUD_MANIFEST_FILE,
            &["field_rules", idx_str.as_str()],
            "field_rules entry must be a table.",
        );
        return None;
    };

    let start_issues = issues.len();

    let dataset = match rule_map.get("dataset") {
        None => None,
        Some(v) => match v.as_str() {
            Some(ds_name) if is_valid_dataset_name(ds_name) => {
                if !declared_datasets.contains(ds_name) {
                    push_issue(
                        issues,
                        CLOUD_MANIFEST_FILE,
                        &["field_rules", idx_str.as_str(), "dataset"],
                        format!("No Dataset declared is named {ds_name}."),
                    );
                }
                Some(ds_name.to_owned())
            }
            _ => {
                push_issue(
                    issues,
                    CLOUD_MANIFEST_FILE,
                    &["field_rules", idx_str.as_str(), "dataset"],
                    "dataset must be a valid Dataset name.",
                );
                None
            }
        },
    };

    let check_field = |issues: &mut Vec<ManifestIssue>| -> Option<String> {
        match rule_map.get("field").and_then(TomlVal::as_str) {
            Some(f) if !f.is_empty() && f.len() <= 200 => Some(f.to_owned()),
            _ => {
                push_issue(
                    issues,
                    CLOUD_MANIFEST_FILE,
                    &["field_rules", idx_str.as_str(), "field"],
                    "field must be a non-empty string (<= 200 chars).",
                );
                None
            }
        }
    };

    let check_unknown = |allowed: &[&str], issues: &mut Vec<ManifestIssue>| {
        for k in rule_map.keys() {
            if !allowed.contains(&k.as_str()) {
                push_issue(
                    issues,
                    CLOUD_MANIFEST_FILE,
                    &["field_rules", idx_str.as_str(), k.as_str()],
                    format!("Unknown field rule key `{k}`."),
                );
            }
        }
    };

    let parsed = match rule_map.get("rule").and_then(TomlVal::as_str) {
        Some("required") => {
            check_unknown(&["rule", "dataset", "field"], issues);
            let field = check_field(issues);
            field.map(|f| CloudFieldRule::Required { dataset, field: f })
        }
        Some("filled") => {
            check_unknown(&["rule", "dataset", "field", "at_least"], issues);
            let field = check_field(issues);
            let at_least = match rule_map.get("at_least").and_then(TomlVal::as_int) {
                Some(n) if (1..=100).contains(&n) => u8::try_from(n).ok(),
                _ => {
                    push_issue(
                        issues,
                        CLOUD_MANIFEST_FILE,
                        &["field_rules", idx_str.as_str(), "at_least"],
                        "filled at_least must be an integer in 1..=100.",
                    );
                    None
                }
            };
            match (field, at_least) {
                (Some(f), Some(pct)) => Some(CloudFieldRule::Filled {
                    dataset,
                    field: f,
                    at_least: pct,
                }),
                _ => None,
            }
        }
        Some("format") => {
            check_unknown(&["rule", "dataset", "field", "format"], issues);
            let field = check_field(issues);
            let fmt = match rule_map.get("format").and_then(TomlVal::as_str) {
                Some(f) if RULE_FORMATS.contains(&f) => RuleFormat::parse(f),
                _ => {
                    push_issue(
                        issues,
                        CLOUD_MANIFEST_FILE,
                        &["field_rules", idx_str.as_str(), "format"],
                        "format must be number, integer, date, url, or email.",
                    );
                    None
                }
            };
            match (field, fmt) {
                (Some(f), Some(format)) => Some(CloudFieldRule::Format {
                    dataset,
                    field: f,
                    format,
                }),
                _ => None,
            }
        }
        Some("range") => {
            check_unknown(&["rule", "dataset", "field", "min", "max"], issues);
            let field = check_field(issues);
            let min = match rule_map.get("min") {
                None => None,
                Some(v) => match v.as_finite_number() {
                    Some(n) => Some(n),
                    None => {
                        push_issue(
                            issues,
                            CLOUD_MANIFEST_FILE,
                            &["field_rules", idx_str.as_str(), "min"],
                            "range min must be a finite number.",
                        );
                        None
                    }
                },
            };
            let max = match rule_map.get("max") {
                None => None,
                Some(v) => match v.as_finite_number() {
                    Some(n) => Some(n),
                    None => {
                        push_issue(
                            issues,
                            CLOUD_MANIFEST_FILE,
                            &["field_rules", idx_str.as_str(), "max"],
                            "range max must be a finite number.",
                        );
                        None
                    }
                },
            };
            if !rule_map.contains_key("min") && !rule_map.contains_key("max") {
                push_issue(
                    issues,
                    CLOUD_MANIFEST_FILE,
                    &["field_rules", idx_str.as_str()],
                    "A range rule sets min, max, or both.",
                );
            } else if let (Some(lo), Some(hi)) = (min, max)
                && lo > hi
            {
                push_issue(
                    issues,
                    CLOUD_MANIFEST_FILE,
                    &["field_rules", idx_str.as_str(), "min"],
                    "A range rule's min must be at most its max.",
                );
            }
            field.map(|f| CloudFieldRule::Range {
                dataset,
                field: f,
                min,
                max,
            })
        }
        Some("row_count") => {
            check_unknown(&["rule", "dataset", "min", "max"], issues);
            let min = match rule_map.get("min") {
                None => None,
                Some(v) => match v.as_int() {
                    Some(n) if n >= 0 => u64::try_from(n).ok(),
                    _ => {
                        push_issue(
                            issues,
                            CLOUD_MANIFEST_FILE,
                            &["field_rules", idx_str.as_str(), "min"],
                            "row_count min must be a non-negative integer.",
                        );
                        None
                    }
                },
            };
            let max = match rule_map.get("max") {
                None => None,
                Some(v) => match v.as_int() {
                    Some(n) if n >= 0 => u64::try_from(n).ok(),
                    _ => {
                        push_issue(
                            issues,
                            CLOUD_MANIFEST_FILE,
                            &["field_rules", idx_str.as_str(), "max"],
                            "row_count max must be a non-negative integer.",
                        );
                        None
                    }
                },
            };
            if !rule_map.contains_key("min") && !rule_map.contains_key("max") {
                push_issue(
                    issues,
                    CLOUD_MANIFEST_FILE,
                    &["field_rules", idx_str.as_str()],
                    "A row_count rule sets min, max, or both.",
                );
            } else if let (Some(lo), Some(hi)) = (min, max)
                && lo > hi
            {
                push_issue(
                    issues,
                    CLOUD_MANIFEST_FILE,
                    &["field_rules", idx_str.as_str(), "min"],
                    "A row_count rule's min must be at most its max.",
                );
            }
            Some(CloudFieldRule::RowCount { dataset, min, max })
        }
        _ => {
            push_issue(
                issues,
                CLOUD_MANIFEST_FILE,
                &["field_rules", idx_str.as_str(), "rule"],
                "rule must be required, filled, format, range, or row_count.",
            );
            None
        }
    };

    if issues.len() > start_issues {
        None
    } else {
        parsed
    }
}

fn validate_cloud_toml_table(
    table: &BTreeMap<String, TomlVal>,
    issues: &mut Vec<ManifestIssue>,
) -> Option<CloudManifest> {
    const ALLOWED_KEYS: [&str; 15] = [
        "name",
        "format",
        "product",
        "entry",
        "runtime",
        "main",
        "command",
        "settings",
        "inputs",
        "apify_input_schema",
        "run",
        "access",
        "datasets",
        "primary_dataset",
        "field_rules",
    ];
    let start_issues = issues.len();

    for key in table.keys() {
        if !ALLOWED_KEYS.contains(&key.as_str()) {
            push_issue(
                issues,
                CLOUD_MANIFEST_FILE,
                &[key.as_str()],
                format!("Unknown key `{key}` in {CLOUD_MANIFEST_FILE}."),
            );
        }
    }

    let name = match table.get("name") {
        None => None,
        Some(v) => match v.as_str() {
            Some(n) if is_valid_cloud_recipe_name(n) => Some(n.to_owned()),
            _ => {
                push_issue(
                    issues,
                    CLOUD_MANIFEST_FILE,
                    &["name"],
                    "name must be a valid Recipe name.",
                );
                None
            }
        },
    };

    let format = match table.get("format") {
        None => None,
        Some(v) => match v.as_str() {
            Some("1") => Some("1".to_owned()),
            _ => {
                push_issue(
                    issues,
                    CLOUD_MANIFEST_FILE,
                    &["format"],
                    "format must be \"1\".",
                );
                None
            }
        },
    };

    let product = match table.get("product") {
        None => None,
        Some(v) => match v.as_str().and_then(Product::parse) {
            Some(p) => Some(p),
            None => {
                push_issue(
                    issues,
                    CLOUD_MANIFEST_FILE,
                    &["product"],
                    "product must be \"collie\" or \"foxhound\".",
                );
                None
            }
        },
    };

    let entry = match table.get("entry") {
        None => None,
        Some(v) => match v.as_str() {
            Some(STEPS_ENTRY_FILE) => Some(STEPS_ENTRY_FILE.to_owned()),
            _ => {
                push_issue(
                    issues,
                    CLOUD_MANIFEST_FILE,
                    &["entry"],
                    "entry must be \"steps.json\".",
                );
                None
            }
        },
    };

    let runtime = match table.get("runtime") {
        None => None,
        Some(v) => match v.as_table() {
            Some(rt) => {
                for key in rt.keys() {
                    if !matches!(key.as_str(), "language" | "version") {
                        push_issue(
                            issues,
                            CLOUD_MANIFEST_FILE,
                            &["runtime", key.as_str()],
                            format!("Unknown runtime key `{key}`."),
                        );
                    }
                }
                let lang = match rt.get("language").and_then(TomlVal::as_str) {
                    Some(l) if RUNTIMES.contains(&l) => RuntimeLanguage::parse(l),
                    _ => {
                        push_issue(
                            issues,
                            CLOUD_MANIFEST_FILE,
                            &["runtime", "language"],
                            "runtime.language must be node, python, or rust.",
                        );
                        None
                    }
                };
                let ver = match rt.get("version") {
                    None => None,
                    Some(ver_val) => match ver_val.as_str() {
                        Some(s) if !s.is_empty() && s.len() <= 64 => Some(s.to_owned()),
                        _ => {
                            push_issue(
                                issues,
                                CLOUD_MANIFEST_FILE,
                                &["runtime", "version"],
                                "runtime.version must be a non-empty string (<= 64 chars).",
                            );
                            None
                        }
                    },
                };
                lang.map(|language| CloudRuntime {
                    language,
                    version: ver,
                })
            }
            None => {
                push_issue(
                    issues,
                    CLOUD_MANIFEST_FILE,
                    &["runtime"],
                    "runtime must be a table.",
                );
                None
            }
        },
    };

    let main = match table.get("main") {
        None => None,
        Some(v) => match v.as_str() {
            Some(p) if is_valid_package_path(p) => Some(p.to_owned()),
            _ => {
                push_issue(
                    issues,
                    CLOUD_MANIFEST_FILE,
                    &["main"],
                    "main must be a relative package path.",
                );
                None
            }
        },
    };

    let command = match table.get("command") {
        None => None,
        Some(v) => match v.as_array() {
            Some(arr) if !arr.is_empty() && arr.len() <= 100 => {
                let mut cmd = Vec::with_capacity(arr.len());
                for (idx, item) in arr.iter().enumerate() {
                    let idx_str = idx.to_string();
                    match item.as_str() {
                        Some(s) if !s.is_empty() && s.len() <= 1000 => cmd.push(s.to_owned()),
                        _ => push_issue(
                            issues,
                            CLOUD_MANIFEST_FILE,
                            &["command", idx_str.as_str()],
                            "command entries must be non-empty strings (<= 1000 chars).",
                        ),
                    }
                }
                Some(cmd)
            }
            _ => {
                push_issue(
                    issues,
                    CLOUD_MANIFEST_FILE,
                    &["command"],
                    "command must be a non-empty array of strings (<= 100 items).",
                );
                None
            }
        },
    };

    let settings = match table.get("settings") {
        None => serde_json::Map::new(),
        Some(v) => match v.as_table() {
            Some(_) => match v.to_json() {
                Ok(serde_json::Value::Object(map)) => map,
                Ok(_) => {
                    push_issue(
                        issues,
                        CLOUD_MANIFEST_FILE,
                        &["settings"],
                        "settings must be a table.",
                    );
                    serde_json::Map::new()
                }
                Err(err) => {
                    push_issue(issues, CLOUD_MANIFEST_FILE, &["settings"], err);
                    serde_json::Map::new()
                }
            },
            None => {
                push_issue(
                    issues,
                    CLOUD_MANIFEST_FILE,
                    &["settings"],
                    "settings must be a table.",
                );
                serde_json::Map::new()
            }
        },
    };

    let inputs = match table.get("inputs") {
        None => Vec::new(),
        Some(v) => parse_cloud_inputs(v, issues),
    };

    let apify_input_schema = match table.get("apify_input_schema") {
        None => None,
        Some(v) => match v.as_str() {
            Some(p) if is_valid_package_path(p) => Some(p.to_owned()),
            _ => {
                push_issue(
                    issues,
                    CLOUD_MANIFEST_FILE,
                    &["apify_input_schema"],
                    "apify_input_schema must be a relative package path.",
                );
                None
            }
        },
    };

    let run = match table.get("run") {
        None => None,
        Some(v) => match v.as_table() {
            Some(run_tbl) => {
                for key in run_tbl.keys() {
                    if !matches!(
                        key.as_str(),
                        "memory_mib"
                            | "max_duration_seconds"
                            | "restart"
                            | "stop_signal"
                            | "output_layout"
                    ) {
                        push_issue(
                            issues,
                            CLOUD_MANIFEST_FILE,
                            &["run", key.as_str()],
                            format!("Unknown run key `{key}`."),
                        );
                    }
                }
                let memory_mib = match run_tbl.get("memory_mib") {
                    None => None,
                    Some(m) => match m.as_int() {
                        Some(n) if (1..=65_536).contains(&n) => u32::try_from(n).ok(),
                        _ => {
                            push_issue(
                                issues,
                                CLOUD_MANIFEST_FILE,
                                &["run", "memory_mib"],
                                "run.memory_mib must be an integer in 1..=65536.",
                            );
                            None
                        }
                    },
                };
                let max_duration_seconds = match run_tbl.get("max_duration_seconds") {
                    None => None,
                    Some(d) => match d.as_int() {
                        Some(n) if (1..=604_800).contains(&n) => u64::try_from(n).ok(),
                        _ => {
                            push_issue(
                                issues,
                                CLOUD_MANIFEST_FILE,
                                &["run", "max_duration_seconds"],
                                "run.max_duration_seconds must be an integer in 1..=604800.",
                            );
                            None
                        }
                    },
                };
                let restart = match run_tbl.get("restart") {
                    None => None,
                    Some(r) => match r.as_bool() {
                        Some(b) => Some(b),
                        None => {
                            push_issue(
                                issues,
                                CLOUD_MANIFEST_FILE,
                                &["run", "restart"],
                                "run.restart must be a boolean.",
                            );
                            None
                        }
                    },
                };
                let stop_signal = match run_tbl.get("stop_signal") {
                    None => None,
                    Some(s) => match s.as_str().and_then(StopSignal::parse) {
                        Some(sig) => Some(sig),
                        None => {
                            push_issue(
                                issues,
                                CLOUD_MANIFEST_FILE,
                                &["run", "stop_signal"],
                                "run.stop_signal must be a supported POSIX stop signal.",
                            );
                            None
                        }
                    },
                };
                let output_layout = match run_tbl.get("output_layout") {
                    None => None,
                    Some(o) => match o.as_str().and_then(OutputLayout::parse) {
                        Some(layout) => Some(layout),
                        None => {
                            push_issue(
                                issues,
                                CLOUD_MANIFEST_FILE,
                                &["run", "output_layout"],
                                "run.output_layout must be \"files\" or \"crawlee\".",
                            );
                            None
                        }
                    },
                };
                Some(CloudRun {
                    memory_mib,
                    max_duration_seconds,
                    restart,
                    stop_signal,
                    output_layout,
                })
            }
            None => {
                push_issue(
                    issues,
                    CLOUD_MANIFEST_FILE,
                    &["run"],
                    "run must be a table.",
                );
                None
            }
        },
    };

    let access = table.get("access").map(|v| parse_cloud_access(v, issues));

    let mut datasets = Vec::new();
    let mut declared_datasets = HashSet::new();
    if let Some(ds_val) = table.get("datasets") {
        match ds_val.as_array() {
            Some(arr) if arr.len() <= MOST_DATASETS => {
                for (idx, item) in arr.iter().enumerate() {
                    let idx_str = idx.to_string();
                    let Some(ds_tbl) = item.as_table() else {
                        push_issue(
                            issues,
                            CLOUD_MANIFEST_FILE,
                            &["datasets", idx_str.as_str()],
                            "Dataset declaration must be a table.",
                        );
                        continue;
                    };
                    for k in ds_tbl.keys() {
                        if !matches!(k.as_str(), "name" | "schema" | "key") {
                            push_issue(
                                issues,
                                CLOUD_MANIFEST_FILE,
                                &["datasets", idx_str.as_str(), k.as_str()],
                                format!("Unknown dataset key `{k}`."),
                            );
                        }
                    }
                    let ds_name = match ds_tbl.get("name").and_then(TomlVal::as_str) {
                        Some(n) if is_valid_dataset_name(n) => {
                            if !declared_datasets.insert(n.to_owned()) {
                                push_issue(
                                    issues,
                                    CLOUD_MANIFEST_FILE,
                                    &["datasets", idx_str.as_str(), "name"],
                                    "Each Dataset once.",
                                );
                            }
                            Some(n.to_owned())
                        }
                        _ => {
                            push_issue(
                                issues,
                                CLOUD_MANIFEST_FILE,
                                &["datasets", idx_str.as_str(), "name"],
                                "Dataset name must match `^[a-z][a-z0-9_-]*$` (<= 100 chars).",
                            );
                            None
                        }
                    };

                    let mut required_fields = HashSet::new();
                    let schema_json = if let Some(schema_val) = ds_tbl.get("schema") {
                        let base_path =
                            vec!["datasets".to_owned(), idx_str.clone(), "schema".to_owned()];
                        let before = issues.len();
                        required_fields =
                            validate_dataset_schema_toml(schema_val, &base_path, issues);
                        if issues.len() == before {
                            schema_val.to_json().ok()
                        } else {
                            None
                        }
                    } else {
                        None
                    };

                    let mut key_fields = Vec::new();
                    if let Some(key_val) = ds_tbl.get("key") {
                        match key_val.as_array() {
                            Some(k_arr) if !k_arr.is_empty() && k_arr.len() <= 20 => {
                                let mut seen_keys = HashSet::new();
                                for (k_idx, field_val) in k_arr.iter().enumerate() {
                                    let k_idx_str = k_idx.to_string();
                                    match field_val.as_str() {
                                        Some(f) if !f.is_empty() && f.len() <= 200 => {
                                            if !seen_keys.insert(f.to_owned()) {
                                                push_issue(
                                                    issues,
                                                    CLOUD_MANIFEST_FILE,
                                                    &[
                                                        "datasets",
                                                        idx_str.as_str(),
                                                        "key",
                                                        k_idx_str.as_str(),
                                                    ],
                                                    "Each key field once.",
                                                );
                                            }
                                            if !required_fields.contains(f) {
                                                push_issue(
                                                    issues,
                                                    CLOUD_MANIFEST_FILE,
                                                    &[
                                                        "datasets",
                                                        idx_str.as_str(),
                                                        "key",
                                                        k_idx_str.as_str(),
                                                    ],
                                                    format!(
                                                        "A key names a field the Dataset's schema requires: {f} is not one."
                                                    ),
                                                );
                                            }
                                            key_fields.push(f.to_owned());
                                        }
                                        _ => push_issue(
                                            issues,
                                            CLOUD_MANIFEST_FILE,
                                            &[
                                                "datasets",
                                                idx_str.as_str(),
                                                "key",
                                                k_idx_str.as_str(),
                                            ],
                                            "key field names must be non-empty strings (<= 200 chars).",
                                        ),
                                    }
                                }
                            }
                            _ => push_issue(
                                issues,
                                CLOUD_MANIFEST_FILE,
                                &["datasets", idx_str.as_str(), "key"],
                                "key must contain 1..=20 field names.",
                            ),
                        }
                    }

                    if let Some(name) = ds_name {
                        datasets.push(DatasetDeclaration {
                            name,
                            schema: schema_json,
                            key: key_fields,
                        });
                    }
                }
            }
            _ => push_issue(
                issues,
                CLOUD_MANIFEST_FILE,
                &["datasets"],
                format!("datasets must be an array of at most {MOST_DATASETS} items."),
            ),
        }
    }

    let primary_dataset = match table.get("primary_dataset") {
        None => None,
        Some(v) => match v.as_str() {
            Some(p) if is_valid_dataset_name(p) => Some(p.to_owned()),
            _ => {
                push_issue(
                    issues,
                    CLOUD_MANIFEST_FILE,
                    &["primary_dataset"],
                    "primary_dataset must be a valid Dataset name.",
                );
                None
            }
        },
    };

    if let Some(ref primary) = primary_dataset {
        if !declared_datasets.contains(primary) {
            push_issue(
                issues,
                CLOUD_MANIFEST_FILE,
                &["primary_dataset"],
                format!("No Dataset declared is named {primary}."),
            );
        }
    } else if datasets.len() > 1 {
        push_issue(
            issues,
            CLOUD_MANIFEST_FILE,
            &["primary_dataset"],
            "Name the primary Dataset among the ones declared.",
        );
    }

    let mut field_rules = Vec::new();
    if let Some(fr_val) = table.get("field_rules") {
        match fr_val.as_array() {
            Some(arr) if arr.len() <= MOST_RULES => {
                for (idx, item) in arr.iter().enumerate() {
                    if let Some(rule) =
                        parse_cloud_field_rule(item, idx, &declared_datasets, issues)
                    {
                        field_rules.push(rule);
                    }
                }
            }
            _ => push_issue(
                issues,
                CLOUD_MANIFEST_FILE,
                &["field_rules"],
                format!("field_rules must be an array of at most {MOST_RULES} items."),
            ),
        }
    }

    // Mutual exclusions & step-list requirements.
    if table.contains_key("command") {
        if table.contains_key("main") {
            push_issue(
                issues,
                CLOUD_MANIFEST_FILE,
                &["command"],
                "command cannot be combined with main.",
            );
        }
        if table.contains_key("runtime") {
            push_issue(
                issues,
                CLOUD_MANIFEST_FILE,
                &["command"],
                "command cannot be combined with runtime.",
            );
        }
    }

    if entry.as_deref() == Some(STEPS_ENTRY_FILE) {
        if format.as_deref() != Some("1") {
            push_issue(
                issues,
                CLOUD_MANIFEST_FILE,
                &["format"],
                "A step-list Recipe (entry = \"steps.json\") requires format = \"1\".",
            );
        }
        if product.is_none() {
            push_issue(
                issues,
                CLOUD_MANIFEST_FILE,
                &["product"],
                "A step-list Recipe (entry = \"steps.json\") requires product = \"collie\" or \"foxhound\".",
            );
        }
        if table.contains_key("command") {
            push_issue(
                issues,
                CLOUD_MANIFEST_FILE,
                &["command"],
                "A step-list Recipe (entry = \"steps.json\") cannot set command.",
            );
        }
        if table.contains_key("main") {
            push_issue(
                issues,
                CLOUD_MANIFEST_FILE,
                &["main"],
                "A step-list Recipe (entry = \"steps.json\") cannot set main.",
            );
        }
        if table.contains_key("runtime") {
            push_issue(
                issues,
                CLOUD_MANIFEST_FILE,
                &["runtime"],
                "A step-list Recipe (entry = \"steps.json\") cannot set runtime.",
            );
        }
    }

    if table.contains_key("inputs") && table.contains_key("apify_input_schema") {
        push_issue(
            issues,
            CLOUD_MANIFEST_FILE,
            &["apify_input_schema"],
            "Declare inputs or apify_input_schema, not both.",
        );
    }

    // Always run the embedded Draft 2020-12 JSON Schema whenever the table converts cleanly to
    // JSON so schema-only diagnostics (e.g. extra properties on inputs) are never suppressed by
    // unrelated earlier issues, deduplicating by dot-path against already-emitted diagnostics.
    match TomlVal::Table(table.clone()).to_json() {
        Ok(json_val) => {
            if let Err(schema_errs) = validate_cloud_json_against_schema_structured(&json_val) {
                let existing_paths: HashSet<String> = issues[start_issues..]
                    .iter()
                    .map(|i| i.path.clone())
                    .collect();
                for (path, err) in schema_errs {
                    if !existing_paths.contains(&path) {
                        issues.push(ManifestIssue {
                            file: CLOUD_MANIFEST_FILE.to_owned(),
                            path,
                            message: err,
                        });
                    }
                }
            }
        }
        Err(err) => {
            if issues.len() == start_issues {
                push_issue(issues, CLOUD_MANIFEST_FILE, &[], err);
            }
        }
    }

    if issues.len() > start_issues {
        return None;
    }

    Some(CloudManifest {
        name,
        format,
        product,
        entry,
        runtime,
        main,
        command,
        settings,
        inputs,
        apify_input_schema,
        run,
        access,
        datasets,
        primary_dataset,
        field_rules,
    })
}

/// Validates `goodfetch-recipe.toml`, `goodfetch-cloud.toml`, cross-file ownership rules,
/// Dataset JSON Schemas & `field_rules`, and optional companion `input.schema.json`.
pub fn validate_recipe_manifests(
    files: &BTreeMap<String, String>,
) -> Result<SplitManifests, Vec<ManifestIssue>> {
    let recipe_source = files.get(RECIPE_MANIFEST_FILE);
    let cloud_source = files.get(CLOUD_MANIFEST_FILE);

    if recipe_source.is_none() && cloud_source.is_none() {
        return Err(vec![ManifestIssue {
            file: CLOUD_MANIFEST_FILE.to_owned(),
            path: String::new(),
            message: format!(
                "No Recipe manifest found (expected `{RECIPE_MANIFEST_FILE}` or `{CLOUD_MANIFEST_FILE}`)."
            ),
        }]);
    }

    let mut issues = Vec::new();
    let mut recipe: Option<RecipeManifest> = None;
    let mut cloud: Option<CloudManifest> = None;
    let mut raw_cloud: Option<BTreeMap<String, TomlVal>> = None;

    if let Some(src) = recipe_source {
        match parse_toml_table(src) {
            Ok(tbl) => recipe = validate_recipe_toml_table(&tbl, &mut issues),
            Err(err) => push_issue(&mut issues, RECIPE_MANIFEST_FILE, &[], err),
        }
    }

    if let Some(src) = cloud_source {
        match parse_toml_table(src) {
            Ok(tbl) => {
                cloud = validate_cloud_toml_table(&tbl, &mut issues);
                raw_cloud = Some(tbl);
            }
            Err(err) => push_issue(&mut issues, CLOUD_MANIFEST_FILE, &[], err),
        }
    }

    if recipe_source.is_some()
        && let Some(ref cloud_tbl) = raw_cloud
    {
        for key in CLOUD_KEYS_REFUSED_WITH_RECIPE {
            if cloud_tbl.contains_key(key) {
                push_issue(
                    &mut issues,
                    CLOUD_MANIFEST_FILE,
                    &[key],
                    format!(
                        "{key} is refused in {CLOUD_MANIFEST_FILE} when {RECIPE_MANIFEST_FILE} is present."
                    ),
                );
            }
        }
    }

    if recipe_source.is_none()
        && let Some(ref c) = cloud
        && c.entry.as_deref() != Some(STEPS_ENTRY_FILE)
        && c.name.is_none()
    {
        push_issue(
            &mut issues,
            CLOUD_MANIFEST_FILE,
            &["name"],
            format!("A standalone {CLOUD_MANIFEST_FILE} for a code Recipe must declare name."),
        );
    }

    if let Some(input_schema_src) = files.get(INPUT_SCHEMA_FILE) {
        match serde_json::from_str::<serde_json::Value>(input_schema_src) {
            Ok(val) if val.is_object() => {
                if let Err(err) = jsonschema::draft202012::new(&val) {
                    push_issue(
                        &mut issues,
                        INPUT_SCHEMA_FILE,
                        &[],
                        format!("{INPUT_SCHEMA_FILE} is not a valid JSON Schema: {err}"),
                    );
                }
            }
            Ok(_) => push_issue(
                &mut issues,
                INPUT_SCHEMA_FILE,
                &[],
                format!("{INPUT_SCHEMA_FILE} must be a JSON object."),
            ),
            Err(_) => push_issue(
                &mut issues,
                INPUT_SCHEMA_FILE,
                &[],
                format!("{INPUT_SCHEMA_FILE} is not valid JSON."),
            ),
        }
    }

    if !issues.is_empty() {
        return Err(issues);
    }

    let made_of = if recipe.as_ref().is_some_and(|r| r.entry_crawl.is_some())
        || cloud
            .as_ref()
            .is_some_and(|c| c.entry.as_deref() == Some(STEPS_ENTRY_FILE))
    {
        MadeOf::Data
    } else {
        MadeOf::Code
    };

    let product = recipe
        .as_ref()
        .map(|r| r.product)
        .or_else(|| cloud.as_ref().and_then(|c| c.product));
    let name = recipe
        .as_ref()
        .map(|r| r.name.clone())
        .or_else(|| cloud.as_ref().and_then(|c| c.name.clone()));

    Ok(SplitManifests {
        recipe,
        cloud,
        made_of,
        product,
        needs_engine: product.is_some(),
        name,
    })
}
