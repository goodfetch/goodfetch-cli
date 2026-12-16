use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use toml_edit::{DocumentMut, Item, Value};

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
const STOP_SIGNALS: [&str; 6] = [
    "SIGTERM", "SIGINT", "SIGQUIT", "SIGHUP", "SIGUSR1", "SIGUSR2",
];
const OUTPUT_LAYOUTS: [&str; 2] = ["files", "crawlee"];
const RUNTIMES: [&str; 3] = ["node", "python", "rust"];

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

/// Declared `[run]` table in `goodfetch-cloud.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudRun {
    pub memory_mib: Option<u32>,
    pub max_duration_seconds: Option<u64>,
    pub restart: Option<bool>,
    pub stop_signal: Option<String>,
    pub output_layout: Option<String>,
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
    pub kind: String,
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
                if input.kind == "secret" {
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
/// manifests (`entry = "steps.json"`) and return their raw `format` string (if any).
///
/// Returns `Some(format)` when `entry = "steps.json"` is present, or `None` otherwise.
pub fn inspect_raw_step_list_header(cloud_toml: &str) -> Option<Option<String>> {
    let table = parse_toml_table(cloud_toml).ok()?;
    if table.get("entry").and_then(TomlVal::as_str) != Some(STEPS_ENTRY_FILE) {
        return None;
    }
    let format = table
        .get("format")
        .and_then(TomlVal::as_str)
        .map(str::to_owned);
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
    let validator = cloud_schema_validator().map_err(|err| vec![err])?;
    let errors: Vec<String> = validator
        .iter_errors(value)
        .map(|err| format!("{}: {err}", err.instance_path()))
        .collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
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
            Some(n) if is_valid_input_field_name(n) => n.to_owned(),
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
        let kind = match tbl.get("type").and_then(TomlVal::as_str) {
            Some(
                k @ ("text" | "url" | "integer" | "number" | "boolean" | "choice" | "list"
                | "secret" | "secret_value"),
            ) => k.to_owned(),
            _ => {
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
        } else if kind == "secret" {
            push_issue(
                issues,
                CLOUD_MANIFEST_FILE,
                &["inputs", idx_str.as_str(), "domains"],
                "secret input requires domains.",
            );
        }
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

    if let Some(settings) = table.get("settings")
        && settings.as_table().is_none()
    {
        push_issue(
            issues,
            CLOUD_MANIFEST_FILE,
            &["settings"],
            "settings must be a table.",
        );
    }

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
                    Some(s) => match s.as_str() {
                        Some(sig) if STOP_SIGNALS.contains(&sig) => Some(sig.to_owned()),
                        _ => {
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
                    Some(o) => match o.as_str() {
                        Some(layout) if OUTPUT_LAYOUTS.contains(&layout) => Some(layout.to_owned()),
                        _ => {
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

    // Defense-in-depth: also verify the finite JSON document against the embedded JSON Schema.
    if issues.len() == start_issues {
        match TomlVal::Table(table.clone()).to_json() {
            Ok(json_val) => {
                if let Err(schema_errs) = validate_cloud_json_against_schema(&json_val) {
                    for err in schema_errs {
                        push_issue(issues, CLOUD_MANIFEST_FILE, &[], err);
                    }
                }
            }
            Err(err) => push_issue(issues, CLOUD_MANIFEST_FILE, &[], err),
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
