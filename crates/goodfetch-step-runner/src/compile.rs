use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use goodfetch_step_format::{
    CLOUD_MANIFEST_FILE, FieldSeveral, INPUT_SCHEMA_FILE, RECIPE_MANIFEST_FILE, STEPS_FILE,
    StepCondition, StepListCaps, StepListDocument, StepListProduct, derive_step_list_access,
    is_valid_host, is_valid_step_name, select_step_list_product, validate_step_list_package,
    validate_step_list_str,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use toml_edit::DocumentMut;

use crate::clean::{CompiledCleanStep, compile_clean_steps};
use crate::error::StepRunnerError;
use crate::quality::{CompiledQualityPlan, RunnerDatasetDecl, RunnerFieldRule, RunnerRuleFormat};

// ============================================================================
// Real atomic work-counter instrumentation (F14)
// ============================================================================

static MANIFEST_READS_TOTAL: AtomicU64 = AtomicU64::new(0);
static SCHEMA_COMPILES_TOTAL: AtomicU64 = AtomicU64::new(0);
static REGEX_COMPILES_TOTAL: AtomicU64 = AtomicU64::new(0);
#[cfg(test)]
static GATEWAY_OR_DB_CALLS_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Task-scoped atomic counters captured across `StepRunner::execute` so counted-work benchmarks
/// observe real runtime compiles, manifest reads, or gateway/DB calls (and remain isolated across
/// parallel async tests).
#[derive(Debug, Default)]
pub struct TaskWorkCounters {
    pub manifest_reads: AtomicU64,
    pub schema_compiles: AtomicU64,
    pub regex_compiles: AtomicU64,
    pub gateway_or_db_calls: AtomicU64,
}

tokio::task_local! {
    static ACTIVE_RUN_COUNTERS: Arc<TaskWorkCounters>;
}

/// Runs `fut` inside an instrumented `TaskWorkCounters` scope and returns both the future's result
/// and the real counters observed during execution.
pub(crate) async fn scope_run_counters<F, R>(fut: F) -> (R, Arc<TaskWorkCounters>)
where
    F: std::future::Future<Output = R>,
{
    let counters = Arc::new(TaskWorkCounters::default());
    let res = ACTIVE_RUN_COUNTERS.scope(Arc::clone(&counters), fut).await;
    (res, counters)
}

/// Canonical instrumented regex compiler used across `goodfetch-step-runner`.
pub(crate) fn compile_regex(pattern: &str) -> Result<Regex, StepRunnerError> {
    REGEX_COMPILES_TOTAL.fetch_add(1, Ordering::Relaxed);
    let _ = ACTIVE_RUN_COUNTERS.try_with(|c| c.regex_compiles.fetch_add(1, Ordering::Relaxed));
    Regex::new(pattern).map_err(|err| StepRunnerError::RegexCompile {
        pattern: pattern.to_owned(),
        message: err.to_string(),
    })
}

/// Canonical instrumented Draft 2020-12 JSON Schema compiler used across `goodfetch-step-runner`.
pub(crate) fn compile_json_schema(
    dataset_name: &str,
    schema: &Value,
) -> Result<jsonschema::Validator, StepRunnerError> {
    SCHEMA_COMPILES_TOTAL.fetch_add(1, Ordering::Relaxed);
    let _ = ACTIVE_RUN_COUNTERS.try_with(|c| c.schema_compiles.fetch_add(1, Ordering::Relaxed));
    jsonschema::draft202012::new(schema).map_err(|err| StepRunnerError::SchemaCompile {
        dataset: dataset_name.to_owned(),
        message: err.to_string(),
    })
}

/// Canonical instrumented manifest reader used when loading `goodfetch-cloud.toml`.
pub(crate) fn read_manifest_file(path: &Path) -> Result<String, StepRunnerError> {
    MANIFEST_READS_TOTAL.fetch_add(1, Ordering::Relaxed);
    let _ = ACTIVE_RUN_COUNTERS.try_with(|c| c.manifest_reads.fetch_add(1, Ordering::Relaxed));
    fs::read_to_string(path)
        .map_err(|err| StepRunnerError::Io(format!("failed to read `{}`: {err}", path.display())))
}

/// Records a gateway or database call in tests verifying counter wiring.
#[cfg(test)]
pub(crate) fn record_gateway_or_db_call() {
    GATEWAY_OR_DB_CALLS_TOTAL.fetch_add(1, Ordering::Relaxed);
    let _ = ACTIVE_RUN_COUNTERS.try_with(|c| c.gateway_or_db_calls.fetch_add(1, Ordering::Relaxed));
}

/// Pre-compiled configuration parsed once from `goodfetch-cloud.toml`.
#[derive(Debug, Clone, Default)]
pub struct PackageManifestConfig {
    pub datasets: Vec<RunnerDatasetDecl>,
    pub primary_dataset: Option<String>,
    pub field_rules: Vec<RunnerFieldRule>,
    pub declared_sites: Vec<String>,
    pub settings: Map<String, Value>,
}

/// Startup compile/read counters recorded ONCE during `CompiledStepList::compile` /
/// `load_package_readonly` (zero during the execution loop).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompileMetrics {
    pub manifest_reads: u64,
    pub schema_compiles: u64,
    pub regex_compiles: u64,
}

/// Pre-compiled `follow` URL include/exclude patterns for one follow rule (0 compiles per link).
#[derive(Debug, Clone, Default)]
pub struct CompiledFollowPatterns {
    pub include: Vec<Regex>,
    pub exclude: Vec<Regex>,
}

/// Compiled, validated, v1-runnable step-list execution plan with every Dataset JSON Schema,
/// `clean` regex, `follow` regex, and URL glob compiled ONCE up front.
pub struct CompiledStepList {
    pub document: StepListDocument,
    pub product: StepListProduct,
    pub allowed_domains: Vec<String>,
    pub derived_secrets: Vec<String>,
    pub primary_dataset: String,
    pub datasets: Vec<RunnerDatasetDecl>,
    pub field_rules: Vec<RunnerFieldRule>,
    pub settings: Map<String, Value>,
    pub compile_metrics: CompileMetrics,
    pub compiled_clean_by_field_id: HashMap<String, Vec<CompiledCleanStep>>,
    pub compiled_follow_by_step_id: HashMap<String, Vec<CompiledFollowPatterns>>,
    pub compiled_url_globs: HashMap<String, Regex>,
    pub quality_plan: CompiledQualityPlan,
}

impl CompiledStepList {
    /// Reads `goodfetch-cloud.toml`, `steps.json`, and optional `input.schema.json` strictly
    /// read-only from `package_dir` ONCE, validates the full package via
    /// `validate_step_list_package`, rejects unmapped v1 constructs, and pre-compiles all schemas
    /// and regular expressions.
    pub fn load_package_readonly(
        package_dir: &Path,
        caps: &StepListCaps,
    ) -> Result<Self, StepRunnerError> {
        let recipe_manifest_path = package_dir.join(RECIPE_MANIFEST_FILE);
        if recipe_manifest_path.exists() {
            return Err(StepRunnerError::InvalidInput {
                name: CLOUD_MANIFEST_FILE.to_owned(),
                message: format!(
                    "step-list package cannot coexist with `{RECIPE_MANIFEST_FILE}` in `{}`",
                    package_dir.display()
                ),
            });
        }

        let manifest_path = package_dir.join(CLOUD_MANIFEST_FILE);
        if !manifest_path.is_file() {
            return Err(StepRunnerError::InvalidInput {
                name: CLOUD_MANIFEST_FILE.to_owned(),
                message: format!(
                    "step-list package requires `{CLOUD_MANIFEST_FILE}` in `{}`",
                    package_dir.display()
                ),
            });
        }

        let manifest_reads_before = MANIFEST_READS_TOTAL.load(Ordering::Relaxed);
        let raw_toml = read_manifest_file(&manifest_path)?;
        let manifest_reads_delta =
            MANIFEST_READS_TOTAL.load(Ordering::Relaxed) - manifest_reads_before;

        let steps_path = package_dir.join(STEPS_FILE);
        let raw_steps = fs::read_to_string(&steps_path).map_err(|err| {
            StepRunnerError::Io(format!("failed to read `{}`: {err}", steps_path.display()))
        })?;

        let mut pkg_files = BTreeMap::new();
        pkg_files.insert(CLOUD_MANIFEST_FILE.to_owned(), raw_toml.clone());
        pkg_files.insert(STEPS_FILE.to_owned(), raw_steps.clone());

        let input_schema_path = package_dir.join(INPUT_SCHEMA_FILE);
        if input_schema_path.is_file() {
            let raw_input_schema = fs::read_to_string(&input_schema_path).map_err(|err| {
                StepRunnerError::Io(format!(
                    "failed to read `{}`: {err}",
                    input_schema_path.display()
                ))
            })?;
            pkg_files.insert(INPUT_SCHEMA_FILE.to_owned(), raw_input_schema);
        }

        let _pkg_validation = validate_step_list_package(&pkg_files, caps)?;
        let manifest_cfg = load_manifest_config_from_toml(&raw_toml)?;

        let mut compiled = Self::compile(&raw_steps, manifest_cfg, caps)?;
        compiled.compile_metrics.manifest_reads = manifest_reads_delta;
        Ok(compiled)
    }

    /// Validates `steps_json` against `caps`, verifies v1 runnability, derives product/access,
    /// validates declared domains & dataset names, and compiles all schemas and regexes ONCE
    /// before execution starts.
    pub fn compile(
        steps_json: &str,
        manifest: PackageManifestConfig,
        caps: &StepListCaps,
    ) -> Result<Self, StepRunnerError> {
        let validation = validate_step_list_str(steps_json, caps)?;
        if !validation.v1.runnable_in_v1 {
            return Err(StepRunnerError::UnmappedV1Constructs(
                validation.v1.unmapped,
            ));
        }
        let document = validation.document;

        let product = select_step_list_product(&document);
        let derived_access = derive_step_list_access(&document);

        let mut domain_set: BTreeSet<String> = BTreeSet::new();
        for host in &derived_access.sites {
            domain_set.insert(host.to_ascii_lowercase());
        }
        for host in &manifest.declared_sites {
            let trimmed = host.trim().to_ascii_lowercase();
            if trimmed.is_empty() {
                continue;
            }
            if !is_valid_host(&trimmed) || trimmed.parse::<IpAddr>().is_ok() {
                return Err(StepRunnerError::InvalidInput {
                    name: "access.sites".to_owned(),
                    message: format!(
                        "invalid declared site `{host}`: must be a valid hostname (no wildcards or IP literals)"
                    ),
                });
            }
            domain_set.insert(trimmed);
        }
        let allowed_domains: Vec<String> = domain_set.into_iter().collect();

        // Validate dataset names (prevent path traversal).
        if let Some(ref primary) = manifest.primary_dataset
            && !is_valid_step_name(primary)
        {
            return Err(StepRunnerError::InvalidInput {
                name: "primary_dataset".to_owned(),
                message: format!(
                    "invalid dataset name `{primary}`: must match `^[a-z][a-z0-9_-]*$`"
                ),
            });
        }
        for ds in &manifest.datasets {
            if !is_valid_step_name(&ds.name) {
                return Err(StepRunnerError::InvalidInput {
                    name: "datasets".to_owned(),
                    message: format!(
                        "invalid dataset name `{}`: must match `^[a-z][a-z0-9_-]*$`",
                        ds.name
                    ),
                });
            }
        }

        let primary_dataset = manifest
            .primary_dataset
            .clone()
            .or_else(|| {
                if manifest.datasets.len() == 1 {
                    Some(manifest.datasets[0].name.clone())
                } else {
                    None
                }
            })
            .or_else(|| {
                document.steps.iter().find_map(|s| {
                    s.extract
                        .as_ref()
                        .and_then(|ex| ex.first().map(|e| e.dataset.clone()))
                })
            })
            .unwrap_or_else(|| "default".to_owned());

        let mut regex_compiles = 0u64;
        let mut compiled_clean_by_field_id: HashMap<String, Vec<CompiledCleanStep>> =
            HashMap::new();
        let mut compiled_follow_by_step_id: HashMap<String, Vec<CompiledFollowPatterns>> =
            HashMap::new();
        let mut compiled_url_globs: HashMap<String, Regex> = HashMap::new();

        for step in &document.steps {
            if let Some(StepCondition::UrlMatches { matches }) = &step.only_if
                && !compiled_url_globs.contains_key(matches)
            {
                let re = compile_url_glob(matches)?;
                regex_compiles += 1;
                compiled_url_globs.insert(matches.clone(), re);
            }

            if let Some(actions) = &step.actions {
                for action in actions {
                    if let Some(StepCondition::UrlMatches { matches }) = &action.only_if
                        && !compiled_url_globs.contains_key(matches)
                    {
                        let re = compile_url_glob(matches)?;
                        regex_compiles += 1;
                        compiled_url_globs.insert(matches.clone(), re);
                    }
                }
            }

            if let Some(interruptions) = &step.when_shows {
                for rule in interruptions {
                    for action in &rule.actions {
                        if let Some(StepCondition::UrlMatches { matches }) = &action.only_if
                            && !compiled_url_globs.contains_key(matches)
                        {
                            let re = compile_url_glob(matches)?;
                            regex_compiles += 1;
                            compiled_url_globs.insert(matches.clone(), re);
                        }
                    }
                }
            }

            if let Some(extracts) = &step.extract {
                for extract in extracts {
                    if let Some(fields) = &extract.fields {
                        for declared in fields.values() {
                            if !declared.clean().is_empty() {
                                let (steps, count) = compile_clean_steps(declared.clean())?;
                                regex_compiles += count;
                                compiled_clean_by_field_id.insert(declared.id().to_owned(), steps);
                            }
                        }
                    }
                }
            }

            if let Some(follows) = &step.follow {
                let mut rule_patterns = Vec::with_capacity(follows.len());
                for follow in follows {
                    let mut patterns = CompiledFollowPatterns::default();
                    if let Some(inc) = &follow.include {
                        for p in inc {
                            let re = compile_regex(p)?;
                            regex_compiles += 1;
                            patterns.include.push(re);
                        }
                    }
                    if let Some(exc) = &follow.exclude {
                        for p in exc {
                            let re = compile_regex(p)?;
                            regex_compiles += 1;
                            patterns.exclude.push(re);
                        }
                    }
                    rule_patterns.push(patterns);
                }
                compiled_follow_by_step_id.insert(step.id.clone(), rule_patterns);
            }
        }

        // When `for_each` is active and a Dataset schema declares `additionalProperties: false`,
        // extend a schema copy with `_item_index` and `_item_value` so strict schemas remain strict
        // for all other unknown fields while allowing `for_each` row tagging in both QualitySession
        // and Foxhound `crawl_request.push`.
        let effective_datasets: Vec<RunnerDatasetDecl> = if document.for_each.is_some() {
            manifest
                .datasets
                .into_iter()
                .map(|mut ds| {
                    if let Some(schema) = ds.schema.take() {
                        ds.schema = Some(extend_schema_for_for_each(schema));
                    }
                    ds
                })
                .collect()
        } else {
            manifest.datasets
        };

        let quality_plan = CompiledQualityPlan::compile(
            &effective_datasets,
            Some(primary_dataset.as_str()),
            &manifest.field_rules,
        )?;
        let schema_compiles = quality_plan.schema_compiles_at_init();

        Ok(Self {
            document,
            product,
            allowed_domains,
            derived_secrets: derived_access.secrets,
            primary_dataset,
            datasets: effective_datasets,
            field_rules: manifest.field_rules,
            settings: manifest.settings,
            compile_metrics: CompileMetrics {
                manifest_reads: 0,
                schema_compiles,
                regex_compiles,
            },
            compiled_clean_by_field_id,
            compiled_follow_by_step_id,
            compiled_url_globs,
            quality_plan,
        })
    }

    /// Returns the pre-compiled clean pipeline for `field_id` (empty slice if none).
    pub fn clean_steps_for(&self, field_id: &str) -> &[CompiledCleanStep] {
        self.compiled_clean_by_field_id
            .get(field_id)
            .map_or(&[], Vec::as_slice)
    }

    /// Checks whether `url` matches a pre-compiled URL glob pattern.
    pub fn url_matches_glob(&self, pattern: &str, url: &str) -> bool {
        self.compiled_url_globs
            .get(pattern)
            .is_some_and(|re| re.is_match(url))
    }

    /// Returns the pre-compiled follow regex lists for a step's `rule_index`.
    pub fn follow_patterns_for(
        &self,
        step_id: &str,
        rule_index: usize,
    ) -> Option<&CompiledFollowPatterns> {
        self.compiled_follow_by_step_id
            .get(step_id)
            .and_then(|list| list.get(rule_index))
    }
}

fn extend_schema_for_for_each(mut schema: Value) -> Value {
    if let Some(obj) = schema.as_object_mut()
        && obj.get("additionalProperties").and_then(Value::as_bool) == Some(false)
    {
        let props = obj
            .entry("properties".to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(props_map) = props.as_object_mut() {
            props_map
                .entry("_item_index".to_owned())
                .or_insert_with(|| json!({ "type": "integer", "minimum": 0 }));
            props_map
                .entry("_item_value".to_owned())
                .or_insert_with(|| json!({ "type": "string" }));
        }
    }
    schema
}

/// Compiles a URL glob (`*` / `**` -> `.*`, `?` -> `[^/]`) into a linear-time `Regex` ONCE at
/// startup, matching multi-segment URL glob semantics.
pub fn compile_url_glob(glob: &str) -> Result<Regex, StepRunnerError> {
    let mut pattern = String::with_capacity(glob.len() * 2 + 2);
    pattern.push('^');
    let chars: Vec<char> = glob.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' => {
                while i < chars.len() && chars[i] == '*' {
                    i += 1;
                }
                pattern.push_str(".*");
            }
            '?' => {
                pattern.push_str("[^/]");
                i += 1;
            }
            other => {
                pattern.push_str(&regex::escape(&other.to_string()));
                i += 1;
            }
        }
    }
    pattern.push('$');
    compile_regex(&pattern).map_err(|_| StepRunnerError::RegexCompile {
        pattern: glob.to_owned(),
        message: "invalid URL glob pattern".to_owned(),
    })
}

/// Parses `goodfetch-cloud.toml` read-only into a `PackageManifestConfig`, validating dataset
/// names, `[settings]`, and strict `[[field_rules]]`.
pub fn load_manifest_config_from_toml(
    raw_toml: &str,
) -> Result<PackageManifestConfig, StepRunnerError> {
    let doc: DocumentMut = raw_toml
        .parse()
        .map_err(|err| StepRunnerError::InvalidInput {
            name: CLOUD_MANIFEST_FILE.to_owned(),
            message: format!("invalid TOML: {err}"),
        })?;

    let mut cfg = PackageManifestConfig::default();

    if let Some(primary_item) = doc.get("primary_dataset") {
        let primary = primary_item
            .as_str()
            .ok_or_else(|| StepRunnerError::InvalidInput {
                name: "primary_dataset".to_owned(),
                message: "primary_dataset must be a string".to_owned(),
            })?;
        if !is_valid_step_name(primary) {
            return Err(StepRunnerError::InvalidInput {
                name: "primary_dataset".to_owned(),
                message: format!(
                    "invalid dataset name `{primary}`: must match `^[a-z][a-z0-9_-]*$`"
                ),
            });
        }
        cfg.primary_dataset = Some(primary.to_owned());
    }

    if let Some(settings_item) = doc.get("settings") {
        let json_val = toml_item_to_json(settings_item)?;
        let Some(map) = json_val.as_object() else {
            return Err(StepRunnerError::InvalidInput {
                name: "settings".to_owned(),
                message: "`[settings]` must be a TOML table".to_owned(),
            });
        };
        cfg.settings = map.clone();
    }

    if let Some(access) = doc.get("access").and_then(|i| i.as_table_like())
        && let Some(sites) = access.get("sites").and_then(|i| i.as_array())
    {
        for item in sites.iter() {
            if let Some(s) = item.as_str() {
                cfg.declared_sites.push(s.to_owned());
            }
        }
    }

    if let Some(datasets) = doc.get("datasets").and_then(|i| i.as_array_of_tables()) {
        for table in datasets.iter() {
            let name = table.get("name").and_then(|i| i.as_str()).ok_or_else(|| {
                StepRunnerError::InvalidInput {
                    name: "datasets".to_owned(),
                    message: "each `[[datasets]]` entry requires a string `name`".to_owned(),
                }
            })?;
            if !is_valid_step_name(name) {
                return Err(StepRunnerError::InvalidInput {
                    name: "datasets".to_owned(),
                    message: format!(
                        "invalid dataset name `{name}`: must match `^[a-z][a-z0-9_-]*$`"
                    ),
                });
            }
            let schema = table.get("schema").map(toml_item_to_json).transpose()?;
            let key = table
                .get("key")
                .and_then(|i| i.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            cfg.datasets.push(RunnerDatasetDecl {
                name: name.to_owned(),
                schema,
                key,
            });
        }
    }

    if let Some(rules) = doc.get("field_rules").and_then(|i| i.as_array_of_tables()) {
        for (idx, table) in rules.iter().enumerate() {
            let dataset = match table.get("dataset") {
                None => None,
                Some(item) => {
                    let ds = item.as_str().ok_or_else(|| StepRunnerError::InvalidInput {
                        name: format!("field_rules[{idx}].dataset"),
                        message: "field rule `dataset` must be a string".to_owned(),
                    })?;
                    if !is_valid_step_name(ds) {
                        return Err(StepRunnerError::InvalidInput {
                            name: format!("field_rules[{idx}].dataset"),
                            message: format!("invalid dataset name `{ds}` in field rule"),
                        });
                    }
                    Some(ds.to_owned())
                }
            };
            let rule_kind = table.get("rule").and_then(|i| i.as_str()).ok_or_else(|| {
                StepRunnerError::InvalidInput {
                    name: format!("field_rules[{idx}].rule"),
                    message: "field rule requires a string `rule`".to_owned(),
                }
            })?;
            match rule_kind {
                "required" => {
                    let field = table
                        .get("field")
                        .and_then(|i| i.as_str())
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| StepRunnerError::InvalidInput {
                            name: format!("field_rules[{idx}].field"),
                            message: "`required` rule requires a non-empty `field`".to_owned(),
                        })?;
                    cfg.field_rules.push(RunnerFieldRule::Required {
                        dataset,
                        field: field.to_owned(),
                    });
                }
                "filled" => {
                    let field = table
                        .get("field")
                        .and_then(|i| i.as_str())
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| StepRunnerError::InvalidInput {
                            name: format!("field_rules[{idx}].field"),
                            message: "`filled` rule requires a non-empty `field`".to_owned(),
                        })?;
                    let at_least = table
                        .get("at_least")
                        .and_then(|i| i.as_integer())
                        .filter(|&v| (1..=100).contains(&v))
                        .and_then(|v| u8::try_from(v).ok())
                        .ok_or_else(|| StepRunnerError::InvalidInput {
                            name: format!("field_rules[{idx}].at_least"),
                            message: "`filled` rule requires integer `at_least` in 1..=100"
                                .to_owned(),
                        })?;
                    cfg.field_rules.push(RunnerFieldRule::Filled {
                        dataset,
                        field: field.to_owned(),
                        at_least,
                    });
                }
                "format" => {
                    let field = table
                        .get("field")
                        .and_then(|i| i.as_str())
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| StepRunnerError::InvalidInput {
                            name: format!("field_rules[{idx}].field"),
                            message: "`format` rule requires a non-empty `field`".to_owned(),
                        })?;
                    let fmt_raw =
                        table
                            .get("format")
                            .and_then(|i| i.as_str())
                            .ok_or_else(|| StepRunnerError::InvalidInput {
                                name: format!("field_rules[{idx}].format"),
                                message: "`format` rule requires a string `format`".to_owned(),
                            })?;
                    let format = RunnerRuleFormat::parse(fmt_raw).ok_or_else(|| {
                        StepRunnerError::InvalidInput {
                            name: format!("field_rules[{idx}].format"),
                            message: format!("unknown rule format `{fmt_raw}`"),
                        }
                    })?;
                    cfg.field_rules.push(RunnerFieldRule::Format {
                        dataset,
                        field: field.to_owned(),
                        format,
                    });
                }
                "range" => {
                    let field = table
                        .get("field")
                        .and_then(|i| i.as_str())
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| StepRunnerError::InvalidInput {
                            name: format!("field_rules[{idx}].field"),
                            message: "`range` rule requires a non-empty `field`".to_owned(),
                        })?;
                    let min = match table.get("min") {
                        None => None,
                        Some(item) => Some(
                            toml_item_as_f64(item)
                                .filter(|n| n.is_finite())
                                .ok_or_else(|| StepRunnerError::InvalidInput {
                                    name: format!("field_rules[{idx}].min"),
                                    message: "`range` rule `min` must be a finite number"
                                        .to_owned(),
                                })?,
                        ),
                    };
                    let max = match table.get("max") {
                        None => None,
                        Some(item) => Some(
                            toml_item_as_f64(item)
                                .filter(|n| n.is_finite())
                                .ok_or_else(|| StepRunnerError::InvalidInput {
                                    name: format!("field_rules[{idx}].max"),
                                    message: "`range` rule `max` must be a finite number"
                                        .to_owned(),
                                })?,
                        ),
                    };
                    if min.is_none() && max.is_none() {
                        return Err(StepRunnerError::InvalidInput {
                            name: format!("field_rules[{idx}]"),
                            message: "`range` rule requires `min` and/or `max`".to_owned(),
                        });
                    }
                    cfg.field_rules.push(RunnerFieldRule::Range {
                        dataset,
                        field: field.to_owned(),
                        min,
                        max,
                    });
                }
                "row_count" => {
                    let min = match table.get("min") {
                        None => None,
                        Some(item) => Some(
                            item.as_integer()
                                .and_then(|v| u64::try_from(v).ok())
                                .ok_or_else(|| StepRunnerError::InvalidInput {
                                    name: format!("field_rules[{idx}].min"),
                                    message:
                                        "`row_count` rule `min` must be a non-negative integer"
                                            .to_owned(),
                                })?,
                        ),
                    };
                    let max = match table.get("max") {
                        None => None,
                        Some(item) => Some(
                            item.as_integer()
                                .and_then(|v| u64::try_from(v).ok())
                                .ok_or_else(|| StepRunnerError::InvalidInput {
                                    name: format!("field_rules[{idx}].max"),
                                    message:
                                        "`row_count` rule `max` must be a non-negative integer"
                                            .to_owned(),
                                })?,
                        ),
                    };
                    if min.is_none() && max.is_none() {
                        return Err(StepRunnerError::InvalidInput {
                            name: format!("field_rules[{idx}]"),
                            message: "`row_count` rule requires `min` and/or `max`".to_owned(),
                        });
                    }
                    cfg.field_rules
                        .push(RunnerFieldRule::RowCount { dataset, min, max });
                }
                other => {
                    return Err(StepRunnerError::InvalidInput {
                        name: format!("field_rules[{idx}].rule"),
                        message: format!("unknown field rule `{other}`"),
                    });
                }
            }
        }
    }

    Ok(cfg)
}

fn toml_item_as_f64(item: &toml_edit::Item) -> Option<f64> {
    item.as_float()
        .or_else(|| item.as_integer().map(|v| v as f64))
}

fn toml_item_to_json(item: &toml_edit::Item) -> Result<Value, StepRunnerError> {
    if let Some(val) = item.as_value() {
        return toml_value_to_json(val);
    }
    if let Some(table) = item.as_table_like() {
        let mut map = Map::new();
        for (k, v) in table.iter() {
            map.insert(k.to_owned(), toml_item_to_json(v)?);
        }
        return Ok(Value::Object(map));
    }
    if let Some(aot) = item.as_array_of_tables() {
        let mut arr = Vec::with_capacity(aot.len());
        for t in aot.iter() {
            let mut map = Map::new();
            for (k, v) in t.iter() {
                map.insert(k.to_owned(), toml_item_to_json(v)?);
            }
            arr.push(Value::Object(map));
        }
        return Ok(Value::Array(arr));
    }
    Ok(Value::Null)
}

fn toml_value_to_json(val: &toml_edit::Value) -> Result<Value, StepRunnerError> {
    match val {
        toml_edit::Value::String(s) => Ok(Value::String(s.value().clone())),
        toml_edit::Value::Integer(i) => Ok(Value::Number((*i.value()).into())),
        toml_edit::Value::Float(f) => serde_json::Number::from_f64(*f.value())
            .map(Value::Number)
            .ok_or_else(|| StepRunnerError::InvalidInput {
                name: CLOUD_MANIFEST_FILE.to_owned(),
                message: "non-finite float in manifest".to_owned(),
            }),
        toml_edit::Value::Boolean(b) => Ok(Value::Bool(*b.value())),
        toml_edit::Value::Datetime(dt) => Ok(Value::String(dt.value().to_string())),
        toml_edit::Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr.iter() {
                out.push(toml_value_to_json(item)?);
            }
            Ok(Value::Array(out))
        }
        toml_edit::Value::InlineTable(tbl) => {
            let mut map = Map::new();
            for (k, v) in tbl.iter() {
                map.insert(k.to_owned(), toml_value_to_json(v)?);
            }
            Ok(Value::Object(map))
        }
    }
}

/// Returns true when a page-level element field (not grouped into `PageField::Rows`) needs
/// `PageField::List` (for `take` or `several = list|fail`).
pub fn element_field_needs_list(field: &goodfetch_step_format::ElementField) -> bool {
    field.take.is_some()
        || field
            .item
            .as_ref()
            .is_some_and(|item| matches!(item.several, FieldSeveral::List | FieldSeveral::Fail))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn task_work_counters_record_real_compiles_and_manifest_reads() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let manifest_path = tmp.path().join("goodfetch-cloud.toml");
        fs::write(&manifest_path, "format = \"1\"\n").expect("write");

        let ((), counters) = scope_run_counters(async {
            let _ = compile_regex(r"^[0-9]+$").expect("regex");
            let _ = compile_json_schema("items", &json!({ "type": "object" })).expect("schema");
            let _ = read_manifest_file(&manifest_path).expect("manifest");
            record_gateway_or_db_call();
        })
        .await;

        assert_eq!(counters.regex_compiles.load(Ordering::Relaxed), 1);
        assert_eq!(counters.schema_compiles.load(Ordering::Relaxed), 1);
        assert_eq!(counters.manifest_reads.load(Ordering::Relaxed), 1);
        assert_eq!(counters.gateway_or_db_calls.load(Ordering::Relaxed), 1);
    }
}
