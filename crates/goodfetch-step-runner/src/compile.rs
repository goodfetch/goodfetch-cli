use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::Path;

use goodfetch_step_format::{
    CLOUD_MANIFEST_FILE, FieldSeveral, RECIPE_MANIFEST_FILE, STEPS_FILE, StepCondition,
    StepListCaps, StepListDocument, StepListProduct, classify_step_list_v1,
    derive_step_list_access, select_step_list_product, validate_step_list_str,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use toml_edit::DocumentMut;

use crate::clean::{CompiledCleanStep, compile_clean_steps};
use crate::error::StepRunnerError;
use crate::quality::{CompiledQualityPlan, RunnerDatasetDecl, RunnerFieldRule, RunnerRuleFormat};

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
    /// Reads `goodfetch-cloud.toml` and `steps.json` strictly read-only from `package_dir` ONCE,
    /// validates the step list against `caps`, rejects unmapped v1 constructs, and pre-compiles
    /// all schemas and regular expressions.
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
        let manifest_cfg = if manifest_path.is_file() {
            let raw_toml = fs::read_to_string(&manifest_path)
                .map_err(|err| StepRunnerError::Io(err.to_string()))?;
            load_manifest_config_from_toml(&raw_toml)?
        } else {
            PackageManifestConfig::default()
        };

        let steps_path = package_dir.join(STEPS_FILE);
        let raw_steps = fs::read_to_string(&steps_path).map_err(|err| {
            StepRunnerError::Io(format!("failed to read `{}`: {err}", steps_path.display()))
        })?;

        let mut compiled = Self::compile(&raw_steps, manifest_cfg, caps)?;
        compiled.compile_metrics.manifest_reads = u64::from(manifest_path.is_file());
        Ok(compiled)
    }

    /// Validates `steps_json` against `caps`, verifies v1 runnability, derives product/access,
    /// and compiles all schemas and regexes ONCE before execution starts.
    pub fn compile(
        steps_json: &str,
        manifest: PackageManifestConfig,
        caps: &StepListCaps,
    ) -> Result<Self, StepRunnerError> {
        let validation = validate_step_list_str(steps_json, caps)?;
        let document = validation.document;

        let classification = classify_step_list_v1(&document);
        if !classification.runnable_in_v1 {
            return Err(StepRunnerError::UnmappedV1Constructs(
                classification.unmapped,
            ));
        }

        let product = select_step_list_product(&document);
        let derived_access = derive_step_list_access(&document);

        let mut domain_set: BTreeSet<String> = BTreeSet::new();
        for host in &derived_access.sites {
            domain_set.insert(host.to_ascii_lowercase());
        }
        for host in &manifest.declared_sites {
            let trimmed = host.trim().to_ascii_lowercase();
            if !trimmed.is_empty() {
                domain_set.insert(trimmed);
            }
        }
        let allowed_domains: Vec<String> = domain_set.into_iter().collect();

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
                            let re =
                                Regex::new(p).map_err(|err| StepRunnerError::RegexCompile {
                                    pattern: p.clone(),
                                    message: err.to_string(),
                                })?;
                            regex_compiles += 1;
                            patterns.include.push(re);
                        }
                    }
                    if let Some(exc) = &follow.exclude {
                        for p in exc {
                            let re =
                                Regex::new(p).map_err(|err| StepRunnerError::RegexCompile {
                                    pattern: p.clone(),
                                    message: err.to_string(),
                                })?;
                            regex_compiles += 1;
                            patterns.exclude.push(re);
                        }
                    }
                    rule_patterns.push(patterns);
                }
                compiled_follow_by_step_id.insert(step.id.clone(), rule_patterns);
            }
        }

        if let Some(seeds) = &document.seeds {
            for seed in seeds {
                if let goodfetch_step_format::Seed::Sitemap { rules, .. } = seed {
                    for rule in rules {
                        if !compiled_url_globs.contains_key(&rule.pattern) {
                            let re = compile_url_glob(&rule.pattern)?;
                            regex_compiles += 1;
                            compiled_url_globs.insert(rule.pattern.clone(), re);
                        }
                    }
                }
            }
        }

        let quality_plan = CompiledQualityPlan::compile(
            &manifest.datasets,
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
            datasets: manifest.datasets,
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

/// Compiles a URL glob (`*`, `**`, `?`) into a linear-time `Regex` ONCE at startup.
pub fn compile_url_glob(glob: &str) -> Result<Regex, StepRunnerError> {
    let mut pattern = String::with_capacity(glob.len() * 2 + 2);
    pattern.push('^');
    let chars: Vec<char> = glob.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' => {
                if chars.get(i + 1) == Some(&'*') {
                    pattern.push_str(".*");
                    i += 2;
                } else {
                    pattern.push_str("[^/]*");
                    i += 1;
                }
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
    Regex::new(&pattern).map_err(|err| StepRunnerError::RegexCompile {
        pattern: glob.to_owned(),
        message: err.to_string(),
    })
}

/// Parses `goodfetch-cloud.toml` read-only into a `PackageManifestConfig`.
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

    if let Some(primary) = doc.get("primary_dataset").and_then(|i| i.as_str()) {
        cfg.primary_dataset = Some(primary.to_owned());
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
            let Some(name) = table.get("name").and_then(|i| i.as_str()) else {
                continue;
            };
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
        for table in rules.iter() {
            let dataset = table
                .get("dataset")
                .and_then(|i| i.as_str())
                .map(str::to_owned);
            let Some(rule_kind) = table.get("rule").and_then(|i| i.as_str()) else {
                continue;
            };
            match rule_kind {
                "required" => {
                    if let Some(field) = table.get("field").and_then(|i| i.as_str()) {
                        cfg.field_rules.push(RunnerFieldRule::Required {
                            dataset,
                            field: field.to_owned(),
                        });
                    }
                }
                "filled" => {
                    if let Some(field) = table.get("field").and_then(|i| i.as_str())
                        && let Some(at_least) = table.get("at_least").and_then(|i| i.as_integer())
                        && let Ok(pct) = u8::try_from(at_least)
                    {
                        cfg.field_rules.push(RunnerFieldRule::Filled {
                            dataset,
                            field: field.to_owned(),
                            at_least: pct,
                        });
                    }
                }
                "format" => {
                    if let Some(field) = table.get("field").and_then(|i| i.as_str())
                        && let Some(fmt_raw) = table.get("format").and_then(|i| i.as_str())
                        && let Some(format) = RunnerRuleFormat::parse(fmt_raw)
                    {
                        cfg.field_rules.push(RunnerFieldRule::Format {
                            dataset,
                            field: field.to_owned(),
                            format,
                        });
                    }
                }
                "range" => {
                    if let Some(field) = table.get("field").and_then(|i| i.as_str()) {
                        let min = table.get("min").and_then(toml_item_as_f64);
                        let max = table.get("max").and_then(toml_item_as_f64);
                        cfg.field_rules.push(RunnerFieldRule::Range {
                            dataset,
                            field: field.to_owned(),
                            min,
                            max,
                        });
                    }
                }
                "row_count" => {
                    let min = table
                        .get("min")
                        .and_then(|i| i.as_integer())
                        .and_then(|v| u64::try_from(v).ok());
                    let max = table
                        .get("max")
                        .and_then(|i| i.as_integer())
                        .and_then(|v| u64::try_from(v).ok());
                    cfg.field_rules
                        .push(RunnerFieldRule::RowCount { dataset, min, max });
                }
                _ => {}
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
                message: "non-finite float in dataset schema".to_owned(),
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

/// Returns true when an element field needs `PageField::List` (for `take`, `several = list|fail`,
/// or repeated `item` extraction).
pub fn element_field_needs_list(field: &goodfetch_step_format::ElementField) -> bool {
    field.take.is_some()
        || field
            .item
            .as_ref()
            .is_some_and(|item| matches!(item.several, FieldSeveral::List | FieldSeveral::Fail))
}
