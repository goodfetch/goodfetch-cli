use std::collections::BTreeMap;
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::error::StepRunnerError;

const MOST_SUMMARIZED_FIELDS: usize = 500;

/// Dataset declaration compiled once before step-list execution.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunnerDatasetDecl {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<Value>,
    #[serde(default)]
    pub key: Vec<String>,
}

/// Format checks supported by streaming `field_rules`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RunnerRuleFormat {
    Number,
    Integer,
    Date,
    Url,
    Email,
}

impl RunnerRuleFormat {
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

/// One streaming data-quality rule compiled once before execution.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "rule", rename_all = "snake_case")]
pub enum RunnerFieldRule {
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
        format: RunnerRuleFormat,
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

impl RunnerFieldRule {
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

/// Run-level streaming Verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunnerVerdict {
    Verified,
    Rejected,
    NeedsReview,
    NotChecked,
}

impl RunnerVerdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Rejected => "rejected",
            Self::NeedsReview => "needs_review",
            Self::NotChecked => "not_checked",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldQualityCounts {
    pub field: String,
    pub null_count: u64,
    pub empty_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "rule", rename_all = "snake_case")]
pub enum RuleQualityResult {
    Required {
        field: String,
        passed: bool,
        pass_count: u64,
        fail_count: u64,
    },
    Filled {
        field: String,
        passed: bool,
        pass_count: u64,
        fail_count: u64,
    },
    Format {
        field: String,
        passed: bool,
        pass_count: u64,
        fail_count: u64,
    },
    Range {
        field: String,
        passed: bool,
        pass_count: u64,
        fail_count: u64,
    },
    RowCount {
        passed: bool,
        pass_count: u64,
        fail_count: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatasetQualityReport {
    pub dataset: String,
    pub row_count: u64,
    pub rejected_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_rejected_count: Option<u64>,
    pub fields: Vec<FieldQualityCounts>,
    pub rules: Vec<RuleQualityResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualityReport {
    pub verdict: RunnerVerdict,
    pub row_count: u64,
    pub rejected_count: u64,
    pub datasets: Vec<DatasetQualityReport>,
}

struct FieldCounts {
    null_count: u64,
    empty_count: u64,
}

struct RuleCounter {
    spec: RunnerFieldRule,
    pass_count: u64,
    fail_count: u64,
}

struct CompiledDatasetSchema {
    name: String,
    schema: Option<jsonschema::Validator>,
    rules: Vec<RunnerFieldRule>,
}

/// Immutable compiled Dataset JSON Schema + `field_rules` plan created ONCE before run start.
pub struct CompiledQualityPlan {
    has_checks: bool,
    schema_compiles_at_init: u64,
    datasets: BTreeMap<String, CompiledDatasetSchema>,
}

impl CompiledQualityPlan {
    /// Compiles every Dataset JSON Schema and initializes static format matchers ONCE.
    pub fn compile(
        datasets: &[RunnerDatasetDecl],
        primary_dataset: Option<&str>,
        field_rules: &[RunnerFieldRule],
    ) -> Result<Self, StepRunnerError> {
        let _ = email_regex();
        let _ = iso_date_regex();

        let default_target = primary_dataset
            .map(str::to_owned)
            .or_else(|| {
                if datasets.len() == 1 {
                    Some(datasets[0].name.clone())
                } else {
                    None
                }
            })
            .unwrap_or_else(|| "default".to_owned());

        let mut compiled_map: BTreeMap<String, CompiledDatasetSchema> = BTreeMap::new();
        let mut has_schema = false;
        let mut schema_compiles = 0u64;

        for ds in datasets {
            let validator = match &ds.schema {
                Some(schema_json) => {
                    has_schema = true;
                    let built = jsonschema::draft202012::new(schema_json).map_err(|err| {
                        StepRunnerError::SchemaCompile {
                            dataset: ds.name.clone(),
                            message: err.to_string(),
                        }
                    })?;
                    schema_compiles += 1;
                    Some(built)
                }
                None => None,
            };
            compiled_map.insert(
                ds.name.clone(),
                CompiledDatasetSchema {
                    name: ds.name.clone(),
                    schema: validator,
                    rules: Vec::new(),
                },
            );
        }

        for rule in field_rules {
            let target_ds = rule
                .dataset()
                .map(str::to_owned)
                .unwrap_or_else(|| default_target.clone());
            let entry =
                compiled_map
                    .entry(target_ds.clone())
                    .or_insert_with(|| CompiledDatasetSchema {
                        name: target_ds,
                        schema: None,
                        rules: Vec::new(),
                    });
            entry.rules.push(rule.clone());
        }

        Ok(Self {
            has_checks: has_schema || !field_rules.is_empty(),
            schema_compiles_at_init: schema_compiles,
            datasets: compiled_map,
        })
    }

    pub const fn has_checks(&self) -> bool {
        self.has_checks
    }

    pub const fn schema_compiles_at_init(&self) -> u64 {
        self.schema_compiles_at_init
    }

    /// Starts a lightweight zero-compile streaming session borrowing this compiled plan.
    pub fn start_session(&self) -> QualitySession<'_> {
        let mut datasets = BTreeMap::new();
        for (name, compiled) in &self.datasets {
            let mut fields = BTreeMap::new();
            let mut rules = Vec::with_capacity(compiled.rules.len());
            for rule in &compiled.rules {
                if let Some(field) = rule.field()
                    && !fields.contains_key(field)
                    && fields.len() < MOST_SUMMARIZED_FIELDS
                {
                    fields.insert(
                        field.to_owned(),
                        FieldCounts {
                            null_count: 0,
                            empty_count: 0,
                        },
                    );
                }
                rules.push(RuleCounter {
                    spec: rule.clone(),
                    pass_count: 0,
                    fail_count: 0,
                });
            }
            datasets.insert(
                name.clone(),
                DatasetSessionState {
                    name: compiled.name.clone(),
                    schema: compiled.schema.as_ref(),
                    row_count: 0,
                    rejected_count: 0,
                    schema_rejected_count: 0,
                    fields,
                    rules,
                },
            );
        }
        QualitySession {
            has_checks: self.has_checks,
            datasets,
        }
    }
}

struct DatasetSessionState<'a> {
    name: String,
    schema: Option<&'a jsonschema::Validator>,
    row_count: u64,
    rejected_count: u64,
    schema_rejected_count: u64,
    fields: BTreeMap<String, FieldCounts>,
    rules: Vec<RuleCounter>,
}

/// Zero-compile streaming session created from a pre-compiled `CompiledQualityPlan`.
pub struct QualitySession<'a> {
    has_checks: bool,
    datasets: BTreeMap<String, DatasetSessionState<'a>>,
}

impl<'a> QualitySession<'a> {
    /// Evaluates one emitted row streaming in memory with 0 schema/regex compilations.
    pub fn observe_row(&mut self, dataset_name: &str, row: &Value) -> bool {
        let state = self
            .datasets
            .entry(dataset_name.to_owned())
            .or_insert_with(|| DatasetSessionState {
                name: dataset_name.to_owned(),
                schema: None,
                row_count: 0,
                rejected_count: 0,
                schema_rejected_count: 0,
                fields: BTreeMap::new(),
                rules: Vec::new(),
            });

        let prev_rows = state.row_count;
        state.row_count += 1;

        let mut row_rejected = false;
        if let Some(validator) = state.schema
            && !validator.is_valid(row)
        {
            state.schema_rejected_count += 1;
            row_rejected = true;
        }

        let obj = row.as_object();
        for (field_name, counts) in &mut state.fields {
            update_field_counts(counts, obj.and_then(|m| m.get(field_name.as_str())));
        }
        if let Some(map) = obj {
            for (key, value) in map {
                if state.fields.contains_key(key.as_str()) {
                    continue;
                }
                if state.fields.len() >= MOST_SUMMARIZED_FIELDS {
                    break;
                }
                let mut counts = FieldCounts {
                    null_count: prev_rows,
                    empty_count: 0,
                };
                update_field_counts(&mut counts, Some(value));
                state.fields.insert(key.clone(), counts);
            }
        }

        for counter in &mut state.rules {
            match &counter.spec {
                RunnerFieldRule::Required { field, .. } => {
                    let val = obj.and_then(|m| m.get(field));
                    if is_present_and_non_empty(val) {
                        counter.pass_count += 1;
                    } else {
                        counter.fail_count += 1;
                        row_rejected = true;
                    }
                }
                RunnerFieldRule::Filled { field, .. } => {
                    let val = obj.and_then(|m| m.get(field));
                    if is_present_and_non_empty(val) {
                        counter.pass_count += 1;
                    } else {
                        counter.fail_count += 1;
                    }
                }
                RunnerFieldRule::Format { field, format, .. } => {
                    let val = obj.and_then(|m| m.get(field));
                    if is_present_and_non_empty(val) {
                        if let Some(v) = val
                            && matches_rule_format(v, *format)
                        {
                            counter.pass_count += 1;
                        } else {
                            counter.fail_count += 1;
                            row_rejected = true;
                        }
                    }
                }
                RunnerFieldRule::Range {
                    field, min, max, ..
                } => {
                    let val = obj.and_then(|m| m.get(field));
                    if is_present_and_non_empty(val) {
                        let numeric = val.and_then(parse_finite_number);
                        let in_bounds = numeric.is_some_and(|n| {
                            min.is_none_or(|lo| n >= lo) && max.is_none_or(|hi| n <= hi)
                        });
                        if in_bounds {
                            counter.pass_count += 1;
                        } else {
                            counter.fail_count += 1;
                            row_rejected = true;
                        }
                    }
                }
                RunnerFieldRule::RowCount { .. } => {}
            }
        }

        if row_rejected {
            state.rejected_count += 1;
        }
        !row_rejected
    }

    pub fn finish(self) -> QualityReport {
        let mut total_rows = 0u64;
        let mut total_rejected = 0u64;
        let mut any_failed_rule = false;
        let mut any_schema_rejected = false;
        let mut dataset_reports = Vec::with_capacity(self.datasets.len());

        for (_, ds) in self.datasets {
            total_rows += ds.row_count;
            total_rejected += ds.rejected_count;
            if ds.schema_rejected_count > 0 {
                any_schema_rejected = true;
            }

            let fields = ds
                .fields
                .into_iter()
                .map(|(field, counts)| FieldQualityCounts {
                    field,
                    null_count: counts.null_count,
                    empty_count: counts.empty_count,
                })
                .collect();

            let mut rules = Vec::with_capacity(ds.rules.len());
            for counter in ds.rules {
                let res = match counter.spec {
                    RunnerFieldRule::Required { field, .. } => {
                        let passed = counter.fail_count == 0;
                        if !passed {
                            any_failed_rule = true;
                        }
                        RuleQualityResult::Required {
                            field,
                            passed,
                            pass_count: counter.pass_count,
                            fail_count: counter.fail_count,
                        }
                    }
                    RunnerFieldRule::Filled {
                        field, at_least, ..
                    } => {
                        let passed = if ds.row_count == 0 {
                            true
                        } else {
                            let threshold = u128::from(at_least);
                            let scaled = u128::from(counter.pass_count) * 100;
                            let required = threshold * u128::from(ds.row_count);
                            counter.pass_count > 0 && scaled >= required
                        };
                        if !passed {
                            any_failed_rule = true;
                        }
                        RuleQualityResult::Filled {
                            field,
                            passed,
                            pass_count: counter.pass_count,
                            fail_count: counter.fail_count,
                        }
                    }
                    RunnerFieldRule::Format { field, .. } => {
                        let passed = counter.fail_count == 0;
                        if !passed {
                            any_failed_rule = true;
                        }
                        RuleQualityResult::Format {
                            field,
                            passed,
                            pass_count: counter.pass_count,
                            fail_count: counter.fail_count,
                        }
                    }
                    RunnerFieldRule::Range { field, .. } => {
                        let passed = counter.fail_count == 0;
                        if !passed {
                            any_failed_rule = true;
                        }
                        RuleQualityResult::Range {
                            field,
                            passed,
                            pass_count: counter.pass_count,
                            fail_count: counter.fail_count,
                        }
                    }
                    RunnerFieldRule::RowCount { min, max, .. } => {
                        let passed = min.is_none_or(|lo| ds.row_count >= lo)
                            && max.is_none_or(|hi| ds.row_count <= hi);
                        if !passed {
                            any_failed_rule = true;
                        }
                        RuleQualityResult::RowCount {
                            passed,
                            pass_count: u64::from(passed),
                            fail_count: u64::from(!passed),
                        }
                    }
                };
                rules.push(res);
            }

            dataset_reports.push(DatasetQualityReport {
                dataset: ds.name,
                row_count: ds.row_count,
                rejected_count: ds.rejected_count,
                schema_rejected_count: ds.schema.map(|_| ds.schema_rejected_count),
                fields,
                rules,
            });
        }

        let verdict = if !self.has_checks {
            RunnerVerdict::NotChecked
        } else if total_rejected > 0 || any_failed_rule || any_schema_rejected {
            RunnerVerdict::Rejected
        } else {
            RunnerVerdict::Verified
        };

        QualityReport {
            verdict,
            row_count: total_rows,
            rejected_count: total_rejected,
            datasets: dataset_reports,
        }
    }
}

fn update_field_counts(counts: &mut FieldCounts, val: Option<&Value>) {
    match val {
        None | Some(Value::Null) => counts.null_count += 1,
        Some(Value::String(s)) if s.trim().is_empty() => counts.empty_count += 1,
        Some(Value::Array(arr)) if arr.is_empty() => counts.empty_count += 1,
        Some(Value::Object(map)) if map.is_empty() => counts.empty_count += 1,
        Some(_) => {}
    }
}

fn is_present_and_non_empty(val: Option<&Value>) -> bool {
    match val {
        None | Some(Value::Null) => false,
        Some(Value::String(s)) => !s.trim().is_empty(),
        Some(Value::Array(arr)) => !arr.is_empty(),
        Some(Value::Object(map)) => !map.is_empty(),
        Some(Value::Bool(_) | Value::Number(_)) => true,
    }
}

fn parse_finite_number(val: &Value) -> Option<f64> {
    match val {
        Value::Number(n) => n.as_f64().filter(|f| f.is_finite()),
        Value::String(s) => s.trim().parse::<f64>().ok().filter(|f| f.is_finite()),
        _ => None,
    }
}

fn parse_integer_value(val: &Value) -> bool {
    match val {
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                true
            } else if let Some(f) = n.as_f64() {
                f.is_finite() && f.fract() == 0.0
            } else {
                false
            }
        }
        Value::String(s) => s.trim().parse::<i64>().is_ok(),
        _ => false,
    }
}

fn email_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| match Regex::new(r"^[^\s@]+@[^\s@]+\.[^\s@]{2,}$") {
        Ok(re) => re,
        Err(_) => unreachable!("static email regex"),
    })
}

fn iso_date_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        match Regex::new(
            r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)?$",
        ) {
            Ok(re) => re,
            Err(_) => unreachable!("static iso date regex"),
        }
    })
}

fn matches_iso_date(text: &str) -> bool {
    let trimmed = text.trim();
    if !iso_date_regex().is_match(trimmed) {
        return false;
    }
    let (Some(y), Some(m), Some(d)) = (trimmed.get(0..4), trimmed.get(5..7), trimmed.get(8..10))
    else {
        return false;
    };
    let (Ok(year), Ok(month), Ok(day)) = (y.parse::<i32>(), m.parse::<u8>(), d.parse::<u8>())
    else {
        return false;
    };
    let Ok(m_enum) = time::Month::try_from(month) else {
        return false;
    };
    time::Date::from_calendar_date(year, m_enum, day).is_ok()
}

fn matches_rule_format(val: &Value, format: RunnerRuleFormat) -> bool {
    match format {
        RunnerRuleFormat::Number => parse_finite_number(val).is_some(),
        RunnerRuleFormat::Integer => parse_integer_value(val),
        RunnerRuleFormat::Date => val.as_str().is_some_and(matches_iso_date),
        RunnerRuleFormat::Url => val.as_str().is_some_and(|s| {
            Url::parse(s.trim())
                .ok()
                .is_some_and(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some())
        }),
        RunnerRuleFormat::Email => val
            .as_str()
            .is_some_and(|s| email_regex().is_match(s.trim())),
    }
}
