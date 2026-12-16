use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use toml_edit::DocumentMut;
use url::Url;

use crate::ast::{
    PageActionKind, Seed, StepListDocument, StepListInput, StepListInputSpec, StepListProduct,
};
use crate::identity::{SequentialStepListIds, StepListIdFactory, StepListIdentityIndex};
use crate::limits::{
    CLOUD_MANIFEST_FILE, DEFAULT_MAX_PAGE_CAP, INPUT_SCHEMA_FILE, JSON_SCHEMA_DIALECT,
    LONGEST_TEXT, MAX_LISTED_ITEMS, RECIPE_MANIFEST_FILE, STEP_FORMAT_VERSION, STEPS_FILE,
    StepListCaps,
};
use crate::v1::StepListV1Classification;
use crate::validate::{
    StepListIssue, StepListValidationError, check_format_major, placeholder_names_in,
    validate_step_list_str, validate_step_list_value,
};

/// Selects `"foxhound"` when a step list extracts, follows links, uses data-API pagination, or
/// starts from a sitemap seed, and `"collie"` for action-only step lists.
pub fn select_step_list_product(doc: &StepListDocument) -> StepListProduct {
    for step in &doc.steps {
        if step.extract.as_ref().is_some_and(|e| !e.is_empty()) {
            return StepListProduct::Foxhound;
        }
        if step.follow.as_ref().is_some_and(|f| !f.is_empty()) {
            return StepListProduct::Foxhound;
        }
        if step
            .paginate
            .as_ref()
            .is_some_and(crate::ast::Pagination::is_data_api)
        {
            return StepListProduct::Foxhound;
        }
    }
    if doc
        .seeds
        .as_ref()
        .is_some_and(|seeds| seeds.iter().any(|s| matches!(s, Seed::Sitemap { .. })))
    {
        return StepListProduct::Foxhound;
    }
    StepListProduct::Collie
}

/// Deterministic `[access]` derived from a `StepListDocument`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerivedAccess {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sites: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub typed_secrets: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub saved_identities: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub login_pages: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plugins: Vec<String>,
}

impl DerivedAccess {
    pub fn is_empty(&self) -> bool {
        self.sites.is_empty()
            && self.secrets.is_empty()
            && self.typed_secrets.is_empty()
            && self.saved_identities.is_empty()
            && self.login_pages.is_empty()
            && self.plugins.is_empty()
    }
}

/// Collects every unique typed input declared by `doc` in canonical order: seeds first, then
/// `for_each`, then step actions in step/action order (each input name once).
pub fn derive_step_list_inputs(doc: &StepListDocument) -> Vec<StepListInput> {
    let mut seen = BTreeSet::new();
    let mut inputs = Vec::new();

    if let Some(seeds) = &doc.seeds {
        for seed in seeds {
            if let Seed::Input { input, .. } = seed
                && seen.insert(input.name.clone())
            {
                inputs.push(input.clone());
            }
        }
    }

    if let Some(for_each) = &doc.for_each
        && seen.insert(for_each.input.name.clone())
    {
        inputs.push(for_each.input.clone());
    }

    for step in &doc.steps {
        if let Some(actions) = &step.actions {
            for action in actions {
                if let Some(input) = action.declared_input()
                    && seen.insert(input.name.clone())
                {
                    inputs.push(input.clone());
                }
            }
        }
    }

    inputs
}

fn collect_json_strings<'a>(val: &'a Value, out: &mut Vec<&'a str>) {
    match val {
        Value::String(s) => out.push(s.as_str()),
        Value::Array(items) => {
            for item in items {
                collect_json_strings(item, out);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                collect_json_strings(v, out);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn host_of_http_url(text: &str) -> Option<String> {
    if !(text.starts_with("http://") || text.starts_with("https://")) {
        return None;
    }
    let parsed = Url::parse(text).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    let trimmed = host.trim_end_matches('.');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Deterministically derives `[access]` (`sites`, `secrets`, `typed_secrets`,
/// `saved_identities`, `login_pages`, `plugins`) from a `StepListDocument`.
pub fn derive_step_list_access(doc: &StepListDocument) -> DerivedAccess {
    let inputs = derive_step_list_inputs(doc);
    let non_secret_inputs: BTreeSet<&str> = inputs
        .iter()
        .filter(|i| !i.is_secret())
        .map(|i| i.name.as_str())
        .collect();

    let mut sites = BTreeSet::new();
    let mut secrets = BTreeSet::new();
    let mut typed_secrets = BTreeSet::new();
    let mut saved_identities = BTreeSet::new();
    let mut login_pages = BTreeSet::new();

    for input in &inputs {
        match &input.spec {
            StepListInputSpec::Url { domains, .. } => {
                for d in domains {
                    sites.insert(d.clone());
                }
            }
            StepListInputSpec::List {
                domains: Some(domains),
                ..
            } => {
                for d in domains {
                    sites.insert(d.clone());
                }
            }
            StepListInputSpec::Secret { .. } => {
                typed_secrets.insert(input.name.clone());
            }
            StepListInputSpec::Text { .. }
            | StepListInputSpec::Integer { .. }
            | StepListInputSpec::Number { .. }
            | StepListInputSpec::Boolean { .. }
            | StepListInputSpec::Choice { .. }
            | StepListInputSpec::List { domains: None, .. }
            | StepListInputSpec::SecretValue { .. } => {}
        }
    }

    for step in &doc.steps {
        if let Some(sign_in) = &step.sign_in {
            login_pages.insert(sign_in.page.clone());
            if let Some(keep) = &sign_in.keep {
                saved_identities.insert(keep.clone());
            }
        }
    }

    if let Ok(as_json) = serde_json::to_value(doc) {
        let mut all_strings = Vec::new();
        collect_json_strings(&as_json, &mut all_strings);
        for s in all_strings {
            if let Some(host) = host_of_http_url(s) {
                sites.insert(host);
            }
            for placeholder in placeholder_names_in(s) {
                if !non_secret_inputs.contains(placeholder.as_str()) {
                    secrets.insert(placeholder);
                }
            }
        }
    }

    DerivedAccess {
        sites: sites.into_iter().collect(),
        secrets: secrets.into_iter().collect(),
        typed_secrets: typed_secrets.into_iter().collect(),
        saved_identities: saved_identities.into_iter().collect(),
        login_pages: login_pages.into_iter().collect(),
        plugins: Vec::new(),
    }
}

#[derive(Serialize)]
struct InputSchemaDoc {
    #[serde(rename = "$schema")]
    schema: &'static str,
    #[serde(rename = "type")]
    schema_type: &'static str,
    properties: IndexMap<String, IndexMap<String, Value>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    required: Vec<String>,
    #[serde(rename = "additionalProperties")]
    additional_properties: bool,
}

#[derive(Serialize)]
struct ListItemSchema {
    #[serde(rename = "type")]
    item_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    format: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pattern: Option<&'static str>,
    #[serde(rename = "maxLength")]
    max_length: usize,
}

fn build_input_schema_doc(inputs: &[StepListInput]) -> Option<InputSchemaDoc> {
    if inputs.is_empty() {
        return None;
    }
    let mut properties = IndexMap::with_capacity(inputs.len());
    let mut required = Vec::new();

    for input in inputs {
        if input.required() && !input.is_secret() {
            required.push(input.name.clone());
        }
        let mut prop: IndexMap<String, Value> = IndexMap::new();
        match &input.spec {
            StepListInputSpec::Text {
                label,
                description,
                default,
                examples,
                max_length,
                ..
            } => {
                prop.insert("type".to_owned(), Value::String("string".to_owned()));
                prop.insert(
                    "maxLength".to_owned(),
                    Value::from(max_length.map_or(LONGEST_TEXT, |m| m as usize)),
                );
                insert_meta(
                    &mut prop,
                    label,
                    description.as_deref(),
                    default.as_ref().map(|v| Value::String(v.clone())),
                    examples
                        .as_ref()
                        .map(|v| Value::Array(v.iter().cloned().map(Value::String).collect())),
                );
            }
            StepListInputSpec::Url {
                label,
                description,
                domains,
                default,
                examples,
                ..
            } => {
                prop.insert("type".to_owned(), Value::String("string".to_owned()));
                prop.insert("format".to_owned(), Value::String("uri".to_owned()));
                prop.insert("pattern".to_owned(), Value::String("^https?://".to_owned()));
                prop.insert(
                    "x-goodfetch-domains".to_owned(),
                    Value::Array(domains.iter().cloned().map(Value::String).collect()),
                );
                insert_meta(
                    &mut prop,
                    label,
                    description.as_deref(),
                    default.as_ref().map(|v| Value::String(v.clone())),
                    examples
                        .as_ref()
                        .map(|v| Value::Array(v.iter().cloned().map(Value::String).collect())),
                );
            }
            StepListInputSpec::Integer {
                label,
                description,
                default,
                examples,
                minimum,
                maximum,
                ..
            } => {
                prop.insert("type".to_owned(), Value::String("integer".to_owned()));
                if let Some(lo) = minimum {
                    prop.insert("minimum".to_owned(), Value::from(*lo));
                }
                if let Some(hi) = maximum {
                    prop.insert("maximum".to_owned(), Value::from(*hi));
                }
                insert_meta(
                    &mut prop,
                    label,
                    description.as_deref(),
                    default.map(Value::from),
                    examples
                        .as_ref()
                        .map(|v| Value::Array(v.iter().copied().map(Value::from).collect())),
                );
            }
            StepListInputSpec::Number {
                label,
                description,
                default,
                examples,
                minimum,
                maximum,
                ..
            } => {
                prop.insert("type".to_owned(), Value::String("number".to_owned()));
                if let Some(lo) = minimum
                    && let Some(n) = serde_json::Number::from_f64(*lo)
                {
                    prop.insert("minimum".to_owned(), Value::Number(n));
                }
                if let Some(hi) = maximum
                    && let Some(n) = serde_json::Number::from_f64(*hi)
                {
                    prop.insert("maximum".to_owned(), Value::Number(n));
                }
                insert_meta(
                    &mut prop,
                    label,
                    description.as_deref(),
                    default
                        .and_then(serde_json::Number::from_f64)
                        .map(Value::Number),
                    examples.as_ref().map(|v| {
                        Value::Array(
                            v.iter()
                                .filter_map(|x| serde_json::Number::from_f64(*x).map(Value::Number))
                                .collect(),
                        )
                    }),
                );
            }
            StepListInputSpec::Boolean {
                label,
                description,
                default,
                ..
            } => {
                prop.insert("type".to_owned(), Value::String("boolean".to_owned()));
                insert_meta(
                    &mut prop,
                    label,
                    description.as_deref(),
                    default.map(Value::Bool),
                    None,
                );
            }
            StepListInputSpec::Choice {
                label,
                description,
                choices,
                default,
                examples,
                ..
            } => {
                prop.insert("type".to_owned(), Value::String("string".to_owned()));
                prop.insert(
                    "enum".to_owned(),
                    Value::Array(choices.iter().cloned().map(Value::String).collect()),
                );
                insert_meta(
                    &mut prop,
                    label,
                    description.as_deref(),
                    default.as_ref().map(|v| Value::String(v.clone())),
                    examples
                        .as_ref()
                        .map(|v| Value::Array(v.iter().cloned().map(Value::String).collect())),
                );
            }
            StepListInputSpec::List {
                label,
                description,
                domains,
                default,
                examples,
                ..
            } => {
                prop.insert("type".to_owned(), Value::String("array".to_owned()));
                let item_schema = if domains.is_some() {
                    ListItemSchema {
                        item_type: "string",
                        format: Some("uri"),
                        pattern: Some("^https?://"),
                        max_length: LONGEST_TEXT,
                    }
                } else {
                    ListItemSchema {
                        item_type: "string",
                        format: None,
                        pattern: None,
                        max_length: LONGEST_TEXT,
                    }
                };
                if let Ok(item_val) = serde_json::to_value(item_schema) {
                    prop.insert("items".to_owned(), item_val);
                }
                prop.insert("maxItems".to_owned(), Value::from(MAX_LISTED_ITEMS));
                if let Some(doms) = domains {
                    prop.insert(
                        "x-goodfetch-domains".to_owned(),
                        Value::Array(doms.iter().cloned().map(Value::String).collect()),
                    );
                }
                insert_meta(
                    &mut prop,
                    label,
                    description.as_deref(),
                    default
                        .as_ref()
                        .map(|v| Value::Array(v.iter().cloned().map(Value::String).collect())),
                    examples.as_ref().map(|v| {
                        Value::Array(
                            v.iter()
                                .map(|ex| {
                                    Value::Array(ex.iter().cloned().map(Value::String).collect())
                                })
                                .collect(),
                        )
                    }),
                );
            }
            StepListInputSpec::Secret {
                label,
                description,
                domains,
                ..
            } => {
                prop.insert("type".to_owned(), Value::String("string".to_owned()));
                prop.insert("writeOnly".to_owned(), Value::Bool(true));
                prop.insert(
                    "x-goodfetch-type".to_owned(),
                    Value::String("secret".to_owned()),
                );
                prop.insert(
                    "x-goodfetch-domains".to_owned(),
                    Value::Array(domains.iter().cloned().map(Value::String).collect()),
                );
                insert_meta(&mut prop, label, description.as_deref(), None, None);
            }
            StepListInputSpec::SecretValue {
                label,
                description,
                max_length,
                ..
            } => {
                prop.insert("type".to_owned(), Value::String("string".to_owned()));
                prop.insert("writeOnly".to_owned(), Value::Bool(true));
                prop.insert(
                    "x-goodfetch-type".to_owned(),
                    Value::String("secret_value".to_owned()),
                );
                if let Some(ml) = max_length {
                    prop.insert("maxLength".to_owned(), Value::from(*ml));
                }
                insert_meta(&mut prop, label, description.as_deref(), None, None);
            }
        }
        properties.insert(input.name.clone(), prop);
    }

    Some(InputSchemaDoc {
        schema: JSON_SCHEMA_DIALECT,
        schema_type: "object",
        properties,
        required,
        additional_properties: false,
    })
}

fn insert_meta(
    prop: &mut IndexMap<String, Value>,
    label: &str,
    description: Option<&str>,
    default: Option<Value>,
    examples: Option<Value>,
) {
    prop.insert("title".to_owned(), Value::String(label.to_owned()));
    if let Some(desc) = description {
        prop.insert("description".to_owned(), Value::String(desc.to_owned()));
    }
    if let Some(def) = default {
        prop.insert("default".to_owned(), def);
    }
    if let Some(exs) = examples {
        prop.insert("examples".to_owned(), exs);
    }
}

/// Emits the companion `input.schema.json` (JSON Schema Draft 2020-12) for a step-list Recipe's
/// typed inputs, or `None` when `inputs` is empty.
pub fn input_schema_json_of(inputs: &[StepListInput]) -> Option<Value> {
    let doc = build_input_schema_doc(inputs)?;
    serde_json::to_value(doc).ok()
}

/// Formats `input.schema.json` with canonical 2-space pretty indentation preserving property order.
pub fn input_schema_pretty_of(inputs: &[StepListInput]) -> Option<String> {
    let doc = build_input_schema_doc(inputs)?;
    let mut rendered = render_input_schema_doc(&doc);
    rendered.push('\n');
    Some(rendered)
}

fn render_input_schema_doc(doc: &InputSchemaDoc) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    let _ = writeln!(out, "  \"$schema\": {},", json_str(doc.schema));
    let _ = writeln!(out, "  \"type\": {},", json_str(doc.schema_type));
    out.push_str("  \"properties\": {\n");
    let prop_len = doc.properties.len();
    for (p_idx, (prop_name, fields)) in doc.properties.iter().enumerate() {
        let _ = writeln!(out, "    {}: {{", json_str(prop_name));
        let flen = fields.len();
        for (f_idx, (k, v)) in fields.iter().enumerate() {
            let comma = if f_idx + 1 < flen { "," } else { "" };
            if k == "items" && v.is_object() {
                // Render `items` in exact key order: type, format, pattern, maxLength
                out.push_str("      \"items\": {\n");
                let mut item_entries: Vec<(&str, &Value)> = Vec::new();
                if let Some(obj) = v.as_object() {
                    for ordered in ["type", "format", "pattern", "maxLength"] {
                        if let Some(iv) = obj.get(ordered) {
                            item_entries.push((ordered, iv));
                        }
                    }
                }
                for (i_idx, (ik, iv)) in item_entries.iter().enumerate() {
                    let icomma = if i_idx + 1 < item_entries.len() {
                        ","
                    } else {
                        ""
                    };
                    let _ = writeln!(
                        out,
                        "        {}: {}{icomma}",
                        json_str(ik),
                        render_pretty_json(iv, 8)
                    );
                }
                let _ = writeln!(out, "      }}{comma}");
            } else {
                let _ = writeln!(
                    out,
                    "      {}: {}{comma}",
                    json_str(k),
                    render_pretty_json(v, 6)
                );
            }
        }
        let pcomma = if p_idx + 1 < prop_len { "," } else { "" };
        let _ = writeln!(out, "    }}{pcomma}");
    }
    out.push_str("  },\n");
    if !doc.required.is_empty() {
        let req_val = Value::Array(doc.required.iter().cloned().map(Value::String).collect());
        let _ = writeln!(out, "  \"required\": {},", render_pretty_json(&req_val, 2));
    }
    let _ = writeln!(
        out,
        "  \"additionalProperties\": {}",
        doc.additional_properties
    );
    out.push('}');
    out
}

fn json_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned())
}

fn render_pretty_json(val: &Value, indent: usize) -> String {
    match val {
        Value::Array(items) if !items.is_empty() => {
            let mut out = String::from("[\n");
            let inner = " ".repeat(indent + 2);
            let outer = " ".repeat(indent);
            for (idx, item) in items.iter().enumerate() {
                let comma = if idx + 1 < items.len() { "," } else { "" };
                let _ = writeln!(
                    out,
                    "{inner}{}{comma}",
                    render_pretty_json(item, indent + 2)
                );
            }
            let _ = write!(out, "{outer}]");
            out
        }
        other => serde_json::to_string(other).unwrap_or_else(|_| "null".to_owned()),
    }
}

/// Dataset specification passed into `build_step_list_package`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PackageDataset {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

/// Field rule projected into `goodfetch-cloud.toml` `[[field_rules]]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "rule", rename_all = "snake_case")]
pub enum PackageFieldRule {
    Required {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dataset: Option<String>,
        field: String,
    },
    Filled {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dataset: Option<String>,
        field: String,
        at_least: u8,
    },
    Format {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dataset: Option<String>,
        field: String,
        format: String,
    },
    Range {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dataset: Option<String>,
        field: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max: Option<f64>,
    },
    RowCount {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dataset: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max: Option<u64>,
    },
}

/// Optional companion settings, datasets, rules, and overrides for `build_step_list_package`.
#[derive(Debug, Clone, Default)]
pub struct StepListPackageOptions {
    pub name: Option<String>,
    pub product: Option<StepListProduct>,
    pub access: Option<DerivedAccess>,
    pub settings: Option<Map<String, Value>>,
    pub datasets: Vec<PackageDataset>,
    pub field_rules: Vec<PackageFieldRule>,
}

/// Canonical materialized 2- or 3-file step-list Recipe package.
#[derive(Debug, Clone, PartialEq)]
pub struct BuiltStepListPackage {
    /// Exact package files (`goodfetch-cloud.toml`, `steps.json`, optional `input.schema.json`).
    pub files: BTreeMap<String, String>,
    pub product: StepListProduct,
    pub inputs: Vec<StepListInput>,
    pub access: DerivedAccess,
    pub steps: StepListDocument,
    pub input_schema: Option<Value>,
}

/// Builds the canonical 2- or 3-file step-list Recipe package (`goodfetch-cloud.toml` +
/// `steps.json` [+ optional `input.schema.json`]) with deterministic formatting matching
/// `#1664` tree-digest conformance vectors.
pub fn build_step_list_package(
    doc: &StepListDocument,
    options: &StepListPackageOptions,
) -> BuiltStepListPackage {
    let product = options
        .product
        .unwrap_or_else(|| select_step_list_product(doc));
    let inputs = derive_step_list_inputs(doc);
    let access = options
        .access
        .clone()
        .unwrap_or_else(|| derive_step_list_access(doc));

    let cloud_toml = render_canonical_cloud_toml(
        options.name.as_deref(),
        product,
        options.settings.as_ref(),
        &access,
        &options.datasets,
        &options.field_rules,
    );

    let mut steps_json = serde_json::to_string_pretty(doc).unwrap_or_else(|_| "{}".to_owned());
    steps_json.push('\n');

    let input_schema = input_schema_json_of(&inputs);
    let mut files = BTreeMap::new();
    files.insert(CLOUD_MANIFEST_FILE.to_owned(), cloud_toml);
    files.insert(STEPS_FILE.to_owned(), steps_json);
    if let Some(pretty_schema) = input_schema_pretty_of(&inputs) {
        files.insert(INPUT_SCHEMA_FILE.to_owned(), pretty_schema);
    }

    BuiltStepListPackage {
        files,
        product,
        inputs,
        access,
        steps: doc.clone(),
        input_schema,
    }
}

fn format_toml_key(key: &str) -> String {
    if !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        key.to_owned()
    } else {
        json_str(key)
    }
}

fn format_toml_value(val: &Value) -> String {
    match val {
        Value::String(s) => json_str(s),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::Array(items) => {
            if items.is_empty() {
                "[]".to_owned()
            } else {
                let inner: Vec<String> = items.iter().map(format_toml_value).collect();
                format!("[ {} ]", inner.join(", "))
            }
        }
        Value::Object(map) => {
            let parts: Vec<String> = map
                .iter()
                .map(|(k, v)| format!("{} = {}", format_toml_key(k), format_toml_value(v)))
                .collect();
            format!("{{ {} }}", parts.join(", "))
        }
        Value::Null => "\"\"".to_owned(),
    }
}

fn format_toml_string_list(items: &[String]) -> String {
    let vals: Vec<Value> = items.iter().cloned().map(Value::String).collect();
    format_toml_value(&Value::Array(vals))
}

fn render_canonical_cloud_toml(
    name: Option<&str>,
    product: StepListProduct,
    settings: Option<&Map<String, Value>>,
    access: &DerivedAccess,
    datasets: &[PackageDataset],
    field_rules: &[PackageFieldRule],
) -> String {
    let mut out = String::new();
    if let Some(n) = name {
        let _ = writeln!(out, "name = {}", json_str(n));
    }
    let _ = writeln!(out, "format = {}", json_str(STEP_FORMAT_VERSION));
    let _ = writeln!(out, "product = {}", json_str(product.as_str()));
    let _ = writeln!(out, "entry = {}", json_str(STEPS_FILE));
    if datasets.len() > 1 {
        let _ = writeln!(out, "primary_dataset = {}", json_str(&datasets[0].name));
    }

    if let Some(settings_map) = settings {
        let non_null: Vec<(&String, &Value)> =
            settings_map.iter().filter(|(_, v)| !v.is_null()).collect();
        if !non_null.is_empty() {
            out.push_str("\n[settings]\n");
            for (k, v) in non_null {
                let _ = writeln!(out, "{} = {}", format_toml_key(k), format_toml_value(v));
            }
        }
    }

    if !access.is_empty() {
        out.push_str("\n[access]\n");
        if !access.sites.is_empty() {
            let _ = writeln!(out, "sites = {}", format_toml_string_list(&access.sites));
        }
        if !access.secrets.is_empty() {
            let _ = writeln!(
                out,
                "secrets = {}",
                format_toml_string_list(&access.secrets)
            );
        }
        if !access.typed_secrets.is_empty() {
            let _ = writeln!(
                out,
                "typed_secrets = {}",
                format_toml_string_list(&access.typed_secrets)
            );
        }
        if !access.saved_identities.is_empty() {
            let _ = writeln!(
                out,
                "saved_identities = {}",
                format_toml_string_list(&access.saved_identities)
            );
        }
        if !access.login_pages.is_empty() {
            let _ = writeln!(
                out,
                "login_pages = {}",
                format_toml_string_list(&access.login_pages)
            );
        }
        if !access.plugins.is_empty() {
            let _ = writeln!(
                out,
                "plugins = {}",
                format_toml_string_list(&access.plugins)
            );
        }
    }

    for ds in datasets {
        out.push_str("\n[[datasets]]\n");
        let _ = writeln!(out, "name = {}", json_str(&ds.name));
        if ds.schema.is_some()
            && let Some(key) = &ds.key
            && !key.is_empty()
        {
            let _ = writeln!(
                out,
                "key = {}",
                format_toml_string_list(std::slice::from_ref(key))
            );
        }
        if let Some(Value::Object(schema_obj)) = &ds.schema {
            let mut merged = schema_obj.clone();
            if let Some(key) = &ds.key
                && !key.is_empty()
            {
                let mut req_set = BTreeSet::new();
                if let Some(Value::Array(existing)) = merged.get("required") {
                    for item in existing {
                        if let Some(s) = item.as_str() {
                            req_set.insert(s.to_owned());
                        }
                    }
                }
                req_set.insert(key.clone());
                merged.insert(
                    "required".to_owned(),
                    Value::Array(req_set.into_iter().map(Value::String).collect()),
                );
            }
            out.push_str("\n[datasets.schema]\n");
            // Emit `type` first, then `required`, then any remaining keys for deterministic parity.
            let mut emitted = BTreeSet::new();
            for priority in ["$schema", "type", "required"] {
                if let Some(v) = merged.get(priority)
                    && !v.is_object()
                {
                    let _ = writeln!(
                        out,
                        "{} = {}",
                        format_toml_key(priority),
                        format_toml_value(v)
                    );
                    emitted.insert(priority);
                }
            }
            for (k, v) in &merged {
                if emitted.contains(k.as_str()) {
                    continue;
                }
                if !v.is_object() {
                    let _ = writeln!(out, "{} = {}", format_toml_key(k), format_toml_value(v));
                }
            }
            for (k, v) in &merged {
                if let Value::Object(sub) = v {
                    render_nested_toml_table(
                        &mut out,
                        &format!("datasets.schema.{}", format_toml_key(k)),
                        sub,
                    );
                }
            }
        }
    }

    for rule in field_rules {
        out.push_str("\n[[field_rules]]\n");
        match rule {
            PackageFieldRule::Required { dataset, field } => {
                out.push_str("rule = \"required\"\n");
                if let Some(ds) = dataset {
                    let _ = writeln!(out, "dataset = {}", json_str(ds));
                }
                let _ = writeln!(out, "field = {}", json_str(field));
            }
            PackageFieldRule::Filled {
                dataset,
                field,
                at_least,
            } => {
                out.push_str("rule = \"filled\"\n");
                if let Some(ds) = dataset {
                    let _ = writeln!(out, "dataset = {}", json_str(ds));
                }
                let _ = writeln!(out, "field = {}", json_str(field));
                let _ = writeln!(out, "at_least = {at_least}");
            }
            PackageFieldRule::Format {
                dataset,
                field,
                format,
            } => {
                out.push_str("rule = \"format\"\n");
                if let Some(ds) = dataset {
                    let _ = writeln!(out, "dataset = {}", json_str(ds));
                }
                let _ = writeln!(out, "field = {}", json_str(field));
                let _ = writeln!(out, "format = {}", json_str(format));
            }
            PackageFieldRule::Range {
                dataset,
                field,
                min,
                max,
            } => {
                out.push_str("rule = \"range\"\n");
                if let Some(ds) = dataset {
                    let _ = writeln!(out, "dataset = {}", json_str(ds));
                }
                let _ = writeln!(out, "field = {}", json_str(field));
                if let Some(lo) = min {
                    let _ = writeln!(out, "min = {lo}");
                }
                if let Some(hi) = max {
                    let _ = writeln!(out, "max = {hi}");
                }
            }
            PackageFieldRule::RowCount { dataset, min, max } => {
                out.push_str("rule = \"row_count\"\n");
                if let Some(ds) = dataset {
                    let _ = writeln!(out, "dataset = {}", json_str(ds));
                }
                if let Some(lo) = min {
                    let _ = writeln!(out, "min = {lo}");
                }
                if let Some(hi) = max {
                    let _ = writeln!(out, "max = {hi}");
                }
            }
        }
    }

    out
}

fn render_nested_toml_table(out: &mut String, prefix: &str, map: &Map<String, Value>) {
    let _ = writeln!(out, "\n[{prefix}]");
    for (k, v) in map {
        if !v.is_object() {
            let _ = writeln!(out, "{} = {}", format_toml_key(k), format_toml_value(v));
        }
    }
    for (k, v) in map {
        if let Value::Object(sub) = v {
            render_nested_toml_table(out, &format!("{prefix}.{}", format_toml_key(k)), sub);
        }
    }
}

/// Complete validated 2- or 3-file step-list Recipe package.
#[derive(Debug, Clone, PartialEq)]
pub struct StepListPackageValidation {
    pub product: StepListProduct,
    pub steps: StepListDocument,
    pub retry_sleep_seconds: u64,
    pub index: StepListIdentityIndex,
    pub v1: StepListV1Classification,
    pub inputs: Vec<StepListInput>,
    pub access: DerivedAccess,
    pub has_input_schema: bool,
}

/// Validates a complete 2- or 3-file step-list Recipe package (`goodfetch-cloud.toml` +
/// `steps.json` [+ optional `input.schema.json`]), rejecting `goodfetch-recipe.toml` coexistence,
/// validating `format = "1"` up front, enforcing caps/RE2/domains/identities, and checking
/// `input.schema.json` for leaked secret defaults.
pub fn validate_step_list_package(
    files: &BTreeMap<String, String>,
    caps: &StepListCaps,
) -> Result<StepListPackageValidation, StepListValidationError> {
    let mut issues = Vec::new();
    if files.contains_key(RECIPE_MANIFEST_FILE) {
        issues.push(StepListIssue::with_file(
            RECIPE_MANIFEST_FILE,
            vec![],
            format!(
                "A step-list Recipe uses {CLOUD_MANIFEST_FILE} alone, never {RECIPE_MANIFEST_FILE}."
            ),
        ));
    }
    let cloud_src = files.get(CLOUD_MANIFEST_FILE);
    if cloud_src.is_none() {
        issues.push(StepListIssue::with_file(
            CLOUD_MANIFEST_FILE,
            vec![],
            format!("A step-list Recipe requires {CLOUD_MANIFEST_FILE}."),
        ));
    }
    let steps_src = files.get(STEPS_FILE);
    if steps_src.is_none() {
        issues.push(StepListIssue::with_file(
            STEPS_FILE,
            vec![],
            format!("A step-list Recipe requires {STEPS_FILE}."),
        ));
    }
    if !issues.is_empty() {
        return Err(StepListValidationError::Invalid(issues));
    }

    let cloud_toml = match cloud_src {
        Some(s) => s,
        None => return Err(StepListValidationError::Invalid(issues)),
    };
    let steps_text = match steps_src {
        Some(s) => s,
        None => return Err(StepListValidationError::Invalid(issues)),
    };

    let doc: DocumentMut = cloud_toml.parse().map_err(|err| {
        StepListValidationError::Invalid(vec![StepListIssue::with_file(
            CLOUD_MANIFEST_FILE,
            vec![],
            format!("Invalid TOML: {err}"),
        )])
    })?;
    let table = doc.as_table();

    match table.get("format").and_then(|i| i.as_str()) {
        Some(fmt) => check_format_major(fmt)?,
        None => {
            return Err(StepListValidationError::Invalid(vec![
                StepListIssue::with_file(
                    CLOUD_MANIFEST_FILE,
                    vec!["format".to_owned()],
                    format!(
                        "`{CLOUD_MANIFEST_FILE}` requires `format = \"{STEP_FORMAT_VERSION}\"`."
                    ),
                ),
            ]));
        }
    }

    let entry = table.get("entry").and_then(|i| i.as_str());
    if entry != Some(STEPS_FILE) {
        return Err(StepListValidationError::Invalid(vec![
            StepListIssue::with_file(
                CLOUD_MANIFEST_FILE,
                vec!["entry".to_owned()],
                format!("A step-list Recipe must declare `entry = \"{STEPS_FILE}\"`."),
            ),
        ]));
    }

    let product = match table
        .get("product")
        .and_then(|i| i.as_str())
        .and_then(StepListProduct::parse)
    {
        Some(p) => p,
        None => {
            return Err(StepListValidationError::Invalid(vec![
                StepListIssue::with_file(
                    CLOUD_MANIFEST_FILE,
                    vec!["product".to_owned()],
                    "A step-list Recipe must declare `product = \"collie\"` or `product = \"foxhound\"`.",
                ),
            ]));
        }
    };

    let validated_steps = validate_step_list_str(steps_text, caps).map_err(|err| match err {
        StepListValidationError::InvalidJson { reason } => {
            StepListValidationError::Invalid(vec![StepListIssue::with_file(
                STEPS_FILE,
                vec![],
                format!("{STEPS_FILE} is not valid JSON: {reason}"),
            )])
        }
        StepListValidationError::Invalid(inner) => StepListValidationError::Invalid(
            inner
                .into_iter()
                .map(|mut i| {
                    i.file = Some(STEPS_FILE.to_owned());
                    i
                })
                .collect(),
        ),
        other => other,
    })?;

    let has_input_schema = if let Some(input_schema_src) = files.get(INPUT_SCHEMA_FILE) {
        let raw_schema: Value = serde_json::from_str(input_schema_src).map_err(|err| {
            StepListValidationError::Invalid(vec![StepListIssue::with_file(
                INPUT_SCHEMA_FILE,
                vec![],
                format!("{INPUT_SCHEMA_FILE} is not valid JSON: {err}"),
            )])
        })?;
        let Some(schema_obj) = raw_schema.as_object() else {
            return Err(StepListValidationError::Invalid(vec![
                StepListIssue::with_file(
                    INPUT_SCHEMA_FILE,
                    vec![],
                    format!("{INPUT_SCHEMA_FILE} root must be a JSON object."),
                ),
            ]));
        };
        if let Some(Value::Object(props)) = schema_obj.get("properties") {
            for (prop_name, prop_val) in props {
                let Some(prop_obj) = prop_val.as_object() else {
                    continue;
                };
                let is_secret = prop_obj.get("writeOnly").and_then(Value::as_bool) == Some(true)
                    || matches!(
                        prop_obj.get("x-goodfetch-type").and_then(Value::as_str),
                        Some("secret" | "secret_value")
                    );
                if is_secret
                    && (prop_obj.contains_key("default") || prop_obj.contains_key("examples"))
                {
                    return Err(StepListValidationError::Invalid(vec![
                        StepListIssue::with_file(
                            INPUT_SCHEMA_FILE,
                            vec!["properties".to_owned(), prop_name.clone()],
                            format!(
                                "Secret input \"{prop_name}\" in {INPUT_SCHEMA_FILE} cannot carry a default or examples."
                            ),
                        ),
                    ]));
                }
            }
        }
        true
    } else {
        false
    };

    let inputs = derive_step_list_inputs(&validated_steps.document);
    let access = derive_step_list_access(&validated_steps.document);

    Ok(StepListPackageValidation {
        product,
        steps: validated_steps.document,
        retry_sleep_seconds: validated_steps.retry_sleep_seconds,
        index: validated_steps.index,
        v1: validated_steps.v1,
        inputs,
        access,
        has_input_schema,
    })
}

/// Options for one-way import of legacy `#1514` `crawl.json` into `steps.json` (`format = "1"`).
#[derive(Debug, Clone)]
pub struct CrawlImportOptions {
    pub default_page_cap: u64,
    pub caps: StepListCaps,
    pub name: Option<String>,
    pub id_prefix: String,
}

impl Default for CrawlImportOptions {
    fn default() -> Self {
        Self {
            default_page_cap: 50,
            caps: StepListCaps::default(),
            name: None,
            id_prefix: "imp".to_owned(),
        }
    }
}

/// Result of importing a legacy `#1514` `crawl.json` into a canonical step-list package.
#[derive(Debug, Clone, PartialEq)]
pub struct CrawlImportResult {
    pub steps: StepListDocument,
    pub pkg: BuiltStepListPackage,
    pub notes: Vec<String>,
}

fn hosts_from_urls<'a>(urls: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut hosts = BTreeSet::new();
    for u in urls {
        if let Some(h) = host_of_http_url(u) {
            hosts.insert(h);
        }
    }
    hosts.into_iter().collect()
}

fn upgrade_target_json(val: &Value, ids: &mut dyn StepListIdFactory) -> Value {
    let Some(obj) = val.as_object() else {
        return val.clone();
    };
    let mut next = obj.clone();
    next.insert("target_id".to_owned(), Value::String(ids.target()));
    Value::Object(next)
}

fn upgrade_condition_json(val: &Value, ids: &mut dyn StepListIdFactory) -> Value {
    let Some(obj) = val.as_object() else {
        return val.clone();
    };
    let mut next = obj.clone();
    if let Some(t) = next.get("target")
        && t.is_object()
    {
        let upgraded = upgrade_target_json(t, ids);
        next.insert("target".to_owned(), upgraded);
    }
    Value::Object(next)
}

fn upgrade_input_domains_json(
    input: &Map<String, Value>,
    fallback_domains: &[String],
    notes: &mut Vec<String>,
) -> Value {
    let mut next = input.clone();
    let ty = next.get("type").and_then(Value::as_str);
    if !matches!(ty, Some("url" | "list")) {
        return Value::Object(next);
    }
    if next
        .get("domains")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty())
    {
        return Value::Object(next);
    }
    let mut urls: Vec<&str> = Vec::new();
    if let Some(s) = input.get("default").and_then(Value::as_str) {
        urls.push(s);
    } else if let Some(arr) = input.get("default").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                urls.push(s);
            }
        }
    }
    if let Some(arr) = input.get("examples").and_then(Value::as_array) {
        for ex in arr {
            if let Some(s) = ex.as_str() {
                urls.push(s);
            } else if let Some(sub) = ex.as_array() {
                for item in sub {
                    if let Some(s) = item.as_str() {
                        urls.push(s);
                    }
                }
            }
        }
    }
    let inferred = hosts_from_urls(urls.into_iter());
    let domains = if !inferred.is_empty() {
        inferred
    } else {
        fallback_domains.to_vec()
    };
    if !domains.is_empty() {
        let name = next
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("input")
            .to_owned();
        notes.push(format!(
            "Inferred allowed domains ({}) for input \"{name}\".",
            domains.join(", ")
        ));
        next.insert(
            "domains".to_owned(),
            Value::Array(domains.into_iter().map(Value::String).collect()),
        );
    }
    Value::Object(next)
}

fn upgrade_action_json(
    val: &Value,
    ids: &mut dyn StepListIdFactory,
    fallback_domains: &[String],
    notes: &mut Vec<String>,
) -> Value {
    let Some(obj) = val.as_object() else {
        return val.clone();
    };
    let mut next = obj.clone();
    next.insert("id".to_owned(), Value::String(ids.action()));
    if let Some(t) = obj.get("target")
        && t.is_object()
    {
        next.insert("target".to_owned(), upgrade_target_json(t, ids));
    }
    if let Some(c) = obj.get("only_if")
        && c.is_object()
    {
        next.insert("only_if".to_owned(), upgrade_condition_json(c, ids));
    }
    if let Some(inp) = obj.get("input").and_then(Value::as_object) {
        let kind = obj.get("kind").and_then(Value::as_str);
        let inp_ty = inp.get("type").and_then(Value::as_str);
        if inp_ty == Some("url") || (kind == Some("go") && inp_ty == Some("list")) {
            next.insert(
                "input".to_owned(),
                upgrade_input_domains_json(inp, fallback_domains, notes),
            );
        }
    }
    Value::Object(next)
}

fn upgrade_field_json(val: &Value, ids: &mut dyn StepListIdFactory) -> Value {
    if let Some(selector) = val.as_str() {
        let trimmed = selector.trim();
        if !trimmed.is_empty() {
            return serde_json::json!({
                "id": ids.field(),
                "target_id": ids.target(),
                "frames": [],
                "ladder": [{ "kind": "css", "value": trimmed }],
                "read": { "kind": "text" },
                "type": "text",
                "required": false,
                "clean": [],
                "identifies": false
            });
        }
    }
    let Some(obj) = val.as_object() else {
        return val.clone();
    };
    let mut next = obj.clone();
    next.insert("id".to_owned(), Value::String(ids.field()));
    if !next.contains_key("context") {
        next.insert("target_id".to_owned(), Value::String(ids.target()));
    }
    Value::Object(next)
}

fn upgrade_step_json(
    val: &Value,
    ids: &mut dyn StepListIdFactory,
    fallback_domains: &[String],
    default_page_cap: u64,
    notes: &mut Vec<String>,
) -> Value {
    let Some(obj) = val.as_object() else {
        return val.clone();
    };
    let mut next = obj.clone();
    next.insert("id".to_owned(), Value::String(ids.step()));
    let step_name = obj
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("step")
        .to_owned();

    if let Some(Value::Array(actions)) = obj.get("do") {
        let upgraded: Vec<Value> = actions
            .iter()
            .map(|a| upgrade_action_json(a, ids, fallback_domains, notes))
            .collect();
        next.insert("do".to_owned(), Value::Array(upgraded));
    }
    if let Some(cond) = obj.get("only_if")
        && cond.is_object()
    {
        next.insert("only_if".to_owned(), upgrade_condition_json(cond, ids));
    }
    if let Some(Value::Array(rules)) = obj.get("when_shows") {
        let upgraded: Vec<Value> = rules
            .iter()
            .map(|r| {
                let Some(ro) = r.as_object() else {
                    return r.clone();
                };
                let mut nr = ro.clone();
                if let Some(shows) = ro.get("shows")
                    && shows.is_object()
                {
                    nr.insert("shows".to_owned(), upgrade_target_json(shows, ids));
                }
                if let Some(Value::Array(acts)) = ro.get("do") {
                    nr.insert(
                        "do".to_owned(),
                        Value::Array(
                            acts.iter()
                                .map(|a| upgrade_action_json(a, ids, fallback_domains, notes))
                                .collect(),
                        ),
                    );
                }
                Value::Object(nr)
            })
            .collect();
        next.insert("when_shows".to_owned(), Value::Array(upgraded));
    }
    if let Some(Value::Object(sign_in)) = obj.get("sign_in")
        && let Some(Value::Object(check)) = sign_in.get("check")
        && let Some(target) = check.get("target")
    {
        let mut next_check = check.clone();
        next_check.insert("target".to_owned(), upgrade_target_json(target, ids));
        let mut next_sign_in = sign_in.clone();
        next_sign_in.insert("check".to_owned(), Value::Object(next_check));
        next.insert("sign_in".to_owned(), Value::Object(next_sign_in));
    }
    if let Some(Value::Array(files)) = obj.get("files") {
        let upgraded: Vec<Value> = files
            .iter()
            .map(|f| {
                let Some(fo) = f.as_object() else {
                    return f.clone();
                };
                let mut nf = fo.clone();
                if let Some(of_val) = fo.get("of")
                    && of_val.is_object()
                {
                    nf.insert("of".to_owned(), upgrade_target_json(of_val, ids));
                }
                Value::Object(nf)
            })
            .collect();
        next.insert("files".to_owned(), Value::Array(upgraded));
    }
    if let Some(Value::Object(pag)) = obj.get("paginate")
        && pag.get("cap") == Some(&Value::Null)
    {
        let mut np = pag.clone();
        np.insert("cap".to_owned(), Value::from(default_page_cap));
        next.insert("paginate".to_owned(), Value::Object(np));
        notes.push(format!(
            "Replaced unbounded pagination cap (null) on step \"{step_name}\" with finite cap {default_page_cap}."
        ));
    }
    if let Some(Value::Array(extracts)) = obj.get("extract") {
        let upgraded: Vec<Value> = extracts
            .iter()
            .map(|ex| {
                let Some(eo) = ex.as_object() else {
                    return ex.clone();
                };
                let mut ne = eo.clone();
                if let Some(Value::Object(fields)) = eo.get("fields") {
                    let mut next_fields = Map::new();
                    for (fname, fval) in fields {
                        next_fields.insert(fname.clone(), upgrade_field_json(fval, ids));
                    }
                    ne.insert("fields".to_owned(), Value::Object(next_fields));
                }
                Value::Object(ne)
            })
            .collect();
        next.insert("extract".to_owned(), Value::Array(upgraded));
    }
    Value::Object(next)
}

/// Imports a legacy `#1514` `crawl.json` JSON object (`labels` / `steps`, `seeds`, optional
/// `datasets`, `settings`, `for_each`) into a validated `steps.json` (`format = "1"`) document
/// and canonical 2- or 3-file package.
pub fn import_crawl_json_to_step_list(
    crawl: &Value,
    options: &CrawlImportOptions,
) -> Result<CrawlImportResult, StepListValidationError> {
    let Some(obj) = crawl.as_object() else {
        return Err(StepListValidationError::Invalid(vec![StepListIssue::new(
            vec![],
            "Crawl JSON must be an object.",
        )]));
    };

    let mut ids = SequentialStepListIds::new(&options.id_prefix);
    let max_cap = options.caps.max_page_cap.max(1);
    let default_cap = options
        .default_page_cap
        .clamp(1, max_cap.min(DEFAULT_MAX_PAGE_CAP));
    let mut notes = Vec::new();

    let raw_steps: &[Value] = obj
        .get("labels")
        .and_then(Value::as_array)
        .or_else(|| obj.get("steps").and_then(Value::as_array))
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let mut literal_seed_urls: Vec<&str> = Vec::new();
    if let Some(Value::Array(seeds)) = obj.get("seeds") {
        for s in seeds {
            if let Some(so) = s.as_object() {
                if let Some(u) = so.get("url").and_then(Value::as_str) {
                    literal_seed_urls.push(u);
                }
                if let Some(u) = so.get("sitemap").and_then(Value::as_str) {
                    literal_seed_urls.push(u);
                }
            }
        }
    }
    let fallback_domains = hosts_from_urls(literal_seed_urls.into_iter());

    let upgraded_seeds = obj.get("seeds").and_then(Value::as_array).map(|seeds| {
        seeds
            .iter()
            .map(|seed| {
                let Some(so) = seed.as_object() else {
                    return seed.clone();
                };
                let mut ns = so.clone();
                if let Some(inp) = so.get("input").and_then(Value::as_object) {
                    ns.insert(
                        "input".to_owned(),
                        upgrade_input_domains_json(inp, &fallback_domains, &mut notes),
                    );
                }
                Value::Object(ns)
            })
            .collect::<Vec<_>>()
    });

    let upgraded_steps: Vec<Value> = raw_steps
        .iter()
        .map(|step| upgrade_step_json(step, &mut ids, &fallback_domains, default_cap, &mut notes))
        .collect();

    let mut steps_doc_map = Map::new();
    steps_doc_map.insert(
        "format".to_owned(),
        Value::String(STEP_FORMAT_VERSION.to_owned()),
    );
    steps_doc_map.insert("steps".to_owned(), Value::Array(upgraded_steps));
    if let Some(seeds) = upgraded_seeds
        && !seeds.is_empty()
    {
        steps_doc_map.insert("seeds".to_owned(), Value::Array(seeds));
    }
    if let Some(fe) = obj.get("for_each")
        && !fe.is_null()
    {
        let mut fe_val = fe.clone();
        if let Some(fe_obj) = fe_val.as_object_mut()
            && let Some(inp) = fe_obj.get("input").and_then(Value::as_object).cloned()
            && let Some(fe_name) = inp.get("name").and_then(Value::as_str)
        {
            let placeholder = format!("%{fe_name}%");
            let used_in_go = steps_doc_map
                .get("steps")
                .and_then(Value::as_array)
                .is_some_and(|steps| {
                    steps.iter().any(|s| {
                        s.get("do").and_then(Value::as_array).is_some_and(|acts| {
                            acts.iter().any(|a| {
                                a.get("kind").and_then(Value::as_str) == Some("go")
                                    && a.get("url")
                                        .and_then(Value::as_str)
                                        .is_some_and(|u| u.contains(&placeholder))
                            })
                        })
                    })
                });
            if used_in_go {
                fe_obj.insert(
                    "input".to_owned(),
                    upgrade_input_domains_json(&inp, &fallback_domains, &mut notes),
                );
            }
        }
        steps_doc_map.insert("for_each".to_owned(), fe_val);
    }

    let validated = validate_step_list_value(&Value::Object(steps_doc_map), &options.caps)?;

    let datasets = obj
        .get("datasets")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|entry| {
                    let eo = entry.as_object()?;
                    let name = eo.get("name")?.as_str()?.to_owned();
                    let schema = eo.get("schema").cloned();
                    let key = eo
                        .get("key")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                    Some(PackageDataset { name, schema, key })
                })
                .collect()
        })
        .unwrap_or_default();

    let settings = obj.get("settings").and_then(Value::as_object).cloned();

    let pkg = build_step_list_package(
        &validated.document,
        &StepListPackageOptions {
            name: options.name.clone(),
            product: Some(StepListProduct::Foxhound),
            access: None,
            settings,
            datasets,
            field_rules: Vec::new(),
        },
    );

    Ok(CrawlImportResult {
        steps: validated.document,
        pkg,
        notes,
    })
}

/// Imports a legacy `#1514` crawl package (`goodfetch-recipe.toml` with `[entry] crawl = ...` +
/// referenced JSON file) into a canonical 2- or 3-file step-list package. Returns `None` when
/// `files` is not a legacy crawl package.
pub fn import_crawl_package_to_step_list(
    files: &BTreeMap<String, String>,
    options: &CrawlImportOptions,
) -> Option<Result<CrawlImportResult, StepListValidationError>> {
    let recipe_toml = files.get(RECIPE_MANIFEST_FILE)?;
    let parsed_doc: DocumentMut = recipe_toml.parse().ok()?;
    let table = parsed_doc.as_table();
    let crawl_path = table
        .get("entry")
        .and_then(|e| e.as_table_like())
        .and_then(|e| e.get("crawl"))
        .and_then(|v| v.as_str())?;

    let recipe_name = table
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::to_owned);

    let Some(crawl_src) = files.get(crawl_path) else {
        return Some(Err(StepListValidationError::Invalid(vec![
            StepListIssue::new(
                vec![],
                format!("Referenced crawl file \"{crawl_path}\" is missing."),
            ),
        ])));
    };

    let crawl_json: Value = match serde_json::from_str(crawl_src) {
        Ok(v) => v,
        Err(err) => {
            return Some(Err(StepListValidationError::Invalid(vec![
                StepListIssue::new(
                    vec![],
                    format!("Referenced crawl file \"{crawl_path}\" is not valid JSON: {err}"),
                ),
            ])));
        }
    };

    let mut next_opts = options.clone();
    if next_opts.name.is_none() {
        next_opts.name = recipe_name;
    }
    Some(import_crawl_json_to_step_list(&crawl_json, &next_opts))
}

/// Helper: returns true if a `PageAction` is a navigation referencing `input_name`.
pub fn action_uses_input_as_go_url(action: &crate::ast::PageAction, input_name: &str) -> bool {
    matches!(
        &action.kind,
        PageActionKind::Go { url, .. } if crate::validate::input_names_in(url).iter().any(|n| n == input_name)
    )
}
