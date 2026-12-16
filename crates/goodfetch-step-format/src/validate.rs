use std::collections::HashSet;
use std::fmt;
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;
use url::Url;

use crate::ast::{
    ActionTarget, CleanStep, CodesTo, ContextFieldKind, DataSource, DeclaredField, ErrorPolicy,
    FieldRead, FieldTake, InterruptionRule, KeptFile, Locator, PageAction, PageActionKind,
    Pagination, Seed, SignInStep, Step, StepCondition, StepListDocument, StepListInput,
    StepListInputSpec, TargetFingerprint,
};
use crate::identity::{StepListIdentityIndex, step_list_identity_index};
use crate::limits::{
    LONGEST_DESCRIPTION, LONGEST_LABEL, LONGEST_TEXT, MAX_CARRY_FIELDS, MAX_CHOICES,
    MAX_CLEAN_STEPS, MAX_DATA_API_SIZE, MAX_DOMAINS, MAX_EXAMPLES, MAX_FOLLOW_RULES, MAX_FRAMES,
    MAX_INTERRUPTION_ACTIONS, MAX_KEPT_FILES, MAX_LADDER_RUNGS, MAX_LIST_EXAMPLE_ITEMS,
    MAX_LISTED_ITEMS, MAX_MICRO_EUROS, MAX_PLACE, MAX_RETRIES, MAX_RETRY_EVERY_SECONDS,
    MAX_SAFE_JSON_INT, MAX_SITEMAP_RULES, MAX_URL_PATTERNS, MAX_WHEN_SHOWS, MIN_SAFE_JSON_INT,
    STEP_FORMAT_VERSION, StepListCaps,
};
use crate::re2::check_re2_pattern;
use crate::v1::{StepListV1Classification, classify_step_list_v1};

/// One structured validation issue inside a step-list document or package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepListIssue {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    pub path: Vec<String>,
    pub message: String,
}

impl StepListIssue {
    pub fn new(path: Vec<String>, message: impl Into<String>) -> Self {
        Self {
            file: None,
            path,
            message: message.into(),
        }
    }

    pub fn with_file(
        file: impl Into<String>,
        path: Vec<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            file: Some(file.into()),
            path,
            message: message.into(),
        }
    }
}

impl fmt::Display for StepListIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(file) = &self.file {
            write!(f, "{file}:")?;
        }
        if !self.path.is_empty() {
            write!(f, "{}: ", self.path.join("."))?;
        }
        write!(f, "{}", self.message)
    }
}

/// Structured validation failure returned by `validate_step_list_*`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum StepListValidationError {
    #[error(
        "Unsupported step-list format major `{found}` (this build supports format `{supported}`). Run `goodfetch upgrade` to install a newer version of Goodfetch CLI."
    )]
    UnsupportedFormatMajor {
        found: String,
        supported: &'static str,
    },

    #[error("steps.json is not valid JSON: {reason}")]
    InvalidJson { reason: String },

    #[error("step-list validation failed: {}", format_issues(.0))]
    Invalid(Vec<StepListIssue>),
}

impl StepListValidationError {
    pub fn issues(&self) -> &[StepListIssue] {
        match self {
            Self::Invalid(issues) => issues.as_slice(),
            Self::UnsupportedFormatMajor { .. } | Self::InvalidJson { .. } => &[],
        }
    }
}

fn format_issues(issues: &[StepListIssue]) -> String {
    issues
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" | ")
}

/// Complete validated step-list document, caps accounting, identity index, and v1 classification.
#[derive(Debug, Clone, PartialEq)]
pub struct StepListValidation {
    pub document: StepListDocument,
    pub retry_sleep_seconds: u64,
    pub index: StepListIdentityIndex,
    pub v1: StepListV1Classification,
}

/// Verifies `format` is `"1"`, failing with explicit `goodfetch upgrade` guidance on any other
/// major version string.
pub fn check_format_major(format: &str) -> Result<(), StepListValidationError> {
    if format == STEP_FORMAT_VERSION {
        Ok(())
    } else {
        Err(StepListValidationError::UnsupportedFormatMajor {
            found: format.to_owned(),
            supported: STEP_FORMAT_VERSION,
        })
    }
}

/// Computes worst-case cumulative `on_error` retry sleep seconds within one step
/// (step-level `on_error` + all actions in `do` + all actions in `when_shows`).
pub fn step_retry_sleep_seconds(step: &Step) -> u64 {
    let mut total = step.on_error.as_ref().map_or(0, ErrorPolicy::sleep_seconds);
    if let Some(actions) = &step.actions {
        for action in actions {
            if let Some(policy) = &action.on_error {
                total = total.saturating_add(policy.sleep_seconds());
            }
        }
    }
    if let Some(rules) = &step.when_shows {
        for rule in rules {
            for action in &rule.actions {
                if let Some(policy) = &action.on_error {
                    total = total.saturating_add(policy.sleep_seconds());
                }
            }
        }
    }
    total
}

/// Computes worst-case cumulative `on_error` retry sleep seconds across the entire document.
pub fn compute_retry_sleep_seconds(doc: &StepListDocument) -> u64 {
    doc.steps.iter().fold(0u64, |acc, step| {
        acc.saturating_add(step_retry_sleep_seconds(step))
    })
}

/// Formats an input/secret placeholder token (`%name%`).
pub fn placeholder_of(name: &str) -> String {
    format!("%{name}%")
}

/// Extracts every `%name%` placeholder in `text` in order, skipping percent-encoded byte escapes
/// such as `%C3%A9` or `%E9%20` while still recognizing real `%name%` placeholders.
pub fn placeholder_names_in(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut i = 0;

    while i < len {
        if bytes[i] != b'%' {
            i += 1;
            continue;
        }

        // Skip multi-byte UTF-8 percent-encoded sequence starting with `%[C-Fc-f][0-9A-Fa-f]`
        // followed by one or more continuation `%[89ABab][0-9A-Fa-f]` escapes (unless a
        // continuation escape actually opens a `%name%` placeholder).
        if i + 2 < len
            && is_utf8_lead_hex(bytes[i + 1])
            && bytes[i + 2].is_ascii_hexdigit()
            && let Some(next_pos) = skip_utf8_percent_seq(bytes, i)
        {
            i = next_pos;
            continue;
        }

        // Skip `%XX%YY` hex pair escapes (`%(?![0-9A-Fa-f]{2}%[0-9A-Fa-f]{2})`).
        if i + 5 < len
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
            && bytes[i + 3] == b'%'
            && bytes[i + 4].is_ascii_hexdigit()
            && bytes[i + 5].is_ascii_hexdigit()
        {
            i += 1;
            continue;
        }

        // Match `%([A-Za-z_][A-Za-z0-9_]*)%`
        if i + 1 < len && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_') {
            let start = i + 1;
            let mut j = start + 1;
            while j < len && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
            if j < len && bytes[j] == b'%' {
                if let Ok(name) = std::str::from_utf8(&bytes[start..j]) {
                    out.push(name.to_owned());
                }
                i = j + 1;
                continue;
            }
        }

        i += 1;
    }

    out
}

fn is_utf8_lead_hex(b: u8) -> bool {
    matches!(b, b'C'..=b'F' | b'c'..=b'f')
}

fn is_utf8_cont_hex(b: u8) -> bool {
    matches!(b, b'8' | b'9' | b'A' | b'B' | b'a' | b'b')
}

fn opens_trailing_placeholder(bytes: &[u8], cont_start: usize) -> bool {
    // Check if the bytes after `%[89ABab][0-9A-Fa-f]` are `[A-Za-z0-9_]+%` not followed by two hex digits.
    let mut k = cont_start + 3;
    let start = k;
    while k < bytes.len() && (bytes[k].is_ascii_alphanumeric() || bytes[k] == b'_') {
        k += 1;
    }
    if k == start || k >= bytes.len() || bytes[k] != b'%' {
        return false;
    }
    !(k + 2 < bytes.len() && bytes[k + 1].is_ascii_hexdigit() && bytes[k + 2].is_ascii_hexdigit())
}

fn skip_utf8_percent_seq(bytes: &[u8], start: usize) -> Option<usize> {
    let mut pos = start + 3;
    let mut consumed_cont = false;
    while pos + 2 < bytes.len()
        && bytes[pos] == b'%'
        && is_utf8_cont_hex(bytes[pos + 1])
        && bytes[pos + 2].is_ascii_hexdigit()
        && !opens_trailing_placeholder(bytes, pos)
    {
        pos += 3;
        consumed_cont = true;
    }
    consumed_cont.then_some(pos)
}

/// Extracts lowercase input placeholder names (`^[a-z][a-z0-9_]*$`) in `text`.
pub fn input_names_in(text: &str) -> Vec<String> {
    placeholder_names_in(text)
        .into_iter()
        .filter(|name| is_valid_input_name(name))
        .collect()
}

/// Returns `true` when `url` is an `http://` or `https://` URL with no userinfo whose host
/// matches at least one entry in `domains` (exact hostname or subdomain).
pub fn host_matches_domains(url: &str, domains: &[String]) -> bool {
    let Ok(parsed) = Url::parse(url) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    let Some(raw_host) = parsed.host_str() else {
        return false;
    };
    let hostname = raw_host.to_ascii_lowercase();
    let hostname = hostname.strip_suffix('.').unwrap_or(&hostname);
    if hostname.is_empty() || hostname.ends_with('.') {
        return false;
    }
    domains.iter().any(|domain| {
        let normalized = domain.to_ascii_lowercase();
        let normalized = normalized.strip_suffix('.').unwrap_or(&normalized);
        if normalized.is_empty() || normalized.ends_with('.') {
            return false;
        }
        hostname == normalized
            || (hostname.len() > normalized.len()
                && hostname.ends_with(normalized)
                && hostname.as_bytes()[hostname.len() - normalized.len() - 1] == b'.')
    })
}

pub fn is_http_url(raw: &str) -> bool {
    Url::parse(raw)
        .ok()
        .is_some_and(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some())
}

fn step_name_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| match Regex::new(r"^[a-z][a-z0-9_-]*$") {
        Ok(r) => r,
        Err(_) => unreachable!("static regex"),
    })
}

fn input_name_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| match Regex::new(r"^[a-z][a-z0-9_]*$") {
        Ok(r) => r,
        Err(_) => unreachable!("static regex"),
    })
}

fn field_name_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| match Regex::new(r"^[a-z][A-Za-z0-9_]*$") {
        Ok(r) => r,
        Err(_) => unreachable!("static regex"),
    })
}

fn host_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        match Regex::new(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$") {
            Ok(r) => r,
            Err(_) => unreachable!("static regex"),
        }
    })
}

fn data_path_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        match Regex::new(
            r#"^\$(?:\.[\p{L}_@$][\p{L}\p{N}_@$-]*|\[\d{1,6}\]|\["[^"\\]{1,200}"\])+$"#,
        ) {
            Ok(r) => r,
            Err(_) => unreachable!("static regex"),
        }
    })
}

fn model_id_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| match Regex::new(r"^[a-z0-9-]+/[A-Za-z0-9._:-]+$") {
        Ok(r) => r,
        Err(_) => unreachable!("static regex"),
    })
}

pub fn is_valid_step_name(name: &str) -> bool {
    !name.is_empty() && step_name_regex().is_match(name)
}

pub fn is_valid_input_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && input_name_regex().is_match(name)
}

pub fn is_valid_field_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && field_name_regex().is_match(name)
}

pub fn is_valid_host(host: &str) -> bool {
    !host.is_empty() && host.len() <= 253 && host_regex().is_match(host)
}

pub fn is_valid_data_path(path: &str) -> bool {
    !path.is_empty() && path.chars().count() <= 500 && data_path_regex().is_match(path)
}

pub fn is_valid_model_id(model: &str) -> bool {
    model_id_regex().is_match(model)
}

/// Parses and validates a `steps.json` JSON string with `caps`, preserving original field order
/// in `extract[].fields`.
pub fn validate_step_list_str(
    json_str: &str,
    caps: &StepListCaps,
) -> Result<StepListValidation, StepListValidationError> {
    let raw: Value =
        serde_json::from_str(json_str).map_err(|err| StepListValidationError::InvalidJson {
            reason: err.to_string(),
        })?;
    pre_validate_raw_value(&raw, caps)?;

    let doc: StepListDocument = serde_json::from_str(json_str).map_err(|err| {
        StepListValidationError::Invalid(vec![StepListIssue::new(vec![], err.to_string())])
    })?;
    finalize_step_list_validation(doc, caps)
}

/// Validates a typed `StepListDocument` with `caps`.
pub fn validate_step_list(
    doc: &StepListDocument,
    caps: &StepListCaps,
) -> Result<StepListValidation, StepListValidationError> {
    let raw = serde_json::to_value(doc).map_err(|err| StepListValidationError::InvalidJson {
        reason: err.to_string(),
    })?;
    pre_validate_raw_value(&raw, caps)?;
    finalize_step_list_validation(doc.clone(), caps)
}

/// Validates a raw JSON value representing `steps.json` (`format = "1"`) against all 5
/// `stepList.*` caps, strict unknown-field checks, mandatory finite `pageCap`, linear-time RE2
/// regexes, URL/URL-list `domains`, stable non-positional IDs, and Target fingerprints.
pub fn validate_step_list_value(
    raw: &Value,
    caps: &StepListCaps,
) -> Result<StepListValidation, StepListValidationError> {
    pre_validate_raw_value(raw, caps)?;

    let doc: StepListDocument = serde_json::from_value(raw.clone()).map_err(|err| {
        StepListValidationError::Invalid(vec![StepListIssue::new(vec![], err.to_string())])
    })?;
    finalize_step_list_validation(doc, caps)
}

fn pre_validate_raw_value(raw: &Value, caps: &StepListCaps) -> Result<(), StepListValidationError> {
    let Some(root) = raw.as_object() else {
        return Err(StepListValidationError::Invalid(vec![StepListIssue::new(
            vec![],
            "Root value must be a JSON object.",
        )]));
    };

    // Check `format` up front so unknown newer major versions always return `goodfetch upgrade`.
    match root.get("format") {
        Some(Value::String(s)) => check_format_major(s)?,
        Some(_) => {
            return Err(StepListValidationError::Invalid(vec![StepListIssue::new(
                vec!["format".to_owned()],
                "Invalid format: expected string \"1\".",
            )]));
        }
        None => {
            return Err(StepListValidationError::Invalid(vec![StepListIssue::new(
                vec!["format".to_owned()],
                "Missing required field `format`: expected string \"1\".",
            )]));
        }
    }

    let mut pre_issues = Vec::new();
    check_allowed_keys(
        root,
        &["format", "steps", "seeds", "for_each"],
        &[],
        &mut pre_issues,
    );
    pre_check_raw_document(root, caps, &mut pre_issues);

    if !pre_issues.is_empty() {
        return Err(StepListValidationError::Invalid(pre_issues));
    }
    Ok(())
}

fn finalize_step_list_validation(
    doc: StepListDocument,
    caps: &StepListCaps,
) -> Result<StepListValidation, StepListValidationError> {
    let mut issues = Vec::new();
    validate_document_semantics(&doc, caps, &mut issues);

    let index = step_list_identity_index(&doc);
    issues.extend(index.issues.iter().cloned());

    if !issues.is_empty() {
        return Err(StepListValidationError::Invalid(issues));
    }

    let retry_sleep_seconds = compute_retry_sleep_seconds(&doc);
    let v1 = classify_step_list_v1(&doc);

    Ok(StepListValidation {
        document: doc,
        retry_sleep_seconds,
        index,
        v1,
    })
}

fn check_allowed_keys(
    obj: &Map<String, Value>,
    allowed: &[&str],
    base: &[String],
    issues: &mut Vec<StepListIssue>,
) {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            let mut p = base.to_vec();
            p.push(key.clone());
            issues.push(StepListIssue::new(
                p,
                format!("Unrecognized key \"{key}\"."),
            ));
        }
    }
}

fn pre_check_raw_document(
    root: &Map<String, Value>,
    caps: &StepListCaps,
    issues: &mut Vec<StepListIssue>,
) {
    match root.get("steps") {
        Some(Value::Array(steps)) => {
            if steps.len() > caps.max_steps {
                issues.push(StepListIssue::new(
                    vec!["steps".to_owned()],
                    format!(
                        "Step list holds {} steps, exceeding stepList.maxSteps ({}).",
                        steps.len(),
                        caps.max_steps
                    ),
                ));
            }
            for (idx, step_val) in steps.iter().enumerate() {
                let path = vec!["steps".to_owned(), idx.to_string()];
                pre_check_raw_step(step_val, &path, caps, issues);
            }
        }
        Some(_) => issues.push(StepListIssue::new(
            vec!["steps".to_owned()],
            "Invalid `steps`: expected array.",
        )),
        None => issues.push(StepListIssue::new(
            vec!["steps".to_owned()],
            "Missing required field `steps`: expected array.",
        )),
    }

    if let Some(seeds_val) = root.get("seeds") {
        match seeds_val.as_array() {
            Some(seeds) => {
                if seeds.is_empty() {
                    issues.push(StepListIssue::new(
                        vec!["seeds".to_owned()],
                        "`seeds` must contain at least one seed when present.",
                    ));
                }
                for (idx, seed) in seeds.iter().enumerate() {
                    let path = vec!["seeds".to_owned(), idx.to_string()];
                    pre_check_raw_seed(seed, &path, issues);
                }
            }
            None => issues.push(StepListIssue::new(
                vec!["seeds".to_owned()],
                "Invalid `seeds`: expected array.",
            )),
        }
    }

    if let Some(fe_val) = root.get("for_each")
        && !fe_val.is_null()
    {
        let path = vec!["for_each".to_owned()];
        match fe_val.as_object() {
            Some(fe_obj) => {
                check_allowed_keys(fe_obj, &["input"], &path, issues);
                match fe_obj.get("input") {
                    Some(inp) => {
                        let mut inp_path = path.clone();
                        inp_path.push("input".to_owned());
                        pre_check_raw_input(inp, &inp_path, false, true, issues);
                    }
                    None => issues.push(StepListIssue::new(
                        vec!["for_each".to_owned(), "input".to_owned()],
                        "Missing required `for_each.input` object.",
                    )),
                }
            }
            None => issues.push(StepListIssue::new(
                path,
                "Invalid `for_each`: expected object or null.",
            )),
        }
    }
}

fn pre_check_raw_seed(seed_val: &Value, path: &[String], issues: &mut Vec<StepListIssue>) {
    let Some(obj) = seed_val.as_object() else {
        issues.push(StepListIssue::new(
            path.to_vec(),
            "Seed entry must be a JSON object.",
        ));
        return;
    };
    if obj.contains_key("url") {
        check_allowed_keys(obj, &["url", "label", "payload"], path, issues);
    } else if obj.contains_key("input") {
        check_allowed_keys(obj, &["input", "label"], path, issues);
        if let Some(inp) = obj.get("input") {
            let mut p = path.to_vec();
            p.push("input".to_owned());
            pre_check_raw_input(inp, &p, true, false, issues);
        }
    } else if obj.contains_key("sitemap") {
        check_allowed_keys(obj, &["sitemap", "rules"], path, issues);
        if let Some(Value::Array(rules)) = obj.get("rules") {
            for (r_idx, rule) in rules.iter().enumerate() {
                let mut rp = path.to_vec();
                rp.push("rules".to_owned());
                rp.push(r_idx.to_string());
                if let Some(ro) = rule.as_object() {
                    check_allowed_keys(ro, &["pattern", "label"], &rp, issues);
                }
            }
        }
    } else {
        issues.push(StepListIssue::new(
            path.to_vec(),
            "Seed must declare `url`, `input`, or `sitemap`.",
        ));
    }
}

fn pre_check_raw_step(
    step_val: &Value,
    path: &[String],
    caps: &StepListCaps,
    issues: &mut Vec<StepListIssue>,
) {
    let Some(obj) = step_val.as_object() else {
        issues.push(StepListIssue::new(
            path.to_vec(),
            "Step must be a JSON object.",
        ));
        return;
    };
    check_allowed_keys(
        obj,
        &[
            "id",
            "name",
            "payload_schema",
            "settings",
            "do",
            "only_if",
            "on_error",
            "when_shows",
            "sign_in",
            "files",
            "follow",
            "paginate",
            "extract",
        ],
        path,
        issues,
    );

    match obj.get("id") {
        Some(Value::String(_)) => {}
        _ => {
            let mut p = path.to_vec();
            p.push("id".to_owned());
            issues.push(StepListIssue::new(
                p,
                "Invalid step id: expected string (st_*).",
            ));
        }
    }
    match obj.get("name") {
        Some(Value::String(_)) => {}
        _ => {
            let mut p = path.to_vec();
            p.push("name".to_owned());
            issues.push(StepListIssue::new(p, "Invalid step name: expected string."));
        }
    }

    if let Some(actions_val) = obj.get("do") {
        match actions_val.as_array() {
            Some(actions) => {
                if actions.len() > caps.max_actions_per_step {
                    let mut p = path.to_vec();
                    p.push("do".to_owned());
                    issues.push(StepListIssue::new(
                        p,
                        format!(
                            "Step holds {} actions, exceeding stepList.maxActionsPerStep ({}).",
                            actions.len(),
                            caps.max_actions_per_step
                        ),
                    ));
                }
                for (a_idx, act) in actions.iter().enumerate() {
                    let mut ap = path.to_vec();
                    ap.push("do".to_owned());
                    ap.push(a_idx.to_string());
                    pre_check_raw_action(act, &ap, issues);
                }
            }
            None => {
                let mut p = path.to_vec();
                p.push("do".to_owned());
                issues.push(StepListIssue::new(p, "Invalid `do`: expected array."));
            }
        }
    }

    if let Some(cond) = obj.get("only_if") {
        let mut p = path.to_vec();
        p.push("only_if".to_owned());
        pre_check_raw_condition(cond, &p, issues);
    }

    if let Some(Value::Array(rules)) = obj.get("when_shows") {
        for (r_idx, rule) in rules.iter().enumerate() {
            let mut rp = path.to_vec();
            rp.push("when_shows".to_owned());
            rp.push(r_idx.to_string());
            if let Some(ro) = rule.as_object() {
                check_allowed_keys(ro, &["shows", "do"], &rp, issues);
                if let Some(shows) = ro.get("shows") {
                    let mut sp = rp.clone();
                    sp.push("shows".to_owned());
                    pre_check_raw_target(shows, &sp, issues);
                }
                if let Some(Value::Array(acts)) = ro.get("do") {
                    for (a_idx, act) in acts.iter().enumerate() {
                        let mut ap = rp.clone();
                        ap.push("do".to_owned());
                        ap.push(a_idx.to_string());
                        pre_check_raw_action(act, &ap, issues);
                    }
                }
            }
        }
    }

    if let Some(Value::Object(sign_in)) = obj.get("sign_in")
        && let Some(Value::Object(check)) = sign_in.get("check")
        && let Some(target) = check.get("target")
    {
        let mut p = path.to_vec();
        p.extend([
            "sign_in".to_owned(),
            "check".to_owned(),
            "target".to_owned(),
        ]);
        pre_check_raw_target(target, &p, issues);
    }

    if let Some(Value::Array(files)) = obj.get("files") {
        for (f_idx, file) in files.iter().enumerate() {
            if let Some(fo) = file.as_object()
                && let Some(of_val) = fo.get("of")
                && !of_val.is_null()
            {
                let mut p = path.to_vec();
                p.extend(["files".to_owned(), f_idx.to_string(), "of".to_owned()]);
                pre_check_raw_target(of_val, &p, issues);
            }
        }
    }

    if let Some(pag_val) = obj.get("paginate") {
        let mut p = path.to_vec();
        p.push("paginate".to_owned());
        pre_check_raw_pagination(pag_val, &p, caps, issues);
    }

    if let Some(extracts_val) = obj.get("extract") {
        match extracts_val.as_array() {
            Some(extracts) => {
                if extracts.len() > caps.max_extracts_per_step {
                    let mut p = path.to_vec();
                    p.push("extract".to_owned());
                    issues.push(StepListIssue::new(
                        p,
                        format!(
                            "Step holds {} extracts, exceeding stepList.maxExtractsPerStep ({}).",
                            extracts.len(),
                            caps.max_extracts_per_step
                        ),
                    ));
                }
                let mut total_fields = 0usize;
                for (e_idx, ex_val) in extracts.iter().enumerate() {
                    let mut ep = path.to_vec();
                    ep.push("extract".to_owned());
                    ep.push(e_idx.to_string());
                    if let Some(eo) = ex_val.as_object() {
                        check_allowed_keys(eo, &["dataset", "instruction", "fields"], &ep, issues);
                        if let Some(Value::Object(fields)) = eo.get("fields") {
                            total_fields += fields.len();
                            for (fname, fval) in fields {
                                let mut fp = ep.clone();
                                fp.push("fields".to_owned());
                                fp.push(fname.clone());
                                pre_check_raw_field(fval, &fp, issues);
                            }
                        }
                    }
                }
                if total_fields > caps.max_extracts_per_step {
                    let mut p = path.to_vec();
                    p.push("extract".to_owned());
                    issues.push(StepListIssue::new(
                        p,
                        format!(
                            "Step extracts {total_fields} fields, exceeding stepList.maxExtractsPerStep ({}).",
                            caps.max_extracts_per_step
                        ),
                    ));
                }
            }
            None => {
                let mut p = path.to_vec();
                p.push("extract".to_owned());
                issues.push(StepListIssue::new(p, "Invalid `extract`: expected array."));
            }
        }
    }
}

fn pre_check_raw_target(target_val: &Value, path: &[String], issues: &mut Vec<StepListIssue>) {
    let Some(obj) = target_val.as_object() else {
        issues.push(StepListIssue::new(
            path.to_vec(),
            "Target must be a JSON object.",
        ));
        return;
    };
    check_allowed_keys(
        obj,
        &["target_id", "fingerprint", "frames", "ladder", "item"],
        path,
        issues,
    );
    match obj.get("target_id") {
        Some(Value::String(_)) => {}
        _ => {
            let mut p = path.to_vec();
            p.push("target_id".to_owned());
            issues.push(StepListIssue::new(
                p,
                "Invalid target_id: expected string (tg_*).",
            ));
        }
    }
}

fn pre_check_raw_condition(cond_val: &Value, path: &[String], issues: &mut Vec<StepListIssue>) {
    let Some(obj) = cond_val.as_object() else {
        issues.push(StepListIssue::new(
            path.to_vec(),
            "Condition must be a JSON object.",
        ));
        return;
    };
    if let Some(target) = obj.get("target")
        && !target.is_null()
    {
        let mut p = path.to_vec();
        p.push("target".to_owned());
        pre_check_raw_target(target, &p, issues);
    }
}

fn pre_check_raw_action(act_val: &Value, path: &[String], issues: &mut Vec<StepListIssue>) {
    let Some(obj) = act_val.as_object() else {
        issues.push(StepListIssue::new(
            path.to_vec(),
            "Action must be a JSON object.",
        ));
        return;
    };
    match obj.get("id") {
        Some(Value::String(_)) => {}
        _ => {
            let mut p = path.to_vec();
            p.push("id".to_owned());
            issues.push(StepListIssue::new(
                p,
                "Invalid action id: expected string (ac_*).",
            ));
        }
    }
    let Some(kind) = obj.get("kind").and_then(Value::as_str) else {
        let mut p = path.to_vec();
        p.push("kind".to_owned());
        issues.push(StepListIssue::new(
            p,
            "Invalid action kind: expected string.",
        ));
        return;
    };

    let allowed: &[&str] = match kind {
        "go" => &[
            "id", "kind", "url", "input", "only_if", "on_error", "effect",
        ],
        "switch tab" => &["id", "kind", "to", "only_if", "on_error", "effect"],
        "click" | "hover" => &["id", "kind", "target", "only_if", "on_error", "effect"],
        "fill" => &[
            "id", "kind", "target", "value", "input", "only_if", "on_error", "effect",
        ],
        "choose" => &[
            "id", "kind", "target", "option", "input", "only_if", "on_error", "effect",
        ],
        "press" => &[
            "id", "kind", "key", "target", "only_if", "on_error", "effect",
        ],
        "check" => &[
            "id", "kind", "target", "checked", "only_if", "on_error", "effect",
        ],
        "upload" => &[
            "id", "kind", "target", "file", "only_if", "on_error", "effect",
        ],
        "download" => &[
            "id", "kind", "target", "name", "only_if", "on_error", "effect",
        ],
        "dialog" => &[
            "id", "kind", "answer", "text", "input", "only_if", "on_error", "effect",
        ],
        "wait for element" => &[
            "id", "kind", "target", "state", "only_if", "on_error", "effect",
        ],
        "wait for url" | "wait for response" => {
            &["id", "kind", "matches", "only_if", "on_error", "effect"]
        }
        "expect" => &[
            "id", "kind", "target", "contains", "only_if", "on_error", "effect",
        ],
        "ask" => &["id", "kind", "question", "only_if", "on_error", "effect"],
        other => {
            let mut p = path.to_vec();
            p.push("kind".to_owned());
            issues.push(StepListIssue::new(
                p,
                format!("Unsupported action kind \"{other}\"."),
            ));
            return;
        }
    };
    check_allowed_keys(obj, allowed, path, issues);

    if let Some(target) = obj.get("target")
        && !target.is_null()
    {
        let mut p = path.to_vec();
        p.push("target".to_owned());
        pre_check_raw_target(target, &p, issues);
    }
    if let Some(cond) = obj.get("only_if") {
        let mut p = path.to_vec();
        p.push("only_if".to_owned());
        pre_check_raw_condition(cond, &p, issues);
    }
    if let Some(inp) = obj.get("input") {
        let mut p = path.to_vec();
        p.push("input".to_owned());
        pre_check_raw_input(inp, &p, kind == "go", false, issues);
    }
    if let Some(eff) = obj.get("effect")
        && eff.as_bool() != Some(true)
    {
        let mut p = path.to_vec();
        p.push("effect".to_owned());
        issues.push(StepListIssue::new(p, "`effect` must be `true` when set."));
    }
}

fn pre_check_raw_input(
    inp_val: &Value,
    path: &[String],
    require_list_domains: bool,
    require_list_default: bool,
    issues: &mut Vec<StepListIssue>,
) {
    let Some(obj) = inp_val.as_object() else {
        issues.push(StepListIssue::new(
            path.to_vec(),
            "Input declaration must be a JSON object.",
        ));
        return;
    };
    let Some(ty) = obj.get("type").and_then(Value::as_str) else {
        let mut p = path.to_vec();
        p.push("type".to_owned());
        issues.push(StepListIssue::new(
            p,
            "Invalid input type: expected string.",
        ));
        return;
    };

    let allowed: &[&str] = match ty {
        "text" => &[
            "name",
            "label",
            "description",
            "required",
            "type",
            "default",
            "examples",
            "max_length",
        ],
        "url" => &[
            "name",
            "label",
            "description",
            "required",
            "type",
            "domains",
            "default",
            "examples",
        ],
        "integer" | "number" => &[
            "name",
            "label",
            "description",
            "required",
            "type",
            "default",
            "examples",
            "minimum",
            "maximum",
        ],
        "boolean" => &[
            "name",
            "label",
            "description",
            "required",
            "type",
            "default",
        ],
        "choice" => &[
            "name",
            "label",
            "description",
            "required",
            "type",
            "choices",
            "default",
            "examples",
        ],
        "list" => &[
            "name",
            "label",
            "description",
            "required",
            "type",
            "domains",
            "default",
            "examples",
        ],
        "secret" => &[
            "name",
            "label",
            "description",
            "required",
            "type",
            "domains",
        ],
        "secret_value" => &[
            "name",
            "label",
            "description",
            "required",
            "type",
            "max_length",
        ],
        other => {
            let mut p = path.to_vec();
            p.push("type".to_owned());
            issues.push(StepListIssue::new(
                p,
                format!("Unsupported input type \"{other}\"."),
            ));
            return;
        }
    };
    check_allowed_keys(obj, allowed, path, issues);

    if ty == "url" {
        match obj.get("domains").and_then(Value::as_array) {
            Some(doms) if !doms.is_empty() => {}
            _ => {
                let mut p = path.to_vec();
                p.push("domains".to_owned());
                issues.push(StepListIssue::new(
                    p,
                    "A URL input in steps.json must declare non-empty allowed domains.",
                ));
            }
        }
    }
    if ty == "list" && require_list_domains {
        match obj.get("domains").and_then(Value::as_array) {
            Some(doms) if !doms.is_empty() => {}
            _ => {
                let mut p = path.to_vec();
                p.push("domains".to_owned());
                issues.push(StepListIssue::new(
                    p,
                    "A URL-list input in steps.json must declare non-empty allowed domains.",
                ));
            }
        }
    }
    if require_list_default {
        if ty != "list" {
            let mut p = path.to_vec();
            p.push("type".to_owned());
            issues.push(StepListIssue::new(
                p,
                "`for_each.input` must have type `\"list\"`.",
            ));
        }
        match obj.get("default").and_then(Value::as_array) {
            Some(items) if !items.is_empty() => {}
            _ => {
                let mut p = path.to_vec();
                p.push("default".to_owned());
                issues.push(StepListIssue::new(
                    p,
                    "`for_each.input` must declare a non-empty `default` list.",
                ));
            }
        }
    }
}

fn pre_check_raw_pagination(
    pag_val: &Value,
    path: &[String],
    caps: &StepListCaps,
    issues: &mut Vec<StepListIssue>,
) {
    let Some(obj) = pag_val.as_object() else {
        issues.push(StepListIssue::new(
            path.to_vec(),
            "Pagination must be a JSON object.",
        ));
        return;
    };

    match obj.get("cap") {
        Some(Value::Number(n)) => {
            if let Some(cap) = n.as_u64() {
                if cap < 1 {
                    let mut p = path.to_vec();
                    p.push("cap".to_owned());
                    issues.push(StepListIssue::new(
                        p,
                        "Pagination `cap` must be a finite integer >= 1.",
                    ));
                } else if cap > caps.max_page_cap {
                    let mut p = path.to_vec();
                    p.push("cap".to_owned());
                    issues.push(StepListIssue::new(
                        p,
                        format!(
                            "Page cap {cap} exceeds stepList.maxPageCap ({}).",
                            caps.max_page_cap
                        ),
                    ));
                }
            } else {
                let mut p = path.to_vec();
                p.push("cap".to_owned());
                issues.push(StepListIssue::new(
                    p,
                    "Invalid pagination `cap`: expected positive integer number.",
                ));
            }
        }
        _ => {
            let mut p = path.to_vec();
            p.push("cap".to_owned());
            issues.push(StepListIssue::new(
                p,
                "Invalid pagination `cap`: expected number (finite integer; null/unbounded pagination is refused).",
            ));
        }
    }

    match obj.get("by").and_then(Value::as_str) {
        Some("next link" | "page numbers") => {
            check_allowed_keys(obj, &["by", "links", "cap"], path, issues);
        }
        Some("load more") => {
            check_allowed_keys(obj, &["by", "button", "cap"], path, issues);
        }
        Some("infinite scroll") => {
            check_allowed_keys(obj, &["by", "cap"], path, issues);
        }
        Some("data API") => match obj.get("way").and_then(Value::as_str) {
            Some("page") => {
                check_allowed_keys(obj, &["by", "way", "url", "items", "cap"], path, issues)
            }
            Some("offset") => {
                check_allowed_keys(
                    obj,
                    &["by", "way", "url", "size", "items", "cap"],
                    path,
                    issues,
                );
            }
            Some("cursor") => {
                check_allowed_keys(
                    obj,
                    &["by", "way", "url", "cursor", "items", "cap"],
                    path,
                    issues,
                );
            }
            Some("next address") => {
                check_allowed_keys(
                    obj,
                    &["by", "way", "url", "next", "items", "cap"],
                    path,
                    issues,
                );
            }
            _ => {
                let mut p = path.to_vec();
                p.push("way".to_owned());
                issues.push(StepListIssue::new(p, "Invalid data API pagination `way`."));
            }
        },
        _ => {
            let mut p = path.to_vec();
            p.push("by".to_owned());
            issues.push(StepListIssue::new(p, "Invalid pagination `by` value."));
        }
    }
}

fn pre_check_raw_field(field_val: &Value, path: &[String], issues: &mut Vec<StepListIssue>) {
    let Some(obj) = field_val.as_object() else {
        issues.push(StepListIssue::new(
            path.to_vec(),
            "Field must be a JSON object.",
        ));
        return;
    };
    match obj.get("id") {
        Some(Value::String(_)) => {}
        _ => {
            let mut p = path.to_vec();
            p.push("id".to_owned());
            issues.push(StepListIssue::new(
                p,
                "Invalid field id: expected string (fd_*).",
            ));
        }
    }
    if let Some(ctx) = obj.get("context") {
        match ctx.as_str() {
            Some("url") => check_allowed_keys(
                obj,
                &["id", "context", "type", "required", "clean", "identifies"],
                path,
                issues,
            ),
            Some("data") => check_allowed_keys(
                obj,
                &[
                    "id",
                    "context",
                    "source",
                    "path",
                    "type",
                    "required",
                    "clean",
                    "identifies",
                ],
                path,
                issues,
            ),
            Some("model") => check_allowed_keys(
                obj,
                &[
                    "id",
                    "context",
                    "instruction",
                    "model",
                    "per_run",
                    "type",
                    "required",
                    "clean",
                    "identifies",
                ],
                path,
                issues,
            ),
            _ => {
                let mut p = path.to_vec();
                p.push("context".to_owned());
                issues.push(StepListIssue::new(
                    p,
                    "Invalid field `context`: expected `\"url\"`, `\"data\"`, or `\"model\"`.",
                ));
            }
        }
    } else {
        check_allowed_keys(
            obj,
            &[
                "id",
                "target_id",
                "fingerprint",
                "frames",
                "ladder",
                "item",
                "take",
                "read",
                "type",
                "required",
                "clean",
                "identifies",
            ],
            path,
            issues,
        );
        match obj.get("target_id") {
            Some(Value::String(_)) => {}
            _ => {
                let mut p = path.to_vec();
                p.push("target_id".to_owned());
                issues.push(StepListIssue::new(
                    p,
                    "Invalid elementField target_id: expected string (tg_*).",
                ));
            }
        }
    }
}

fn validate_document_semantics(
    doc: &StepListDocument,
    caps: &StepListCaps,
    issues: &mut Vec<StepListIssue>,
) {
    if doc.steps.len() > caps.max_steps {
        issues.push(StepListIssue::new(
            vec!["steps".to_owned()],
            format!(
                "Step list holds {} steps, exceeding stepList.maxSteps ({}).",
                doc.steps.len(),
                caps.max_steps
            ),
        ));
    }

    for (idx, step) in doc.steps.iter().enumerate() {
        let base = vec!["steps".to_owned(), idx.to_string()];
        validate_step_semantics(step, &base, caps, issues);
    }

    let retry_sleep = compute_retry_sleep_seconds(doc);
    if retry_sleep > caps.max_retry_sleep_seconds_per_run {
        issues.push(StepListIssue::new(
            vec!["steps".to_owned()],
            format!(
                "Cumulative retry sleep ({retry_sleep}s) exceeds stepList.maxRetrySleepSecondsPerRun ({}s).",
                caps.max_retry_sleep_seconds_per_run
            ),
        ));
    }

    if let Some(seeds) = &doc.seeds {
        if seeds.is_empty() {
            issues.push(StepListIssue::new(
                vec!["seeds".to_owned()],
                "`seeds` must contain at least one seed when present.",
            ));
        }
        for (idx, seed) in seeds.iter().enumerate() {
            let p = vec!["seeds".to_owned(), idx.to_string()];
            validate_seed(seed, &p, issues);
        }
    }

    if let Some(for_each) = &doc.for_each {
        let fe_path = vec!["for_each".to_owned(), "input".to_owned()];
        validate_input(&for_each.input, &fe_path, false, issues);

        // If `for_each.input` is referenced by any `go` action URL, it is a URL-list input and MUST declare domains.
        let fe_name = &for_each.input.name;
        let used_as_go_url = doc.steps.iter().any(|step| {
            let step_acts = step.actions.iter().flatten();
            let ws_acts = step
                .when_shows
                .iter()
                .flatten()
                .flat_map(|r| r.actions.iter());
            step_acts.chain(ws_acts).any(|action| match &action.kind {
                PageActionKind::Go { url, .. } => {
                    placeholder_names_in(url).iter().any(|n| n == fe_name)
                }
                _ => false,
            })
        });

        match &for_each.input.spec {
            StepListInputSpec::List {
                domains,
                default,
                examples,
                ..
            } => {
                match default {
                    Some(items) if !items.is_empty() && items.len() <= MAX_LISTED_ITEMS => {}
                    _ => {
                        let mut p = fe_path.clone();
                        p.push("default".to_owned());
                        issues.push(StepListIssue::new(
                            p,
                            "`for_each.input.default` must have between 1 and 1000 items.",
                        ));
                    }
                }
                if used_as_go_url {
                    match domains {
                        Some(doms) if !doms.is_empty() => {
                            if let Some(items) = default {
                                for (i, url) in items.iter().enumerate() {
                                    if !host_matches_domains(url, doms) {
                                        let mut p = fe_path.clone();
                                        p.extend(["default".to_owned(), i.to_string()]);
                                        issues.push(StepListIssue::new(
                                            p,
                                            format!(
                                                "For-each URL must stay within declared domains ({}).",
                                                doms.join(", ")
                                            ),
                                        ));
                                    }
                                }
                            }
                            if let Some(exs) = examples {
                                for (ex_idx, ex) in exs.iter().enumerate() {
                                    for (i, url) in ex.iter().enumerate() {
                                        if !host_matches_domains(url, doms) {
                                            let mut p = fe_path.clone();
                                            p.extend([
                                                "examples".to_owned(),
                                                ex_idx.to_string(),
                                                i.to_string(),
                                            ]);
                                            issues.push(StepListIssue::new(
                                                p,
                                                format!(
                                                    "For-each example URL must stay within declared domains ({}).",
                                                    doms.join(", ")
                                                ),
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                        _ => {
                            let mut p = fe_path.clone();
                            p.push("domains".to_owned());
                            issues.push(StepListIssue::new(
                                p,
                                format!(
                                    "For-each input \"{fe_name}\" is used as a navigation URL and must declare allowed domains."
                                ),
                            ));
                        }
                    }
                } else if let Some(doms) = domains
                    && !doms.is_empty()
                    && let Some(items) = default
                {
                    for (i, url) in items.iter().enumerate() {
                        if !host_matches_domains(url, doms) {
                            let mut p = fe_path.clone();
                            p.extend(["default".to_owned(), i.to_string()]);
                            issues.push(StepListIssue::new(
                                p,
                                format!(
                                    "For-each URL must stay within declared domains ({}).",
                                    doms.join(", ")
                                ),
                            ));
                        }
                    }
                }
            }
            _ => {
                let mut p = fe_path;
                p.push("type".to_owned());
                issues.push(StepListIssue::new(
                    p,
                    "`for_each.input` must be a `list` input.",
                ));
            }
        }
    }
}

fn validate_seed(seed: &Seed, path: &[String], issues: &mut Vec<StepListIssue>) {
    match seed {
        Seed::Url { url, label, .. } => {
            if !is_http_url(url) {
                let mut p = path.to_vec();
                p.push("url".to_owned());
                issues.push(StepListIssue::new(
                    p,
                    "Seed `url` must be an http:// or https:// URL.",
                ));
            }
            if !is_valid_step_name(label) {
                let mut p = path.to_vec();
                p.push("label".to_owned());
                issues.push(StepListIssue::new(p, "Invalid seed step `label`."));
            }
        }
        Seed::Input { input, label } => {
            if !is_valid_step_name(label) {
                let mut p = path.to_vec();
                p.push("label".to_owned());
                issues.push(StepListIssue::new(p, "Invalid seed step `label`."));
            }
            let mut p = path.to_vec();
            p.push("input".to_owned());
            if !matches!(input.spec, StepListInputSpec::List { .. }) {
                issues.push(StepListIssue::new(
                    p,
                    "Seed input must be a URL-list input (`type: \"list\"`).",
                ));
                return;
            }
            validate_input(input, &p, true, issues);
        }
        Seed::Sitemap { sitemap, rules } => {
            if !is_http_url(sitemap) || sitemap.chars().count() > 2_000 {
                let mut p = path.to_vec();
                p.push("sitemap".to_owned());
                issues.push(StepListIssue::new(
                    p,
                    "Sitemap seed must be an http:// or https:// URL up to 2000 characters.",
                ));
            }
            if rules.is_empty() || rules.len() > MAX_SITEMAP_RULES {
                let mut p = path.to_vec();
                p.push("rules".to_owned());
                issues.push(StepListIssue::new(
                    p,
                    format!("Sitemap `rules` must contain 1..={MAX_SITEMAP_RULES} rules."),
                ));
            }
            for (idx, rule) in rules.iter().enumerate() {
                if !is_valid_step_name(&rule.label) {
                    let mut p = path.to_vec();
                    p.extend(["rules".to_owned(), idx.to_string(), "label".to_owned()]);
                    issues.push(StepListIssue::new(p, "Invalid sitemap rule `label`."));
                }
                if rule.pattern.chars().count() > 2_000 {
                    let mut p = path.to_vec();
                    p.extend(["rules".to_owned(), idx.to_string(), "pattern".to_owned()]);
                    issues.push(StepListIssue::new(
                        p,
                        "Sitemap rule pattern exceeds 2000 characters.",
                    ));
                } else if let Err(err) = check_re2_pattern(&rule.pattern) {
                    let mut p = path.to_vec();
                    p.extend(["rules".to_owned(), idx.to_string(), "pattern".to_owned()]);
                    issues.push(StepListIssue::new(p, err));
                }
            }
        }
    }
}

fn validate_step_semantics(
    step: &Step,
    base: &[String],
    caps: &StepListCaps,
    issues: &mut Vec<StepListIssue>,
) {
    if !is_valid_step_name(&step.name) {
        let mut p = base.to_vec();
        p.push("name".to_owned());
        issues.push(StepListIssue::new(
            p,
            format!("Invalid step name \"{}\".", step.name),
        ));
    }

    if let Some(actions) = &step.actions {
        if actions.len() > caps.max_actions_per_step {
            let mut p = base.to_vec();
            p.push("do".to_owned());
            issues.push(StepListIssue::new(
                p,
                format!(
                    "Step \"{}\" holds {} actions, exceeding stepList.maxActionsPerStep ({}).",
                    step.name,
                    actions.len(),
                    caps.max_actions_per_step
                ),
            ));
        }
        for (idx, action) in actions.iter().enumerate() {
            let mut p = base.to_vec();
            p.extend(["do".to_owned(), idx.to_string()]);
            validate_action(action, &p, issues);
        }
    }

    if let Some(cond) = &step.only_if {
        let mut p = base.to_vec();
        p.push("only_if".to_owned());
        validate_condition(cond, &p, issues);
    }

    if let Some(policy) = &step.on_error {
        let mut p = base.to_vec();
        p.push("on_error".to_owned());
        validate_error_policy(policy, &p, issues);
    }

    if let Some(rules) = &step.when_shows {
        if rules.len() > MAX_WHEN_SHOWS {
            let mut p = base.to_vec();
            p.push("when_shows".to_owned());
            issues.push(StepListIssue::new(
                p,
                format!("`when_shows` may contain at most {MAX_WHEN_SHOWS} rules."),
            ));
        }
        for (idx, rule) in rules.iter().enumerate() {
            let mut p = base.to_vec();
            p.extend(["when_shows".to_owned(), idx.to_string()]);
            validate_interruption_rule(rule, &p, issues);
        }
    }

    if let Some(sign_in) = &step.sign_in {
        let mut p = base.to_vec();
        p.push("sign_in".to_owned());
        validate_sign_in(sign_in, &p, issues);
    }

    if let Some(files) = &step.files {
        if files.len() > MAX_KEPT_FILES {
            let mut p = base.to_vec();
            p.push("files".to_owned());
            issues.push(StepListIssue::new(
                p,
                format!("`files` may contain at most {MAX_KEPT_FILES} entries."),
            ));
        }
        for (idx, file) in files.iter().enumerate() {
            let mut p = base.to_vec();
            p.extend(["files".to_owned(), idx.to_string()]);
            validate_kept_file(file, &p, issues);
        }
    }

    if let Some(follows) = &step.follow {
        if follows.len() > MAX_FOLLOW_RULES {
            let mut p = base.to_vec();
            p.push("follow".to_owned());
            issues.push(StepListIssue::new(
                p,
                format!("`follow` may contain at most {MAX_FOLLOW_RULES} rules."),
            ));
        }
        for (idx, rule) in follows.iter().enumerate() {
            let mut rp = base.to_vec();
            rp.extend(["follow".to_owned(), idx.to_string()]);
            if rule.links.is_empty() || rule.links.chars().count() > 2_000 {
                let mut p = rp.clone();
                p.push("links".to_owned());
                issues.push(StepListIssue::new(
                    p,
                    "`follow.links` must be a non-empty selector up to 2000 characters.",
                ));
            }
            if !is_valid_step_name(&rule.label) {
                let mut p = rp.clone();
                p.push("label".to_owned());
                issues.push(StepListIssue::new(p, "Invalid `follow.label`."));
            }
            if let Some(limit) = rule.limit
                && limit < 1
            {
                let mut p = rp.clone();
                p.push("limit".to_owned());
                issues.push(StepListIssue::new(p, "`follow.limit` must be >= 1."));
            }
            if let Some(inc) = &rule.include {
                let mut p = rp.clone();
                p.push("include".to_owned());
                validate_url_patterns(inc, &p, issues);
            }
            if let Some(exc) = &rule.exclude {
                let mut p = rp.clone();
                p.push("exclude".to_owned());
                validate_url_patterns(exc, &p, issues);
            }
            if let Some(carry) = &rule.carry {
                let mut p = rp.clone();
                p.push("carry".to_owned());
                if carry.len() > MAX_CARRY_FIELDS {
                    issues.push(StepListIssue::new(
                        p.clone(),
                        format!("`follow.carry` may list at most {MAX_CARRY_FIELDS} fields."),
                    ));
                }
                let mut seen = HashSet::new();
                for (c_idx, name) in carry.iter().enumerate() {
                    if name.is_empty() || name.chars().count() > 64 {
                        let mut cp = p.clone();
                        cp.push(c_idx.to_string());
                        issues.push(StepListIssue::new(
                            cp,
                            "Carry field name must be 1..=64 characters.",
                        ));
                    }
                    if !seen.insert(name.as_str()) {
                        issues.push(StepListIssue::new(
                            p.clone(),
                            format!("Duplicate field \"{name}\" in `follow.carry`."),
                        ));
                    }
                }
            }
        }
    }

    if let Some(pag) = &step.paginate {
        let mut p = base.to_vec();
        p.push("paginate".to_owned());
        validate_pagination(pag, &p, caps, issues);
    }

    if let Some(extracts) = &step.extract {
        if extracts.len() > caps.max_extracts_per_step {
            let mut p = base.to_vec();
            p.push("extract".to_owned());
            issues.push(StepListIssue::new(
                p,
                format!(
                    "Step \"{}\" holds {} extracts, exceeding stepList.maxExtractsPerStep ({}).",
                    step.name,
                    extracts.len(),
                    caps.max_extracts_per_step
                ),
            ));
        }
        let mut total_fields = 0usize;
        for (e_idx, extract) in extracts.iter().enumerate() {
            let mut ep = base.to_vec();
            ep.extend(["extract".to_owned(), e_idx.to_string()]);
            if !is_valid_step_name(&extract.dataset) {
                let mut p = ep.clone();
                p.push("dataset".to_owned());
                issues.push(StepListIssue::new(p, "Invalid `extract.dataset` name."));
            }
            if let Some(fields) = &extract.fields {
                total_fields += fields.len();
                for (field_name, field) in fields {
                    let mut fp = ep.clone();
                    fp.extend(["fields".to_owned(), field_name.clone()]);
                    if field_name.is_empty() || field_name.chars().count() > 200 {
                        issues.push(StepListIssue::new(
                            fp.clone(),
                            "Extracted field name must be 1..=200 characters.",
                        ));
                    }
                    validate_declared_field(field, &fp, issues);
                }
            }
        }
        if total_fields > caps.max_extracts_per_step {
            let mut p = base.to_vec();
            p.push("extract".to_owned());
            issues.push(StepListIssue::new(
                p,
                format!(
                    "Step \"{}\" extracts {total_fields} fields, exceeding stepList.maxExtractsPerStep ({}).",
                    step.name, caps.max_extracts_per_step
                ),
            ));
        }
    }
}

fn validate_url_patterns(patterns: &[String], path: &[String], issues: &mut Vec<StepListIssue>) {
    if patterns.len() > MAX_URL_PATTERNS {
        issues.push(StepListIssue::new(
            path.to_vec(),
            format!("URL patterns list may hold at most {MAX_URL_PATTERNS} patterns."),
        ));
    }
    for (idx, pat) in patterns.iter().enumerate() {
        let mut p = path.to_vec();
        p.push(idx.to_string());
        if pat.chars().count() > 2_000 {
            issues.push(StepListIssue::new(
                p,
                "URL pattern exceeds 2000 characters.",
            ));
        } else if let Err(err) = check_re2_pattern(pat) {
            issues.push(StepListIssue::new(p, err));
        }
    }
}

fn validate_error_policy(policy: &ErrorPolicy, path: &[String], issues: &mut Vec<StepListIssue>) {
    if policy.retries > MAX_RETRIES {
        let mut p = path.to_vec();
        p.push("retries".to_owned());
        issues.push(StepListIssue::new(
            p,
            format!("`on_error.retries` must be at most {MAX_RETRIES}."),
        ));
    }
    if policy.every > MAX_RETRY_EVERY_SECONDS {
        let mut p = path.to_vec();
        p.push("every".to_owned());
        issues.push(StepListIssue::new(
            p,
            format!("`on_error.every` must be at most {MAX_RETRY_EVERY_SECONDS} seconds."),
        ));
    }
}

fn validate_locator(loc: &Locator, path: &[String], issues: &mut Vec<StepListIssue>) {
    match loc {
        Locator::Role { role, name } => {
            if role.is_empty() || role.chars().count() > 64 {
                let mut p = path.to_vec();
                p.push("role".to_owned());
                issues.push(StepListIssue::new(
                    p,
                    "Role locator `role` must be 1..=64 characters.",
                ));
            }
            if name.chars().count() > 2_000 {
                let mut p = path.to_vec();
                p.push("name".to_owned());
                issues.push(StepListIssue::new(
                    p,
                    "Role locator `name` must be at most 2000 characters.",
                ));
            }
        }
        Locator::TestId { value } | Locator::Css { value } | Locator::Xpath { value } => {
            if value.is_empty() || value.chars().count() > 2_000 {
                let mut p = path.to_vec();
                p.push("value".to_owned());
                issues.push(StepListIssue::new(
                    p,
                    "Locator `value` must be 1..=2000 characters.",
                ));
            }
        }
    }
}

fn validate_fingerprint(fp: &TargetFingerprint, path: &[String], issues: &mut Vec<StepListIssue>) {
    if fp.kind.is_empty() || fp.kind.chars().count() > 100 {
        let mut p = path.to_vec();
        p.push("kind".to_owned());
        issues.push(StepListIssue::new(
            p,
            "Target fingerprint `kind` must be 1..=100 characters.",
        ));
    }
    if let Some(label) = &fp.label
        && label.chars().count() > 500
    {
        let mut p = path.to_vec();
        p.push("label".to_owned());
        issues.push(StepListIssue::new(
            p,
            "Target fingerprint `label` must be at most 500 characters.",
        ));
    }
    if let Some(text) = &fp.text
        && text.chars().count() > 2_000
    {
        let mut p = path.to_vec();
        p.push("text".to_owned());
        issues.push(StepListIssue::new(
            p,
            "Target fingerprint `text` must be at most 2000 characters.",
        ));
    }
}

fn validate_target_common(
    frames: &[Locator],
    ladder: &[Locator],
    item_locator: Option<&Locator>,
    fingerprint: Option<&TargetFingerprint>,
    path: &[String],
    issues: &mut Vec<StepListIssue>,
) {
    if frames.len() > MAX_FRAMES {
        let mut p = path.to_vec();
        p.push("frames".to_owned());
        issues.push(StepListIssue::new(
            p,
            format!("`frames` may contain at most {MAX_FRAMES} locators."),
        ));
    }
    for (idx, frame) in frames.iter().enumerate() {
        let mut p = path.to_vec();
        p.extend(["frames".to_owned(), idx.to_string()]);
        validate_locator(frame, &p, issues);
    }

    if ladder.is_empty() || ladder.len() > MAX_LADDER_RUNGS {
        let mut p = path.to_vec();
        p.push("ladder".to_owned());
        issues.push(StepListIssue::new(
            p,
            format!("`ladder` must contain 1..={MAX_LADDER_RUNGS} locators."),
        ));
    }
    for (idx, rung) in ladder.iter().enumerate() {
        let mut p = path.to_vec();
        p.extend(["ladder".to_owned(), idx.to_string()]);
        validate_locator(rung, &p, issues);
    }

    if let Some(loc) = item_locator {
        let mut p = path.to_vec();
        p.extend(["item".to_owned(), "locator".to_owned()]);
        validate_locator(loc, &p, issues);
    }

    if let Some(fp) = fingerprint {
        let mut p = path.to_vec();
        p.push("fingerprint".to_owned());
        validate_fingerprint(fp, &p, issues);
    }
}

fn validate_action_target(target: &ActionTarget, path: &[String], issues: &mut Vec<StepListIssue>) {
    validate_target_common(
        &target.frames,
        &target.ladder,
        target.item.as_ref().map(|i| &i.locator),
        target.fingerprint.as_ref(),
        path,
        issues,
    );
}

fn validate_condition(cond: &StepCondition, path: &[String], issues: &mut Vec<StepListIssue>) {
    match cond {
        StepCondition::There { target } | StepCondition::Visible { target } => {
            let mut p = path.to_vec();
            p.push("target".to_owned());
            validate_action_target(target, &p, issues);
        }
        StepCondition::TextContains { target, text } => {
            if let Some(t) = target {
                let mut p = path.to_vec();
                p.push("target".to_owned());
                validate_action_target(t, &p, issues);
            }
            if text.is_empty() || text.chars().count() > 500 {
                let mut p = path.to_vec();
                p.push("text".to_owned());
                issues.push(StepListIssue::new(
                    p,
                    "`text contains` text must be 1..=500 characters.",
                ));
            }
        }
        StepCondition::UrlMatches { matches } => {
            if matches.is_empty() || matches.chars().count() > 2_000 {
                let mut p = path.to_vec();
                p.push("matches".to_owned());
                issues.push(StepListIssue::new(
                    p,
                    "`url matches` pattern must be 1..=2000 characters.",
                ));
            }
        }
        StepCondition::SignedIn {} => {}
    }
}

fn validate_interruption_rule(
    rule: &InterruptionRule,
    path: &[String],
    issues: &mut Vec<StepListIssue>,
) {
    let mut sp = path.to_vec();
    sp.push("shows".to_owned());
    validate_action_target(&rule.shows, &sp, issues);

    if rule.actions.is_empty() || rule.actions.len() > MAX_INTERRUPTION_ACTIONS {
        let mut p = path.to_vec();
        p.push("do".to_owned());
        issues.push(StepListIssue::new(
            p,
            format!("Interruption rule `do` must contain 1..={MAX_INTERRUPTION_ACTIONS} actions."),
        ));
    }
    for (idx, action) in rule.actions.iter().enumerate() {
        let mut p = path.to_vec();
        p.extend(["do".to_owned(), idx.to_string()]);
        validate_action(action, &p, issues);
    }
}

fn validate_sign_in(sign_in: &SignInStep, path: &[String], issues: &mut Vec<StepListIssue>) {
    if !is_http_url(&sign_in.page) || sign_in.page.chars().count() > 2_000 {
        let mut p = path.to_vec();
        p.push("page".to_owned());
        issues.push(StepListIssue::new(
            p,
            "`sign_in.page` must be an http:// or https:// URL up to 2000 characters.",
        ));
    }
    if let Some(check) = &sign_in.check {
        let mut tp = path.to_vec();
        tp.extend(["check".to_owned(), "target".to_owned()]);
        validate_action_target(&check.target, &tp, issues);
        if let Some(contains) = &check.contains
            && (contains.is_empty() || contains.chars().count() > 2_000)
        {
            let mut p = path.to_vec();
            p.extend(["check".to_owned(), "contains".to_owned()]);
            issues.push(StepListIssue::new(
                p,
                "`sign_in.check.contains` must be 1..=2000 characters.",
            ));
        }
    }
    if let Some(keep) = &sign_in.keep
        && !is_valid_input_name(keep)
    {
        let mut p = path.to_vec();
        p.push("keep".to_owned());
        issues.push(StepListIssue::new(
            p,
            "Invalid `sign_in.keep` saved identity name.",
        ));
    }
    if let CodesTo::CodeSource { source } = &sign_in.codes
        && (source.is_empty() || source.chars().count() > 100)
    {
        let mut p = path.to_vec();
        p.extend(["codes".to_owned(), "source".to_owned()]);
        issues.push(StepListIssue::new(
            p,
            "`sign_in.codes.source` must be 1..=100 characters.",
        ));
    }
}

fn validate_kept_file(file: &KeptFile, path: &[String], issues: &mut Vec<StepListIssue>) {
    match file {
        KeptFile::Screenshot { name, of } => {
            if name.len() > 64 || !is_valid_step_name(name) {
                let mut p = path.to_vec();
                p.push("name".to_owned());
                issues.push(StepListIssue::new(p, "Invalid screenshot `name`."));
            }
            if let Some(target) = of {
                let mut p = path.to_vec();
                p.push("of".to_owned());
                validate_action_target(target, &p, issues);
            }
        }
        KeptFile::Pdf { name } => {
            if name.len() > 64 || !is_valid_step_name(name) {
                let mut p = path.to_vec();
                p.push("name".to_owned());
                issues.push(StepListIssue::new(p, "Invalid PDF `name`."));
            }
        }
        KeptFile::Download { name } => {
            if name.is_empty() || name.chars().count() > 2_000 {
                let mut p = path.to_vec();
                p.push("name".to_owned());
                issues.push(StepListIssue::new(
                    p,
                    "Download `name` must be 1..=2000 characters.",
                ));
            }
        }
    }
}

fn validate_action(action: &PageAction, path: &[String], issues: &mut Vec<StepListIssue>) {
    if let Some(eff) = action.effect
        && !eff
    {
        let mut p = path.to_vec();
        p.push("effect".to_owned());
        issues.push(StepListIssue::new(p, "`effect` must be `true` when set."));
    }
    if let Some(cond) = &action.only_if {
        let mut p = path.to_vec();
        p.push("only_if".to_owned());
        validate_condition(cond, &p, issues);
    }
    if let Some(policy) = &action.on_error {
        let mut p = path.to_vec();
        p.push("on_error".to_owned());
        validate_error_policy(policy, &p, issues);
    }

    let typed_value: Option<&str> = match &action.kind {
        PageActionKind::Go { url, .. } => {
            if url.is_empty() || url.chars().count() > 2_000 {
                let mut p = path.to_vec();
                p.push("url".to_owned());
                issues.push(StepListIssue::new(
                    p,
                    "`go.url` must be 1..=2000 characters.",
                ));
            }
            Some(url.as_str())
        }
        PageActionKind::SwitchTab { .. } => None,
        PageActionKind::Click { target } | PageActionKind::Hover { target } => {
            let mut p = path.to_vec();
            p.push("target".to_owned());
            validate_action_target(target, &p, issues);
            None
        }
        PageActionKind::Fill { target, value, .. } => {
            let mut p = path.to_vec();
            p.push("target".to_owned());
            validate_action_target(target, &p, issues);
            if value.chars().count() > 2_000 {
                let mut vp = path.to_vec();
                vp.push("value".to_owned());
                issues.push(StepListIssue::new(
                    vp,
                    "`fill.value` must be at most 2000 characters.",
                ));
            }
            Some(value.as_str())
        }
        PageActionKind::Choose { target, option, .. } => {
            let mut p = path.to_vec();
            p.push("target".to_owned());
            validate_action_target(target, &p, issues);
            if option.is_empty() || option.chars().count() > 2_000 {
                let mut op = path.to_vec();
                op.push("option".to_owned());
                issues.push(StepListIssue::new(
                    op,
                    "`choose.option` must be 1..=2000 characters.",
                ));
            }
            Some(option.as_str())
        }
        PageActionKind::Press { key, target } => {
            if key.is_empty() || key.chars().count() > 50 {
                let mut kp = path.to_vec();
                kp.push("key".to_owned());
                issues.push(StepListIssue::new(
                    kp,
                    "`press.key` must be 1..=50 characters.",
                ));
            }
            if let Some(t) = target {
                let mut tp = path.to_vec();
                tp.push("target".to_owned());
                validate_action_target(t, &tp, issues);
            }
            None
        }
        PageActionKind::Check { target, .. } => {
            let mut p = path.to_vec();
            p.push("target".to_owned());
            validate_action_target(target, &p, issues);
            None
        }
        PageActionKind::Upload { target, file } => {
            let mut p = path.to_vec();
            p.push("target".to_owned());
            validate_action_target(target, &p, issues);
            if file.is_empty() || file.chars().count() > 200 {
                let mut fp = path.to_vec();
                fp.push("file".to_owned());
                issues.push(StepListIssue::new(
                    fp,
                    "`upload.file` must be 1..=200 characters.",
                ));
            }
            None
        }
        PageActionKind::Download { target, name } => {
            let mut p = path.to_vec();
            p.push("target".to_owned());
            validate_action_target(target, &p, issues);
            if name.is_empty() || name.chars().count() > 200 {
                let mut np = path.to_vec();
                np.push("name".to_owned());
                issues.push(StepListIssue::new(
                    np,
                    "`download.name` must be 1..=200 characters.",
                ));
            }
            None
        }
        PageActionKind::Dialog { text, .. } => {
            if let Some(t) = text
                && t.chars().count() > 2_000
            {
                let mut tp = path.to_vec();
                tp.push("text".to_owned());
                issues.push(StepListIssue::new(
                    tp,
                    "`dialog.text` must be at most 2000 characters.",
                ));
            }
            text.as_deref()
        }
        PageActionKind::WaitForElement { target, .. } => {
            let mut p = path.to_vec();
            p.push("target".to_owned());
            validate_action_target(target, &p, issues);
            None
        }
        PageActionKind::WaitForUrl { matches } | PageActionKind::WaitForResponse { matches } => {
            if matches.is_empty() || matches.chars().count() > 2_000 {
                let mut mp = path.to_vec();
                mp.push("matches".to_owned());
                issues.push(StepListIssue::new(
                    mp,
                    "`matches` must be 1..=2000 characters.",
                ));
            }
            None
        }
        PageActionKind::Expect { target, contains } => {
            let mut p = path.to_vec();
            p.push("target".to_owned());
            validate_action_target(target, &p, issues);
            if let Some(c) = contains
                && c.chars().count() > 2_000
            {
                let mut cp = path.to_vec();
                cp.push("contains".to_owned());
                issues.push(StepListIssue::new(
                    cp,
                    "`expect.contains` must be at most 2000 characters.",
                ));
            }
            None
        }
        PageActionKind::Ask { question } => {
            if question.is_empty() || question.chars().count() > 500 {
                let mut qp = path.to_vec();
                qp.push("question".to_owned());
                issues.push(StepListIssue::new(
                    qp,
                    "`ask.question` must be 1..=500 characters.",
                ));
            }
            None
        }
    };

    if let Some(input) = action.declared_input() {
        let mut inp_path = path.to_vec();
        inp_path.push("input".to_owned());
        let is_go = matches!(action.kind, PageActionKind::Go { .. });
        validate_input(input, &inp_path, is_go, issues);

        let placeholder = placeholder_of(&input.name);
        let holds = if input.is_secret() {
            matches!(action.kind, PageActionKind::Fill { .. })
                && typed_value == Some(placeholder.as_str())
        } else {
            typed_value.is_some_and(|v| v.contains(&placeholder))
        };
        if !holds {
            let msg = if input.is_secret() {
                format!("A Secret is typed into a field whole, as {placeholder}.")
            } else {
                format!("The input is typed here as {placeholder}.")
            };
            issues.push(StepListIssue::new(inp_path, msg));
        }
    }
}

fn validate_domains_list(domains: &[String], path: &[String], issues: &mut Vec<StepListIssue>) {
    if domains.is_empty() || domains.len() > MAX_DOMAINS {
        issues.push(StepListIssue::new(
            path.to_vec(),
            format!("`domains` must contain 1..={MAX_DOMAINS} host names."),
        ));
    }
    for (idx, host) in domains.iter().enumerate() {
        if !is_valid_host(host) {
            let mut p = path.to_vec();
            p.push(idx.to_string());
            issues.push(StepListIssue::new(
                p,
                format!("Invalid domain host name \"{host}\"."),
            ));
        }
    }
}

fn validate_input(
    input: &StepListInput,
    path: &[String],
    require_list_domains: bool,
    issues: &mut Vec<StepListIssue>,
) {
    if !is_valid_field_name(&input.name) {
        let mut p = path.to_vec();
        p.push("name".to_owned());
        issues.push(StepListIssue::new(
            p,
            format!("Invalid input name \"{}\".", input.name),
        ));
    }
    let label = input.label();
    if label.is_empty() || label.chars().count() > LONGEST_LABEL {
        let mut p = path.to_vec();
        p.push("label".to_owned());
        issues.push(StepListIssue::new(
            p,
            format!("Input `label` must be 1..={LONGEST_LABEL} characters."),
        ));
    }
    if let Some(desc) = input.description()
        && (desc.is_empty() || desc.chars().count() > LONGEST_DESCRIPTION)
    {
        let mut p = path.to_vec();
        p.push("description".to_owned());
        issues.push(StepListIssue::new(
            p,
            format!("Input `description` must be 1..={LONGEST_DESCRIPTION} characters."),
        ));
    }

    match &input.spec {
        StepListInputSpec::Text {
            default,
            examples,
            max_length,
            ..
        } => {
            if let Some(ml) = max_length
                && (*ml == 0 || *ml as usize > LONGEST_TEXT)
            {
                let mut p = path.to_vec();
                p.push("max_length".to_owned());
                issues.push(StepListIssue::new(
                    p,
                    format!("`max_length` must be 1..={LONGEST_TEXT}."),
                ));
            }
            let effective_max = max_length.map_or(LONGEST_TEXT, |m| m as usize);
            if let Some(d) = default
                && d.chars().count() > effective_max
            {
                let mut p = path.to_vec();
                p.push("default".to_owned());
                issues.push(StepListIssue::new(
                    p,
                    format!("{label} takes at most {effective_max} characters."),
                ));
            }
            if let Some(exs) = examples {
                if exs.len() > MAX_EXAMPLES {
                    let mut p = path.to_vec();
                    p.push("examples".to_owned());
                    issues.push(StepListIssue::new(
                        p,
                        format!("`examples` may hold at most {MAX_EXAMPLES} items."),
                    ));
                }
                for (idx, ex) in exs.iter().enumerate() {
                    if ex.chars().count() > effective_max {
                        let mut p = path.to_vec();
                        p.extend(["examples".to_owned(), idx.to_string()]);
                        issues.push(StepListIssue::new(
                            p,
                            format!("{label} takes at most {effective_max} characters."),
                        ));
                    }
                }
            }
        }
        StepListInputSpec::Url {
            domains,
            default,
            examples,
            ..
        } => {
            let mut dp = path.to_vec();
            dp.push("domains".to_owned());
            validate_domains_list(domains, &dp, issues);
            if !domains.is_empty() {
                if let Some(d) = default {
                    if !is_http_url(d) {
                        let mut p = path.to_vec();
                        p.push("default".to_owned());
                        issues.push(StepListIssue::new(
                            p,
                            format!("{label} takes an http or https address."),
                        ));
                    } else if !host_matches_domains(d, domains) {
                        let mut p = path.to_vec();
                        p.push("default".to_owned());
                        issues.push(StepListIssue::new(
                            p,
                            format!("{label} only allows addresses on {}.", domains.join(", ")),
                        ));
                    }
                }
                if let Some(exs) = examples {
                    if exs.len() > MAX_EXAMPLES {
                        let mut p = path.to_vec();
                        p.push("examples".to_owned());
                        issues.push(StepListIssue::new(
                            p,
                            format!("`examples` may hold at most {MAX_EXAMPLES} items."),
                        ));
                    }
                    for (idx, ex) in exs.iter().enumerate() {
                        if !is_http_url(ex) || !host_matches_domains(ex, domains) {
                            let mut p = path.to_vec();
                            p.extend(["examples".to_owned(), idx.to_string()]);
                            issues.push(StepListIssue::new(
                                p,
                                format!("{label} only allows addresses on {}.", domains.join(", ")),
                            ));
                        }
                    }
                }
            }
        }
        StepListInputSpec::Integer {
            default,
            examples,
            minimum,
            maximum,
            ..
        } => {
            for (k, v) in [("minimum", minimum), ("maximum", maximum)] {
                if let Some(n) = v
                    && !(MIN_SAFE_JSON_INT..=MAX_SAFE_JSON_INT).contains(n)
                {
                    let mut p = path.to_vec();
                    p.push(k.to_owned());
                    issues.push(StepListIssue::new(
                        p,
                        format!("`{k}` is outside safe JSON integer bounds."),
                    ));
                }
            }
            if let (Some(lo), Some(hi)) = (minimum, maximum)
                && lo > hi
            {
                let mut p = path.to_vec();
                p.push("minimum".to_owned());
                issues.push(StepListIssue::new(p, "`minimum` cannot exceed `maximum`."));
            }
            let check_int = |val: i64, p: Vec<String>, issues: &mut Vec<StepListIssue>| {
                if !(MIN_SAFE_JSON_INT..=MAX_SAFE_JSON_INT).contains(&val) {
                    issues.push(StepListIssue::new(
                        p,
                        "Integer is outside safe JSON integer bounds.",
                    ));
                    return;
                }
                if minimum.is_some_and(|lo| val < lo) || maximum.is_some_and(|hi| val > hi) {
                    issues.push(StepListIssue::new(
                        p,
                        format!("{label} is outside declared minimum/maximum bounds."),
                    ));
                }
            };
            if let Some(d) = default {
                let mut p = path.to_vec();
                p.push("default".to_owned());
                check_int(*d, p, issues);
            }
            if let Some(exs) = examples {
                if exs.len() > MAX_EXAMPLES {
                    let mut p = path.to_vec();
                    p.push("examples".to_owned());
                    issues.push(StepListIssue::new(
                        p,
                        format!("`examples` may hold at most {MAX_EXAMPLES} items."),
                    ));
                }
                for (idx, ex) in exs.iter().enumerate() {
                    let mut p = path.to_vec();
                    p.extend(["examples".to_owned(), idx.to_string()]);
                    check_int(*ex, p, issues);
                }
            }
        }
        StepListInputSpec::Number {
            default,
            examples,
            minimum,
            maximum,
            ..
        } => {
            if let (Some(lo), Some(hi)) = (minimum, maximum)
                && lo > hi
            {
                let mut p = path.to_vec();
                p.push("minimum".to_owned());
                issues.push(StepListIssue::new(p, "`minimum` cannot exceed `maximum`."));
            }
            let check_num = |val: f64, p: Vec<String>, issues: &mut Vec<StepListIssue>| {
                if !val.is_finite() {
                    issues.push(StepListIssue::new(p, "Number must be finite."));
                    return;
                }
                if minimum.is_some_and(|lo| val < lo) || maximum.is_some_and(|hi| val > hi) {
                    issues.push(StepListIssue::new(
                        p,
                        format!("{label} is outside declared minimum/maximum bounds."),
                    ));
                }
            };
            if let Some(d) = default {
                let mut p = path.to_vec();
                p.push("default".to_owned());
                check_num(*d, p, issues);
            }
            if let Some(exs) = examples {
                if exs.len() > MAX_EXAMPLES {
                    let mut p = path.to_vec();
                    p.push("examples".to_owned());
                    issues.push(StepListIssue::new(
                        p,
                        format!("`examples` may hold at most {MAX_EXAMPLES} items."),
                    ));
                }
                for (idx, ex) in exs.iter().enumerate() {
                    let mut p = path.to_vec();
                    p.extend(["examples".to_owned(), idx.to_string()]);
                    check_num(*ex, p, issues);
                }
            }
        }
        StepListInputSpec::Boolean { .. } => {}
        StepListInputSpec::Choice {
            choices,
            default,
            examples,
            ..
        } => {
            if choices.is_empty() || choices.len() > MAX_CHOICES {
                let mut p = path.to_vec();
                p.push("choices".to_owned());
                issues.push(StepListIssue::new(
                    p,
                    format!("`choices` must contain 1..={MAX_CHOICES} options."),
                ));
            }
            for (idx, c) in choices.iter().enumerate() {
                if c.is_empty() || c.chars().count() > 100 {
                    let mut p = path.to_vec();
                    p.extend(["choices".to_owned(), idx.to_string()]);
                    issues.push(StepListIssue::new(
                        p,
                        "Choice option must be 1..=100 characters.",
                    ));
                }
            }
            if let Some(d) = default
                && !choices.contains(d)
            {
                let mut p = path.to_vec();
                p.push("default".to_owned());
                issues.push(StepListIssue::new(
                    p,
                    format!("{label} takes one of {}.", choices.join(", ")),
                ));
            }
            if let Some(exs) = examples {
                if exs.len() > MAX_EXAMPLES {
                    let mut p = path.to_vec();
                    p.push("examples".to_owned());
                    issues.push(StepListIssue::new(
                        p,
                        format!("`examples` may hold at most {MAX_EXAMPLES} items."),
                    ));
                }
                for (idx, ex) in exs.iter().enumerate() {
                    if !choices.contains(ex) {
                        let mut p = path.to_vec();
                        p.extend(["examples".to_owned(), idx.to_string()]);
                        issues.push(StepListIssue::new(
                            p,
                            format!("{label} takes one of {}.", choices.join(", ")),
                        ));
                    }
                }
            }
        }
        StepListInputSpec::List {
            domains,
            default,
            examples,
            ..
        } => {
            if require_list_domains {
                match domains {
                    Some(doms) if !doms.is_empty() => {
                        let mut dp = path.to_vec();
                        dp.push("domains".to_owned());
                        validate_domains_list(doms, &dp, issues);
                    }
                    _ => {
                        let mut dp = path.to_vec();
                        dp.push("domains".to_owned());
                        issues.push(StepListIssue::new(
                            dp,
                            "A URL-list input in steps.json must declare non-empty allowed domains.",
                        ));
                    }
                }
            } else if let Some(doms) = domains {
                let mut dp = path.to_vec();
                dp.push("domains".to_owned());
                validate_domains_list(doms, &dp, issues);
            }
            if let Some(items) = default {
                if items.len() > MAX_LISTED_ITEMS {
                    let mut p = path.to_vec();
                    p.push("default".to_owned());
                    issues.push(StepListIssue::new(
                        p,
                        format!("List `default` may hold at most {MAX_LISTED_ITEMS} items."),
                    ));
                }
                for (idx, item) in items.iter().enumerate() {
                    if item.chars().count() > LONGEST_TEXT {
                        let mut p = path.to_vec();
                        p.extend(["default".to_owned(), idx.to_string()]);
                        issues.push(StepListIssue::new(
                            p,
                            format!("List item exceeds {LONGEST_TEXT} characters."),
                        ));
                    }
                    if let Some(doms) = domains
                        && !doms.is_empty()
                        && !host_matches_domains(item, doms)
                    {
                        let mut p = path.to_vec();
                        p.extend(["default".to_owned(), idx.to_string()]);
                        issues.push(StepListIssue::new(
                            p,
                            format!(
                                "{label} only allows http or https addresses on {}.",
                                doms.join(", ")
                            ),
                        ));
                    }
                }
            }
            if let Some(exs) = examples {
                if exs.len() > MAX_EXAMPLES {
                    let mut p = path.to_vec();
                    p.push("examples".to_owned());
                    issues.push(StepListIssue::new(
                        p,
                        format!("`examples` may hold at most {MAX_EXAMPLES} items."),
                    ));
                }
                for (ex_idx, ex) in exs.iter().enumerate() {
                    if ex.len() > MAX_LIST_EXAMPLE_ITEMS {
                        let mut p = path.to_vec();
                        p.extend(["examples".to_owned(), ex_idx.to_string()]);
                        issues.push(StepListIssue::new(
                            p,
                            format!(
                                "List example may hold at most {MAX_LIST_EXAMPLE_ITEMS} items."
                            ),
                        ));
                    }
                    for (idx, item) in ex.iter().enumerate() {
                        if item.chars().count() > LONGEST_TEXT {
                            let mut p = path.to_vec();
                            p.extend(["examples".to_owned(), ex_idx.to_string(), idx.to_string()]);
                            issues.push(StepListIssue::new(
                                p,
                                format!("List item exceeds {LONGEST_TEXT} characters."),
                            ));
                        }
                        if let Some(doms) = domains
                            && !doms.is_empty()
                            && !host_matches_domains(item, doms)
                        {
                            let mut p = path.to_vec();
                            p.extend(["examples".to_owned(), ex_idx.to_string(), idx.to_string()]);
                            issues.push(StepListIssue::new(
                                p,
                                format!(
                                    "{label} only allows http or https addresses on {}.",
                                    doms.join(", ")
                                ),
                            ));
                        }
                    }
                }
            }
        }
        StepListInputSpec::Secret { domains, .. } => {
            let mut dp = path.to_vec();
            dp.push("domains".to_owned());
            validate_domains_list(domains, &dp, issues);
        }
        StepListInputSpec::SecretValue { max_length, .. } => {
            if let Some(ml) = max_length
                && (*ml == 0 || *ml as usize > LONGEST_TEXT)
            {
                let mut p = path.to_vec();
                p.push("max_length".to_owned());
                issues.push(StepListIssue::new(
                    p,
                    format!("`max_length` must be 1..={LONGEST_TEXT}."),
                ));
            }
        }
    }
}

fn validate_pagination(
    pag: &Pagination,
    path: &[String],
    caps: &StepListCaps,
    issues: &mut Vec<StepListIssue>,
) {
    let cap = pag.cap();
    if cap < 1 || cap > caps.max_page_cap {
        let mut p = path.to_vec();
        p.push("cap".to_owned());
        issues.push(StepListIssue::new(
            p,
            format!(
                "Page cap {cap} exceeds stepList.maxPageCap ({}).",
                caps.max_page_cap
            ),
        ));
    }

    match pag {
        Pagination::NextLink { links, .. } | Pagination::PageNumbers { links, .. } => {
            if links.is_empty() || links.chars().count() > 2_000 {
                let mut p = path.to_vec();
                p.push("links".to_owned());
                issues.push(StepListIssue::new(
                    p,
                    "`paginate.links` must be 1..=2000 characters.",
                ));
            }
        }
        Pagination::LoadMore { button, .. } => {
            if button.is_empty() || button.chars().count() > 2_000 {
                let mut p = path.to_vec();
                p.push("button".to_owned());
                issues.push(StepListIssue::new(
                    p,
                    "`paginate.button` must be 1..=2000 characters.",
                ));
            }
        }
        Pagination::InfiniteScroll { .. } => {}
        Pagination::DataApiPage { url, items, .. } => {
            validate_data_api_url(url, Some("{page}"), path, issues);
            validate_data_path_field(items, "items", path, issues);
        }
        Pagination::DataApiOffset {
            url, size, items, ..
        } => {
            validate_data_api_url(url, Some("{offset}"), path, issues);
            if *size < 1 || *size > MAX_DATA_API_SIZE {
                let mut p = path.to_vec();
                p.push("size".to_owned());
                issues.push(StepListIssue::new(
                    p,
                    format!("Data API `size` must be 1..={MAX_DATA_API_SIZE}."),
                ));
            }
            validate_data_path_field(items, "items", path, issues);
        }
        Pagination::DataApiCursor {
            url, cursor, items, ..
        } => {
            validate_data_api_url(url, Some("{cursor}"), path, issues);
            validate_data_path_field(cursor, "cursor", path, issues);
            validate_data_path_field(items, "items", path, issues);
        }
        Pagination::DataApiNextAddress {
            url, next, items, ..
        } => {
            validate_data_api_url(url, None, path, issues);
            validate_data_path_field(next, "next", path, issues);
            validate_data_path_field(items, "items", path, issues);
        }
    }
}

fn validate_data_api_url(
    url: &str,
    required_placeholder: Option<&str>,
    path: &[String],
    issues: &mut Vec<StepListIssue>,
) {
    let mut p = path.to_vec();
    p.push("url".to_owned());
    if url.is_empty()
        || url.chars().count() > 2_000
        || !(url.starts_with("http://") || url.starts_with("https://"))
    {
        issues.push(StepListIssue::new(
            p,
            "Data API `url` must start with http:// or https:// and be at most 2000 characters.",
        ));
        return;
    }
    if let Some(hole) = required_placeholder
        && !url.contains(hole)
    {
        issues.push(StepListIssue::new(
            p,
            format!("Data API `url` must contain `{hole}`."),
        ));
    }
}

fn validate_data_path_field(
    value: &str,
    field: &str,
    path: &[String],
    issues: &mut Vec<StepListIssue>,
) {
    if !is_valid_data_path(value) {
        let mut p = path.to_vec();
        p.push(field.to_owned());
        issues.push(StepListIssue::new(
            p,
            format!("Invalid data path \"{value}\"."),
        ));
    }
}

fn validate_declared_field(
    field: &DeclaredField,
    path: &[String],
    issues: &mut Vec<StepListIssue>,
) {
    let clean = field.clean();
    if clean.len() > MAX_CLEAN_STEPS {
        let mut p = path.to_vec();
        p.push("clean".to_owned());
        issues.push(StepListIssue::new(
            p,
            format!("`clean` may contain at most {MAX_CLEAN_STEPS} steps."),
        ));
    }
    for (idx, step) in clean.iter().enumerate() {
        let mut p = path.to_vec();
        p.extend(["clean".to_owned(), idx.to_string()]);
        match step {
            CleanStep::Trim {}
            | CleanStep::CollapseSpaces {}
            | CleanStep::Number { .. }
            | CleanStep::Date { .. } => {}
            CleanStep::Replace { find, with } => {
                if find.is_empty() || find.chars().count() > 2_000 {
                    let mut fp = p.clone();
                    fp.push("find".to_owned());
                    issues.push(StepListIssue::new(
                        fp,
                        "`replace.find` must be 1..=2000 characters.",
                    ));
                }
                if with.chars().count() > 2_000 {
                    let mut wp = p;
                    wp.push("with".to_owned());
                    issues.push(StepListIssue::new(
                        wp,
                        "`replace.with` must be at most 2000 characters.",
                    ));
                }
            }
            CleanStep::KeepMatch { pattern } => {
                let mut pp = p;
                pp.push("pattern".to_owned());
                if pattern.chars().count() > 2_000 {
                    issues.push(StepListIssue::new(
                        pp,
                        "`keep match.pattern` must be at most 2000 characters.",
                    ));
                } else if let Err(err) = check_re2_pattern(pattern) {
                    issues.push(StepListIssue::new(pp, err));
                }
            }
        }
    }

    match field {
        DeclaredField::Element(ef) => {
            validate_target_common(
                &ef.frames,
                &ef.ladder,
                ef.item.as_ref().map(|i| &i.locator),
                ef.fingerprint.as_ref(),
                path,
                issues,
            );
            if let FieldRead::Attribute { name } = &ef.read
                && (name.is_empty() || name.chars().count() > 200)
            {
                let mut p = path.to_vec();
                p.extend(["read".to_owned(), "name".to_owned()]);
                issues.push(StepListIssue::new(
                    p,
                    "Attribute `name` must be 1..=200 characters.",
                ));
            }
            if let Some(take) = &ef.take {
                let mut tp = path.to_vec();
                tp.push("take".to_owned());
                match take {
                    FieldTake::All {} => {}
                    FieldTake::First { n, .. } | FieldTake::Nth { n } => {
                        if *n < 1 || *n > MAX_PLACE {
                            tp.push("n".to_owned());
                            issues.push(StepListIssue::new(
                                tp,
                                format!("`take.n` must be 1..={MAX_PLACE}."),
                            ));
                        }
                    }
                    FieldTake::Range { from, to } => {
                        if *from < 1 || *from > MAX_PLACE || *to < 1 || *to > MAX_PLACE {
                            issues.push(StepListIssue::new(
                                tp.clone(),
                                format!("`take` range endpoints must be 1..={MAX_PLACE}."),
                            ));
                        }
                        if from > to {
                            issues.push(StepListIssue::new(
                                tp,
                                "A range ends at or after its start.",
                            ));
                        }
                    }
                    FieldTake::Filter { contains } => {
                        if contains.is_empty() || contains.chars().count() > 200 {
                            tp.push("contains".to_owned());
                            issues.push(StepListIssue::new(
                                tp,
                                "`take.contains` must be 1..=200 characters.",
                            ));
                        }
                    }
                }
            }
        }
        DeclaredField::Context(cf) => match &cf.kind {
            ContextFieldKind::Url {} => {}
            ContextFieldKind::Data {
                source,
                path: dpath,
            } => {
                validate_data_path_field(dpath, "path", path, issues);
                match source {
                    DataSource::Metadata {} | DataSource::JsonLd {} => {}
                    DataSource::Script { id } => {
                        if id.is_empty() || id.chars().count() > 200 {
                            let mut p = path.to_vec();
                            p.extend(["source".to_owned(), "id".to_owned()]);
                            issues.push(StepListIssue::new(
                                p,
                                "Data source script `id` must be 1..=200 characters.",
                            ));
                        }
                    }
                    DataSource::Response { url } => {
                        if Url::parse(url).is_err() || url.chars().count() > 2_000 {
                            let mut p = path.to_vec();
                            p.extend(["source".to_owned(), "url".to_owned()]);
                            issues.push(StepListIssue::new(
                                p,
                                "Data source response `url` must be a valid URI up to 2000 characters.",
                            ));
                        }
                    }
                }
            }
            ContextFieldKind::Model {
                instruction,
                model,
                per_run,
            } => {
                let trimmed = instruction.trim();
                if trimmed.is_empty() || trimmed.chars().count() > 2_000 {
                    let mut p = path.to_vec();
                    p.push("instruction".to_owned());
                    issues.push(StepListIssue::new(
                        p,
                        "Model field `instruction` must be 1..=2000 non-whitespace characters.",
                    ));
                }
                if !is_valid_model_id(model) {
                    let mut p = path.to_vec();
                    p.push("model".to_owned());
                    issues.push(StepListIssue::new(
                        p,
                        "Model field `model` must match `provider/model`.",
                    ));
                }
                if let Some(cost) = per_run
                    && *cost > MAX_MICRO_EUROS
                {
                    let mut p = path.to_vec();
                    p.push("per_run".to_owned());
                    issues.push(StepListIssue::new(
                        p,
                        format!("`per_run` must be 0..={MAX_MICRO_EUROS}."),
                    ));
                }
            }
        },
    }
}
