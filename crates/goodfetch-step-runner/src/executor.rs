use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use goodfetch_protocol::catalog::Product as ProtoProduct;
use goodfetch_protocol::download::{DownloadId, DownloadSaveAsParams};
use goodfetch_protocol::effect::{
    EffectAttempt, EffectCloseParams, EffectClosed, EffectOpenParams, EffectOpened, EffectOutcome,
};
use goodfetch_protocol::egress::EGRESS_ALLOWED_DOMAINS;
use goodfetch_protocol::events::EventsSubscribeParams;
use goodfetch_protocol::foxhound::crawl::{
    CrawlRequestHandleParams, CrawlRequestHandled, CrawlStartParams, HANDLER_FAILED,
    LabelDeclaration,
};
use goodfetch_protocol::foxhound::dataset::{CrawlRequestPushParams, DatasetDeclaration};
use goodfetch_protocol::foxhound::frontier::{
    CrawlRequestEnqueueParams, CrawlRequestLinksParams, HttpMethod, LinkPattern, RequestSeed,
    Seed as ProtoSeed, Seeds as ProtoSeeds, SitemapRule as ProtoSitemapRule, SitemapSeed,
};
use goodfetch_protocol::foxhound::record::RecordData;
use goodfetch_protocol::jsonrpc::RequestId;
use goodfetch_protocol::page::dialog::{
    DialogAcceptParams, DialogDismissParams, DialogHandleParams, DialogHandled, PageOnDialogParams,
};
use goodfetch_protocol::page::events::{PageEventName, PageOnParams, ResponseBodyParams};
use goodfetch_protocol::page::functions::{LocatorScrollCollectParams, ScrollCollected, World};
use goodfetch_protocol::page::input::KeyboardPressParams;
use goodfetch_protocol::page::pause::PagePauseParams;
use goodfetch_protocol::page::read::{
    FieldLocator, FieldTransform, ListField, PageField, PageReadParams, RowsField, UnreadReason,
    ValueField,
};
use goodfetch_protocol::page::recovery::{
    SessionLoginHandleParams, SessionLoginHandled, SessionOnLoginParams,
};
use goodfetch_protocol::page::route::UrlMatcher;
use goodfetch_protocol::page::session::{
    NewSessionPageParams, NewSessionParams, SaveIdentityParams, SessionParams,
};
use goodfetch_protocol::page::session_pages::{SessionEventName, SessionOnParams};
use goodfetch_protocol::page::waits::{
    ElementState, LocatorWaitForParams, WaitForExchangeParams, WaitForUrlParams,
};
use goodfetch_protocol::page::{
    ClickParams, FillParams, GotoParams, Locator as ProtoLocator, LocatorBy, LocatorQueryParams,
    LocatorStep, LocatorText, PageId, PageResponse, PressParams, SessionId,
};
use goodfetch_protocol::run::{RunFinishParams, RunId, RunStartParams, Tags};
use goodfetch_protocol::secrets::SecretResolved;
use goodfetch_protocol::secrets::placeholders::{BoundPlaceholder, SECRETS_PLACEHOLDERS};
use goodfetch_step_format::{
    ActionSeveral, ActionTarget, CodesTo, ContextFieldKind, DeclaredField, DialogAnswer,
    ElementField, ErrorPolicy, ErrorThen, Extract, FieldRead, FieldType, FollowRule,
    InterruptionRule, KeptFile, Locator, PageAction, PageActionKind, Pagination, Seed, SignInStep,
    Step, StepCondition, StepFetchTier, StepListInput, StepListInputSpec, StepListProduct,
    SwitchTabTarget, WaitElementState, derive_step_list_inputs, host_matches_domains,
    is_valid_step_name, placeholder_names_in,
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;
use url::Url;

use crate::clean::{
    apply_clean_pipeline, apply_field_several, apply_field_take, extract_json_data_path,
};
use crate::compile::{CompiledStepList, scope_run_counters};
use crate::error::{DriftFailure, STEP_RUNNER_VERSION, StepRunnerError, TransportError};
use crate::quality::{QualityReport, QualitySession};
use crate::transport::{ProtocolClient, ProtocolEvent, ProtocolTransport, SubscriptionHandle};

/// Internal Foxhound label prefix reserved for data-API pagination crawl requests.
const DATA_API_LABEL_PREFIX: &str = "__gf_data_api_";

/// Bounded wait for a `page.download` event after clicking a download target.
const DOWNLOAD_EVENT_WAIT_TIMEOUT: Duration = Duration::from_secs(30);

/// Runtime inputs and execution options passed to `StepRunner::execute`.
#[derive(Debug, Default)]
pub struct StepRunInput {
    pub inputs: Map<String, Value>,
    pub secrets: BTreeMap<String, SecretString>,
    pub storage_dir: Option<PathBuf>,
    pub run_id: Option<String>,
    pub timeout_ms: Option<u64>,
    /// When `true`, skips retry backoff sleeps (for fast deterministic tests). Default `false`.
    pub skip_retry_sleep: bool,
}

/// Counted-work execution counters observed during `StepRunner::execute`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionCounters {
    pub manifest_reads_during_run: u64,
    pub schema_compiles_during_run: u64,
    pub regex_compiles_during_run: u64,
    pub gateway_or_db_calls_during_run: u64,
    pub page_reads: u64,
    pub extraction_steps_executed: u64,
    pub max_page_reads_per_extraction_step: u64,
    pub actions_executed: u64,
    pub rows_observed: u64,
}

/// Structured Run report returned by `StepRunner::execute`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepListRunReport {
    pub step_runner_version: String,
    pub product: StepListProduct,
    pub run_id: String,
    pub allowed_domains: Vec<String>,
    pub items_processed: u64,
    pub rows_emitted: u64,
    pub pages_fetched: u64,
    pub effects_performed: u64,
    pub effects_skipped_from_journal: u64,
    pub downloads_saved: Vec<String>,
    pub quality: QualityReport,
    pub emitted_rows: Vec<Value>,
    pub counters: ExecutionCounters,
}

#[derive(Debug, Clone)]
struct ForEachItem {
    index: usize,
    value: String,
    key: String,
}

#[derive(Debug, Clone)]
struct ResolvedInputs {
    values: HashMap<String, Value>,
    secret_names: HashSet<String>,
    secret_domains: HashMap<String, Vec<String>>,
    secret_values: HashMap<String, SecretString>,
    for_each_name: Option<String>,
    for_each_items: Vec<ForEachItem>,
}

#[derive(Debug, Clone)]
struct ArmedDialogPolicy {
    answer: DialogAnswer,
    prompt_text: Option<String>,
}

#[derive(Debug, Clone)]
struct LoginReplaySpec {
    step_id: String,
    step_name: String,
    actions: Vec<PageAction>,
    codes: CodesTo,
    resolved: ResolvedInputs,
    allowed_domains: Vec<String>,
}

#[derive(Default)]
struct InteractiveState {
    secrets: BTreeMap<String, SecretString>,
    dialog_policies: HashMap<String, ArmedDialogPolicy>,
    deferred_dialogs: VecDeque<(RequestId, DialogHandleParams)>,
    login_replay: Option<LoginReplaySpec>,
    deferred_logins: VecDeque<(RequestId, SessionLoginHandleParams)>,
}

struct ActiveRunState<'a> {
    compiled: &'a CompiledStepList,
    run_input: &'a StepRunInput,
    resolved: ResolvedInputs,
    run_id: RunId,
    session_id: SessionId,
    page_id: PageId,
    open_pages: Vec<PageId>,
    current_url: String,
    current_url_by_page: HashMap<String, String>,
    signed_in: bool,
    dialog_armed_pages: HashSet<String>,
    popup_armed_pages: HashSet<String>,
    login_armed_sessions: HashSet<String>,
    subscriptions: Vec<SubscriptionHandle>,
    interactive: Arc<Mutex<InteractiveState>>,
    page_event_rx: mpsc::Receiver<ProtocolEvent>,
    buffered_page_events: VecDeque<ProtocolEvent>,
    attempt: Option<EffectAttempt>,
    carried: Map<String, Value>,
    active_item: Option<ForEachItem>,
    current_step_page_count: u64,
    take_totals: HashMap<String, usize>,
    dataset_row_seq: HashMap<String, u64>,
    created_dataset_dirs: HashSet<String>,
    quality: QualitySession<'a>,
    emitted_rows: Vec<Value>,
    downloads_saved: Vec<String>,
    next_download_seq: u64,
    items_processed: u64,
    pages_fetched: u64,
    effects_performed: u64,
    effects_skipped_from_journal: u64,
    counters: ExecutionCounters,
}

impl ActiveRunState<'_> {
    fn set_current_url(&mut self, url: String) {
        self.current_url_by_page
            .insert(self.page_id.0.clone(), url.clone());
        self.current_url = url;
    }

    fn switch_to_page(&mut self, page_id: PageId) {
        let next_url = self
            .current_url_by_page
            .get(&page_id.0)
            .cloned()
            .unwrap_or_default();
        self.page_id = page_id;
        self.current_url = next_url;
    }

    fn drain_ready_page_events(&mut self) {
        while let Ok(ev) = self.page_event_rx.try_recv() {
            self.buffered_page_events.push_back(ev);
        }
    }

    fn take_buffered_page_events<F>(&mut self, mut predicate: F) -> Vec<ProtocolEvent>
    where
        F: FnMut(&ProtocolEvent) -> bool,
    {
        self.drain_ready_page_events();
        let mut matched = Vec::new();
        let mut kept = VecDeque::with_capacity(self.buffered_page_events.len());
        while let Some(ev) = self.buffered_page_events.pop_front() {
            if predicate(&ev) {
                matched.push(ev);
            } else {
                kept.push_back(ev);
            }
        }
        self.buffered_page_events = kept;
        matched
    }
}

/// Strict native-ops step-list executor over `goodfetch-protocol`.
pub struct StepRunner;

impl StepRunner {
    /// Executes a pre-compiled `CompiledStepList` over `transport` with zero page JS injection,
    /// zero per-action/per-row schema or regex compilations, and strict domain egress enforcement.
    pub async fn execute<T: ProtocolTransport + ?Sized>(
        compiled: &CompiledStepList,
        run_input: StepRunInput,
        transport: &T,
    ) -> Result<StepListRunReport, StepRunnerError> {
        let (res, work_counters) = scope_run_counters(async move {
            let resolved = resolve_inputs(compiled, &run_input)?;
            let client = ProtocolClient::new(transport);

            match compiled.product {
                StepListProduct::Collie => {
                    execute_collie(compiled, &run_input, resolved, client).await
                }
                StepListProduct::Foxhound => {
                    execute_foxhound(compiled, &run_input, resolved, client).await
                }
            }
        })
        .await;

        let mut report = res?;
        report.counters.manifest_reads_during_run =
            work_counters.manifest_reads.load(Ordering::Relaxed);
        report.counters.schema_compiles_during_run =
            work_counters.schema_compiles.load(Ordering::Relaxed);
        report.counters.regex_compiles_during_run =
            work_counters.regex_compiles.load(Ordering::Relaxed);
        report.counters.gateway_or_db_calls_during_run =
            work_counters.gateway_or_db_calls.load(Ordering::Relaxed);
        Ok(report)
    }
}

/// Validates that `raw_url` is an `http`/`https` URL with no userinfo whose host is permitted by
/// `allowed_domains`.
pub fn check_egress_url(raw_url: &str, allowed_domains: &[String]) -> Result<Url, StepRunnerError> {
    let parsed = Url::parse(raw_url).map_err(|_| StepRunnerError::EgressRefused {
        url: raw_url.to_owned(),
        allowed_domains: allowed_domains.to_vec(),
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(StepRunnerError::EgressRefused {
            url: raw_url.to_owned(),
            allowed_domains: allowed_domains.to_vec(),
        });
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(StepRunnerError::EgressRefused {
            url: raw_url.to_owned(),
            allowed_domains: allowed_domains.to_vec(),
        });
    }
    if parsed.host_str().is_none()
        || allowed_domains.is_empty()
        || !host_matches_domains(raw_url, allowed_domains)
    {
        return Err(StepRunnerError::EgressRefused {
            url: raw_url.to_owned(),
            allowed_domains: allowed_domains.to_vec(),
        });
    }
    Ok(parsed)
}

fn check_response_egress(
    resp: &PageResponse,
    allowed_domains: &[String],
) -> Result<(), StepRunnerError> {
    for hop in &resp.redirect_chain {
        check_egress_url(&hop.url, allowed_domains)?;
    }
    check_egress_url(&resp.url, allowed_domains)?;
    Ok(())
}

/// Builds a deterministic Effect journal key in 1..=255 Unicode scalar values.
pub fn build_effect_key(step_id: &str, action_id: &str, item_key: &str) -> String {
    let raw = format!("{step_id}:{action_id}:{item_key}");
    if raw.chars().count() <= 255 {
        raw
    } else {
        raw.chars().take(255).collect()
    }
}

fn resolve_inputs(
    compiled: &CompiledStepList,
    run_input: &StepRunInput,
) -> Result<ResolvedInputs, StepRunnerError> {
    let declared = derive_step_list_inputs(&compiled.document);
    let mut values: HashMap<String, Value> = HashMap::new();
    let mut secret_names: HashSet<String> = HashSet::new();
    let mut secret_domains: HashMap<String, Vec<String>> = HashMap::new();
    let mut secret_values: HashMap<String, SecretString> = HashMap::new();

    for input in &declared {
        match &input.spec {
            StepListInputSpec::Secret { domains, .. } => {
                secret_names.insert(input.name.clone());
                secret_domains.insert(input.name.clone(), domains.clone());
                continue;
            }
            StepListInputSpec::SecretValue { max_length, .. } => {
                let supplied = run_input.inputs.get(&input.name);
                match supplied {
                    Some(Value::String(raw)) => {
                        if let Some(limit) = max_length
                            && raw.chars().count() > *limit as usize
                        {
                            return Err(StepRunnerError::InvalidInput {
                                name: input.name.clone(),
                                message: format!(
                                    "secret_value input exceeds maximum length of {limit} characters"
                                ),
                            });
                        }
                        secret_values.insert(input.name.clone(), SecretString::from(raw.clone()));
                    }
                    Some(_) => {
                        return Err(StepRunnerError::InvalidInput {
                            name: input.name.clone(),
                            message: "secret_value input must be a string".to_owned(),
                        });
                    }
                    None => {
                        if input.required() {
                            return Err(StepRunnerError::MissingInput {
                                name: input.name.clone(),
                            });
                        }
                    }
                }
                continue;
            }
            _ => {}
        }

        let supplied = run_input.inputs.get(&input.name).cloned();
        let resolved_val = match supplied {
            Some(v) => Some(v),
            None => default_value_of(input),
        };

        let Some(val) = resolved_val else {
            if input.required() {
                return Err(StepRunnerError::MissingInput {
                    name: input.name.clone(),
                });
            }
            continue;
        };

        validate_runtime_input_value(input, &val, &compiled.allowed_domains)?;
        values.insert(input.name.clone(), val);
    }

    // Also capture any derived stored secret placeholder names referenced outside typed inputs.
    for sec in &compiled.derived_secrets {
        if !secret_values.contains_key(sec) {
            secret_names.insert(sec.clone());
        }
    }

    // Preserve extra caller-provided non-secret inputs (never copying stored Secrets or SecretValues).
    for (k, v) in &run_input.inputs {
        if !secret_names.contains(k) && !secret_values.contains_key(k) {
            values.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }

    let (for_each_name, for_each_items) = if let Some(fe) = &compiled.document.for_each {
        let name = fe.input.name.clone();
        let list_val = values
            .get(&name)
            .cloned()
            .ok_or_else(|| StepRunnerError::MissingInput { name: name.clone() })?;
        let arr = list_val
            .as_array()
            .ok_or_else(|| StepRunnerError::InvalidInput {
                name: name.clone(),
                message: "for_each input must be a JSON array".to_owned(),
            })?;
        let mut items = Vec::with_capacity(arr.len());
        for (idx, item) in arr.iter().enumerate() {
            let text = value_to_substitution_string(item).ok_or_else(|| {
                StepRunnerError::InvalidInput {
                    name: name.clone(),
                    message: format!("for_each item at index {idx} must be a string or scalar"),
                }
            })?;
            if let Some(domains) = fe.input.domains()
                && !domains.is_empty()
            {
                check_egress_url(&text, domains)?;
                check_egress_url(&text, &compiled.allowed_domains)?;
            }
            items.push(ForEachItem {
                index: idx,
                key: format!("item-{idx}:{text}"),
                value: text,
            });
        }
        (Some(name), items)
    } else {
        (None, Vec::new())
    };

    Ok(ResolvedInputs {
        values,
        secret_names,
        secret_domains,
        secret_values,
        for_each_name,
        for_each_items,
    })
}

fn default_value_of(input: &StepListInput) -> Option<Value> {
    match &input.spec {
        StepListInputSpec::Text { default, .. }
        | StepListInputSpec::Url { default, .. }
        | StepListInputSpec::Choice { default, .. } => default.clone().map(Value::String),
        StepListInputSpec::Integer { default, .. } => default.map(|n| Value::Number(n.into())),
        StepListInputSpec::Number { default, .. } => default
            .and_then(serde_json::Number::from_f64)
            .map(Value::Number),
        StepListInputSpec::Boolean { default, .. } => default.map(Value::Bool),
        StepListInputSpec::List { default, .. } => default
            .clone()
            .map(|list| Value::Array(list.into_iter().map(Value::String).collect())),
        StepListInputSpec::Secret { .. } | StepListInputSpec::SecretValue { .. } => None,
    }
}

fn validate_runtime_input_value(
    input: &StepListInput,
    val: &Value,
    allowed_domains: &[String],
) -> Result<(), StepRunnerError> {
    match &input.spec {
        StepListInputSpec::Url { domains, .. } => {
            let s = val.as_str().ok_or_else(|| StepRunnerError::InvalidInput {
                name: input.name.clone(),
                message: "URL input must be a string".to_owned(),
            })?;
            check_egress_url(s, domains)?;
            check_egress_url(s, allowed_domains)?;
        }
        StepListInputSpec::List { domains, .. } => {
            let arr = val
                .as_array()
                .ok_or_else(|| StepRunnerError::InvalidInput {
                    name: input.name.clone(),
                    message: "list input must be a JSON array".to_owned(),
                })?;
            if let Some(doms) = domains
                && !doms.is_empty()
            {
                for item in arr {
                    let s = item.as_str().ok_or_else(|| StepRunnerError::InvalidInput {
                        name: input.name.clone(),
                        message: "URL list item must be a string".to_owned(),
                    })?;
                    check_egress_url(s, doms)?;
                    check_egress_url(s, allowed_domains)?;
                }
            }
        }
        StepListInputSpec::Choice { choices, .. } => {
            let s = val.as_str().ok_or_else(|| StepRunnerError::InvalidInput {
                name: input.name.clone(),
                message: "choice input must be a string".to_owned(),
            })?;
            if !choices.iter().any(|c| c == s) {
                return Err(StepRunnerError::InvalidInput {
                    name: input.name.clone(),
                    message: format!("value `{s}` is not one of the allowed choices"),
                });
            }
        }
        _ => {}
    }
    Ok(())
}

fn value_to_substitution_string(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Single-pass span-based placeholder substitution (immune to second-order placeholder injection
/// and strictly refusing any stored `Secret` placeholder name).
fn substitute_placeholders(
    template: &str,
    resolved: &ResolvedInputs,
    active_item: Option<&ForEachItem>,
) -> Result<String, StepRunnerError> {
    if !template.contains('%') {
        return Ok(template.to_owned());
    }
    let bytes = template.as_bytes();
    let mut out = String::with_capacity(template.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'%'
            && let Some((name, next_idx)) = scan_placeholder_span(template, i)
        {
            if resolved.secret_names.contains(name) {
                return Err(StepRunnerError::InvalidInput {
                    name: name.to_owned(),
                    message: "stored secret cannot be substituted into plain text; bind it to a whole-field fill".to_owned(),
                });
            }
            if resolved.for_each_name.as_deref() == Some(name) {
                let item_val = active_item.map(|it| it.value.as_str()).ok_or_else(|| {
                    StepRunnerError::MissingInput {
                        name: name.to_owned(),
                    }
                })?;
                out.push_str(item_val);
            } else if let Some(secret_val) = resolved.secret_values.get(name) {
                out.push_str(secret_val.expose_secret());
            } else if let Some(val) = resolved.values.get(name) {
                let replacement = value_to_substitution_string(val).ok_or_else(|| {
                    StepRunnerError::InvalidInput {
                        name: name.to_owned(),
                        message: "placeholder value must be scalar".to_owned(),
                    }
                })?;
                out.push_str(&replacement);
            } else {
                return Err(StepRunnerError::MissingInput {
                    name: name.to_owned(),
                });
            }
            i = next_idx;
            continue;
        }
        if let Some(ch) = template[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    Ok(out)
}

/// Scans a `%<name>%` placeholder starting at byte `start` (`bytes[start] == b'%'`), skipping
/// URL percent-encoding sequences (`%XX` where XX are hex digits without a valid field-name
/// placeholder). Returns `(name, end_exclusive)` on match.
fn scan_placeholder_span(text: &str, start: usize) -> Option<(&str, usize)> {
    let bytes = text.as_bytes();
    let name_start = start + 1;
    if name_start >= bytes.len() || !bytes[name_start].is_ascii_lowercase() {
        return None;
    }
    let mut j = name_start + 1;
    while j < bytes.len()
        && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_')
        && (j - name_start) <= 64
    {
        j += 1;
    }
    if j < bytes.len() && bytes[j] == b'%' {
        let name = &text[name_start..j];
        // Verify this exact span is recognized by canonical `placeholder_names_in` (respecting
        // URL percent-encoding rules).
        let token = &text[start..=j];
        if placeholder_names_in(token).iter().any(|n| n == name) {
            return Some((name, j + 1));
        }
    }
    None
}

/// Reduces a host (e.g. `portal.example.com`) to the registrable domain accepted by
/// `goodfetch-protocol`'s `secrets.placeholders` (`BoundPlaceholder::read`), preserving exact
/// engine PSL parity without adding extra dependencies.
fn registrable_domain_for_placeholder(host: &str) -> Option<String> {
    let lower = host.trim().to_ascii_lowercase();
    let trimmed = lower.strip_suffix('.').unwrap_or(&lower);
    if trimmed.is_empty() {
        return None;
    }
    let labels: Vec<&str> = trimmed.split('.').collect();
    for start in 0..labels.len() {
        let candidate = labels[start..].join(".");
        let probe = json!({
            "reference": "caller:probe",
            "domains": [candidate],
        });
        if BoundPlaceholder::read(&probe).is_ok() {
            return Some(candidate);
        }
    }
    None
}

fn build_run_settings(
    compiled: &CompiledStepList,
    run_input: &StepRunInput,
    resolved: &ResolvedInputs,
) -> Map<String, Value> {
    let mut settings = compiled.settings.clone();
    settings.insert(
        EGRESS_ALLOWED_DOMAINS.name.to_owned(),
        Value::Array(
            compiled
                .allowed_domains
                .iter()
                .cloned()
                .map(Value::String)
                .collect(),
        ),
    );

    if !run_input.secrets.is_empty() {
        let mut placeholders = Map::new();
        for secret_name in run_input.secrets.keys() {
            let source_hosts = resolved
                .secret_domains
                .get(secret_name)
                .filter(|d| !d.is_empty())
                .map(Vec::as_slice)
                .unwrap_or(&compiled.allowed_domains);
            let mut reg_domains = BTreeSet::new();
            for host in source_hosts {
                if let Some(reg) = registrable_domain_for_placeholder(host) {
                    reg_domains.insert(reg);
                }
            }
            if !reg_domains.is_empty() {
                placeholders.insert(
                    secret_name.clone(),
                    json!({
                        "reference": format!("caller:{secret_name}"),
                        "domains": reg_domains.into_iter().collect::<Vec<_>>(),
                    }),
                );
            }
        }
        if !placeholders.is_empty() {
            settings.insert(
                SECRETS_PLACEHOLDERS.name.to_owned(),
                Value::Object(placeholders),
            );
        }
    }

    settings
}

// ============================================================================
// Concurrent interactive event pump (secrets.resolve, dialog.handle, session.login)
// ============================================================================

async fn handle_dialog_request<T: ProtocolTransport + ?Sized>(
    client: ProtocolClient<'_, T>,
    request_id: RequestId,
    params: DialogHandleParams,
    policy: &ArmedDialogPolicy,
) -> Result<(), StepRunnerError> {
    match policy.answer {
        DialogAnswer::Accept => {
            let _ = client
                .dialog_accept(&DialogAcceptParams {
                    dialog_id: params.dialog_id,
                    prompt_text: policy.prompt_text.clone(),
                })
                .await?;
        }
        DialogAnswer::Dismiss => {
            let _ = client
                .dialog_dismiss(&DialogDismissParams {
                    dialog_id: params.dialog_id,
                })
                .await?;
        }
    }
    client.reply_handler(request_id, &DialogHandled {}).await?;
    Ok(())
}

async fn replay_login_actions<T: ProtocolTransport + ?Sized>(
    client: ProtocolClient<'_, T>,
    page_id: PageId,
    spec: &LoginReplaySpec,
) -> Result<(), StepRunnerError> {
    for action in &spec.actions {
        match &action.kind {
            PageActionKind::Go { url, .. } => {
                let resolved_url = substitute_placeholders(url, &spec.resolved, None)?;
                check_egress_url(&resolved_url, &spec.allowed_domains)?;
                let nav = client
                    .page_goto(&GotoParams {
                        page_id: page_id.clone(),
                        url: resolved_url,
                        wait_until: None,
                        timeout: None,
                    })
                    .await?;
                if let Some(resp) = &nav.response {
                    check_response_egress(resp, &spec.allowed_domains)?;
                }
            }
            PageActionKind::Click { target } => {
                run_target_ladder_simple(&page_id, "", &spec.step_id, target, |loc| async move {
                    client
                        .locator_click(&ClickParams {
                            locator: loc,
                            button: None,
                            click_count: None,
                            delay: None,
                            force: None,
                        })
                        .await
                        .map(|_| ())
                })
                .await?;
            }
            PageActionKind::Fill {
                target,
                value,
                input,
            } => {
                let secret_name = detect_secret_binding(value, input.as_ref(), &spec.resolved);
                let fill_value = if secret_name.is_some() {
                    value.clone()
                } else {
                    substitute_placeholders(value, &spec.resolved, None)?
                };
                run_target_ladder_simple(&page_id, "", &spec.step_id, target, |loc| {
                    let v = fill_value.clone();
                    let s = secret_name.clone();
                    async move {
                        client
                            .locator_fill(&FillParams {
                                locator: loc,
                                value: v,
                                secret: s,
                                force: None,
                            })
                            .await
                            .map(|_| ())
                    }
                })
                .await?;
            }
            PageActionKind::Press { key, target } => {
                if let Some(target) = target {
                    run_target_ladder_simple(&page_id, "", &spec.step_id, target, |loc| {
                        let k = key.clone();
                        async move {
                            client
                                .locator_press(&PressParams {
                                    locator: loc,
                                    key: k,
                                    delay: None,
                                    force: None,
                                })
                                .await
                                .map(|_| ())
                        }
                    })
                    .await?;
                } else {
                    let _ = client
                        .page_keyboard_press(&KeyboardPressParams {
                            page_id: page_id.clone(),
                            key: key.clone(),
                            delay: None,
                        })
                        .await?;
                }
            }
            PageActionKind::WaitForElement {
                target,
                state: wait_state,
            } => {
                let proto_state = match wait_state {
                    WaitElementState::Visible => ElementState::Visible,
                    WaitElementState::Hidden => ElementState::Hidden,
                    WaitElementState::Enabled => continue,
                };
                run_target_ladder_simple(&page_id, "", &spec.step_id, target, |loc| async move {
                    client
                        .locator_wait_for(&LocatorWaitForParams {
                            locator: loc,
                            state: Some(proto_state),
                            timeout: None,
                        })
                        .await
                        .map(|_| ())
                })
                .await?;
            }
            PageActionKind::WaitForUrl { matches } => {
                let _ = client
                    .page_wait_for_url(&WaitForUrlParams {
                        page_id: page_id.clone(),
                        url: UrlMatcher::Glob {
                            pattern: matches.clone(),
                        },
                        wait_until: None,
                        timeout: None,
                    })
                    .await?;
            }
            PageActionKind::WaitForResponse { matches } => {
                let _ = client
                    .page_wait_for_response(&WaitForExchangeParams {
                        page_id: page_id.clone(),
                        url: Some(UrlMatcher::Glob {
                            pattern: matches.clone(),
                        }),
                        timeout: None,
                    })
                    .await?;
            }
            PageActionKind::Ask { question } => {
                let _ = client
                    .page_pause(
                        &PagePauseParams {
                            page_id: page_id.clone(),
                            reason: Some(question.clone()),
                            until: None,
                            timeout: None,
                        },
                        None,
                    )
                    .await?;
            }
            _ => {}
        }
    }

    if matches!(spec.codes, CodesTo::Person {}) {
        let _ = client
            .page_pause(
                &PagePauseParams {
                    page_id,
                    reason: Some(format!(
                        "Complete sign-in verification for step `{}`",
                        spec.step_name
                    )),
                    until: None,
                    timeout: None,
                },
                None,
            )
            .await?;
    }

    Ok(())
}

async fn run_interactive_event_pump<T: ProtocolTransport + ?Sized>(
    client: ProtocolClient<'_, T>,
    interactive: Arc<Mutex<InteractiveState>>,
    crawl_tx: Option<mpsc::Sender<(RequestId, Box<CrawlRequestHandleParams>)>>,
    page_event_tx: mpsc::Sender<ProtocolEvent>,
) -> Result<(), StepRunnerError> {
    loop {
        let Some(ev) = client.next_event().await? else {
            return Ok(());
        };
        match ev {
            ProtocolEvent::SecretsResolve { request_id, params } => {
                let found = interactive
                    .lock()
                    .ok()
                    .and_then(|g| g.secrets.get(&params.name).cloned());
                match found {
                    Some(secret) => {
                        client
                            .reply_handler(
                                request_id,
                                &SecretResolved {
                                    value: secret.expose_secret().to_owned(),
                                },
                            )
                            .await?;
                    }
                    None => {
                        client
                            .reply_handler_error(
                                request_id,
                                "secret_unavailable",
                                &format!("secret `{}` was not provided", params.name),
                            )
                            .await?;
                    }
                }
            }
            ProtocolEvent::DialogHandle { request_id, params } => {
                let armed_policy = interactive
                    .lock()
                    .ok()
                    .and_then(|g| g.dialog_policies.get(&params.page_id.0).cloned());
                if let Some(policy) = armed_policy {
                    handle_dialog_request(client, request_id, params, &policy).await?;
                } else if let Ok(mut guard) = interactive.lock() {
                    guard.deferred_dialogs.push_back((request_id, params));
                }
            }
            ProtocolEvent::SessionLogin { request_id, params } => {
                let login_spec = interactive.lock().ok().and_then(|g| g.login_replay.clone());
                if let Some(spec) = login_spec {
                    match replay_login_actions(client, params.page_id, &spec).await {
                        Ok(()) => {
                            client
                                .reply_handler(request_id, &SessionLoginHandled {})
                                .await?;
                        }
                        Err(err) => {
                            let _ = client
                                .reply_handler_error(
                                    request_id,
                                    HANDLER_FAILED.name,
                                    &err.to_string(),
                                )
                                .await;
                        }
                    }
                } else if let Ok(mut guard) = interactive.lock() {
                    guard.deferred_logins.push_back((request_id, params));
                }
            }
            ProtocolEvent::CrawlRequestHandle { request_id, params } => {
                if let Some(ref tx) = crawl_tx {
                    let _ = tx.send((request_id, params)).await;
                }
            }
            other @ (ProtocolEvent::PagePopup(_)
            | ProtocolEvent::SessionPage(_)
            | ProtocolEvent::PageDownload { .. }) => {
                let _ = page_event_tx.send(other).await;
            }
        }
    }
}

// ============================================================================
// Collie execution
// ============================================================================

async fn execute_collie<T: ProtocolTransport + ?Sized>(
    compiled: &CompiledStepList,
    run_input: &StepRunInput,
    resolved: ResolvedInputs,
    client: ProtocolClient<'_, T>,
) -> Result<StepListRunReport, StepRunnerError> {
    let settings = build_run_settings(compiled, run_input, &resolved);
    let started = client
        .run_start(&RunStartParams {
            run_id: run_input.run_id.clone(),
            tags: Tags::default(),
            settings,
            project: None,
            limits: Vec::new(),
            timeout: run_input.timeout_ms.map(Some),
            plan: None,
            recording: None,
            recording_bytes: None,
            accept_plugin_change: Vec::new(),
            group_member: None,
            recipe: None,
        })
        .await?;

    let mut subscriptions = Vec::new();
    subscriptions.push(
        client
            .events_subscribe(&EventsSubscribeParams {
                after: None,
                system_info: false,
                run_id: Some(started.run_id.clone()),
            })
            .await?,
    );

    let session = client
        .run_new_session(&NewSessionParams {
            run_id: started.run_id.clone(),
            source: None,
            settings: Map::new(),
        })
        .await?;

    subscriptions.push(
        client
            .session_on(&SessionOnParams {
                session_id: session.session_id.clone(),
                event: SessionEventName::Page,
            })
            .await?,
    );

    let page = client
        .session_new_page(&NewSessionPageParams {
            session_id: session.session_id.clone(),
            settings: Map::new(),
            attempt: None,
        })
        .await?;

    let interactive = Arc::new(Mutex::new(InteractiveState {
        secrets: run_input.secrets.clone(),
        ..Default::default()
    }));
    let (page_event_tx, page_event_rx) = mpsc::channel(256);

    let mut state = ActiveRunState {
        compiled,
        run_input,
        resolved,
        run_id: started.run_id.clone(),
        session_id: session.session_id.clone(),
        page_id: page.page_id.clone(),
        open_pages: vec![page.page_id.clone()],
        current_url: String::new(),
        current_url_by_page: HashMap::new(),
        signed_in: false,
        dialog_armed_pages: HashSet::new(),
        popup_armed_pages: HashSet::new(),
        login_armed_sessions: HashSet::new(),
        subscriptions,
        interactive: Arc::clone(&interactive),
        page_event_rx,
        buffered_page_events: VecDeque::new(),
        attempt: None,
        carried: Map::new(),
        active_item: None,
        current_step_page_count: 1,
        take_totals: HashMap::new(),
        dataset_row_seq: HashMap::new(),
        created_dataset_dirs: HashSet::new(),
        quality: compiled.quality_plan.start_session(),
        emitted_rows: Vec::new(),
        downloads_saved: Vec::new(),
        next_download_seq: 1,
        items_processed: 0,
        pages_fetched: 0,
        effects_performed: 0,
        effects_skipped_from_journal: 0,
        counters: ExecutionCounters::default(),
    };

    ensure_popup_subscription(&mut state, client).await?;

    let pump_fut = run_interactive_event_pump(client, interactive, None, page_event_tx);
    let body_fut = async {
        run_collie_body(&mut state, client).await?;
        tokio::task::yield_now().await;
        Ok::<(), StepRunnerError>(())
    };

    let run_result = tokio::select! {
        biased;
        pump_res = pump_fut => match pump_res {
            Ok(()) => Ok(()),
            Err(err) => Err(err),
        },
        res = body_fut => res,
    };

    state.subscriptions.clear();
    let _ = client
        .session_close(&SessionParams {
            session_id: state.session_id.clone(),
        })
        .await;
    let _ = client
        .run_finish(
            &RunFinishParams {
                run_id: state.run_id.clone(),
                timeout: run_input.timeout_ms.map(Some),
            },
            run_input.timeout_ms.map(Duration::from_millis),
        )
        .await;

    run_result?;
    Ok(finalize_report(state))
}

async fn run_collie_body<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    client: ProtocolClient<'_, T>,
) -> Result<(), StepRunnerError> {
    if state.resolved.for_each_name.is_some() {
        let items = state.resolved.for_each_items.clone();
        for item in items {
            state.active_item = Some(item);
            state.items_processed += 1;
            for step in &state.compiled.document.steps {
                state.current_step_page_count = 1;
                execute_step_with_policy(state, step, client).await?;
            }
        }
        state.active_item = None;
    } else {
        state.items_processed = 1;
        for step in &state.compiled.document.steps {
            state.current_step_page_count = 1;
            execute_step_with_policy(state, step, client).await?;
        }
    }
    Ok(())
}

// ============================================================================
// Foxhound execution (concurrent run.finish + crawl_request.handle + data API)
// ============================================================================

fn data_api_label(step_name: &str) -> String {
    format!("{DATA_API_LABEL_PREFIX}{step_name}")
}

async fn execute_foxhound<T: ProtocolTransport + ?Sized>(
    compiled: &CompiledStepList,
    run_input: &StepRunInput,
    resolved: ResolvedInputs,
    client: ProtocolClient<'_, T>,
) -> Result<StepListRunReport, StepRunnerError> {
    // Do NOT overwrite `crawl.max_requests` with `paginate.cap`; honor manifest `[settings]`.
    let settings = build_run_settings(compiled, run_input, &resolved);

    let mut labels: BTreeMap<String, LabelDeclaration> = BTreeMap::new();
    for step in &compiled.document.steps {
        let mut label_settings = Map::new();
        if let Some(step_settings) = &step.settings
            && let Some(tier) = step_settings.fetch_tier
        {
            label_settings.insert(
                "fetch.tier".to_owned(),
                Value::String(step_fetch_tier_str(tier).to_owned()),
            );
        }
        labels.insert(
            step.name.clone(),
            LabelDeclaration {
                payload: step.payload_schema.clone().map(Value::Object),
                settings: label_settings.clone(),
            },
        );

        // Register an internal Foxhound label for `data API` pagination so every API page
        // routes through Foxhound's frontier and is honestly counted in `Pages fetched`.
        if step.paginate.as_ref().is_some_and(Pagination::is_data_api) {
            let mut api_settings = label_settings;
            api_settings
                .entry("fetch.tier".to_owned())
                .or_insert_with(|| Value::String("http".to_owned()));
            labels.insert(
                data_api_label(&step.name),
                LabelDeclaration {
                    payload: None,
                    settings: api_settings,
                },
            );
        }
    }

    let mut datasets: Vec<DatasetDeclaration> = compiled
        .datasets
        .iter()
        .map(|d| DatasetDeclaration {
            name: d.name.clone(),
            schema: d.schema.clone(),
            key: d.key.clone(),
        })
        .collect();
    let declared_ds_names: HashSet<String> = datasets.iter().map(|d| d.name.clone()).collect();
    for step in &compiled.document.steps {
        if let Some(extracts) = &step.extract {
            for ext in extracts {
                if !declared_ds_names.contains(&ext.dataset)
                    && !datasets.iter().any(|d| d.name == ext.dataset)
                {
                    datasets.push(DatasetDeclaration {
                        name: ext.dataset.clone(),
                        schema: None,
                        key: Vec::new(),
                    });
                }
            }
        }
    }

    let proto_seeds = build_crawl_seeds(compiled, &resolved)?;
    let started = client
        .crawl_start(&CrawlStartParams {
            run_id: run_input.run_id.clone(),
            checkpoint: None,
            tags: Tags::default(),
            seeds: proto_seeds,
            labels,
            datasets,
            extraction: None,
            declaration: None,
            hooks: Vec::new(),
            settings,
            project: None,
            limits: Vec::new(),
            timeout: run_input.timeout_ms.map(Some),
            recording: None,
            recording_bytes: None,
            detached: false,
            group_member: None,
            partitions: None,
        })
        .await?;

    let mut subscriptions = Vec::new();
    subscriptions.push(
        client
            .events_subscribe(&EventsSubscribeParams {
                after: None,
                system_info: false,
                run_id: Some(started.started.run_id.clone()),
            })
            .await?,
    );

    let interactive = Arc::new(Mutex::new(InteractiveState {
        secrets: run_input.secrets.clone(),
        ..Default::default()
    }));
    let (crawl_tx, crawl_rx) = mpsc::channel(256);
    let (page_event_tx, page_event_rx) = mpsc::channel(256);

    let mut state = ActiveRunState {
        compiled,
        run_input,
        resolved,
        run_id: started.started.run_id.clone(),
        session_id: SessionId("crawl-session".to_owned()),
        page_id: PageId("crawl-page".to_owned()),
        open_pages: Vec::new(),
        current_url: String::new(),
        current_url_by_page: HashMap::new(),
        signed_in: false,
        dialog_armed_pages: HashSet::new(),
        popup_armed_pages: HashSet::new(),
        login_armed_sessions: HashSet::new(),
        subscriptions,
        interactive: Arc::clone(&interactive),
        page_event_rx,
        buffered_page_events: VecDeque::new(),
        attempt: None,
        carried: Map::new(),
        active_item: None,
        current_step_page_count: 1,
        take_totals: HashMap::new(),
        dataset_row_seq: HashMap::new(),
        created_dataset_dirs: HashSet::new(),
        quality: compiled.quality_plan.start_session(),
        emitted_rows: Vec::new(),
        downloads_saved: Vec::new(),
        next_download_seq: 1,
        items_processed: 0,
        pages_fetched: 0,
        effects_performed: 0,
        effects_skipped_from_journal: 0,
        counters: ExecutionCounters::default(),
    };

    let pump_fut = run_interactive_event_pump(client, interactive, Some(crawl_tx), page_event_tx);
    let loop_fut = run_foxhound_loop_with_finish(&mut state, client, crawl_rx);

    let run_result = tokio::select! {
        biased;
        pump_res = pump_fut => match pump_res {
            Ok(()) => Ok(()),
            Err(err) => Err(err),
        },
        res = loop_fut => res,
    };

    state.subscriptions.clear();
    run_result?;
    Ok(finalize_report(state))
}

fn step_fetch_tier_str(tier: StepFetchTier) -> &'static str {
    match tier {
        StepFetchTier::Auto => "auto",
        StepFetchTier::Http => "http",
        StepFetchTier::DiscoveredApi => "discovered_api",
        StepFetchTier::BrowserFetch => "browser_fetch",
        StepFetchTier::LightBrowser => "light_browser",
        StepFetchTier::Browser => "browser",
    }
}

fn build_crawl_seeds(
    compiled: &CompiledStepList,
    resolved: &ResolvedInputs,
) -> Result<ProtoSeeds, StepRunnerError> {
    let mut seeds: Vec<ProtoSeed> = Vec::new();
    let first_step_name = compiled
        .document
        .steps
        .first()
        .map_or_else(|| "page".to_owned(), |s| s.name.clone());

    if let Some(doc_seeds) = &compiled.document.seeds {
        for seed in doc_seeds {
            match seed {
                Seed::Url {
                    url,
                    label,
                    payload,
                } => {
                    let expanded = substitute_placeholders(url, resolved, None)?;
                    check_egress_url(&expanded, &compiled.allowed_domains)?;
                    seeds.push(ProtoSeed::Request(make_request_seed(
                        expanded,
                        label.clone(),
                        payload.clone(),
                    )));
                }
                Seed::Input { input, label } => {
                    let val = resolved.values.get(&input.name).ok_or_else(|| {
                        StepRunnerError::MissingInput {
                            name: input.name.clone(),
                        }
                    })?;
                    match val {
                        Value::String(u) => {
                            check_egress_url(u, &compiled.allowed_domains)?;
                            seeds.push(ProtoSeed::Request(make_request_seed(
                                u.clone(),
                                label.clone(),
                                None,
                            )));
                        }
                        Value::Array(arr) => {
                            for item in arr {
                                let Some(u) = item.as_str() else {
                                    return Err(StepRunnerError::InvalidInput {
                                        name: input.name.clone(),
                                        message: "seed URL list item must be a string".to_owned(),
                                    });
                                };
                                check_egress_url(u, &compiled.allowed_domains)?;
                                seeds.push(ProtoSeed::Request(make_request_seed(
                                    u.to_owned(),
                                    label.clone(),
                                    None,
                                )));
                            }
                        }
                        _ => {
                            return Err(StepRunnerError::InvalidInput {
                                name: input.name.clone(),
                                message: "seed input must be a URL string or array of URLs"
                                    .to_owned(),
                            });
                        }
                    }
                }
                Seed::Sitemap { sitemap, rules } => {
                    check_egress_url(sitemap, &compiled.allowed_domains)?;
                    // Sitemap rules are validated as linear-time RE2 regexes (`LinkPattern::regex`).
                    let proto_rules = rules
                        .iter()
                        .map(|r| ProtoSitemapRule {
                            pattern: LinkPattern::regex(r.pattern.clone()),
                            label: r.label.clone(),
                        })
                        .collect();
                    seeds.push(ProtoSeed::Sitemap(SitemapSeed {
                        sitemap: sitemap.clone(),
                        rules: proto_rules,
                    }));
                }
            }
        }
    }

    if seeds.is_empty() {
        let first_go_url = compiled.document.steps.first().and_then(|step| {
            step.actions.as_ref().and_then(|actions| {
                actions.iter().find_map(|a| match &a.kind {
                    PageActionKind::Go { url, .. } => Some(url.as_str()),
                    _ => None,
                })
            })
        });
        let fallback_url = first_go_url
            .map(str::to_owned)
            .or_else(|| {
                compiled
                    .allowed_domains
                    .first()
                    .map(|d| format!("https://{d}/"))
            })
            .unwrap_or_else(|| "https://example.com/".to_owned());

        if resolved.for_each_name.is_some() {
            let for_each_is_url_list = compiled
                .document
                .for_each
                .as_ref()
                .and_then(|fe| fe.input.domains())
                .is_some_and(|d| !d.is_empty());
            for item in &resolved.for_each_items {
                let expanded = if first_go_url.is_none() && for_each_is_url_list {
                    item.value.clone()
                } else {
                    substitute_placeholders(&fallback_url, resolved, Some(item))?
                };
                check_egress_url(&expanded, &compiled.allowed_domains)?;
                let payload = json!({
                    "_item_index": item.index,
                    "_item_value": item.value,
                    "_item_key": item.key,
                    "_run_all_steps": true
                });
                seeds.push(ProtoSeed::Request(make_request_seed(
                    expanded,
                    first_step_name.clone(),
                    Some(payload),
                )));
            }
        } else {
            let expanded = substitute_placeholders(&fallback_url, resolved, None)?;
            check_egress_url(&expanded, &compiled.allowed_domains)?;
            let payload = json!({ "_run_all_steps": true });
            seeds.push(ProtoSeed::Request(make_request_seed(
                expanded,
                first_step_name,
                Some(payload),
            )));
        }
    }

    ProtoSeeds::new(seeds).ok_or_else(|| StepRunnerError::InvalidInput {
        name: "seeds".to_owned(),
        message: "crawl requires at least one seed".to_owned(),
    })
}

fn make_request_seed(url: String, label: String, payload: Option<Value>) -> RequestSeed {
    RequestSeed {
        url,
        label,
        payload,
        priority: 0,
        forefront: false,
        key: None,
        method: HttpMethod::get(),
        headers: BTreeMap::new(),
        secret_headers: BTreeMap::new(),
        body: None,
    }
}

/// Drives `run.finish` concurrently with incoming `crawl_request.handle` work items until
/// `run.finish` resolves with the Run report (matching `goodfetch-protocol` Foxhound lifecycle).
async fn run_foxhound_loop_with_finish<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    client: ProtocolClient<'_, T>,
    mut crawl_rx: mpsc::Receiver<(RequestId, Box<CrawlRequestHandleParams>)>,
) -> Result<(), StepRunnerError> {
    // Compute downstream steps targeted by any `follow[].label` so implicit-seed runs never
    // double-execute downstream `follow`-targeted steps on the initial seed page.
    let follow_target_labels: HashSet<&str> = state
        .compiled
        .document
        .steps
        .iter()
        .filter_map(|s| s.follow.as_ref())
        .flatten()
        .map(|f| f.label.as_str())
        .collect();

    let finish_timeout = state.run_input.timeout_ms.map(Duration::from_millis);
    let finish_params = RunFinishParams {
        run_id: state.run_id.clone(),
        timeout: state.run_input.timeout_ms.map(Some),
    };
    let finish_fut = client.run_finish(&finish_params, finish_timeout);
    tokio::pin!(finish_fut);

    loop {
        tokio::select! {
            biased;
            maybe_work = crawl_rx.recv() => {
                let Some((request_id, params)) = maybe_work else {
                    let _ = (&mut finish_fut).await?;
                    break;
                };
                handle_one_crawl_request(state, request_id, params, &follow_target_labels, client).await?;
            }
            finish_res = &mut finish_fut => {
                let _ = finish_res?;
                break;
            }
        }
    }

    Ok(())
}

async fn handle_one_crawl_request<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    request_id: RequestId,
    params: Box<CrawlRequestHandleParams>,
    follow_target_labels: &HashSet<&str>,
    client: ProtocolClient<'_, T>,
) -> Result<(), StepRunnerError> {
    check_egress_url(&params.crawl_request.url, &state.compiled.allowed_domains)?;
    if let Some(ref resp) = params.response {
        check_response_egress(resp, &state.compiled.allowed_domains)?;
    }

    let effective_url = params
        .response
        .as_ref()
        .map_or_else(|| params.crawl_request.url.clone(), |r| r.url.clone());

    state.session_id = params.session.id.clone();
    state.page_id = params.page_id.clone();
    state.open_pages = vec![params.page_id.clone()];
    state.set_current_url(effective_url);
    state.pages_fetched += 1;
    state.items_processed += 1;
    state.attempt = Some(EffectAttempt {
        crawl_request_id: params.crawl_request.id.clone(),
        lease_epoch: params.lease_epoch,
    });

    // Restore active `for_each` item metadata, `follow.carry`, and per-step `_page_count`.
    state.active_item = None;
    state.carried.clear();
    state.current_step_page_count = 1;
    let mut run_all_steps = false;
    let mut data_api_meta: Option<DataApiCrawlPayload> = None;

    if let Some(payload_obj) = params
        .crawl_request
        .payload
        .as_ref()
        .and_then(Value::as_object)
    {
        if let (Some(idx), Some(val)) = (
            payload_obj.get("_item_index").and_then(Value::as_u64),
            payload_obj.get("_item_value").and_then(Value::as_str),
        ) {
            let key = payload_obj
                .get("_item_key")
                .and_then(Value::as_str)
                .map_or_else(|| format!("item-{idx}:{val}"), str::to_owned);
            state.active_item = Some(ForEachItem {
                index: idx as usize,
                value: val.to_owned(),
                key,
            });
        }
        if let Some(carried_obj) = payload_obj.get("_carried").and_then(Value::as_object) {
            state.carried = carried_obj.clone();
        }
        if let Some(pc) = payload_obj.get("_page_count").and_then(Value::as_u64) {
            state.current_step_page_count = pc.max(1);
        }
        run_all_steps = payload_obj
            .get("_run_all_steps")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if let Some(raw_api) = payload_obj.get("_data_api")
            && let Ok(parsed) = serde_json::from_value::<DataApiCrawlPayload>(raw_api.clone())
        {
            data_api_meta = Some(parsed);
        }
    }

    let handle_result = if let Some(api_meta) = data_api_meta {
        handle_data_api_crawl_page(state, &params, &api_meta, client).await
    } else {
        let matched_step = state
            .compiled
            .document
            .steps
            .iter()
            .find(|s| s.name == params.crawl_request.label)
            .or_else(|| state.compiled.document.steps.first());

        if run_all_steps && state.compiled.document.seeds.is_none() {
            let mut res = Ok(());
            for (idx, step) in state.compiled.document.steps.iter().enumerate() {
                // Skip downstream `follow`-targeted steps on the initial seed page so they run
                // only when enqueued by `follow` on their real target URLs.
                if idx > 0 && follow_target_labels.contains(step.name.as_str()) {
                    continue;
                }
                if let Err(err) = execute_step_with_policy(state, step, client).await {
                    res = Err(err);
                    break;
                }
            }
            res
        } else if let Some(step) = matched_step {
            execute_step_with_policy(state, step, client).await
        } else {
            Ok(())
        }
    };

    match handle_result {
        Ok(()) => {
            client
                .reply_handler(
                    request_id,
                    &CrawlRequestHandled {
                        skipped: None,
                        expected_records: None,
                    },
                )
                .await?;
            Ok(())
        }
        Err(err) => {
            let _ = client
                .reply_handler_error(request_id, HANDLER_FAILED.name, &err.to_string())
                .await;
            Err(err)
        }
    }
}

// ============================================================================
// Step & Action execution
// ============================================================================

async fn execute_step_with_policy<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    step: &Step,
    client: ProtocolClient<'_, T>,
) -> Result<(), StepRunnerError> {
    if let Some(cond) = &step.only_if
        && !evaluate_condition(state, step, cond, client).await?
    {
        return Ok(());
    }

    let max_attempts = step
        .on_error
        .as_ref()
        .map_or(1, |p| p.retries.saturating_add(1));

    for attempt_idx in 0..max_attempts {
        match execute_step_once(state, step, client).await {
            Ok(()) => return Ok(()),
            Err(err) => {
                if is_fatal_non_retryable(&err) {
                    return Err(err);
                }
                if attempt_idx + 1 < max_attempts {
                    if let Some(policy) = &step.on_error {
                        maybe_retry_sleep(state.run_input, policy).await;
                    }
                    continue;
                }
                return apply_error_then(state, step.on_error.as_ref(), err, client).await;
            }
        }
    }
    Ok(())
}

async fn execute_step_once<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    step: &Step,
    client: ProtocolClient<'_, T>,
) -> Result<(), StepRunnerError> {
    let mut actions_already_ran = false;

    if let Some(sign_in) = &step.sign_in {
        execute_sign_in(state, step, sign_in, client).await?;
        actions_already_ran = true;
    }

    if !actions_already_ran {
        if let Some(interruptions) = &step.when_shows {
            handle_interruptions(state, step, interruptions, client).await?;
        }

        if let Some(actions) = &step.actions {
            for action in actions {
                execute_action_with_policy(state, step, action, client).await?;
                if let Some(interruptions) = &step.when_shows {
                    handle_interruptions(state, step, interruptions, client).await?;
                }
            }
        }
    }

    // Run `step.files` (`KeptFile::Download`) if declared.
    if let Some(files) = &step.files {
        for kept in files {
            if let KeptFile::Download { name } = kept {
                save_observed_download(state, name, client).await?;
            }
        }
    }

    // Run `LoadMore` / `InfiniteScroll` BEFORE `execute_step_extracts` so loaded items are present!
    let mut scroll_collected: Option<ScrollCollected> = None;
    if let Some(pagination) = &step.paginate
        && matches!(
            pagination,
            Pagination::LoadMore { .. } | Pagination::InfiniteScroll { .. }
        )
    {
        scroll_collected = execute_pre_extract_pagination(state, step, pagination, client).await?;
    }

    let mut latest_extracted_row: Option<Map<String, Value>> = None;
    if let Some(extracts) = &step.extract
        && !extracts.is_empty()
    {
        latest_extracted_row =
            execute_step_extracts(state, step, extracts, scroll_collected.as_ref(), client).await?;
    }

    if let Some(pagination) = &step.paginate
        && !matches!(
            pagination,
            Pagination::LoadMore { .. } | Pagination::InfiniteScroll { .. }
        )
    {
        execute_post_extract_pagination(state, step, pagination, client).await?;
    }

    if let Some(follows) = &step.follow {
        for (rule_idx, rule) in follows.iter().enumerate() {
            execute_follow_rule(
                state,
                step,
                rule_idx,
                rule,
                latest_extracted_row.as_ref(),
                client,
            )
            .await?;
        }
    }

    Ok(())
}

fn is_fatal_non_retryable(err: &StepRunnerError) -> bool {
    matches!(
        err,
        StepRunnerError::ForbiddenMethod { .. }
            | StepRunnerError::EgressRefused { .. }
            | StepRunnerError::UnmappedV1Constructs(_)
            | StepRunnerError::EffectUncertain { .. }
            | StepRunnerError::Validation(_)
    )
}

async fn maybe_retry_sleep(run_input: &StepRunInput, policy: &ErrorPolicy) {
    if !run_input.skip_retry_sleep && policy.every > 0 {
        tokio::time::sleep(Duration::from_secs(policy.every)).await;
    }
}

async fn apply_error_then<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    policy: Option<&ErrorPolicy>,
    err: StepRunnerError,
    client: ProtocolClient<'_, T>,
) -> Result<(), StepRunnerError> {
    let Some(policy) = policy else {
        return Err(err);
    };
    match policy.then {
        ErrorThen::Skip => Ok(()),
        ErrorThen::Stop => Err(err),
        ErrorThen::AskPerson => {
            let _ = client
                .page_pause(
                    &PagePauseParams {
                        page_id: state.page_id.clone(),
                        reason: Some(err.to_string()),
                        until: None,
                        timeout: None,
                    },
                    state.run_input.timeout_ms.map(Duration::from_millis),
                )
                .await?;
            Ok(())
        }
    }
}

async fn execute_sign_in<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    step: &Step,
    sign_in: &SignInStep,
    client: ProtocolClient<'_, T>,
) -> Result<(), StepRunnerError> {
    let replay_spec = LoginReplaySpec {
        step_id: step.id.clone(),
        step_name: step.name.clone(),
        actions: step.actions.clone().unwrap_or_default(),
        codes: sign_in.codes.clone(),
        resolved: state.resolved.clone(),
        allowed_domains: state.compiled.allowed_domains.clone(),
    };

    let deferred_logins: Vec<(RequestId, SessionLoginHandleParams)> = {
        if let Ok(mut guard) = state.interactive.lock() {
            guard.login_replay = Some(replay_spec.clone());
            guard.deferred_logins.drain(..).collect()
        } else {
            Vec::new()
        }
    };

    if state
        .login_armed_sessions
        .insert(state.session_id.0.clone())
    {
        let handle = client
            .session_on_login(&SessionOnLoginParams {
                session_id: state.session_id.clone(),
            })
            .await?;
        state.subscriptions.push(handle);
    }

    // Flush any pre-queued `session.login` requests against the newly registered replay spec.
    for (req_id, params) in deferred_logins {
        replay_login_actions(client, params.page_id, &replay_spec).await?;
        client
            .reply_handler(req_id, &SessionLoginHandled {})
            .await?;
    }

    // Check `sign_in.check` (target visibility AND optional `check.contains` text match).
    if let Some(check) = &sign_in.check
        && is_target_visible(state, &check.target, client).await?
    {
        let text_ok = if let Some(expected_text) = &check.contains {
            let mut fields = BTreeMap::new();
            let vf = value_field_from_ladder(&check.target.ladder, None)?;
            fields.insert("sign_in_check".to_owned(), PageField::Value(vf));
            state.counters.page_reads += 1;
            let read = client
                .page_read(&PageReadParams {
                    page_id: state.page_id.clone(),
                    fields,
                })
                .await?;
            read.values
                .get("sign_in_check")
                .and_then(Value::as_str)
                .is_some_and(|s| s.contains(expected_text.as_str()))
        } else {
            true
        };
        if text_ok {
            state.signed_in = true;
            return Ok(());
        }
    }

    // Navigate to login page, run login actions FIRST, handle `CodesTo::Person`, THEN save identity.
    let login_url =
        substitute_placeholders(&sign_in.page, &state.resolved, state.active_item.as_ref())?;
    check_egress_url(&login_url, &state.compiled.allowed_domains)?;
    let nav = client
        .page_goto(&GotoParams {
            page_id: state.page_id.clone(),
            url: login_url.clone(),
            wait_until: None,
            timeout: None,
        })
        .await?;
    if let Some(resp) = nav.response {
        check_response_egress(&resp, &state.compiled.allowed_domains)?;
        state.set_current_url(resp.url);
    } else {
        state.set_current_url(login_url);
    }
    state.pages_fetched += 1;

    if let Some(interruptions) = &step.when_shows {
        handle_interruptions(state, step, interruptions, client).await?;
    }
    if let Some(actions) = &step.actions {
        for action in actions {
            execute_action_with_policy(state, step, action, client).await?;
            if let Some(interruptions) = &step.when_shows {
                handle_interruptions(state, step, interruptions, client).await?;
            }
        }
    }

    if matches!(sign_in.codes, CodesTo::Person {}) {
        let _ = client
            .page_pause(
                &PagePauseParams {
                    page_id: state.page_id.clone(),
                    reason: Some(format!(
                        "Complete sign-in verification for step `{}`",
                        step.name
                    )),
                    until: None,
                    timeout: None,
                },
                state.run_input.timeout_ms.map(Duration::from_millis),
            )
            .await?;
    }

    if let Some(keep_name) = &sign_in.keep {
        let _ = client
            .session_save_identity(&SaveIdentityParams {
                session_id: state.session_id.clone(),
                name: keep_name.clone(),
            })
            .await?;
    }

    state.signed_in = true;
    Ok(())
}

async fn handle_interruptions<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    step: &Step,
    rules: &[InterruptionRule],
    client: ProtocolClient<'_, T>,
) -> Result<(), StepRunnerError> {
    for rule in rules {
        if is_target_visible(state, &rule.shows, client).await? {
            for action in &rule.actions {
                execute_action_with_policy(state, step, action, client).await?;
            }
        }
    }
    Ok(())
}

async fn evaluate_condition<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    _step: &Step,
    cond: &StepCondition,
    client: ProtocolClient<'_, T>,
) -> Result<bool, StepRunnerError> {
    match cond {
        StepCondition::There { target } => {
            for rung in &target.ladder {
                let loc = proto_locator_for_target_rung(state.page_id.clone(), target, rung)?;
                match client
                    .locator_count(&LocatorQueryParams { locator: loc })
                    .await
                {
                    Ok(counted) if counted.count > 0 => return Ok(true),
                    Ok(_) => continue,
                    Err(err) if err.is_target_miss() => continue,
                    Err(err) => return Err(err.into()),
                }
            }
            Ok(false)
        }
        StepCondition::Visible { target } => is_target_visible(state, target, client).await,
        StepCondition::TextContains { target, text } => {
            let mut fields = BTreeMap::new();
            let vf = if let Some(t) = target {
                value_field_from_ladder(&t.ladder, None)?
            } else {
                ValueField {
                    locator: FieldLocator::Css {
                        selector: "body".to_owned(),
                    },
                    fallbacks: Vec::new(),
                    attribute: None,
                    matched: None,
                    transform: FieldTransform::Text,
                }
            };
            fields.insert("check".to_owned(), PageField::Value(vf));
            state.counters.page_reads += 1;
            let read = client
                .page_read(&PageReadParams {
                    page_id: state.page_id.clone(),
                    fields,
                })
                .await?;
            Ok(read
                .values
                .get("check")
                .and_then(Value::as_str)
                .is_some_and(|s| s.contains(text.as_str())))
        }
        StepCondition::UrlMatches { matches } => {
            Ok(state.compiled.url_matches_glob(matches, &state.current_url))
        }
        StepCondition::SignedIn {} => Ok(state.signed_in),
    }
}

async fn is_target_visible<T: ProtocolTransport + ?Sized>(
    state: &ActiveRunState<'_>,
    target: &ActionTarget,
    client: ProtocolClient<'_, T>,
) -> Result<bool, StepRunnerError> {
    for rung in &target.ladder {
        let mut loc = proto_locator_for_target_rung(state.page_id.clone(), target, rung)?;
        if !matches!(loc.steps.last(), Some(LocatorStep::First)) {
            loc.steps.push(LocatorStep::First);
        }
        match client
            .locator_is_visible(&LocatorQueryParams {
                locator: loc.clone(),
            })
            .await
        {
            Ok(ans) if ans.value => return Ok(true),
            Ok(_) => continue,
            Err(err) if err.is_target_miss() => continue,
            Err(err) if err.is_target_not_unique() => {
                let counted = client
                    .locator_count(&LocatorQueryParams { locator: loc })
                    .await?;
                if counted.count > 0 {
                    return Ok(true);
                }
            }
            Err(err) => return Err(err.into()),
        }
    }
    Ok(false)
}

async fn execute_action_with_policy<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    step: &Step,
    action: &PageAction,
    client: ProtocolClient<'_, T>,
) -> Result<(), StepRunnerError> {
    if let Some(cond) = &action.only_if
        && !evaluate_condition(state, step, cond, client).await?
    {
        return Ok(());
    }

    let max_attempts = action
        .on_error
        .as_ref()
        .map_or(1, |p| p.retries.saturating_add(1));

    for attempt_idx in 0..max_attempts {
        let res = if action.is_effect() {
            execute_effect_bracketed_action(state, step, action, client).await
        } else {
            execute_action_body(state, step, action, client).await
        };
        match res {
            Ok(()) => {
                state.counters.actions_executed += 1;
                return Ok(());
            }
            Err(err) => {
                if is_fatal_non_retryable(&err) {
                    return Err(err);
                }
                if attempt_idx + 1 < max_attempts {
                    if let Some(policy) = &action.on_error {
                        maybe_retry_sleep(state.run_input, policy).await;
                    }
                    continue;
                }
                return apply_error_then(state, action.on_error.as_ref(), err, client).await;
            }
        }
    }
    Ok(())
}

async fn execute_effect_bracketed_action<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    step: &Step,
    action: &PageAction,
    client: ProtocolClient<'_, T>,
) -> Result<(), StepRunnerError> {
    let item_key = state
        .active_item
        .as_ref()
        .map_or("default", |i| i.key.as_str());
    let key = build_effect_key(&step.id, &action.id, item_key);

    let opened = client
        .effect_open(&EffectOpenParams {
            run_id: state.run_id.clone(),
            key: key.clone(),
            repeatable: false,
            attempt: state.attempt.clone(),
        })
        .await?;

    match opened {
        EffectOpened::Journal { .. } | EffectOpened::Reconciled { .. } => {
            state.effects_skipped_from_journal += 1;
            Ok(())
        }
        EffectOpened::Perform { entry, .. } => {
            let body_res = execute_action_body(state, step, action, client).await;
            let outcome = match &body_res {
                Ok(()) => EffectOutcome::Returned { output: None },
                Err(_) => EffectOutcome::Threw,
            };
            let closed = client
                .effect_close(&EffectCloseParams {
                    run_id: state.run_id.clone(),
                    entry,
                    outcome,
                })
                .await?;
            match closed {
                EffectClosed::Done { .. } => {
                    state.effects_performed += 1;
                    body_res
                }
                EffectClosed::Dropped { .. } => body_res,
                EffectClosed::Uncertain { .. } => Err(StepRunnerError::EffectUncertain { key }),
            }
        }
    }
}

async fn execute_action_body<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    step: &Step,
    action: &PageAction,
    client: ProtocolClient<'_, T>,
) -> Result<(), StepRunnerError> {
    match &action.kind {
        PageActionKind::Go { url, .. } => {
            let resolved_url =
                substitute_placeholders(url, &state.resolved, state.active_item.as_ref())?;
            check_egress_url(&resolved_url, &state.compiled.allowed_domains)?;
            let nav = client
                .page_goto(&GotoParams {
                    page_id: state.page_id.clone(),
                    url: resolved_url.clone(),
                    wait_until: None,
                    timeout: None,
                })
                .await?;
            if let Some(resp) = nav.response {
                check_response_egress(&resp, &state.compiled.allowed_domains)?;
                state.set_current_url(resp.url);
            } else {
                state.set_current_url(resolved_url);
            }
            state.pages_fetched += 1;
            Ok(())
        }
        PageActionKind::SwitchTab { to } => {
            ensure_popup_subscription(state, client).await?;
            // Let the concurrent event pump deliver any ready popup/session page events.
            tokio::task::yield_now().await;
            while let Ok(ev) = state.page_event_rx.try_recv() {
                state.buffered_page_events.push_back(ev);
            }
            let tab_events = state.take_buffered_page_events(|ev| {
                matches!(
                    ev,
                    ProtocolEvent::PagePopup(_) | ProtocolEvent::SessionPage(_)
                )
            });
            if let Ok(pages) = client
                .session_pages(&SessionParams {
                    session_id: state.session_id.clone(),
                })
                .await
                && !pages.pages.is_empty()
            {
                state.open_pages = pages.pages;
            }
            for ev in tab_events {
                match ev {
                    ProtocolEvent::PagePopup(pop)
                        if !state.open_pages.contains(&pop.popup.page_id) =>
                    {
                        state.open_pages.push(pop.popup.page_id);
                    }
                    ProtocolEvent::SessionPage(opened)
                        if !state.open_pages.contains(&opened.page_id) =>
                    {
                        state.open_pages.push(opened.page_id);
                    }
                    _ => {}
                }
            }
            let target_page = match to {
                SwitchTabTarget::Newest => state.open_pages.last().cloned(),
                SwitchTabTarget::First => state.open_pages.first().cloned(),
            };
            if let Some(next_page) = target_page {
                state.switch_to_page(next_page);
            }
            Ok(())
        }
        PageActionKind::Click { target } => {
            run_with_target_ladder(state, &step.id, target, |loc| async move {
                client
                    .locator_click(&ClickParams {
                        locator: loc,
                        button: None,
                        click_count: None,
                        delay: None,
                        force: None,
                    })
                    .await
                    .map(|_| ())
            })
            .await
        }
        PageActionKind::Fill {
            target,
            value,
            input,
        } => {
            let secret_name = detect_secret_binding(value, input.as_ref(), &state.resolved);
            let fill_value = if secret_name.is_some() {
                value.clone()
            } else {
                substitute_placeholders(value, &state.resolved, state.active_item.as_ref())?
            };
            run_with_target_ladder(state, &step.id, target, |loc| {
                let val_clone = fill_value.clone();
                let sec_clone = secret_name.clone();
                async move {
                    client
                        .locator_fill(&FillParams {
                            locator: loc,
                            value: val_clone,
                            secret: sec_clone,
                            force: None,
                        })
                        .await
                        .map(|_| ())
                }
            })
            .await
        }
        PageActionKind::Press { key, target } => {
            if let Some(target) = target {
                run_with_target_ladder(state, &step.id, target, |loc| {
                    let key_clone = key.clone();
                    async move {
                        client
                            .locator_press(&PressParams {
                                locator: loc,
                                key: key_clone,
                                delay: None,
                                force: None,
                            })
                            .await
                            .map(|_| ())
                    }
                })
                .await
            } else {
                let _ = client
                    .page_keyboard_press(&KeyboardPressParams {
                        page_id: state.page_id.clone(),
                        key: key.clone(),
                        delay: None,
                    })
                    .await?;
                Ok(())
            }
        }
        PageActionKind::Download { target, name } => {
            run_with_target_ladder(state, &step.id, target, |loc| async move {
                client
                    .locator_click(&ClickParams {
                        locator: loc,
                        button: None,
                        click_count: None,
                        delay: None,
                        force: None,
                    })
                    .await
                    .map(|_| ())
            })
            .await?;

            save_observed_download(state, name, client).await
        }
        PageActionKind::Dialog { answer, text, .. } => {
            let prompt_text = match text {
                Some(t) => Some(substitute_placeholders(
                    t,
                    &state.resolved,
                    state.active_item.as_ref(),
                )?),
                None => None,
            };
            let policy = ArmedDialogPolicy {
                answer: *answer,
                prompt_text,
            };

            let deferred_for_page: Vec<(RequestId, DialogHandleParams)> = {
                if let Ok(mut guard) = state.interactive.lock() {
                    guard
                        .dialog_policies
                        .insert(state.page_id.0.clone(), policy.clone());
                    let mut matching = Vec::new();
                    let mut kept = VecDeque::with_capacity(guard.deferred_dialogs.len());
                    while let Some((rid, params)) = guard.deferred_dialogs.pop_front() {
                        if params.page_id == state.page_id {
                            matching.push((rid, params));
                        } else {
                            kept.push_back((rid, params));
                        }
                    }
                    guard.deferred_dialogs = kept;
                    matching
                } else {
                    Vec::new()
                }
            };

            if state.dialog_armed_pages.insert(state.page_id.0.clone()) {
                let handle = client
                    .page_on_dialog(&PageOnDialogParams {
                        page_id: state.page_id.clone(),
                    })
                    .await?;
                state.subscriptions.push(handle);
            }

            // Flush any pre-queued `dialog.handle` events for this page immediately.
            for (request_id, params) in deferred_for_page {
                handle_dialog_request(client, request_id, params, &policy).await?;
            }
            Ok(())
        }
        PageActionKind::WaitForElement {
            target,
            state: wait_state,
        } => {
            let proto_state = match wait_state {
                WaitElementState::Visible => ElementState::Visible,
                WaitElementState::Hidden => ElementState::Hidden,
                WaitElementState::Enabled => {
                    return Err(StepRunnerError::InvalidInput {
                        name: "wait for element".to_owned(),
                        message: "wait state `enabled` is not runnable in v1".to_owned(),
                    });
                }
            };
            run_with_target_ladder(state, &step.id, target, |loc| async move {
                client
                    .locator_wait_for(&LocatorWaitForParams {
                        locator: loc,
                        state: Some(proto_state),
                        timeout: None,
                    })
                    .await
                    .map(|_| ())
            })
            .await
        }
        PageActionKind::WaitForUrl { matches } => {
            let _ = client
                .page_wait_for_url(&WaitForUrlParams {
                    page_id: state.page_id.clone(),
                    url: UrlMatcher::Glob {
                        pattern: matches.clone(),
                    },
                    wait_until: None,
                    timeout: None,
                })
                .await?;
            Ok(())
        }
        PageActionKind::WaitForResponse { matches } => {
            let exchange = client
                .page_wait_for_response(&WaitForExchangeParams {
                    page_id: state.page_id.clone(),
                    url: Some(UrlMatcher::Glob {
                        pattern: matches.clone(),
                    }),
                    timeout: None,
                })
                .await?;
            check_response_egress(&exchange.response, &state.compiled.allowed_domains)?;
            Ok(())
        }
        PageActionKind::Ask { question } => {
            let _ = client
                .page_pause(
                    &PagePauseParams {
                        page_id: state.page_id.clone(),
                        reason: Some(question.clone()),
                        until: None,
                        timeout: None,
                    },
                    state.run_input.timeout_ms.map(Duration::from_millis),
                )
                .await?;
            Ok(())
        }
        PageActionKind::Choose { .. }
        | PageActionKind::Hover { .. }
        | PageActionKind::Check { .. }
        | PageActionKind::Upload { .. }
        | PageActionKind::Expect { .. } => Err(StepRunnerError::InvalidInput {
            name: action.kind_name().to_owned(),
            message: format!("action `{}` is not runnable in v1", action.kind_name()),
        }),
    }
}

async fn save_observed_download<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    name: &str,
    client: ProtocolClient<'_, T>,
) -> Result<(), StepRunnerError> {
    let observed = await_page_download_event(state).await?;
    let download_id = match observed {
        Some(id) => {
            state.next_download_seq += 1;
            id
        }
        None => {
            let id = DownloadId::of(&state.run_id, state.next_download_seq);
            state.next_download_seq += 1;
            id
        }
    };

    let save_path_buf = if let Some(dir) = &state.run_input.storage_dir {
        let safe_name = sanitize_filename(name);
        let target_dir = dir.join("downloads");
        tokio::fs::create_dir_all(&target_dir)
            .await
            .map_err(|err| StepRunnerError::Io(err.to_string()))?;
        Some(target_dir.join(safe_name))
    } else {
        None
    };
    let save_path_str = save_path_buf
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());

    let (saved, streamed_bytes) = client
        .download_save_as_streamed(&DownloadSaveAsParams {
            download_id,
            path: save_path_str.clone(),
        })
        .await?;

    if !saved.written
        && let Some(ref dest) = save_path_buf
    {
        write_file_atomically(dest, &streamed_bytes).await?;
    }

    state
        .downloads_saved
        .push(save_path_str.unwrap_or_else(|| name.to_owned()));
    Ok(())
}

async fn await_page_download_event(
    state: &mut ActiveRunState<'_>,
) -> Result<Option<DownloadId>, StepRunnerError> {
    let target_page = state.page_id.clone();
    let existing = state.take_buffered_page_events(|ev| {
        matches!(ev, ProtocolEvent::PageDownload { event, .. } if event.page_id == target_page)
    });
    if let Some(ProtocolEvent::PageDownload { download_id, .. }) = existing.into_iter().next() {
        return Ok(download_id);
    }

    let deadline = tokio::time::Instant::now() + DOWNLOAD_EVENT_WAIT_TIMEOUT;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(StepRunnerError::Transport(TransportError::protocol(
                "deadline_exceeded",
                "timed out waiting for `page.download` event",
                true,
            )));
        }
        match tokio::time::timeout(remaining, state.page_event_rx.recv()).await {
            Ok(Some(ProtocolEvent::PageDownload { download_id, event }))
                if event.page_id == target_page =>
            {
                return Ok(download_id);
            }
            Ok(Some(other)) => {
                state.buffered_page_events.push_back(other);
            }
            Ok(None) => {
                return Err(StepRunnerError::Transport(TransportError::Io(
                    "event stream closed while waiting for `page.download`".to_owned(),
                )));
            }
            Err(_) => {
                return Err(StepRunnerError::Transport(TransportError::protocol(
                    "deadline_exceeded",
                    "timed out waiting for `page.download` event",
                    true,
                )));
            }
        }
    }
}

async fn write_file_atomically(
    dest: &std::path::Path,
    bytes: &[u8],
) -> Result<(), StepRunnerError> {
    let file_name = dest.file_name().map_or_else(
        || "download".to_owned(),
        |n| n.to_string_lossy().into_owned(),
    );
    let tmp_path = dest.with_file_name(format!(".{file_name}.tmp.{}", std::process::id()));
    tokio::fs::write(&tmp_path, bytes)
        .await
        .map_err(|err| StepRunnerError::Io(err.to_string()))?;
    tokio::fs::rename(&tmp_path, dest)
        .await
        .map_err(|err| StepRunnerError::Io(err.to_string()))?;
    Ok(())
}

/// Detects stored `Secret` bindings ONLY (never `SecretValue`, which is a caller-supplied masked
/// run input substituted into `FillParams.value` with `FillParams.secret = None`).
fn detect_secret_binding(
    value: &str,
    inline_input: Option<&StepListInput>,
    resolved: &ResolvedInputs,
) -> Option<String> {
    if let Some(inp) = inline_input {
        return matches!(inp.spec, StepListInputSpec::Secret { .. }).then(|| inp.name.clone());
    }
    let names = placeholder_names_in(value);
    if names.len() == 1 && resolved.secret_names.contains(&names[0]) {
        return Some(names[0].clone());
    }
    None
}

async fn ensure_popup_subscription<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    client: ProtocolClient<'_, T>,
) -> Result<(), StepRunnerError> {
    if state.popup_armed_pages.insert(state.page_id.0.clone()) {
        let handle = client
            .page_on(&PageOnParams {
                page_id: state.page_id.clone(),
                event: PageEventName::Popup,
            })
            .await?;
        state.subscriptions.push(handle);
    }
    Ok(())
}

/// Deterministic target-ladder replay (0 LLM calls), honoring `target.item` container scoping.
async fn run_with_target_ladder<F, Fut>(
    state: &ActiveRunState<'_>,
    step_id: &str,
    target: &ActionTarget,
    op: F,
) -> Result<(), StepRunnerError>
where
    F: FnMut(ProtoLocator) -> Fut,
    Fut: std::future::Future<Output = Result<(), TransportError>>,
{
    run_target_ladder_simple(&state.page_id, &state.current_url, step_id, target, op).await
}

async fn run_target_ladder_simple<F, Fut>(
    page_id: &PageId,
    current_url: &str,
    step_id: &str,
    target: &ActionTarget,
    mut op: F,
) -> Result<(), StepRunnerError>
where
    F: FnMut(ProtoLocator) -> Fut,
    Fut: std::future::Future<Output = Result<(), TransportError>>,
{
    let mut saw_miss = false;
    for rung in &target.ladder {
        let loc = proto_locator_for_target_rung(page_id.clone(), target, rung)?;
        match op(loc).await {
            Ok(()) => return Ok(()),
            Err(err) if err.is_target_miss() => {
                saw_miss = true;
            }
            Err(err) => return Err(err.into()),
        }
    }

    if saw_miss || target.ladder.is_empty() {
        return Err(StepRunnerError::Drift(Box::new(DriftFailure {
            step_id: step_id.to_owned(),
            target_id: target.target_id.clone(),
            fingerprint: target.fingerprint.clone(),
            url: if current_url.is_empty() {
                None
            } else {
                Some(current_url.to_owned())
            },
        })));
    }
    Ok(())
}

fn proto_locator_for_target_rung(
    page_id: PageId,
    target: &ActionTarget,
    rung: &Locator,
) -> Result<ProtoLocator, StepRunnerError> {
    if let Some(item) = &target.item {
        let mut root = proto_locator_for_rung(page_id.clone(), &item.locator)?;
        let nested = proto_locator_for_rung(page_id, rung)?.query();
        root.steps.push(LocatorStep::Locator {
            locator: Box::new(nested),
        });
        if item.several == ActionSeveral::First {
            root.steps.push(LocatorStep::First);
        }
        Ok(root)
    } else {
        proto_locator_for_rung(page_id, rung)
    }
}

fn proto_locator_for_rung(
    page_id: PageId,
    rung: &Locator,
) -> Result<ProtoLocator, StepRunnerError> {
    match rung {
        Locator::Css { value } => Ok(ProtoLocator::new(page_id, value.clone())),
        Locator::Xpath { value } => {
            let selector = if value.starts_with("xpath=")
                || value.starts_with("//")
                || value.starts_with("..")
            {
                value.clone()
            } else {
                format!("xpath={value}")
            };
            Ok(ProtoLocator::new(page_id, selector))
        }
        Locator::TestId { value } => Ok(ProtoLocator::by(
            page_id,
            LocatorBy::TestId {
                test_id: LocatorText::Text(value.clone()),
            },
        )),
        Locator::Role { .. } => Err(StepRunnerError::InvalidInput {
            name: "locator".to_owned(),
            message: "role locator is not runnable in v1".to_owned(),
        }),
    }
}

fn field_locator_for_rung(rung: &Locator) -> Result<FieldLocator, StepRunnerError> {
    match rung {
        Locator::Css { value } => Ok(FieldLocator::Css {
            selector: value.clone(),
        }),
        Locator::Xpath { value } => Ok(FieldLocator::Xpath {
            selector: value.clone(),
        }),
        Locator::TestId { value } => {
            let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
            Ok(FieldLocator::Css {
                selector: format!("[data-testid=\"{escaped}\"]"),
            })
        }
        Locator::Role { .. } => Err(StepRunnerError::InvalidInput {
            name: "locator".to_owned(),
            message: "role locator is not runnable in v1".to_owned(),
        }),
    }
}

fn canonical_locator_key(loc: &Locator) -> String {
    match loc {
        Locator::Css { value } => format!("css:{value}"),
        Locator::Xpath { value } => format!("xpath:{value}"),
        Locator::TestId { value } => format!("testid:{value}"),
        Locator::Role { role, name } => format!("role:{role}:{name}"),
    }
}

fn value_field_from_ladder(
    ladder: &[Locator],
    attribute: Option<String>,
) -> Result<ValueField, StepRunnerError> {
    let Some(first) = ladder.first() else {
        return Err(StepRunnerError::InvalidInput {
            name: "ladder".to_owned(),
            message: "locator ladder cannot be empty".to_owned(),
        });
    };
    let primary = field_locator_for_rung(first)?;
    let mut fallbacks = Vec::with_capacity(ladder.len().saturating_sub(1));
    for rung in &ladder[1..] {
        fallbacks.push(field_locator_for_rung(rung)?);
    }
    Ok(ValueField {
        locator: primary,
        fallbacks,
        attribute,
        matched: None,
        transform: FieldTransform::Text,
    })
}

fn attribute_for_field_read(read: &FieldRead) -> Result<Option<String>, StepRunnerError> {
    match read {
        FieldRead::Text {} => Ok(None),
        FieldRead::Link {} => Ok(Some("href".to_owned())),
        FieldRead::Image {} => Ok(Some("src".to_owned())),
        FieldRead::Attribute { name } => Ok(Some(name.clone())),
        FieldRead::Html {} => Err(StepRunnerError::InvalidInput {
            name: "read".to_owned(),
            message: "html field read is not runnable in v1".to_owned(),
        }),
    }
}

struct RowGroupPlan<'a> {
    wire_key: String,
    fields: Vec<(String, &'a ElementField)>,
}

/// Executes ALL `extract[]` declarations on a step using AT MOST ONE `page.read` call, grouping
/// `ElementField.item.locator` fields into `PageField::Rows` and emitting 1 row per repeated item.
async fn execute_step_extracts<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    step: &Step,
    extracts: &[Extract],
    scroll_collected: Option<&ScrollCollected>,
    client: ProtocolClient<'_, T>,
) -> Result<Option<Map<String, Value>>, StepRunnerError> {
    state.counters.extraction_steps_executed += 1;
    let reads_before = state.counters.page_reads;

    let mut page_read_fields: BTreeMap<String, PageField> = BTreeMap::new();
    let mut page_level_wire_meta: Vec<(usize, String, String, &ElementField)> = Vec::new();
    let mut row_groups_by_extract: Vec<Vec<RowGroupPlan<'_>>> = Vec::with_capacity(extracts.len());

    for (ext_idx, extract) in extracts.iter().enumerate() {
        let mut ext_row_groups: Vec<RowGroupPlan<'_>> = Vec::new();
        let mut locator_to_group_idx: HashMap<String, usize> = HashMap::new();
        let mut rows_fields_acc: Vec<(FieldLocator, BTreeMap<String, ValueField>)> = Vec::new();

        if let Some(fields) = &extract.fields {
            for (field_name, declared) in fields {
                if let DeclaredField::Element(ef) = declared {
                    let attr = attribute_for_field_read(&ef.read)?;
                    let vf = value_field_from_ladder(&ef.ladder, attr)?;

                    if let Some(item_cfg) = &ef.item {
                        let key = canonical_locator_key(&item_cfg.locator);
                        let g_idx = if let Some(&existing) = locator_to_group_idx.get(&key) {
                            existing
                        } else {
                            let idx = ext_row_groups.len();
                            let wire_key = format!("__rows_e{ext_idx}_{idx}");
                            let rows_loc = field_locator_for_rung(&item_cfg.locator)?;
                            rows_fields_acc.push((rows_loc, BTreeMap::new()));
                            ext_row_groups.push(RowGroupPlan {
                                wire_key,
                                fields: Vec::new(),
                            });
                            locator_to_group_idx.insert(key, idx);
                            idx
                        };
                        rows_fields_acc[g_idx].1.insert(field_name.clone(), vf);
                        ext_row_groups[g_idx].fields.push((field_name.clone(), ef));
                    } else {
                        let wire_key = if extracts.len() == 1 {
                            field_name.clone()
                        } else {
                            format!("e{ext_idx}__{field_name}")
                        };
                        let pf = if ef.take.is_some() {
                            PageField::List(ListField { list: vf })
                        } else {
                            PageField::Value(vf)
                        };
                        page_read_fields.insert(wire_key.clone(), pf);
                        page_level_wire_meta.push((ext_idx, field_name.clone(), wire_key, ef));
                    }
                }
            }
        }

        for (plan, (rows_loc, sub_fields)) in ext_row_groups.iter().zip(rows_fields_acc) {
            page_read_fields.insert(
                plan.wire_key.clone(),
                PageField::Rows(RowsField {
                    rows: rows_loc,
                    fields: sub_fields,
                }),
            );
        }
        row_groups_by_extract.push(ext_row_groups);
    }

    let page_read = if !page_read_fields.is_empty() {
        state.counters.page_reads += 1;
        Some(
            client
                .page_read(&PageReadParams {
                    page_id: state.page_id.clone(),
                    fields: page_read_fields,
                })
                .await?,
        )
    } else {
        None
    };

    let step_page_reads = state.counters.page_reads - reads_before;
    if step_page_reads > state.counters.max_page_reads_per_extraction_step {
        state.counters.max_page_reads_per_extraction_step = step_page_reads;
    }

    // Check required page-level element fields for target drift (preserving exact `target_id`!).
    if let Some(read) = &page_read {
        let no_element_fields: HashSet<&str> = read
            .unread
            .iter()
            .filter(|u| u.reason == UnreadReason::NoElement)
            .map(|u| u.field.trim_start_matches('/'))
            .collect();

        for (_, _, wire_key, ef) in &page_level_wire_meta {
            if ef.required && no_element_fields.contains(wire_key.as_str()) {
                return Err(StepRunnerError::Drift(Box::new(DriftFailure {
                    step_id: step.id.clone(),
                    target_id: ef.target_id.clone(),
                    fingerprint: ef.fingerprint.clone(),
                    url: if state.current_url.is_empty() {
                        None
                    } else {
                        Some(state.current_url.clone())
                    },
                })));
            }
        }
    }

    let mut last_row: Option<Map<String, Value>> = None;

    for (ext_idx, extract) in extracts.iter().enumerate() {
        let Some(fields) = &extract.fields else {
            continue;
        };

        // Build base page-level fields (carried + context + non-item element fields).
        let mut base_row = Map::new();
        for (ck, cv) in &state.carried {
            base_row.insert(ck.clone(), cv.clone());
        }
        for (field_name, declared) in fields {
            match declared {
                DeclaredField::Context(cf) => {
                    let raw = match &cf.kind {
                        ContextFieldKind::Url {} => state.current_url.clone(),
                        ContextFieldKind::Data { .. } | ContextFieldKind::Model { .. } => {
                            return Err(StepRunnerError::InvalidInput {
                                name: field_name.clone(),
                                message: "context data/model field is not runnable in v1"
                                    .to_owned(),
                            });
                        }
                    };
                    let cleaned = apply_clean_pipeline(
                        state.compiled.clean_steps_for(&cf.id),
                        &raw,
                        cf.field_type,
                    )
                    .unwrap_or(Value::Null);
                    base_row.insert(field_name.clone(), cleaned);
                }
                DeclaredField::Element(ef) if ef.item.is_none() => {
                    let wire_key = if extracts.len() == 1 {
                        field_name.clone()
                    } else {
                        format!("e{ext_idx}__{field_name}")
                    };
                    let raw_val = page_read
                        .as_ref()
                        .and_then(|pr| pr.values.get(&wire_key))
                        .cloned()
                        .unwrap_or(Value::Null);
                    let clean_steps = state.compiled.clean_steps_for(&ef.id);
                    let final_val = process_element_field_value(
                        field_name,
                        ef,
                        raw_val,
                        clean_steps,
                        &mut state.take_totals,
                    )?;
                    base_row.insert(field_name.clone(), final_val);
                }
                DeclaredField::Element(_) => {}
            }
        }

        if let Some(item) = &state.active_item {
            base_row.insert(
                "_item_index".to_owned(),
                Value::Number((item.index as u64).into()),
            );
            base_row.insert("_item_value".to_owned(), Value::String(item.value.clone()));
        }

        let row_groups = &row_groups_by_extract[ext_idx];
        if row_groups.is_empty() {
            // If InfiniteScroll collected virtualized rows and there are no DOM `PageField::Rows`,
            // preserve virtualized scroll rows cleanly.
            if let Some(collected) = scroll_collected
                && !collected.rows.is_empty()
                && base_row.values().all(|v| v.is_null())
            {
                for scroll_val in &collected.rows {
                    let mut r = base_row.clone();
                    if let Some(obj) = scroll_val.as_object() {
                        for (k, v) in obj {
                            r.insert(k.clone(), v.clone());
                        }
                    } else {
                        r.insert("value".to_owned(), scroll_val.clone());
                    }
                    last_row = Some(r.clone());
                    emit_row(state, &extract.dataset, Value::Object(r), client).await?;
                }
            } else {
                last_row = Some(base_row.clone());
                emit_row(state, &extract.dataset, Value::Object(base_row), client).await?;
            }
            continue;
        }

        // Emit ONE row per item object returned in each `PageField::Rows` array!
        for group in row_groups {
            let mut items_arr = page_read
                .as_ref()
                .and_then(|pr| pr.values.get(&group.wire_key))
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();

            // Preserve virtualized rows from `ScrollCollected` when the live DOM only kept fewer rows.
            if let Some(collected) = scroll_collected
                && collected.rows.len() > items_arr.len()
            {
                let mut synthesized = Vec::with_capacity(collected.rows.len());
                for scroll_val in &collected.rows {
                    if scroll_val.is_object() {
                        synthesized.push(scroll_val.clone());
                    } else if let Some((first_name, _)) = group.fields.first() {
                        let mut m = Map::new();
                        m.insert(first_name.clone(), scroll_val.clone());
                        synthesized.push(Value::Object(m));
                    }
                }
                if !synthesized.is_empty() {
                    items_arr = synthesized;
                }
            }

            // Check drift on empty rows container or missing required fields inside row items.
            if let Some(read) = &page_read {
                let no_element_paths: HashSet<&str> = read
                    .unread
                    .iter()
                    .filter(|u| u.reason == UnreadReason::NoElement)
                    .map(|u| u.field.trim_start_matches('/'))
                    .collect();

                if items_arr.is_empty() && no_element_paths.contains(group.wire_key.as_str()) {
                    for (_, ef) in &group.fields {
                        if ef.required {
                            return Err(StepRunnerError::Drift(Box::new(DriftFailure {
                                step_id: step.id.clone(),
                                target_id: ef.target_id.clone(),
                                fingerprint: ef.fingerprint.clone(),
                                url: if state.current_url.is_empty() {
                                    None
                                } else {
                                    Some(state.current_url.clone())
                                },
                            })));
                        }
                    }
                }

                for (row_idx, _) in items_arr.iter().enumerate() {
                    for (fname, ef) in &group.fields {
                        let path_key = format!("{}/{row_idx}/{fname}", group.wire_key);
                        if ef.required && no_element_paths.contains(path_key.as_str()) {
                            return Err(StepRunnerError::Drift(Box::new(DriftFailure {
                                step_id: step.id.clone(),
                                target_id: ef.target_id.clone(),
                                fingerprint: ef.fingerprint.clone(),
                                url: if state.current_url.is_empty() {
                                    None
                                } else {
                                    Some(state.current_url.clone())
                                },
                            })));
                        }
                    }
                }
            }

            for item_val in items_arr {
                let mut row = base_row.clone();
                let item_obj = item_val.as_object();
                for (field_name, ef) in &group.fields {
                    let raw_val = item_obj
                        .and_then(|m| m.get(field_name.as_str()))
                        .cloned()
                        .unwrap_or(Value::Null);
                    let clean_steps = state.compiled.clean_steps_for(&ef.id);
                    let final_val = process_element_field_value(
                        field_name,
                        ef,
                        raw_val,
                        clean_steps,
                        &mut state.take_totals,
                    )?;
                    row.insert(field_name.clone(), final_val);
                }
                last_row = Some(row.clone());
                emit_row(state, &extract.dataset, Value::Object(row), client).await?;
            }
        }
    }

    Ok(last_row)
}

fn process_element_field_value(
    field_name: &str,
    ef: &ElementField,
    raw_val: Value,
    clean_steps: &[crate::clean::CompiledCleanStep],
    take_totals: &mut HashMap<String, usize>,
) -> Result<Value, StepRunnerError> {
    let raw_items: Vec<Value> = match raw_val {
        Value::Null => Vec::new(),
        Value::Array(arr) => arr,
        other => vec![other],
    };

    let cleaned_items: Vec<Value> = raw_items
        .into_iter()
        .filter_map(|v| match v {
            Value::Null => None,
            Value::String(s) => apply_clean_pipeline(clean_steps, &s, ef.field_type),
            other => {
                if clean_steps.is_empty()
                    && matches!(ef.field_type, FieldType::Number | FieldType::Integer)
                {
                    Some(other)
                } else {
                    apply_clean_pipeline(clean_steps, &other.to_string(), ef.field_type)
                }
            }
        })
        .collect();

    let total_counter = take_totals.entry(ef.id.clone()).or_insert(0);
    let after_take = apply_field_take(cleaned_items, ef.take.as_ref(), total_counter);

    if let Some(item_cfg) = &ef.item {
        apply_field_several(field_name, after_take, item_cfg.several)
    } else if ef.take.is_some() {
        Ok(Value::Array(after_take))
    } else {
        Ok(after_take.into_iter().next().unwrap_or(Value::Null))
    }
}

async fn emit_row<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    dataset_name: &str,
    row: Value,
    client: ProtocolClient<'_, T>,
) -> Result<(), StepRunnerError> {
    if !is_valid_step_name(dataset_name) {
        return Err(StepRunnerError::InvalidInput {
            name: "dataset".to_owned(),
            message: format!("invalid dataset name `{dataset_name}`"),
        });
    }

    let accepted = state.quality.observe_row(dataset_name, &row);
    state.counters.rows_observed += 1;
    if !accepted {
        // Rejected rows are neither pushed to Foxhound nor written to storage_dir.
        return Ok(());
    }

    if state.compiled.product == StepListProduct::Foxhound
        && let Some(attempt) = &state.attempt
    {
        let record = RecordData::of(&row).map_err(|err| StepRunnerError::InvalidInput {
            name: dataset_name.to_owned(),
            message: err.to_string(),
        })?;
        let _ = client
            .crawl_request_push(&CrawlRequestPushParams {
                run_id: state.run_id.clone(),
                crawl_request_id: attempt.crawl_request_id.clone(),
                lease_epoch: attempt.lease_epoch,
                dataset: dataset_name.to_owned(),
                records: vec![record],
            })
            .await?;
    }

    if let Some(storage_dir) = &state.run_input.storage_dir {
        let seq = state
            .dataset_row_seq
            .entry(dataset_name.to_owned())
            .or_insert(0);
        *seq += 1;
        let ds_dir = storage_dir.join("datasets").join(dataset_name);
        if state.created_dataset_dirs.insert(dataset_name.to_owned()) {
            tokio::fs::create_dir_all(&ds_dir)
                .await
                .map_err(|err| StepRunnerError::Io(err.to_string()))?;
        }
        let row_path = ds_dir.join(format!("{:09}.json", *seq));
        let bytes =
            serde_json::to_vec_pretty(&row).map_err(|err| StepRunnerError::Io(err.to_string()))?;
        tokio::fs::write(&row_path, bytes)
            .await
            .map_err(|err| StepRunnerError::Io(err.to_string()))?;
    }

    state.emitted_rows.push(row);
    Ok(())
}

// ============================================================================
// Pagination (LoadMore / InfiniteScroll pre-extract; NextLink / PageNumbers / DataAPI post-extract)
// ============================================================================

async fn execute_pre_extract_pagination<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    step: &Step,
    pagination: &Pagination,
    client: ProtocolClient<'_, T>,
) -> Result<Option<ScrollCollected>, StepRunnerError> {
    match pagination {
        Pagination::LoadMore { button, cap, .. } => {
            let mut clicks = 0u64;
            while clicks < *cap {
                let loc = ProtoLocator::new(state.page_id.clone(), button.clone());
                match client
                    .locator_click(&ClickParams {
                        locator: loc,
                        button: None,
                        click_count: None,
                        delay: None,
                        force: None,
                    })
                    .await
                {
                    Ok(_) => {
                        clicks += 1;
                        state.pages_fetched += 1;
                    }
                    Err(err) if err.is_target_miss() => break,
                    Err(err) => return Err(err.into()),
                }
            }
            Ok(None)
        }
        Pagination::InfiniteScroll { cap, .. } => {
            let scroll_locator = derive_scroll_container_locator(state.page_id.clone(), step)?;
            let collected = client
                .locator_scroll_collect(&LocatorScrollCollectParams {
                    locator: scroll_locator,
                    function:
                        "(el) => ({ key: el.textContent || '', value: el.textContent || '' })"
                            .to_owned(),
                    arg: None,
                    world: Some(World::Isolated),
                    max_rows: Some(*cap),
                    idle_steps: Some(3),
                    step_wait: None,
                    timeout: None,
                })
                .await?;
            Ok(Some(collected))
        }
        _ => Ok(None),
    }
}

fn derive_scroll_container_locator(
    page_id: PageId,
    step: &Step,
) -> Result<ProtoLocator, StepRunnerError> {
    if let Some(extracts) = &step.extract {
        // Prefer the repeated-item container locator (`ElementField.item.locator`) when present.
        for extract in extracts {
            if let Some(fields) = &extract.fields {
                for declared in fields.values() {
                    if let DeclaredField::Element(ef) = declared
                        && let Some(item_cfg) = &ef.item
                    {
                        return proto_locator_for_rung(page_id, &item_cfg.locator);
                    }
                }
            }
        }
        for extract in extracts {
            if let Some(fields) = &extract.fields {
                for declared in fields.values() {
                    if let DeclaredField::Element(ef) = declared
                        && let Some(first_rung) = ef.ladder.first()
                    {
                        return proto_locator_for_rung(page_id, first_rung);
                    }
                }
            }
        }
    }
    Ok(ProtoLocator::new(page_id, "body > *".to_owned()))
}

fn build_step_continuation_payload(state: &ActiveRunState<'_>, next_page_count: u64) -> Value {
    let mut map = Map::new();
    map.insert(
        "_page_count".to_owned(),
        Value::Number(next_page_count.into()),
    );
    if let Some(item) = &state.active_item {
        map.insert(
            "_item_index".to_owned(),
            Value::Number((item.index as u64).into()),
        );
        map.insert("_item_value".to_owned(), Value::String(item.value.clone()));
        map.insert("_item_key".to_owned(), Value::String(item.key.clone()));
    }
    if !state.carried.is_empty() {
        map.insert("_carried".to_owned(), Value::Object(state.carried.clone()));
    }
    Value::Object(map)
}

async fn execute_post_extract_pagination<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    step: &Step,
    pagination: &Pagination,
    client: ProtocolClient<'_, T>,
) -> Result<(), StepRunnerError> {
    match pagination {
        Pagination::NextLink { links, cap, .. } | Pagination::PageNumbers { links, cap, .. } => {
            if state.current_step_page_count >= *cap {
                return Ok(());
            }
            let is_next_link = matches!(pagination, Pagination::NextLink { .. });

            if let Some(attempt) = state.attempt.clone() {
                let matched = client
                    .crawl_request_links(&CrawlRequestLinksParams {
                        run_id: state.run_id.clone(),
                        crawl_request_id: attempt.crawl_request_id.clone(),
                        lease_epoch: attempt.lease_epoch,
                        locator: ProtoLocator::new(state.page_id.clone(), links.clone()),
                    })
                    .await?;
                let mut enqueued = 0u64;
                for link in matched.links {
                    if state.current_step_page_count + enqueued >= *cap {
                        break;
                    }
                    let Some(url) = link.url.or(link.href) else {
                        continue;
                    };
                    let resolved = resolve_against_current(&state.current_url, &url)?;
                    check_egress_url(&resolved, &state.compiled.allowed_domains)?;
                    let next_count = state.current_step_page_count + enqueued + 1;
                    let payload = build_step_continuation_payload(state, next_count);
                    let _ = client
                        .crawl_request_enqueue(&CrawlRequestEnqueueParams {
                            run_id: state.run_id.clone(),
                            crawl_request_id: attempt.crawl_request_id.clone(),
                            lease_epoch: attempt.lease_epoch,
                            page_id: Some(state.page_id.clone()),
                            url: resolved,
                            label: step.name.clone(),
                            payload: Some(payload),
                            priority: 0,
                            forefront: false,
                            key: None,
                            method: HttpMethod::get(),
                            headers: BTreeMap::new(),
                            secret_headers: BTreeMap::new(),
                            body: None,
                        })
                        .await?;
                    enqueued += 1;
                    if is_next_link {
                        break;
                    }
                }
            } else {
                // Collie action-only fallback: read links via `page.read` and follow via `page.goto`.
                let mut visited = HashSet::new();
                visited.insert(state.current_url.clone());
                let mut page_num = state.current_step_page_count;
                while page_num < *cap {
                    let mut fields = BTreeMap::new();
                    fields.insert(
                        "pagination_links".to_owned(),
                        PageField::List(ListField {
                            list: ValueField {
                                locator: FieldLocator::Css {
                                    selector: links.clone(),
                                },
                                fallbacks: Vec::new(),
                                attribute: Some("href".to_owned()),
                                matched: None,
                                transform: FieldTransform::Text,
                            },
                        }),
                    );
                    state.counters.page_reads += 1;
                    let read = client
                        .page_read(&PageReadParams {
                            page_id: state.page_id.clone(),
                            fields,
                        })
                        .await?;
                    let next_url = read
                        .values
                        .get("pagination_links")
                        .and_then(Value::as_array)
                        .and_then(|arr| {
                            arr.iter().filter_map(Value::as_str).find_map(|raw| {
                                let resolved =
                                    resolve_against_current(&state.current_url, raw).ok()?;
                                if visited.contains(&resolved) {
                                    None
                                } else {
                                    Some(resolved)
                                }
                            })
                        });
                    let Some(target_url) = next_url else {
                        break;
                    };
                    check_egress_url(&target_url, &state.compiled.allowed_domains)?;
                    visited.insert(target_url.clone());
                    let nav = client
                        .page_goto(&GotoParams {
                            page_id: state.page_id.clone(),
                            url: target_url.clone(),
                            wait_until: None,
                            timeout: None,
                        })
                        .await?;
                    if let Some(resp) = nav.response {
                        check_response_egress(&resp, &state.compiled.allowed_domains)?;
                        state.set_current_url(resp.url);
                    } else {
                        state.set_current_url(target_url);
                    }
                    state.pages_fetched += 1;
                    page_num += 1;
                    state.current_step_page_count = page_num;
                    if let Some(actions) = &step.actions {
                        for action in actions {
                            if !matches!(action.kind, PageActionKind::Go { .. }) {
                                execute_action_with_policy(state, step, action, client).await?;
                            }
                        }
                    }
                }
            }
            Ok(())
        }
        Pagination::DataApiPage { .. }
        | Pagination::DataApiOffset { .. }
        | Pagination::DataApiCursor { .. }
        | Pagination::DataApiNextAddress { .. } => {
            enqueue_first_data_api_page(state, step, pagination, client).await
        }
        Pagination::LoadMore { .. } | Pagination::InfiniteScroll { .. } => Ok(()),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DataApiCrawlPayload {
    step_name: String,
    page_index: u64,
    dataset: String,
}

async fn enqueue_first_data_api_page<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    step: &Step,
    pagination: &Pagination,
    client: ProtocolClient<'_, T>,
) -> Result<(), StepRunnerError> {
    let Some(attempt) = state.attempt.clone() else {
        return Err(StepRunnerError::InvalidInput {
            name: "data API".to_owned(),
            message: "data API pagination requires Foxhound crawl execution".to_owned(),
        });
    };

    let first_url = match pagination {
        Pagination::DataApiPage { url, .. } => {
            let base = substitute_placeholders(url, &state.resolved, state.active_item.as_ref())?;
            base.replace("{page}", "1")
        }
        Pagination::DataApiOffset { url, .. } => {
            let base = substitute_placeholders(url, &state.resolved, state.active_item.as_ref())?;
            base.replace("{offset}", "0")
        }
        Pagination::DataApiCursor { url, .. } => {
            let base = substitute_placeholders(url, &state.resolved, state.active_item.as_ref())?;
            base.replace("{cursor}", "")
        }
        Pagination::DataApiNextAddress { url, .. } => {
            substitute_placeholders(url, &state.resolved, state.active_item.as_ref())?
        }
        _ => return Ok(()),
    };

    check_egress_url(&first_url, &state.compiled.allowed_domains)?;

    let dataset_name = step
        .extract
        .as_ref()
        .and_then(|e| e.first().map(|ext| ext.dataset.clone()))
        .unwrap_or_else(|| state.compiled.primary_dataset.clone());

    let mut payload_map = Map::new();
    payload_map.insert(
        "_data_api".to_owned(),
        serde_json::to_value(DataApiCrawlPayload {
            step_name: step.name.clone(),
            page_index: 1,
            dataset: dataset_name,
        })
        .map_err(|err| StepRunnerError::Io(err.to_string()))?,
    );
    if let Some(item) = &state.active_item {
        payload_map.insert(
            "_item_index".to_owned(),
            Value::Number((item.index as u64).into()),
        );
        payload_map.insert("_item_value".to_owned(), Value::String(item.value.clone()));
        payload_map.insert("_item_key".to_owned(), Value::String(item.key.clone()));
    }
    if !state.carried.is_empty() {
        payload_map.insert("_carried".to_owned(), Value::Object(state.carried.clone()));
    }

    let _ = client
        .crawl_request_enqueue(&CrawlRequestEnqueueParams {
            run_id: state.run_id.clone(),
            crawl_request_id: attempt.crawl_request_id,
            lease_epoch: attempt.lease_epoch,
            page_id: Some(state.page_id.clone()),
            url: first_url,
            label: data_api_label(&step.name),
            payload: Some(Value::Object(payload_map)),
            priority: 0,
            forefront: false,
            key: None,
            method: HttpMethod::get(),
            headers: BTreeMap::new(),
            secret_headers: BTreeMap::new(),
            body: None,
        })
        .await?;
    Ok(())
}

async fn handle_data_api_crawl_page<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    params: &CrawlRequestHandleParams,
    meta: &DataApiCrawlPayload,
    client: ProtocolClient<'_, T>,
) -> Result<(), StepRunnerError> {
    let step = state
        .compiled
        .document
        .steps
        .iter()
        .find(|s| s.name == meta.step_name)
        .ok_or_else(|| StepRunnerError::InvalidInput {
            name: "data API".to_owned(),
            message: format!("unknown step `{}` in data API payload", meta.step_name),
        })?;
    let Some(pagination) = &step.paginate else {
        return Ok(());
    };

    let resp = params
        .response
        .as_ref()
        .ok_or_else(|| StepRunnerError::InvalidInput {
            name: "data API".to_owned(),
            message: format!(
                "crawl request `{}` returned no HTTP response",
                params.crawl_request.url
            ),
        })?;
    check_response_egress(resp, &state.compiled.allowed_domains)?;

    let handle = client
        .response_body(&ResponseBodyParams {
            page_id: state.page_id.clone(),
            request_id: resp.request_id.clone(),
            timeout: None,
        })
        .await?;
    let bytes = client.read_body_bytes(&handle).await?;
    let json_body: Value =
        serde_json::from_slice(&bytes).map_err(|err| StepRunnerError::InvalidInput {
            name: "data API".to_owned(),
            message: format!("response body at `{}` is not valid JSON: {err}", resp.url),
        })?;

    let (items_path, cap) = match pagination {
        Pagination::DataApiPage { items, cap, .. }
        | Pagination::DataApiOffset { items, cap, .. }
        | Pagination::DataApiCursor { items, cap, .. }
        | Pagination::DataApiNextAddress { items, cap, .. } => (items.as_str(), *cap),
        _ => return Ok(()),
    };

    let items_arr = extract_json_data_path(&json_body, items_path)
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if items_arr.is_empty() {
        return Ok(());
    }

    for item_val in items_arr {
        let mut row_obj = match item_val {
            Value::Object(map) => map,
            other => {
                let mut m = Map::new();
                m.insert("value".to_owned(), other);
                m
            }
        };
        for (ck, cv) in &state.carried {
            row_obj.entry(ck.clone()).or_insert_with(|| cv.clone());
        }
        if let Some(item) = &state.active_item {
            row_obj.insert(
                "_item_index".to_owned(),
                Value::Number((item.index as u64).into()),
            );
            row_obj.insert("_item_value".to_owned(), Value::String(item.value.clone()));
        }
        emit_row(state, &meta.dataset, Value::Object(row_obj), client).await?;
    }

    if meta.page_index >= cap {
        return Ok(());
    }

    let next_page_index = meta.page_index + 1;
    let next_url: Option<String> = match pagination {
        Pagination::DataApiPage { url, .. } => {
            let base = substitute_placeholders(url, &state.resolved, state.active_item.as_ref())?;
            Some(base.replace("{page}", &next_page_index.to_string()))
        }
        Pagination::DataApiOffset { url, size, .. } => {
            let base = substitute_placeholders(url, &state.resolved, state.active_item.as_ref())?;
            let next_offset = meta.page_index.saturating_mul(*size);
            Some(base.replace("{offset}", &next_offset.to_string()))
        }
        Pagination::DataApiCursor { url, cursor, .. } => {
            let next_cursor = extract_json_data_path(&json_body, cursor)
                .and_then(value_to_substitution_string)
                .filter(|s| !s.is_empty());
            if let Some(c) = next_cursor {
                let base =
                    substitute_placeholders(url, &state.resolved, state.active_item.as_ref())?;
                Some(base.replace("{cursor}", &c))
            } else {
                None
            }
        }
        Pagination::DataApiNextAddress { next, .. } => {
            let next_addr = extract_json_data_path(&json_body, next)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            if let Some(raw_next) = next_addr {
                Some(resolve_against_current(&resp.url, raw_next)?)
            } else {
                None
            }
        }
        _ => None,
    };

    let Some(next_url) = next_url else {
        return Ok(());
    };
    check_egress_url(&next_url, &state.compiled.allowed_domains)?;

    if let Some(attempt) = state.attempt.clone() {
        let mut payload_map = Map::new();
        payload_map.insert(
            "_data_api".to_owned(),
            serde_json::to_value(DataApiCrawlPayload {
                step_name: meta.step_name.clone(),
                page_index: next_page_index,
                dataset: meta.dataset.clone(),
            })
            .map_err(|err| StepRunnerError::Io(err.to_string()))?,
        );
        if let Some(item) = &state.active_item {
            payload_map.insert(
                "_item_index".to_owned(),
                Value::Number((item.index as u64).into()),
            );
            payload_map.insert("_item_value".to_owned(), Value::String(item.value.clone()));
            payload_map.insert("_item_key".to_owned(), Value::String(item.key.clone()));
        }
        if !state.carried.is_empty() {
            payload_map.insert("_carried".to_owned(), Value::Object(state.carried.clone()));
        }
        let _ = client
            .crawl_request_enqueue(&CrawlRequestEnqueueParams {
                run_id: state.run_id.clone(),
                crawl_request_id: attempt.crawl_request_id,
                lease_epoch: attempt.lease_epoch,
                page_id: Some(state.page_id.clone()),
                url: next_url,
                label: data_api_label(&step.name),
                payload: Some(Value::Object(payload_map)),
                priority: 0,
                forefront: false,
                key: None,
                method: HttpMethod::get(),
                headers: BTreeMap::new(),
                secret_headers: BTreeMap::new(),
                body: None,
            })
            .await?;
    }

    Ok(())
}

async fn execute_follow_rule<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    step: &Step,
    rule_idx: usize,
    rule: &FollowRule,
    latest_row: Option<&Map<String, Value>>,
    client: ProtocolClient<'_, T>,
) -> Result<(), StepRunnerError> {
    let Some(attempt) = &state.attempt else {
        return Ok(());
    };

    let matched = client
        .crawl_request_links(&CrawlRequestLinksParams {
            run_id: state.run_id.clone(),
            crawl_request_id: attempt.crawl_request_id.clone(),
            lease_epoch: attempt.lease_epoch,
            locator: ProtoLocator::new(state.page_id.clone(), rule.links.clone()),
        })
        .await?;

    let precompiled = state.compiled.follow_patterns_for(&step.id, rule_idx);
    let mut enqueued = 0u64;

    let mut payload_map = Map::new();
    if let Some(item) = &state.active_item {
        payload_map.insert(
            "_item_index".to_owned(),
            Value::Number((item.index as u64).into()),
        );
        payload_map.insert("_item_value".to_owned(), Value::String(item.value.clone()));
        payload_map.insert("_item_key".to_owned(), Value::String(item.key.clone()));
    }
    if let Some(carry_fields) = &rule.carry {
        let mut carried_obj = state.carried.clone();
        if let Some(row) = latest_row {
            for field in carry_fields {
                if let Some(val) = row.get(field) {
                    carried_obj.insert(field.clone(), val.clone());
                }
            }
        }
        if !carried_obj.is_empty() {
            payload_map.insert("_carried".to_owned(), Value::Object(carried_obj));
        }
    }
    let payload = if payload_map.is_empty() {
        None
    } else {
        Some(Value::Object(payload_map))
    };

    for link in matched.links {
        if let Some(limit) = rule.limit
            && enqueued >= limit
        {
            break;
        }
        let Some(raw_url) = link.url.or(link.href) else {
            continue;
        };
        let resolved = resolve_against_current(&state.current_url, &raw_url)?;
        if check_egress_url(&resolved, &state.compiled.allowed_domains).is_err() {
            continue;
        }
        if let Some(patterns) = precompiled {
            if !patterns.include.is_empty()
                && !patterns.include.iter().any(|re| re.is_match(&resolved))
            {
                continue;
            }
            if patterns.exclude.iter().any(|re| re.is_match(&resolved)) {
                continue;
            }
        }

        let _ = client
            .crawl_request_enqueue(&CrawlRequestEnqueueParams {
                run_id: state.run_id.clone(),
                crawl_request_id: attempt.crawl_request_id.clone(),
                lease_epoch: attempt.lease_epoch,
                page_id: Some(state.page_id.clone()),
                url: resolved,
                label: rule.label.clone(),
                payload: payload.clone(),
                priority: 0,
                forefront: false,
                key: None,
                method: HttpMethod::get(),
                headers: BTreeMap::new(),
                secret_headers: BTreeMap::new(),
                body: None,
            })
            .await?;
        enqueued += 1;
    }

    Ok(())
}

fn resolve_against_current(base_url: &str, raw: &str) -> Result<String, StepRunnerError> {
    if let Ok(abs) = Url::parse(raw) {
        return Ok(abs.into());
    }
    if let Ok(base) = Url::parse(base_url)
        && let Ok(joined) = base.join(raw)
    {
        return Ok(joined.into());
    }
    Err(StepRunnerError::InvalidInput {
        name: "url".to_owned(),
        message: format!("cannot resolve URL `{raw}` against `{base_url}`"),
    })
}

/// Sanitizes a download filename against path traversal, trailing dots/spaces, and Windows
/// reserved DOS device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`..`COM9`, `LPT1`..`LPT9`).
fn sanitize_filename(name: &str) -> String {
    let raw: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = raw.trim_end_matches(['.', ' ']);
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return "download.bin".to_owned();
    }
    let stem = trimmed.split('.').next().unwrap_or(trimmed);
    let is_windows_device = matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if is_windows_device {
        format!("file_{trimmed}")
    } else {
        trimmed.to_owned()
    }
}

fn finalize_report(state: ActiveRunState<'_>) -> StepListRunReport {
    let quality = state.quality.finish();
    StepListRunReport {
        step_runner_version: STEP_RUNNER_VERSION.to_owned(),
        product: state.compiled.product,
        run_id: state.run_id.as_str().to_owned(),
        allowed_domains: state.compiled.allowed_domains.clone(),
        items_processed: state.items_processed,
        rows_emitted: state.emitted_rows.len() as u64,
        pages_fetched: state.pages_fetched,
        effects_performed: state.effects_performed,
        effects_skipped_from_journal: state.effects_skipped_from_journal,
        downloads_saved: state.downloads_saved,
        quality,
        emitted_rows: state.emitted_rows,
        counters: state.counters,
    }
}

/// Helper converting `StepListProduct` to `goodfetch_protocol::catalog::Product`.
pub const fn protocol_product_of(product: StepListProduct) -> ProtoProduct {
    match product {
        StepListProduct::Collie => ProtoProduct::Collie,
        StepListProduct::Foxhound => ProtoProduct::Foxhound,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_filename_hardens_windows_dos_devices_and_trailing_dots() {
        assert_eq!(sanitize_filename("CON"), "file_CON");
        assert_eq!(sanitize_filename("con.txt"), "file_con.txt");
        assert_eq!(sanitize_filename("NUL.pdf"), "file_NUL.pdf");
        assert_eq!(sanitize_filename("com1.csv"), "file_com1.csv");
        assert_eq!(sanitize_filename("LPT9.log"), "file_LPT9.log");
        assert_eq!(sanitize_filename("report.pdf..."), "report.pdf");
        assert_eq!(sanitize_filename("..."), "download.bin");
        assert_eq!(sanitize_filename("../../etc/passwd"), ".._.._etc_passwd");
    }

    #[test]
    fn substitute_placeholders_is_single_pass_and_blocks_stored_secrets() {
        let mut values = HashMap::new();
        values.insert("first".to_owned(), Value::String("%second%".to_owned()));
        values.insert("second".to_owned(), Value::String("INJECTED".to_owned()));
        let mut secret_names = HashSet::new();
        secret_names.insert("api_secret".to_owned());
        let mut secret_values = HashMap::new();
        secret_values.insert("user_pin".to_owned(), SecretString::from("9876".to_owned()));

        let resolved = ResolvedInputs {
            values,
            secret_names,
            secret_domains: HashMap::new(),
            secret_values,
            for_each_name: None,
            for_each_items: Vec::new(),
        };

        // Single-pass: `%first%` expands to literal `"%second%"`, NOT `"INJECTED"`.
        let out = substitute_placeholders("val=%first%", &resolved, None).expect("single pass");
        assert_eq!(out, "val=%second%");

        // SecretValue substitutes cleanly without being treated as stored Secret.
        let pin = substitute_placeholders("pin=%user_pin%", &resolved, None).expect("secret value");
        assert_eq!(pin, "pin=9876");

        // Stored Secret is refused in plain-text placeholder substitution.
        let err = substitute_placeholders("token=%api_secret%", &resolved, None)
            .expect_err("stored secret refused");
        assert!(matches!(err, StepRunnerError::InvalidInput { .. }));
    }

    #[test]
    fn registrable_domain_for_placeholder_reduces_subdomains_using_protocol_psl() {
        assert_eq!(
            registrable_domain_for_placeholder("portal.example.com").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            registrable_domain_for_placeholder("shop.test").as_deref(),
            Some("shop.test")
        );
        assert_eq!(
            registrable_domain_for_placeholder("a.b.example.co.uk").as_deref(),
            Some("example.co.uk")
        );
    }
}
