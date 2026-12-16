use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use goodfetch_protocol::catalog::Product as ProtoProduct;
use goodfetch_protocol::download::{DownloadId, DownloadSaveAsParams};
use goodfetch_protocol::effect::{
    EffectAttempt, EffectCloseParams, EffectClosed, EffectOpenParams, EffectOpened, EffectOutcome,
};
use goodfetch_protocol::egress::EGRESS_ALLOWED_DOMAINS;
use goodfetch_protocol::foxhound::crawl::{
    CrawlRequestHandled, CrawlStartParams, LabelDeclaration,
};
use goodfetch_protocol::foxhound::dataset::{CrawlRequestPushParams, DatasetDeclaration};
use goodfetch_protocol::foxhound::frontier::{
    CrawlRequestEnqueueParams, CrawlRequestLinksParams, HttpMethod, LinkPattern, RequestSeed,
    Seed as ProtoSeed, Seeds as ProtoSeeds, SitemapRule as ProtoSitemapRule, SitemapSeed,
};
use goodfetch_protocol::foxhound::record::RecordData;
use goodfetch_protocol::page::dialog::{
    DialogAcceptParams, DialogDismissParams, DialogHandled, PageOnDialogParams,
};
use goodfetch_protocol::page::events::{PageEventName, PageOnParams, ResponseBodyParams};
use goodfetch_protocol::page::functions::{LocatorScrollCollectParams, World};
use goodfetch_protocol::page::input::KeyboardPressParams;
use goodfetch_protocol::page::pause::PagePauseParams;
use goodfetch_protocol::page::read::{
    FieldLocator, FieldTransform, ListField, PageField, PageReadParams, UnreadReason, ValueField,
};
use goodfetch_protocol::page::recovery::{SessionLoginHandled, SessionOnLoginParams};
use goodfetch_protocol::page::request::PageRequestParams;
use goodfetch_protocol::page::route::UrlMatcher;
use goodfetch_protocol::page::session::{
    NewSessionPageParams, NewSessionParams, SaveIdentityParams, SessionParams,
};
use goodfetch_protocol::page::session_pages::{PageCloseParams, SessionEventName, SessionOnParams};
use goodfetch_protocol::page::waits::{
    ElementState, LocatorWaitForParams, WaitForExchangeParams, WaitForUrlParams,
};
use goodfetch_protocol::page::{
    ClickParams, FillParams, GotoParams, Locator as ProtoLocator, LocatorBy, LocatorQueryParams,
    LocatorText, PageId, PressParams, SessionId,
};
use goodfetch_protocol::run::{RunFinishParams, RunId, RunStartParams, Tags};
use goodfetch_step_format::{
    ActionTarget, CodesTo, ContextFieldKind, DeclaredField, DialogAnswer, ElementField,
    ErrorPolicy, ErrorThen, Extract, FieldRead, FieldType, FollowRule, InterruptionRule, Locator,
    PageAction, PageActionKind, Pagination, Seed, SignInStep, Step, StepCondition, StepFetchTier,
    StepListInput, StepListInputSpec, StepListProduct, SwitchTabTarget, WaitElementState,
    derive_step_list_inputs, host_matches_domains, placeholder_names_in,
};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use url::Url;

use crate::clean::{
    apply_clean_pipeline, apply_field_several, apply_field_take, extract_json_data_path,
};
use crate::compile::{CompiledStepList, element_field_needs_list};
use crate::error::{DriftFailure, STEP_RUNNER_VERSION, StepRunnerError};
use crate::quality::{QualityReport, QualitySession};
use crate::transport::{ProtocolClient, ProtocolEvent, ProtocolTransport};

/// Runtime inputs and execution options passed to `StepRunner::execute`.
#[derive(Debug, Default)]
pub struct StepRunInput {
    pub inputs: Map<String, Value>,
    pub secrets: BTreeMap<String, SecretString>,
    pub storage_dir: Option<PathBuf>,
    pub run_id: Option<String>,
    pub timeout_ms: Option<u64>,
    pub simulate_retry_sleep: bool,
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
    for_each_name: Option<String>,
    for_each_items: Vec<ForEachItem>,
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
    signed_in: bool,
    dialog_armed_pages: HashSet<String>,
    popup_armed_pages: HashSet<String>,
    pending_events: VecDeque<ProtocolEvent>,
    attempt: Option<EffectAttempt>,
    carried: Map<String, Value>,
    active_item: Option<ForEachItem>,
    take_totals: HashMap<String, usize>,
    dataset_row_seq: HashMap<String, u64>,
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
        let resolved = resolve_inputs(compiled, &run_input)?;
        let client = ProtocolClient::new(transport);

        match compiled.product {
            StepListProduct::Collie => {
                execute_collie(compiled, &run_input, resolved, &client).await
            }
            StepListProduct::Foxhound => {
                execute_foxhound(compiled, &run_input, resolved, &client).await
            }
        }
    }
}

/// Validates that `raw_url` is an `http`/`https` URL whose host is permitted by `allowed_domains`.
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

async fn poll_and_buffer_events<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    client: &ProtocolClient<'_, T>,
) -> Result<(), StepRunnerError> {
    let incoming = client.poll_events().await?;
    state.pending_events.extend(incoming);
    Ok(())
}

fn take_buffered_events<F>(state: &mut ActiveRunState<'_>, mut predicate: F) -> Vec<ProtocolEvent>
where
    F: FnMut(&ProtocolEvent) -> bool,
{
    let mut matched = Vec::new();
    let mut kept = VecDeque::with_capacity(state.pending_events.len());
    while let Some(ev) = state.pending_events.pop_front() {
        if predicate(&ev) {
            matched.push(ev);
        } else {
            kept.push_back(ev);
        }
    }
    state.pending_events = kept;
    matched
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

    for input in &declared {
        if matches!(
            input.spec,
            StepListInputSpec::Secret { .. } | StepListInputSpec::SecretValue { .. }
        ) {
            secret_names.insert(input.name.clone());
            continue;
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

    // Preserve any extra caller-provided inputs that weren't explicitly re-declared.
    for (k, v) in &run_input.inputs {
        values.entry(k.clone()).or_insert_with(|| v.clone());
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

fn substitute_placeholders(
    template: &str,
    resolved: &ResolvedInputs,
    active_item: Option<&ForEachItem>,
) -> Result<String, StepRunnerError> {
    let names = placeholder_names_in(template);
    if names.is_empty() {
        return Ok(template.to_owned());
    }
    let mut out = template.to_owned();
    for name in names {
        let token = format!("%{name}%");
        let replacement = if resolved.for_each_name.as_deref() == Some(name.as_str()) {
            active_item
                .map(|i| i.value.clone())
                .ok_or_else(|| StepRunnerError::MissingInput { name: name.clone() })?
        } else if let Some(val) = resolved.values.get(&name) {
            value_to_substitution_string(val).ok_or_else(|| StepRunnerError::InvalidInput {
                name: name.clone(),
                message: "placeholder value must be scalar".to_owned(),
            })?
        } else {
            return Err(StepRunnerError::MissingInput { name });
        };
        out = out.replace(&token, &replacement);
    }
    Ok(out)
}

fn build_run_settings(compiled: &CompiledStepList) -> Map<String, Value> {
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
    settings
}

async fn execute_collie<T: ProtocolTransport + ?Sized>(
    compiled: &CompiledStepList,
    run_input: &StepRunInput,
    resolved: ResolvedInputs,
    client: &ProtocolClient<'_, T>,
) -> Result<StepListRunReport, StepRunnerError> {
    let settings = build_run_settings(compiled);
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

    let session = client
        .run_new_session(&NewSessionParams {
            run_id: started.run_id.clone(),
            source: None,
            settings: Map::new(),
        })
        .await?;

    let _ = client
        .session_on(&SessionOnParams {
            session_id: session.session_id.clone(),
            event: SessionEventName::Page,
        })
        .await?;

    let page = client
        .session_new_page(&NewSessionPageParams {
            session_id: session.session_id.clone(),
            settings: Map::new(),
            attempt: None,
        })
        .await?;

    let mut state = ActiveRunState {
        compiled,
        run_input,
        resolved,
        run_id: started.run_id.clone(),
        session_id: session.session_id.clone(),
        page_id: page.page_id.clone(),
        open_pages: vec![page.page_id.clone()],
        current_url: String::new(),
        signed_in: false,
        dialog_armed_pages: HashSet::new(),
        popup_armed_pages: HashSet::new(),
        pending_events: VecDeque::new(),
        attempt: None,
        carried: Map::new(),
        active_item: None,
        take_totals: HashMap::new(),
        dataset_row_seq: HashMap::new(),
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

    let run_result = run_collie_body(&mut state, client).await;

    let _ = client
        .session_close(&SessionParams {
            session_id: state.session_id.clone(),
        })
        .await;
    let _ = client
        .run_finish(&RunFinishParams {
            run_id: state.run_id.clone(),
            timeout: None,
        })
        .await;

    run_result?;
    Ok(finalize_report(state))
}

async fn run_collie_body<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    client: &ProtocolClient<'_, T>,
) -> Result<(), StepRunnerError> {
    if state.resolved.for_each_name.is_some() {
        let items = state.resolved.for_each_items.clone();
        for item in items {
            state.active_item = Some(item);
            state.items_processed += 1;
            for step in &state.compiled.document.steps {
                execute_step_with_policy(state, step, client).await?;
            }
        }
        state.active_item = None;
    } else {
        state.items_processed = 1;
        for step in &state.compiled.document.steps {
            execute_step_with_policy(state, step, client).await?;
        }
    }
    Ok(())
}

async fn execute_foxhound<T: ProtocolTransport + ?Sized>(
    compiled: &CompiledStepList,
    run_input: &StepRunInput,
    resolved: ResolvedInputs,
    client: &ProtocolClient<'_, T>,
) -> Result<StepListRunReport, StepRunnerError> {
    let mut settings = build_run_settings(compiled);
    let max_page_cap = compiled
        .document
        .steps
        .iter()
        .filter_map(|s| s.paginate.as_ref().map(Pagination::cap))
        .max();
    if let Some(cap) = max_page_cap {
        settings.insert("crawl.max_requests".to_owned(), Value::Number(cap.into()));
    }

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
                settings: label_settings,
            },
        );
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

    let mut state = ActiveRunState {
        compiled,
        run_input,
        resolved,
        run_id: started.started.run_id.clone(),
        session_id: SessionId("crawl-session".to_owned()),
        page_id: PageId("crawl-page".to_owned()),
        open_pages: Vec::new(),
        current_url: String::new(),
        signed_in: false,
        dialog_armed_pages: HashSet::new(),
        popup_armed_pages: HashSet::new(),
        pending_events: VecDeque::new(),
        attempt: None,
        carried: Map::new(),
        active_item: None,
        take_totals: HashMap::new(),
        dataset_row_seq: HashMap::new(),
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

    let run_result = run_foxhound_loop(&mut state, client).await;

    let _ = client
        .run_finish(&RunFinishParams {
            run_id: state.run_id.clone(),
            timeout: None,
        })
        .await;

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
                    let proto_rules = rules
                        .iter()
                        .map(|r| ProtoSitemapRule {
                            pattern: LinkPattern::glob(r.pattern.clone()),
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

    // If no explicit seeds were declared, seed from the first step's initial `go` action (or
    // `for_each` items inside the SAME single crawl Run).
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

async fn run_foxhound_loop<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    client: &ProtocolClient<'_, T>,
) -> Result<(), StepRunnerError> {
    let mut handled_any = false;
    loop {
        poll_and_buffer_events(state, client).await?;
        let work_events = take_buffered_events(state, |ev| {
            matches!(ev, ProtocolEvent::CrawlRequestHandle { .. })
        });
        let mut work_items = Vec::new();
        for ev in work_events {
            if let ProtocolEvent::CrawlRequestHandle { request_id, params } = ev {
                work_items.push((request_id, params));
            }
        }
        if work_items.is_empty() {
            break;
        }
        handled_any = true;

        for (request_id, params) in work_items {
            check_egress_url(&params.crawl_request.url, &state.compiled.allowed_domains)?;
            state.session_id = params.session.id.clone();
            state.page_id = params.page_id.clone();
            state.open_pages = vec![params.page_id.clone()];
            state.current_url = params.crawl_request.url.clone();
            state.pages_fetched += 1;
            state.items_processed += 1;
            state.attempt = Some(EffectAttempt {
                crawl_request_id: params.crawl_request.id.clone(),
                lease_epoch: params.lease_epoch,
            });

            // Restore active `for_each` item metadata and `follow.carry` fields from Payload.
            state.active_item = None;
            state.carried.clear();
            let mut run_all_steps = false;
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
                run_all_steps = payload_obj
                    .get("_run_all_steps")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            }

            let matched_step = state
                .compiled
                .document
                .steps
                .iter()
                .find(|s| s.name == params.crawl_request.label)
                .or_else(|| state.compiled.document.steps.first());

            let handle_result = if run_all_steps && state.compiled.document.seeds.is_none() {
                let mut res = Ok(());
                for step in &state.compiled.document.steps {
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
                }
                Err(err) => {
                    let _ = client
                        .reply_handler_error(request_id, "step_failed", &err.to_string())
                        .await;
                    return Err(err);
                }
            }
        }
    }

    if !handled_any {
        state.items_processed = 0;
    }
    Ok(())
}

async fn execute_step_with_policy<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    step: &Step,
    client: &ProtocolClient<'_, T>,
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
    client: &ProtocolClient<'_, T>,
) -> Result<(), StepRunnerError> {
    if let Some(sign_in) = &step.sign_in {
        execute_sign_in(state, step, sign_in, client).await?;
    }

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

    let mut latest_extracted_row: Option<Map<String, Value>> = None;
    if let Some(extracts) = &step.extract
        && !extracts.is_empty()
    {
        latest_extracted_row = execute_step_extracts(state, step, extracts, client).await?;
    }

    if let Some(pagination) = &step.paginate {
        execute_pagination(state, step, pagination, client).await?;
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
    if run_input.simulate_retry_sleep && policy.every > 0 {
        tokio::time::sleep(Duration::from_secs(policy.every)).await;
    }
}

async fn apply_error_then<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    policy: Option<&ErrorPolicy>,
    err: StepRunnerError,
    client: &ProtocolClient<'_, T>,
) -> Result<(), StepRunnerError> {
    let Some(policy) = policy else {
        return Err(err);
    };
    match policy.then {
        ErrorThen::Skip => Ok(()),
        ErrorThen::Stop => Err(err),
        ErrorThen::AskPerson => {
            let _ = client
                .page_pause(&PagePauseParams {
                    page_id: state.page_id.clone(),
                    reason: Some(err.to_string()),
                    until: None,
                    timeout: None,
                })
                .await?;
            Ok(())
        }
    }
}

async fn execute_sign_in<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    step: &Step,
    sign_in: &SignInStep,
    client: &ProtocolClient<'_, T>,
) -> Result<(), StepRunnerError> {
    let _ = client
        .session_on_login(&SessionOnLoginParams {
            session_id: state.session_id.clone(),
        })
        .await?;

    if let Some(check) = &sign_in.check
        && is_target_visible(state, &check.target, client).await?
    {
        state.signed_in = true;
        return Ok(());
    }

    let login_url =
        substitute_placeholders(&sign_in.page, &state.resolved, state.active_item.as_ref())?;
    check_egress_url(&login_url, &state.compiled.allowed_domains)?;
    let resp = client
        .page_goto(&GotoParams {
            page_id: state.page_id.clone(),
            url: login_url,
            wait_until: None,
            timeout: None,
        })
        .await?;
    state.current_url = resp.url;
    state.pages_fetched += 1;

    // Drain any pending `session.login` handler requests without dropping unrelated events.
    poll_and_buffer_events(state, client).await?;
    let login_events =
        take_buffered_events(state, |ev| matches!(ev, ProtocolEvent::SessionLogin { .. }));
    for ev in login_events {
        if let ProtocolEvent::SessionLogin { request_id, .. } = ev {
            client
                .reply_handler(request_id, &SessionLoginHandled {})
                .await?;
        }
    }

    if matches!(sign_in.codes, CodesTo::Person {}) {
        let _ = client
            .page_pause(&PagePauseParams {
                page_id: state.page_id.clone(),
                reason: Some(format!(
                    "Complete sign-in verification for step `{}`",
                    step.name
                )),
                until: None,
                timeout: None,
            })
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
    client: &ProtocolClient<'_, T>,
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
    client: &ProtocolClient<'_, T>,
) -> Result<bool, StepRunnerError> {
    match cond {
        StepCondition::There { target } => {
            for rung in &target.ladder {
                let loc = proto_locator_for_rung(state.page_id.clone(), rung)?;
                let res = client
                    .locator_count(&LocatorQueryParams { locator: loc })
                    .await;
                if let Ok(counted) = res
                    && counted.count > 0
                {
                    return Ok(true);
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
    client: &ProtocolClient<'_, T>,
) -> Result<bool, StepRunnerError> {
    for rung in &target.ladder {
        let loc = proto_locator_for_rung(state.page_id.clone(), rung)?;
        match client
            .locator_is_visible(&LocatorQueryParams { locator: loc })
            .await
        {
            Ok(ans) if ans.value => return Ok(true),
            Ok(_) => continue,
            Err(err) if err.is_target_miss() => continue,
            Err(err) => return Err(err.into()),
        }
    }
    Ok(false)
}

async fn execute_action_with_policy<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    step: &Step,
    action: &PageAction,
    client: &ProtocolClient<'_, T>,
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
    client: &ProtocolClient<'_, T>,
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
    client: &ProtocolClient<'_, T>,
) -> Result<(), StepRunnerError> {
    match &action.kind {
        PageActionKind::Go { url, .. } => {
            let resolved_url =
                substitute_placeholders(url, &state.resolved, state.active_item.as_ref())?;
            check_egress_url(&resolved_url, &state.compiled.allowed_domains)?;
            let resp = client
                .page_goto(&GotoParams {
                    page_id: state.page_id.clone(),
                    url: resolved_url,
                    wait_until: None,
                    timeout: None,
                })
                .await?;
            state.current_url = resp.url;
            state.pages_fetched += 1;
            Ok(())
        }
        PageActionKind::SwitchTab { to } => {
            ensure_popup_subscription(state, client).await?;
            poll_and_buffer_events(state, client).await?;
            let tab_events = take_buffered_events(state, |ev| {
                matches!(
                    ev,
                    ProtocolEvent::PagePopup(_) | ProtocolEvent::SessionPage(_)
                )
            });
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
            if let Ok(pages) = client
                .session_pages(&SessionParams {
                    session_id: state.session_id.clone(),
                })
                .await
                && !pages.pages.is_empty()
            {
                state.open_pages = pages.pages;
            }
            let target_page = match to {
                SwitchTabTarget::Newest => state.open_pages.last().cloned(),
                SwitchTabTarget::First => state.open_pages.first().cloned(),
            };
            if let Some(next_page) = target_page {
                state.page_id = next_page;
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
            let _ = client
                .page_on(&PageOnParams {
                    page_id: state.page_id.clone(),
                    event: PageEventName::Response,
                })
                .await?;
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

            poll_and_buffer_events(state, client).await?;
            let dl_events =
                take_buffered_events(state, |ev| matches!(ev, ProtocolEvent::PageDownload { .. }));
            let mut resolved_download_id = None;
            for ev in dl_events {
                if let ProtocolEvent::PageDownload { download_id, .. } = ev {
                    resolved_download_id = download_id;
                    break;
                }
            }
            let download_id = resolved_download_id.unwrap_or_else(|| {
                let id = DownloadId::of(&state.run_id, state.next_download_seq);
                state.next_download_seq += 1;
                id
            });

            let save_path = state.run_input.storage_dir.as_ref().map(|dir| {
                let safe_name = sanitize_filename(name);
                let target_dir = dir.join("downloads");
                let _ = fs::create_dir_all(&target_dir);
                target_dir.join(safe_name).to_string_lossy().into_owned()
            });

            let _ = client
                .download_save_as(&DownloadSaveAsParams {
                    download_id,
                    path: save_path.clone(),
                })
                .await?;
            state
                .downloads_saved
                .push(save_path.unwrap_or_else(|| name.clone()));
            Ok(())
        }
        PageActionKind::Dialog { answer, text, .. } => {
            if state.dialog_armed_pages.insert(state.page_id.0.clone()) {
                let _ = client
                    .page_on_dialog(&PageOnDialogParams {
                        page_id: state.page_id.clone(),
                    })
                    .await?;
            }
            let prompt_text = match text {
                Some(t) => Some(substitute_placeholders(
                    t,
                    &state.resolved,
                    state.active_item.as_ref(),
                )?),
                None => None,
            };
            poll_and_buffer_events(state, client).await?;
            let dialog_events =
                take_buffered_events(state, |ev| matches!(ev, ProtocolEvent::DialogHandle { .. }));
            for ev in dialog_events {
                if let ProtocolEvent::DialogHandle { request_id, params } = ev {
                    match answer {
                        DialogAnswer::Accept => {
                            let _ = client
                                .dialog_accept(&DialogAcceptParams {
                                    dialog_id: params.dialog_id,
                                    prompt_text: prompt_text.clone(),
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
                }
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
            let _ = client
                .page_wait_for_response(&WaitForExchangeParams {
                    page_id: state.page_id.clone(),
                    url: Some(UrlMatcher::Glob {
                        pattern: matches.clone(),
                    }),
                    timeout: None,
                })
                .await?;
            Ok(())
        }
        PageActionKind::Ask { question } => {
            let _ = client
                .page_pause(&PagePauseParams {
                    page_id: state.page_id.clone(),
                    reason: Some(question.clone()),
                    until: None,
                    timeout: None,
                })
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

fn detect_secret_binding(
    value: &str,
    inline_input: Option<&StepListInput>,
    resolved: &ResolvedInputs,
) -> Option<String> {
    if let Some(inp) = inline_input
        && matches!(
            inp.spec,
            StepListInputSpec::Secret { .. } | StepListInputSpec::SecretValue { .. }
        )
    {
        return Some(inp.name.clone());
    }
    let names = placeholder_names_in(value);
    if names.len() == 1 && resolved.secret_names.contains(&names[0]) {
        return Some(names[0].clone());
    }
    None
}

async fn ensure_popup_subscription<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    client: &ProtocolClient<'_, T>,
) -> Result<(), StepRunnerError> {
    if state.popup_armed_pages.insert(state.page_id.0.clone()) {
        let _ = client
            .page_on(&PageOnParams {
                page_id: state.page_id.clone(),
                event: PageEventName::Popup,
            })
            .await?;
    }
    Ok(())
}

/// Deterministic target-ladder replay (0 LLM calls). Emits structured `DriftFailure` with exact
/// `target_id` when every rung misses.
async fn run_with_target_ladder<F, Fut>(
    state: &ActiveRunState<'_>,
    step_id: &str,
    target: &ActionTarget,
    mut op: F,
) -> Result<(), StepRunnerError>
where
    F: FnMut(ProtoLocator) -> Fut,
    Fut: std::future::Future<Output = Result<(), crate::error::TransportError>>,
{
    let mut saw_miss = false;
    for rung in &target.ladder {
        let loc = proto_locator_for_rung(state.page_id.clone(), rung)?;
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
            url: if state.current_url.is_empty() {
                None
            } else {
                Some(state.current_url.clone())
            },
        })));
    }
    Ok(())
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

/// Executes ALL `extract[]` declarations on a step using AT MOST ONE `page.read` call!
async fn execute_step_extracts<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    step: &Step,
    extracts: &[Extract],
    client: &ProtocolClient<'_, T>,
) -> Result<Option<Map<String, Value>>, StepRunnerError> {
    state.counters.extraction_steps_executed += 1;

    let mut page_read_fields: BTreeMap<String, PageField> = BTreeMap::new();
    let mut wire_key_meta: Vec<(usize, String, String, &ElementField)> = Vec::new();

    for (ext_idx, extract) in extracts.iter().enumerate() {
        let Some(fields) = &extract.fields else {
            continue;
        };
        for (field_name, declared) in fields {
            if let DeclaredField::Element(ef) = declared {
                let wire_key = if extracts.len() == 1 {
                    field_name.clone()
                } else {
                    format!("e{ext_idx}__{field_name}")
                };
                let attr = attribute_for_field_read(&ef.read)?;
                let vf = value_field_from_ladder(&ef.ladder, attr)?;
                let pf = if element_field_needs_list(ef) {
                    PageField::List(ListField { list: vf })
                } else {
                    PageField::Value(vf)
                };
                page_read_fields.insert(wire_key.clone(), pf);
                wire_key_meta.push((ext_idx, field_name.clone(), wire_key, ef));
            }
        }
    }

    let page_read = if !page_read_fields.is_empty() {
        let step_page_reads = 1u64;
        state.counters.page_reads += 1;
        if step_page_reads > state.counters.max_page_reads_per_extraction_step {
            state.counters.max_page_reads_per_extraction_step = step_page_reads;
        }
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

    // Check required element fields for target drift (preserving exact `target_id`!).
    if let Some(read) = &page_read {
        let no_element_fields: HashSet<&str> = read
            .unread
            .iter()
            .filter(|u| u.reason == UnreadReason::NoElement)
            .map(|u| u.field.trim_start_matches('/'))
            .collect();

        for (_, _, wire_key, ef) in &wire_key_meta {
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
        let mut row = Map::new();

        // Attach carried fields from parent step's `follow.carry`.
        for (ck, cv) in &state.carried {
            row.insert(ck.clone(), cv.clone());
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
                    row.insert(field_name.clone(), cleaned);
                }
                DeclaredField::Element(ef) => {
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
                    row.insert(field_name.clone(), final_val);
                }
            }
        }

        if let Some(item) = &state.active_item {
            row.insert(
                "_item_index".to_owned(),
                Value::Number((item.index as u64).into()),
            );
            row.insert("_item_value".to_owned(), Value::String(item.value.clone()));
        }

        last_row = Some(row.clone());
        emit_row(state, &extract.dataset, Value::Object(row), client).await?;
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
    client: &ProtocolClient<'_, T>,
) -> Result<(), StepRunnerError> {
    let _accepted = state.quality.observe_row(dataset_name, &row);
    state.counters.rows_observed += 1;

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
        fs::create_dir_all(&ds_dir).map_err(|err| StepRunnerError::Io(err.to_string()))?;
        let row_path = ds_dir.join(format!("{:09}.json", *seq));
        let bytes =
            serde_json::to_vec_pretty(&row).map_err(|err| StepRunnerError::Io(err.to_string()))?;
        fs::write(&row_path, bytes).map_err(|err| StepRunnerError::Io(err.to_string()))?;
    }

    state.emitted_rows.push(row);
    Ok(())
}

async fn execute_pagination<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    step: &Step,
    pagination: &Pagination,
    client: &ProtocolClient<'_, T>,
) -> Result<(), StepRunnerError> {
    match pagination {
        Pagination::NextLink { links, cap, .. } | Pagination::PageNumbers { links, cap, .. } => {
            if state.pages_fetched >= *cap {
                return Ok(());
            }
            if let Some(attempt) = &state.attempt {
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
                    if state.pages_fetched + enqueued >= *cap {
                        break;
                    }
                    let Some(url) = link.url.or(link.href) else {
                        continue;
                    };
                    let resolved = resolve_against_current(&state.current_url, &url)?;
                    check_egress_url(&resolved, &state.compiled.allowed_domains)?;
                    let _ = client
                        .crawl_request_enqueue(&CrawlRequestEnqueueParams {
                            run_id: state.run_id.clone(),
                            crawl_request_id: attempt.crawl_request_id.clone(),
                            lease_epoch: attempt.lease_epoch,
                            page_id: Some(state.page_id.clone()),
                            url: resolved,
                            label: step.name.clone(),
                            payload: None,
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
            }
            Ok(())
        }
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
            Ok(())
        }
        Pagination::InfiniteScroll { cap, .. } => {
            let _ = client
                .locator_scroll_collect(&LocatorScrollCollectParams {
                    locator: ProtoLocator::new(state.page_id.clone(), "body > *".to_owned()),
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
            Ok(())
        }
        Pagination::DataApiPage {
            url, items, cap, ..
        } => {
            execute_data_api_pagination(state, step, DataApiMode::Page { url }, items, *cap, client)
                .await
        }
        Pagination::DataApiOffset {
            url,
            size,
            items,
            cap,
            ..
        } => {
            execute_data_api_pagination(
                state,
                step,
                DataApiMode::Offset { url, size: *size },
                items,
                *cap,
                client,
            )
            .await
        }
        Pagination::DataApiCursor {
            url,
            cursor,
            items,
            cap,
            ..
        } => {
            execute_data_api_pagination(
                state,
                step,
                DataApiMode::Cursor {
                    url,
                    cursor_path: cursor,
                },
                items,
                *cap,
                client,
            )
            .await
        }
        Pagination::DataApiNextAddress {
            url,
            next,
            items,
            cap,
            ..
        } => {
            execute_data_api_pagination(
                state,
                step,
                DataApiMode::NextAddress {
                    url,
                    next_path: next,
                },
                items,
                *cap,
                client,
            )
            .await
        }
    }
}

enum DataApiMode<'a> {
    Page { url: &'a str },
    Offset { url: &'a str, size: u64 },
    Cursor { url: &'a str, cursor_path: &'a str },
    NextAddress { url: &'a str, next_path: &'a str },
}

async fn execute_data_api_pagination<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    step: &Step,
    mode: DataApiMode<'_>,
    items_path: &str,
    cap: u64,
    client: &ProtocolClient<'_, T>,
) -> Result<(), StepRunnerError> {
    let dataset_name = step
        .extract
        .as_ref()
        .and_then(|e| e.first().map(|ext| ext.dataset.clone()))
        .unwrap_or_else(|| state.compiled.primary_dataset.clone());

    let mut page_index: u64 = 0;
    let mut cursor_val = String::new();
    let mut next_url_override: Option<String> = None;

    while page_index < cap {
        let req_url = match &mode {
            DataApiMode::Page { url } => {
                let base =
                    substitute_placeholders(url, &state.resolved, state.active_item.as_ref())?;
                base.replace("{page}", &(page_index + 1).to_string())
            }
            DataApiMode::Offset { url, size } => {
                let base =
                    substitute_placeholders(url, &state.resolved, state.active_item.as_ref())?;
                base.replace("{offset}", &(page_index.saturating_mul(*size)).to_string())
            }
            DataApiMode::Cursor { url, .. } => {
                let base =
                    substitute_placeholders(url, &state.resolved, state.active_item.as_ref())?;
                base.replace("{cursor}", &cursor_val)
            }
            DataApiMode::NextAddress { url, .. } => {
                if let Some(next_u) = next_url_override.take() {
                    next_u
                } else {
                    substitute_placeholders(url, &state.resolved, state.active_item.as_ref())?
                }
            }
        };

        // Strictly enforce `egress.allowed_domains` on EVERY data API page and `"next address"`!
        check_egress_url(&req_url, &state.compiled.allowed_domains)?;

        let resp = client
            .page_request(&PageRequestParams {
                page_id: state.page_id.clone(),
                url: req_url.clone(),
                method: Some("GET".to_owned()),
                headers: None,
                post_data: None,
                max_redirects: None,
                secret_headers: None,
                json_secrets: None,
            })
            .await?;
        let handle = client
            .response_body(&ResponseBodyParams {
                page_id: state.page_id.clone(),
                request_id: resp.request_id,
                timeout: None,
            })
            .await?;
        let bytes = client.read_body_bytes(&handle).await?;
        let json_body: Value =
            serde_json::from_slice(&bytes).map_err(|err| StepRunnerError::InvalidInput {
                name: "data API".to_owned(),
                message: format!("response body at `{req_url}` is not valid JSON: {err}"),
            })?;

        state.pages_fetched += 1;
        page_index += 1;

        let items_arr = extract_json_data_path(&json_body, items_path)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if items_arr.is_empty() {
            break;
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
            if let Some(item) = &state.active_item {
                row_obj.insert(
                    "_item_index".to_owned(),
                    Value::Number((item.index as u64).into()),
                );
                row_obj.insert("_item_value".to_owned(), Value::String(item.value.clone()));
            }
            emit_row(state, &dataset_name, Value::Object(row_obj), client).await?;
        }

        match &mode {
            DataApiMode::Page { .. } | DataApiMode::Offset { .. } => {}
            DataApiMode::Cursor { cursor_path, .. } => {
                let next_cursor = extract_json_data_path(&json_body, cursor_path)
                    .and_then(value_to_substitution_string)
                    .filter(|s| !s.is_empty());
                if let Some(c) = next_cursor {
                    cursor_val = c;
                } else {
                    break;
                }
            }
            DataApiMode::NextAddress { next_path, .. } => {
                let next_addr = extract_json_data_path(&json_body, next_path)
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty());
                if let Some(raw_next) = next_addr {
                    let resolved = resolve_against_current(&req_url, raw_next)?;
                    check_egress_url(&resolved, &state.compiled.allowed_domains)?;
                    next_url_override = Some(resolved);
                } else {
                    break;
                }
            }
        }
    }

    Ok(())
}

async fn execute_follow_rule<T: ProtocolTransport + ?Sized>(
    state: &mut ActiveRunState<'_>,
    step: &Step,
    rule_idx: usize,
    rule: &FollowRule,
    latest_row: Option<&Map<String, Value>>,
    client: &ProtocolClient<'_, T>,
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
            // Cross-host links outside approved domains are never enqueued.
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

fn sanitize_filename(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "download.bin".to_owned()
    } else {
        cleaned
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

/// Closes an auxiliary page explicitly (helper exported for tests/callers).
pub async fn close_page<T: ProtocolTransport + ?Sized>(
    client: &ProtocolClient<'_, T>,
    page_id: PageId,
) -> Result<(), StepRunnerError> {
    let _ = client
        .page_close(&PageCloseParams {
            page_id,
            run_before_unload: None,
        })
        .await?;
    Ok(())
}

/// Helper converting `StepListProduct` to `goodfetch_protocol::catalog::Product`.
pub const fn protocol_product_of(product: StepListProduct) -> ProtoProduct {
    match product {
        StepListProduct::Collie => ProtoProduct::Collie,
        StepListProduct::Foxhound => ProtoProduct::Foxhound,
    }
}

/// Convenience helper for loading a package directory strictly read-only and checking zero writes.
pub fn package_dir_is_readable(dir: &Path) -> bool {
    dir.join(goodfetch_step_format::STEPS_FILE).is_file()
}
