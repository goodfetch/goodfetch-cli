use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Engine Product selected for executing a step-list Recipe (`"collie"` or `"foxhound"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StepListProduct {
    Collie,
    Foxhound,
}

impl StepListProduct {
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

/// Canonical `steps.json` (`format = "1"`) AST.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StepListDocument {
    pub format: String,
    pub steps: Vec<Step>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seeds: Option<Vec<Seed>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub for_each: Option<ForEachInput>,
}

/// Fetch tier setting on a single step (`settings["fetch.tier"]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepFetchTier {
    Auto,
    Http,
    DiscoveredApi,
    BrowserFetch,
    LightBrowser,
    Browser,
}

/// Optional per-step `[settings]` table inside `steps.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepSettings {
    #[serde(
        rename = "fetch.tier",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub fetch_tier: Option<StepFetchTier>,
}

/// One step inside `steps.json`, identified by stable non-positional `id` (`st_*`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Step {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_schema: Option<Map<String, Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<StepSettings>,
    #[serde(rename = "do", default, skip_serializing_if = "Option::is_none")]
    pub actions: Option<Vec<PageAction>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub only_if: Option<StepCondition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_error: Option<ErrorPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when_shows: Option<Vec<InterruptionRule>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in: Option<SignInStep>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<Vec<KeptFile>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub follow: Option<Vec<FollowRule>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paginate: Option<Pagination>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extract: Option<Vec<Extract>>,
}

/// Compact description of a picked element stored directly on `actionTarget` and `elementField`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetFingerprint {
    pub kind: String,
    pub label: Option<String>,
    pub text: Option<String>,
}

/// Minimal snapshot of a picked browser element used to construct a canonical `TargetFingerprint`.
#[derive(Debug, Clone, Copy)]
pub struct PickedElementSnapshot<'a> {
    pub tag: &'a str,
    pub role: Option<&'a str>,
    pub name: &'a str,
    pub text: &'a str,
}

/// Builds a canonical `TargetFingerprint` from a browser pick snapshot.
pub fn target_fingerprint_from_pick(picked: &PickedElementSnapshot<'_>) -> TargetFingerprint {
    let role_trimmed = picked.role.unwrap_or("").trim();
    let tag_trimmed = picked.tag.trim();
    let kind_source = if !role_trimmed.is_empty() {
        role_trimmed
    } else if !tag_trimmed.is_empty() {
        tag_trimmed
    } else {
        "element"
    };
    let label_trimmed = picked.name.trim();
    let text_trimmed = picked.text.trim();
    TargetFingerprint {
        kind: truncate_chars(kind_source, 100),
        label: if label_trimmed.is_empty() {
            None
        } else {
            Some(truncate_chars(label_trimmed, 500))
        },
        text: if text_trimmed.is_empty() {
            None
        } else {
            Some(truncate_chars(text_trimmed, 2_000))
        },
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

/// One rung of a locator ladder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum Locator {
    #[serde(rename = "role")]
    Role { role: String, name: String },
    #[serde(rename = "test id")]
    TestId { value: String },
    #[serde(rename = "css")]
    Css { value: String },
    #[serde(rename = "xpath")]
    Xpath { value: String },
}

/// Disambiguation policy for an action inside a repeated item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ActionSeveral {
    Fail,
    First,
}

/// Repeated item container for an action target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionItem {
    pub locator: Locator,
    pub several: ActionSeveral,
}

/// Target element for an action, condition, interruption, sign-in check, or element screenshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionTarget {
    pub target_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<TargetFingerprint>,
    pub frames: Vec<Locator>,
    pub ladder: Vec<Locator>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item: Option<ActionItem>,
}

/// Guard condition (`only_if`) on a step or action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "is", deny_unknown_fields)]
pub enum StepCondition {
    #[serde(rename = "there")]
    There { target: ActionTarget },
    #[serde(rename = "visible")]
    Visible { target: ActionTarget },
    #[serde(rename = "text contains")]
    TextContains {
        target: Option<ActionTarget>,
        text: String,
    },
    #[serde(rename = "url matches")]
    UrlMatches { matches: String },
    #[serde(rename = "signed in")]
    SignedIn {},
}

/// Action taken once retries are exhausted (`on_error.then`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorThen {
    #[serde(rename = "skip")]
    Skip,
    #[serde(rename = "stop")]
    Stop,
    #[serde(rename = "ask a person")]
    AskPerson,
}

/// Retry and fallback policy (`on_error`) on a step or action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorPolicy {
    pub retries: u64,
    pub every: u64,
    pub then: ErrorThen,
}

impl ErrorPolicy {
    /// Worst-case sleep seconds for this policy (`retries * every`).
    pub const fn sleep_seconds(&self) -> u64 {
        self.retries.saturating_mul(self.every)
    }
}

/// Target tab selector for `switch tab`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SwitchTabTarget {
    Newest,
    First,
}

/// Answer for a JavaScript `dialog` action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DialogAnswer {
    Accept,
    Dismiss,
}

/// Element wait state for `wait for element`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WaitElementState {
    Visible,
    Hidden,
    Enabled,
}

/// One typed input declared inline on an action, seed, or `for_each`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StepListInput {
    pub name: String,
    #[serde(flatten)]
    pub spec: StepListInputSpec,
}

impl StepListInput {
    pub fn label(&self) -> &str {
        match &self.spec {
            StepListInputSpec::Text { label, .. }
            | StepListInputSpec::Url { label, .. }
            | StepListInputSpec::Integer { label, .. }
            | StepListInputSpec::Number { label, .. }
            | StepListInputSpec::Boolean { label, .. }
            | StepListInputSpec::Choice { label, .. }
            | StepListInputSpec::List { label, .. }
            | StepListInputSpec::Secret { label, .. }
            | StepListInputSpec::SecretValue { label, .. } => label,
        }
    }

    pub fn description(&self) -> Option<&str> {
        match &self.spec {
            StepListInputSpec::Text { description, .. }
            | StepListInputSpec::Url { description, .. }
            | StepListInputSpec::Integer { description, .. }
            | StepListInputSpec::Number { description, .. }
            | StepListInputSpec::Boolean { description, .. }
            | StepListInputSpec::Choice { description, .. }
            | StepListInputSpec::List { description, .. }
            | StepListInputSpec::Secret { description, .. }
            | StepListInputSpec::SecretValue { description, .. } => description.as_deref(),
        }
    }

    pub const fn required(&self) -> bool {
        match &self.spec {
            StepListInputSpec::Text { required, .. }
            | StepListInputSpec::Url { required, .. }
            | StepListInputSpec::Integer { required, .. }
            | StepListInputSpec::Number { required, .. }
            | StepListInputSpec::Boolean { required, .. }
            | StepListInputSpec::Choice { required, .. }
            | StepListInputSpec::List { required, .. }
            | StepListInputSpec::Secret { required, .. }
            | StepListInputSpec::SecretValue { required, .. } => matches!(required, Some(true)),
        }
    }

    pub const fn is_secret(&self) -> bool {
        matches!(self.spec, StepListInputSpec::Secret { .. })
    }

    pub const fn type_name(&self) -> &'static str {
        match &self.spec {
            StepListInputSpec::Text { .. } => "text",
            StepListInputSpec::Url { .. } => "url",
            StepListInputSpec::Integer { .. } => "integer",
            StepListInputSpec::Number { .. } => "number",
            StepListInputSpec::Boolean { .. } => "boolean",
            StepListInputSpec::Choice { .. } => "choice",
            StepListInputSpec::List { .. } => "list",
            StepListInputSpec::Secret { .. } => "secret",
            StepListInputSpec::SecretValue { .. } => "secret_value",
        }
    }

    pub fn domains(&self) -> Option<&[String]> {
        match &self.spec {
            StepListInputSpec::Url { domains, .. } | StepListInputSpec::Secret { domains, .. } => {
                Some(domains.as_slice())
            }
            StepListInputSpec::List { domains, .. } => domains.as_deref(),
            StepListInputSpec::Text { .. }
            | StepListInputSpec::Integer { .. }
            | StepListInputSpec::Number { .. }
            | StepListInputSpec::Boolean { .. }
            | StepListInputSpec::Choice { .. }
            | StepListInputSpec::SecretValue { .. } => None,
        }
    }
}

/// Discriminated specification for `StepListInput`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum StepListInputSpec {
    Text {
        label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        required: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        default: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        examples: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_length: Option<u32>,
    },
    Url {
        label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        required: Option<bool>,
        domains: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        default: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        examples: Option<Vec<String>>,
    },
    Integer {
        label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        required: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        default: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        examples: Option<Vec<i64>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        minimum: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        maximum: Option<i64>,
    },
    Number {
        label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        required: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        default: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        examples: Option<Vec<f64>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        minimum: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        maximum: Option<f64>,
    },
    Boolean {
        label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        required: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        default: Option<bool>,
    },
    Choice {
        label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        required: Option<bool>,
        choices: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        default: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        examples: Option<Vec<String>>,
    },
    List {
        label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        required: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        domains: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        default: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        examples: Option<Vec<Vec<String>>>,
    },
    Secret {
        label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        required: Option<bool>,
        domains: Vec<String>,
    },
    SecretValue {
        label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        required: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_length: Option<u32>,
    },
}

/// One action inside `step.do` or `when_shows[].do`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PageAction {
    pub id: String,
    #[serde(flatten)]
    pub kind: PageActionKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub only_if: Option<StepCondition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_error: Option<ErrorPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect: Option<bool>,
}

impl PageAction {
    pub const fn kind_name(&self) -> &'static str {
        self.kind.kind_name()
    }

    pub fn declared_input(&self) -> Option<&StepListInput> {
        match &self.kind {
            PageActionKind::Go { input, .. }
            | PageActionKind::Fill { input, .. }
            | PageActionKind::Choose { input, .. }
            | PageActionKind::Dialog { input, .. } => input.as_ref(),
            PageActionKind::SwitchTab { .. }
            | PageActionKind::Click { .. }
            | PageActionKind::Hover { .. }
            | PageActionKind::Press { .. }
            | PageActionKind::Check { .. }
            | PageActionKind::Upload { .. }
            | PageActionKind::Download { .. }
            | PageActionKind::WaitForElement { .. }
            | PageActionKind::WaitForUrl { .. }
            | PageActionKind::WaitForResponse { .. }
            | PageActionKind::Expect { .. }
            | PageActionKind::Ask { .. } => None,
        }
    }

    pub fn target(&self) -> Option<&ActionTarget> {
        match &self.kind {
            PageActionKind::Click { target }
            | PageActionKind::Fill { target, .. }
            | PageActionKind::Choose { target, .. }
            | PageActionKind::Hover { target }
            | PageActionKind::Check { target, .. }
            | PageActionKind::Upload { target, .. }
            | PageActionKind::Download { target, .. }
            | PageActionKind::WaitForElement { target, .. }
            | PageActionKind::Expect { target, .. } => Some(target),
            PageActionKind::Press { target, .. } => target.as_ref(),
            PageActionKind::Go { .. }
            | PageActionKind::SwitchTab { .. }
            | PageActionKind::Dialog { .. }
            | PageActionKind::WaitForUrl { .. }
            | PageActionKind::WaitForResponse { .. }
            | PageActionKind::Ask { .. } => None,
        }
    }

    pub const fn is_effect(&self) -> bool {
        matches!(self.effect, Some(true))
    }
}

/// Discriminated action payload for `PageAction`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum PageActionKind {
    #[serde(rename = "go")]
    Go {
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        input: Option<StepListInput>,
    },
    #[serde(rename = "switch tab")]
    SwitchTab { to: SwitchTabTarget },
    #[serde(rename = "click")]
    Click { target: ActionTarget },
    #[serde(rename = "fill")]
    Fill {
        target: ActionTarget,
        value: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        input: Option<StepListInput>,
    },
    #[serde(rename = "choose")]
    Choose {
        target: ActionTarget,
        option: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        input: Option<StepListInput>,
    },
    #[serde(rename = "hover")]
    Hover { target: ActionTarget },
    #[serde(rename = "press")]
    Press {
        key: String,
        target: Option<ActionTarget>,
    },
    #[serde(rename = "check")]
    Check { target: ActionTarget, checked: bool },
    #[serde(rename = "upload")]
    Upload { target: ActionTarget, file: String },
    #[serde(rename = "download")]
    Download { target: ActionTarget, name: String },
    #[serde(rename = "dialog")]
    Dialog {
        answer: DialogAnswer,
        text: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        input: Option<StepListInput>,
    },
    #[serde(rename = "wait for element")]
    WaitForElement {
        target: ActionTarget,
        state: WaitElementState,
    },
    #[serde(rename = "wait for url")]
    WaitForUrl { matches: String },
    #[serde(rename = "wait for response")]
    WaitForResponse { matches: String },
    #[serde(rename = "expect")]
    Expect {
        target: ActionTarget,
        contains: Option<String>,
    },
    #[serde(rename = "ask")]
    Ask { question: String },
}

impl PageActionKind {
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::Go { .. } => "go",
            Self::SwitchTab { .. } => "switch tab",
            Self::Click { .. } => "click",
            Self::Fill { .. } => "fill",
            Self::Choose { .. } => "choose",
            Self::Hover { .. } => "hover",
            Self::Press { .. } => "press",
            Self::Check { .. } => "check",
            Self::Upload { .. } => "upload",
            Self::Download { .. } => "download",
            Self::Dialog { .. } => "dialog",
            Self::WaitForElement { .. } => "wait for element",
            Self::WaitForUrl { .. } => "wait for url",
            Self::WaitForResponse { .. } => "wait for response",
            Self::Expect { .. } => "expect",
            Self::Ask { .. } => "ask",
        }
    }
}

/// Interruption rule (`when_shows`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterruptionRule {
    pub shows: ActionTarget,
    #[serde(rename = "do")]
    pub actions: Vec<PageAction>,
}

/// Sign-in page check proving the session is logged in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageCheck {
    pub target: ActionTarget,
    pub contains: Option<String>,
}

/// Destination for verification codes during sign-in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "to", deny_unknown_fields)]
pub enum CodesTo {
    #[serde(rename = "a person")]
    Person {},
    #[serde(rename = "a code source")]
    CodeSource { source: String },
}

/// Sign-in configuration attached to a step (`sign_in`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignInStep {
    pub page: String,
    pub check: Option<PageCheck>,
    pub keep: Option<String>,
    pub codes: CodesTo,
}

/// File kept alongside each extracted row (`files`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "keep", deny_unknown_fields)]
pub enum KeptFile {
    #[serde(rename = "screenshot")]
    Screenshot {
        name: String,
        of: Option<ActionTarget>,
    },
    #[serde(rename = "pdf")]
    Pdf { name: String },
    #[serde(rename = "download")]
    Download { name: String },
}

/// Link-following rule on a step (`follow`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FollowRule {
    pub links: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carry: Option<Vec<String>>,
}

/// Pagination rule on a step (`paginate`), always carrying a mandatory finite `cap`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Pagination {
    NextLink {
        by: NextLinkTag,
        links: String,
        cap: u64,
    },
    PageNumbers {
        by: PageNumbersTag,
        links: String,
        cap: u64,
    },
    LoadMore {
        by: LoadMoreTag,
        button: String,
        cap: u64,
    },
    InfiniteScroll {
        by: InfiniteScrollTag,
        cap: u64,
    },
    DataApiPage {
        by: DataApiTag,
        way: DataApiPageWay,
        url: String,
        items: String,
        cap: u64,
    },
    DataApiOffset {
        by: DataApiTag,
        way: DataApiOffsetWay,
        url: String,
        size: u64,
        items: String,
        cap: u64,
    },
    DataApiCursor {
        by: DataApiTag,
        way: DataApiCursorWay,
        url: String,
        cursor: String,
        items: String,
        cap: u64,
    },
    DataApiNextAddress {
        by: DataApiTag,
        way: DataApiNextAddressWay,
        url: String,
        next: String,
        items: String,
        cap: u64,
    },
}

impl Pagination {
    pub const fn cap(&self) -> u64 {
        match self {
            Self::NextLink { cap, .. }
            | Self::PageNumbers { cap, .. }
            | Self::LoadMore { cap, .. }
            | Self::InfiniteScroll { cap, .. }
            | Self::DataApiPage { cap, .. }
            | Self::DataApiOffset { cap, .. }
            | Self::DataApiCursor { cap, .. }
            | Self::DataApiNextAddress { cap, .. } => *cap,
        }
    }

    pub const fn is_data_api(&self) -> bool {
        matches!(
            self,
            Self::DataApiPage { .. }
                | Self::DataApiOffset { .. }
                | Self::DataApiCursor { .. }
                | Self::DataApiNextAddress { .. }
        )
    }
}

macro_rules! string_literal_tag {
    ($name:ident, $lit:literal) => {
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
        pub struct $name;

        impl Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str($lit)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let s = String::deserialize(deserializer)?;
                if s == $lit {
                    Ok(Self)
                } else {
                    Err(serde::de::Error::custom(concat!("expected `", $lit, "`")))
                }
            }
        }
    };
}

string_literal_tag!(NextLinkTag, "next link");
string_literal_tag!(PageNumbersTag, "page numbers");
string_literal_tag!(LoadMoreTag, "load more");
string_literal_tag!(InfiniteScrollTag, "infinite scroll");
string_literal_tag!(DataApiTag, "data API");
string_literal_tag!(DataApiPageWay, "page");
string_literal_tag!(DataApiOffsetWay, "offset");
string_literal_tag!(DataApiCursorWay, "cursor");
string_literal_tag!(DataApiNextAddressWay, "next address");

/// What an element field reads from matched DOM elements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum FieldRead {
    #[serde(rename = "text")]
    Text {},
    #[serde(rename = "link")]
    Link {},
    #[serde(rename = "image")]
    Image {},
    #[serde(rename = "html")]
    Html {},
    #[serde(rename = "attribute")]
    Attribute { name: String },
}

/// Decimal mark for numeric cleaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DecimalMark {
    #[serde(rename = ".")]
    Dot,
    #[serde(rename = ",")]
    Comma,
}

/// Date component order for date cleaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DateOrder {
    #[serde(rename = "day first")]
    DayFirst,
    #[serde(rename = "month first")]
    MonthFirst,
    #[serde(rename = "year first")]
    YearFirst,
}

/// Deterministic value-cleaning step on an extracted field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum CleanStep {
    #[serde(rename = "trim")]
    Trim {},
    #[serde(rename = "collapse spaces")]
    CollapseSpaces {},
    #[serde(rename = "replace")]
    Replace { find: String, with: String },
    #[serde(rename = "keep match")]
    KeepMatch { pattern: String },
    #[serde(rename = "number")]
    Number { decimal: DecimalMark },
    #[serde(rename = "date")]
    Date { order: DateOrder },
}

/// Target semantic type of an extracted field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FieldType {
    Text,
    Number,
    Integer,
    Date,
    Url,
}

/// Scope for `take: { kind: "first", n, per }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TakePer {
    Page,
    Total,
}

/// Cardinality/filtering rule on an element field (`take`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum FieldTake {
    #[serde(rename = "all")]
    All {},
    #[serde(rename = "first")]
    First { n: u64, per: TakePer },
    #[serde(rename = "nth")]
    Nth { n: u64 },
    #[serde(rename = "range")]
    Range { from: u64, to: u64 },
    #[serde(rename = "filter")]
    Filter { contains: String },
}

/// Disambiguation policy when an element field matches several elements in one item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FieldSeveral {
    Fail,
    First,
    List,
}

/// Repeated item container for an element field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldItem {
    pub locator: Locator,
    pub several: FieldSeveral,
}

/// Field extracted from a DOM element via a locator ladder (`elementField`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElementField {
    pub id: String,
    pub target_id: String,
    pub frames: Vec<Locator>,
    pub ladder: Vec<Locator>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item: Option<FieldItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub take: Option<FieldTake>,
    pub read: FieldRead,
    #[serde(rename = "type")]
    pub field_type: FieldType,
    pub required: bool,
    pub clean: Vec<CleanStep>,
    pub identifies: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<TargetFingerprint>,
}

/// Source for a `context: "data"` field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum DataSource {
    #[serde(rename = "metadata")]
    Metadata {},
    #[serde(rename = "json-ld")]
    JsonLd {},
    #[serde(rename = "script")]
    Script { id: String },
    #[serde(rename = "response")]
    Response { url: String },
}

/// Discriminated context source on a `ContextField`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "context")]
pub enum ContextFieldKind {
    #[serde(rename = "url")]
    Url {},
    #[serde(rename = "data")]
    Data { source: DataSource, path: String },
    #[serde(rename = "model")]
    Model {
        instruction: String,
        model: String,
        per_run: Option<u64>,
    },
}

/// Context-sourced extracted field (`url`, `data`, or `model`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextField {
    pub id: String,
    #[serde(flatten)]
    pub kind: ContextFieldKind,
    #[serde(rename = "type")]
    pub field_type: FieldType,
    pub required: bool,
    pub clean: Vec<CleanStep>,
    pub identifies: bool,
}

/// Any extracted field declared in `extract[].fields`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DeclaredField {
    Context(ContextField),
    Element(ElementField),
}

impl DeclaredField {
    pub fn id(&self) -> &str {
        match self {
            Self::Element(f) => &f.id,
            Self::Context(f) => &f.id,
        }
    }

    pub fn target_id(&self) -> Option<&str> {
        match self {
            Self::Element(f) => Some(&f.target_id),
            Self::Context(_) => None,
        }
    }

    pub fn clean(&self) -> &[CleanStep] {
        match self {
            Self::Element(f) => &f.clean,
            Self::Context(f) => &f.clean,
        }
    }

    pub const fn field_type(&self) -> FieldType {
        match self {
            Self::Element(f) => f.field_type,
            Self::Context(f) => f.field_type,
        }
    }

    pub const fn required(&self) -> bool {
        match self {
            Self::Element(f) => f.required,
            Self::Context(f) => f.required,
        }
    }

    pub const fn identifies(&self) -> bool {
        match self {
            Self::Element(f) => f.identifies,
            Self::Context(f) => f.identifies,
        }
    }
}

/// Extraction group writing named fields into one Dataset (`extract[]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Extract {
    pub dataset: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instruction: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<IndexMap<String, DeclaredField>>,
}

/// Sitemap routing rule (`seeds[].rules[]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SitemapRule {
    pub pattern: String,
    pub label: String,
}

/// Crawl seed declaration (`seeds[]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Seed {
    Url {
        url: String,
        label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<Value>,
    },
    Input {
        input: StepListInput,
        label: String,
    },
    Sitemap {
        sitemap: String,
        rules: Vec<SitemapRule>,
    },
}

/// Top-level `for_each` input iterating values inside a single Run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForEachInput {
    pub input: StepListInput,
}
