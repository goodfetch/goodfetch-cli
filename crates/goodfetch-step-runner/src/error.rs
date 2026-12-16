use goodfetch_step_format::{StepListValidationError, TargetFingerprint, V1UnmappedFinding};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Exact runner crate version stamped into every Run report.
pub const STEP_RUNNER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Protocol methods strictly forbidden in v1 step-list execution (zero page JS injection).
pub const FORBIDDEN_V1_METHODS: [&str; 3] = [
    "page.evaluate",
    "locator.evaluate_all",
    "page.add_init_script",
];

/// Structured Drift failure emitted when no rung in a target ladder matches at runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftFailure {
    pub step_id: String,
    pub target_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<TargetFingerprint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// Transport-level error returned by a `ProtocolTransport`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TransportError {
    #[error(
        "forbidden v1 protocol method `{method}`: step-list execution forbids page JS injection"
    )]
    ForbiddenMethod { method: String },

    #[error("protocol error `{code}`: {message}")]
    Protocol {
        code: String,
        message: String,
        retryable: bool,
    },

    #[error("transport I/O error: {0}")]
    Io(String),

    #[error("invalid protocol payload for `{method}`: {reason}")]
    Codec { method: String, reason: String },
}

impl TransportError {
    pub fn protocol(code: impl Into<String>, message: impl Into<String>, retryable: bool) -> Self {
        Self::Protocol {
            code: code.into(),
            message: message.into(),
            retryable,
        }
    }

    pub fn is_target_miss(&self) -> bool {
        matches!(
            self,
            Self::Protocol { code, .. }
                if matches!(
                    code.as_str(),
                    "target_not_found"
                        | "element_not_found"
                        | "deadline_exceeded"
                        | "no_element"
                )
        )
    }
}

/// Top-level error returned by `StepRunner`.
#[derive(Debug, Error)]
pub enum StepRunnerError {
    #[error(transparent)]
    Validation(#[from] StepListValidationError),

    #[error(
        "step list contains {} construct(s) not runnable in v1: {}",
        .0.len(),
        format_unmapped(.0)
    )]
    UnmappedV1Constructs(Vec<V1UnmappedFinding>),

    #[error(
        "egress refused for URL `{url}`: host is outside approved domains [{}]",
        allowed_domains.join(", ")
    )]
    EgressRefused {
        url: String,
        allowed_domains: Vec<String>,
    },

    #[error("failed to compile dataset schema for `{dataset}`: {message}")]
    SchemaCompile { dataset: String, message: String },

    #[error("failed to compile regex `{pattern}`: {message}")]
    RegexCompile { pattern: String, message: String },

    #[error("missing required input `{name}`")]
    MissingInput { name: String },

    #[error("invalid input `{name}`: {message}")]
    InvalidInput { name: String, message: String },

    #[error(
        "forbidden v1 protocol method `{method}`: step-list execution forbids page JS injection"
    )]
    ForbiddenMethod { method: String },

    #[error(
        "target drift in step `{}` (target_id `{}` at `{}`)",
        .0.step_id,
        .0.target_id,
        .0.url.as_deref().unwrap_or("<unknown>")
    )]
    Drift(Box<DriftFailure>),

    #[error("ambiguous field `{field}` matched multiple elements with `several = \"fail\"`")]
    MultipleMatches { field: String },

    #[error("effect `{key}` is uncertain and requires reconciliation")]
    EffectUncertain { key: String },

    #[error(transparent)]
    Transport(#[from] TransportError),

    #[error("I/O error: {0}")]
    Io(String),
}

fn format_unmapped(findings: &[V1UnmappedFinding]) -> String {
    findings
        .iter()
        .map(|f| {
            let p = f.path.join(".");
            format!("{} ({p})", f.construct.as_str())
        })
        .collect::<Vec<_>>()
        .join(", ")
}
