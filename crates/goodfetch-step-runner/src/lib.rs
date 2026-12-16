#![forbid(unsafe_code)]

pub mod clean;
pub mod compile;
pub mod error;
pub mod executor;
pub mod quality;
pub mod transport;

pub use clean::{
    CompiledCleanStep, apply_clean_pipeline, apply_field_several, apply_field_take,
    compile_clean_steps, extract_json_data_path, parse_date_to_iso, parse_decimal_number,
};
pub use compile::{
    CompileMetrics, CompiledFollowPatterns, CompiledStepList, PackageManifestConfig,
    compile_url_glob, element_field_needs_list, load_manifest_config_from_toml,
};
pub use error::{
    DriftFailure, FORBIDDEN_V1_METHODS, STEP_RUNNER_VERSION, StepRunnerError, TransportError,
};
pub use executor::{
    ExecutionCounters, StepListRunReport, StepRunInput, StepRunner, build_effect_key,
    check_egress_url, protocol_product_of,
};
pub use quality::{
    CompiledQualityPlan, DatasetQualityReport, FieldQualityCounts, QualityReport, QualitySession,
    RuleQualityResult, RunnerDatasetDecl, RunnerFieldRule, RunnerRuleFormat, RunnerVerdict,
};
pub use transport::{
    ATTACHED_ENGINE_SUBCOMMAND, BoxFuture, ENGINE_TOKEN_ENV, ENGINE_URL_ENV, JsonRpcChannel,
    ProtocolClient, ProtocolEvent, ProtocolTransport, StdioTransport, SubscriptionHandle,
    WebSocketTransport, assert_v1_method_allowed, build_hello_params, normalize_ws_url,
};

#[cfg(feature = "test-support")]
pub use transport::{MockProtocolTransport, RecordedCall};
