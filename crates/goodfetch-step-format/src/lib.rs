#![forbid(unsafe_code)]

pub mod ast;
pub mod derive;
pub mod identity;
pub mod limits;
pub mod re2;
pub mod schema;
pub mod v1;
pub mod validate;

pub use ast::{
    ActionItem, ActionSeveral, ActionTarget, CleanStep, CodesTo, ContextField, ContextFieldKind,
    DataSource, DateOrder, DecimalMark, DeclaredField, DialogAnswer, ElementField, ErrorPolicy,
    ErrorThen, Extract, FieldItem, FieldRead, FieldSeveral, FieldTake, FieldType, FollowRule,
    ForEachInput, InterruptionRule, KeptFile, Locator, PageAction, PageActionKind, PageCheck,
    Pagination, PickedElementSnapshot, Seed, SignInStep, SitemapRule, Step, StepCondition,
    StepFetchTier, StepListDocument, StepListInput, StepListInputSpec, StepListProduct,
    StepSettings, SwitchTabTarget, TakePer, TargetFingerprint, WaitElementState,
    target_fingerprint_from_pick,
};
pub use derive::{
    BuiltStepListPackage, CrawlImportOptions, CrawlImportResult, DerivedAccess, PackageDataset,
    PackageFieldRule, StepListPackageOptions, StepListPackageValidation, build_step_list_package,
    derive_step_list_access, derive_step_list_inputs, import_crawl_json_to_step_list,
    import_crawl_package_to_step_list, input_schema_json_of, input_schema_pretty_of,
    select_step_list_product, validate_step_list_package,
};
pub use identity::{
    ActionTargetRole, IndexedAction, IndexedField, IndexedStep, SequentialStepListIds,
    StepListIdFactory, StepListIdentityIndex, StepTargetRole, TargetOwner,
    clone_action_with_fresh_ids, clone_field_with_fresh_ids, clone_step_with_fresh_ids,
    clone_target_with_fresh_ids, is_valid_action_id, is_valid_field_id, is_valid_step_id,
    is_valid_target_id, step_list_identity_index,
};
pub use limits::{
    CLOUD_MANIFEST_FILE, DEFAULT_MAX_ACTIONS_PER_STEP, DEFAULT_MAX_EXTRACTS_PER_STEP,
    DEFAULT_MAX_PAGE_CAP, DEFAULT_MAX_RETRY_SLEEP_SECONDS_PER_RUN, DEFAULT_MAX_STEPS,
    INPUT_SCHEMA_FILE, JSON_SCHEMA_DIALECT, RECIPE_MANIFEST_FILE, STEP_FORMAT_VERSION, STEPS_FILE,
    StepListCaps,
};
pub use re2::{check_re2_pattern, is_re2_pattern};
/// Committed canonical conformance vectors JSON (`conformance/vectors.json`).
pub const EMBEDDED_CONFORMANCE_VECTORS_JSON: &str = include_str!("../conformance/vectors.json");

pub use schema::{EMBEDDED_STEPS_SCHEMA_JSON, steps_json_schema, steps_json_schema_pretty};
pub use v1::{
    StepListV1Classification, V1UnmappedConstruct, V1UnmappedFinding, classify_step_list_v1,
    classify_step_v1,
};
pub use validate::{
    StepListIssue, StepListValidation, StepListValidationError, check_format_major,
    compute_retry_sleep_seconds, host_matches_domains, input_names_in, is_http_url,
    is_valid_data_path, is_valid_field_name, is_valid_host, is_valid_input_name, is_valid_model_id,
    is_valid_step_name, placeholder_names_in, placeholder_of, step_retry_sleep_seconds,
    validate_step_list, validate_step_list_str, validate_step_list_value,
};
