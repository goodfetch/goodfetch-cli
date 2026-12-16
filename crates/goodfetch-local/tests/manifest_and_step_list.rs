use std::collections::BTreeMap;

use goodfetch_core::ExitCode;
use goodfetch_local::manifest::{
    CLOUD_MANIFEST_FILE, CloudInputKind, EMBEDDED_CLOUD_SCHEMA_JSON, MadeOf, OutputLayout, Product,
    RawStepListFormat, StopSignal, inspect_raw_step_list_header, parse_toml_to_json,
    validate_cloud_json_against_schema, validate_recipe_manifests,
};
use goodfetch_local::step_list::{
    StepListError, StepListRunContext, check_format_major, check_raw_format_major, is_step_list,
    run_step_list, validate_step_list,
};
use serde::Deserialize;
use tempfile::TempDir;

const SPLIT_MANIFESTS_FIXTURES: &str = include_str!("fixtures/split-manifests.json");

#[derive(Debug, Deserialize)]
struct SplitFixture {
    name: String,
    files: BTreeMap<String, String>,
    expected: SplitExpected,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SplitExpected {
    valid: bool,
    made_of: Option<String>,
    product: Option<String>,
    needs_engine: Option<bool>,
    error_file: Option<String>,
    error_paths: Option<Vec<String>>,
    #[serde(default)]
    schema_rejects: bool,
}

#[test]
fn embedded_cloud_schema_is_valid_draft_2020_12_json() {
    let parsed: serde_json::Value =
        serde_json::from_str(EMBEDDED_CLOUD_SCHEMA_JSON).expect("schema is valid json");
    assert_eq!(
        parsed["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    assert_eq!(
        parsed["$id"],
        "https://goodfetch.dev/schemas/goodfetch-cloud.schema.json"
    );
}

#[test]
fn all_74_split_manifest_fixtures_match_expected_acceptance_and_refusal() {
    let fixtures: Vec<SplitFixture> =
        serde_json::from_str(SPLIT_MANIFESTS_FIXTURES).expect("parse fixtures");
    assert!(
        fixtures.len() >= 50,
        "expected full public fixture suite, got {}",
        fixtures.len()
    );

    for fixture in &fixtures {
        let result = validate_recipe_manifests(&fixture.files);
        if fixture.expected.valid {
            let manifests = result.unwrap_or_else(|issues| {
                panic!(
                    "fixture `{}` expected valid, got issues: {issues:?}",
                    fixture.name
                )
            });

            let expected_made_of = match fixture.expected.made_of.as_deref() {
                Some("data") => MadeOf::Data,
                Some("code") => MadeOf::Code,
                other => panic!("unexpected madeOf in `{}`: {other:?}", fixture.name),
            };
            assert_eq!(
                manifests.made_of, expected_made_of,
                "made_of mismatch in `{}`",
                fixture.name
            );

            let expected_product = match fixture.expected.product.as_deref() {
                Some("collie") => Some(Product::Collie),
                Some("foxhound") => Some(Product::Foxhound),
                None => None,
                other => panic!("unexpected product in `{}`: {other:?}", fixture.name),
            };
            assert_eq!(
                manifests.product, expected_product,
                "product mismatch in `{}`",
                fixture.name
            );
            assert_eq!(
                Some(manifests.needs_engine),
                fixture.expected.needs_engine,
                "needs_engine mismatch in `{}`",
                fixture.name
            );

            // Every valid goodfetch-cloud.toml must also pass the embedded JSON Schema directly.
            if let Some(cloud_toml) = fixture.files.get(CLOUD_MANIFEST_FILE) {
                let json = parse_toml_to_json(cloud_toml).unwrap_or_else(|e| {
                    panic!("valid cloud toml `{}` failed json: {e}", fixture.name)
                });
                validate_cloud_json_against_schema(&json).unwrap_or_else(|errs| {
                    panic!(
                        "valid fixture `{}` rejected by embedded goodfetch-cloud.schema.json: {errs:?}",
                        fixture.name
                    )
                });
            }
        } else {
            let issues = result.expect_err(&format!(
                "fixture `{}` expected invalid, but passed",
                fixture.name
            ));
            assert!(
                !issues.is_empty(),
                "fixture `{}` returned empty issues",
                fixture.name
            );
            if let Some(ref expected_file) = fixture.expected.error_file {
                assert!(
                    issues.iter().any(|i| &i.file == expected_file),
                    "fixture `{}` expected issue in `{expected_file}`, got: {issues:?}",
                    fixture.name
                );
            }
            if let Some(ref expected_paths) = fixture.expected.error_paths {
                for expected_path in expected_paths {
                    assert!(
                        issues.iter().any(|i| &i.path == expected_path),
                        "fixture `{}` expected issue at path `{expected_path}`, got: {issues:?}",
                        fixture.name
                    );
                }
            }
            if fixture.expected.schema_rejects
                && let Some(cloud_toml) = fixture.files.get(CLOUD_MANIFEST_FILE)
                && let Ok(json) = parse_toml_to_json(cloud_toml)
            {
                assert!(
                    validate_cloud_json_against_schema(&json).is_err(),
                    "fixture `{}` expected embedded goodfetch-cloud.schema.json to reject it",
                    fixture.name
                );
            }
        }
    }
}

#[test]
fn manifest_enforces_unique_inputs_bounds_unconditional_schema_paths_and_annotation_refusals() {
    // 1. Duplicate input names rejected
    let dup_inputs = BTreeMap::from([(
        CLOUD_MANIFEST_FILE.to_owned(),
        r#"name = "dup-inputs"
[[inputs]]
name = "query"
label = "Query"
type = "text"

[[inputs]]
name = "query"
label = "Query 2"
type = "text"
"#
        .to_owned(),
    )]);
    let issues =
        validate_recipe_manifests(&dup_inputs).expect_err("duplicate input name must fail");
    assert!(
        issues.iter().any(|i| i.path == "inputs.1.name"),
        "expected inputs.1.name error, got: {issues:?}"
    );

    // 2. Out-of-bounds default/examples rejected (integer bounds, choice membership, url domain, text max_length)
    let bad_bounds = BTreeMap::from([(
        CLOUD_MANIFEST_FILE.to_owned(),
        r#"name = "bad-bounds"
[[inputs]]
name = "limit"
label = "Limit"
type = "integer"
minimum = 1
maximum = 10
default = 99

[[inputs]]
name = "mode"
label = "Mode"
type = "choice"
choices = ["fast", "deep"]
default = "turbo"

[[inputs]]
name = "target"
label = "Target"
type = "url"
domains = ["example.com"]
default = "https://other.test/page"

[[inputs]]
name = "note"
label = "Note"
type = "text"
max_length = 4
examples = ["too-long-example"]
"#
        .to_owned(),
    )]);
    let issues =
        validate_recipe_manifests(&bad_bounds).expect_err("invalid input bounds must fail");
    for expected in [
        "inputs.0.default",
        "inputs.1.default",
        "inputs.2.default",
        "inputs.3.examples.0",
    ] {
        assert!(
            issues.iter().any(|i| i.path == expected),
            "expected issue at `{expected}`, got: {issues:?}"
        );
    }

    // 3. Unconditional JSON Schema pass reports schema-only issues WITH populated path even alongside earlier errors
    let combined_errs = BTreeMap::from([(
        CLOUD_MANIFEST_FILE.to_owned(),
        r#"name = "INVALID_UPPERCASE"
[[inputs]]
name = "apiKey"
label = "API Key"
type = "secret"
domains = ["api.example.com"]
extra_forbidden_key = true
"#
        .to_owned(),
    )]);
    let issues =
        validate_recipe_manifests(&combined_errs).expect_err("combined errors must both report");
    assert!(issues.iter().any(|i| i.path == "name"));
    assert!(
        issues.iter().any(|i| i.path.starts_with("inputs.0")),
        "schema-only error on inputs.0 must not be suppressed or have empty path: {issues:?}"
    );

    // 4. Hidden `$id` and external `$ref` inside Dataset Schema custom annotation objects are rejected
    let hidden_id = BTreeMap::from([(
        CLOUD_MANIFEST_FILE.to_owned(),
        r#"name = "hidden-annotation"
[[datasets]]
name = "items"

[datasets.schema]
type = "object"
[datasets.schema.x-embed]
"$id" = "https://evil.test/schema"
"#
        .to_owned(),
    )]);
    let issues =
        validate_recipe_manifests(&hidden_id).expect_err("hidden $id in annotation must fail");
    assert!(
        issues.iter().any(|i| i.path.contains("x-embed.$id")),
        "expected hidden $id path, got: {issues:?}"
    );

    let hidden_ref = BTreeMap::from([(
        CLOUD_MANIFEST_FILE.to_owned(),
        r#"name = "hidden-ref"
[[datasets]]
name = "items"

[datasets.schema]
type = "object"
[datasets.schema.x-meta]
"$ref" = "https://evil.test/external.json"
"#
        .to_owned(),
    )]);
    let issues =
        validate_recipe_manifests(&hidden_ref).expect_err("external $ref in annotation must fail");
    assert!(
        issues.iter().any(|i| i.path.contains("x-meta.$ref")),
        "expected hidden $ref path, got: {issues:?}"
    );

    // 5. Typed enums (`StopSignal`, `OutputLayout`, `CloudInputKind`) parse cleanly
    let typed_valid = BTreeMap::from([(
        CLOUD_MANIFEST_FILE.to_owned(),
        r#"name = "typed-valid"
main = "index.js"

[run]
stop_signal = "SIGINT"
output_layout = "files"

[[inputs]]
name = "apiPass"
label = "Password"
type = "secret_value"
"#
        .to_owned(),
    )]);
    let parsed = validate_recipe_manifests(&typed_valid).expect("valid typed manifest");
    let cloud = parsed.cloud.expect("cloud");
    let run = cloud.run.expect("run");
    assert_eq!(run.stop_signal, Some(StopSignal::SigInt));
    assert_eq!(run.output_layout, Some(OutputLayout::Files));
    assert_eq!(cloud.inputs[0].kind, CloudInputKind::SecretValue);
}

#[test]
fn product_discriminator_requires_engine_iff_declared_in_either_manifest() {
    let third_party = BTreeMap::from([(
        CLOUD_MANIFEST_FILE.to_owned(),
        "name = \"plain-node\"\nmain = \"index.js\"\n".to_owned(),
    )]);
    let res = validate_recipe_manifests(&third_party).expect("valid third-party");
    assert_eq!(res.product, None);
    assert!(!res.needs_engine);

    let step_list_collie = BTreeMap::from([(
        CLOUD_MANIFEST_FILE.to_owned(),
        "format = \"1\"\nproduct = \"collie\"\nentry = \"steps.json\"\n".to_owned(),
    )]);
    let res = validate_recipe_manifests(&step_list_collie).expect("valid collie step list");
    assert_eq!(res.product, Some(Product::Collie));
    assert!(res.needs_engine);
    assert!(is_step_list(res.cloud.as_ref().expect("cloud manifest")));
}

#[test]
fn step_list_format_major_check_distinguishes_missing_non_string_and_newer_majors() {
    assert!(check_format_major(Some("1")).is_ok());

    let missing = check_format_major(None).expect_err("missing format fails");
    assert_eq!(missing.exit_code(), ExitCode::InvalidInput);

    let newer = check_format_major(Some("2")).expect_err("newer major fails");
    assert_eq!(newer.exit_code(), ExitCode::InvalidInput);
    assert!(
        newer.to_string().contains("goodfetch upgrade"),
        "error must instruct user to run goodfetch upgrade, got: {newer}"
    );

    let header_str = inspect_raw_step_list_header(
        "format = \"2\"\nproduct = \"foxhound\"\nentry = \"steps.json\"\n",
    );
    assert_eq!(header_str, Some(RawStepListFormat::Str("2".to_owned())));

    // Non-string `format = 2` reports InvalidFormatType instead of MissingFormat!
    let header_int = inspect_raw_step_list_header(
        "format = 2\nproduct = \"foxhound\"\nentry = \"steps.json\"\n",
    );
    assert_eq!(
        header_int,
        Some(RawStepListFormat::NonString("integer".to_owned()))
    );
    let int_err = check_raw_format_major(header_int.as_ref().expect("header"))
        .expect_err("integer format must fail");
    assert!(matches!(int_err, StepListError::InvalidFormatType { .. }));
    assert_eq!(int_err.exit_code(), ExitCode::InvalidInput);
}

#[tokio::test]
async fn step_list_dispatch_seam_validates_and_runs_step_lists_cleanly() {
    use goodfetch_step_runner::{MockProtocolTransport, STEP_RUNNER_VERSION};

    let tmp = TempDir::new().expect("tempdir");
    std::fs::write(
        tmp.path().join("steps.json"),
        serde_json::json!({
            "format": "1",
            "seeds": [{ "url": "https://example.com/item", "label": "extract_item" }],
            "steps": [{
                "id": "st_1",
                "name": "extract_item",
                "extract": [{
                    "dataset": "items",
                    "fields": {
                        "title": {
                            "id": "fd_1",
                            "target_id": "tg_1",
                            "frames": [],
                            "ladder": [{ "kind": "css", "value": "h1" }],
                            "read": { "kind": "text" },
                            "type": "text",
                            "required": true,
                            "clean": [],
                            "identifies": false
                        }
                    }
                }]
            }]
        })
        .to_string(),
    )
    .expect("write steps.json");

    let files = BTreeMap::from([(
        CLOUD_MANIFEST_FILE.to_owned(),
        "format = \"1\"\nproduct = \"foxhound\"\nentry = \"steps.json\"\n".to_owned(),
    )]);
    let validated = validate_recipe_manifests(&files).expect("valid manifest");
    let cloud = validated.cloud.expect("cloud");
    assert!(is_step_list(&cloud));

    let step_val = validate_step_list(tmp.path(), &cloud).expect("valid v1 foxhound step list");
    assert!(step_val.runnable_in_v1);
    assert_eq!(step_val.product, Product::Foxhound);
    assert_eq!(step_val.derived_sites, vec!["example.com"]);

    // Without an engine URL or binary, `run_step_list` reports EngineRequired cleanly.
    let no_engine_err = run_step_list(StepListRunContext {
        dir: tmp.path().to_path_buf(),
        manifest: cloud.clone(),
        input_json: None,
        storage_dir: tmp.path().join("storage"),
        secrets: BTreeMap::new(),
        parent_env: BTreeMap::new(),
        engine_url: None,
        engine_token: None,
        engine_bin: None,
        headed: false,
        proxy_profile: None,
        output_mode: goodfetch_core::OutputMode::Json,
        timeout_seconds: None,
    })
    .await
    .expect_err("requires engine when neither url nor bin provided");
    assert!(matches!(
        no_engine_err,
        StepListError::EngineRequired { .. }
    ));

    // With a protocol transport, execution succeeds end-to-end and stamps `step_runner_version`.
    let transport = MockProtocolTransport::new();
    let outcome = goodfetch_local::step_list::run_step_list_with_transport(
        StepListRunContext {
            dir: tmp.path().to_path_buf(),
            manifest: cloud,
            input_json: None,
            storage_dir: tmp.path().join("storage"),
            secrets: BTreeMap::new(),
            parent_env: BTreeMap::new(),
            engine_url: None,
            engine_token: None,
            engine_bin: None,
            headed: false,
            proxy_profile: None,
            output_mode: goodfetch_core::OutputMode::Json,
            timeout_seconds: None,
        },
        &transport,
    )
    .await
    .expect("step list executes cleanly");
    assert_eq!(outcome.exit_code, 0);
    assert_eq!(outcome.product, Product::Foxhound);
    assert_eq!(
        outcome.step_runner_version.as_deref(),
        Some(STEP_RUNNER_VERSION)
    );
    assert!(outcome.drift.is_none());
    assert_eq!(outcome.quality.expect("quality").row_count, 1);

    // Target drift surfaces structured DriftFailure + `step_runner_version` cleanly.
    let drift_transport = MockProtocolTransport::new();
    drift_transport.fail_selector("h1");
    let drift_outcome = goodfetch_local::step_list::run_step_list_with_transport(
        StepListRunContext {
            dir: tmp.path().to_path_buf(),
            manifest: validated_cloud_copy(&files),
            input_json: None,
            storage_dir: tmp.path().join("storage-drift"),
            secrets: BTreeMap::new(),
            parent_env: BTreeMap::new(),
            engine_url: None,
            engine_token: None,
            engine_bin: None,
            headed: false,
            proxy_profile: None,
            output_mode: goodfetch_core::OutputMode::Json,
            timeout_seconds: None,
        },
        &drift_transport,
    )
    .await
    .expect("drift returns structured outcome with exit_code 1");
    assert_eq!(drift_outcome.exit_code, 1);
    assert_eq!(
        drift_outcome.step_runner_version.as_deref(),
        Some(STEP_RUNNER_VERSION)
    );
    let drift = drift_outcome.drift.expect("drift failure reported");
    assert_eq!(drift.step_id, "st_1");
    assert_eq!(drift.target_id, "tg_1");

    // Coexistence with `goodfetch-recipe.toml` is refused cleanly!
    std::fs::write(tmp.path().join("goodfetch-recipe.toml"), "name = \"x\"\n")
        .expect("write recipe manifest");
    let coexist_err = validate_step_list(tmp.path(), &validated_cloud_copy(&files))
        .expect_err("step-list cannot coexist with goodfetch-recipe.toml");
    assert!(matches!(
        coexist_err,
        StepListError::RecipeManifestCoexistence { .. }
    ));
    assert_eq!(coexist_err.exit_code(), ExitCode::InvalidInput);
}

fn validated_cloud_copy(
    files: &BTreeMap<String, String>,
) -> goodfetch_local::manifest::CloudManifest {
    validate_recipe_manifests(files)
        .expect("valid manifest")
        .cloud
        .expect("cloud")
}
