use std::collections::BTreeMap;

use goodfetch_core::ExitCode;
use goodfetch_local::manifest::{
    CLOUD_MANIFEST_FILE, EMBEDDED_CLOUD_SCHEMA_JSON, MadeOf, Product, inspect_raw_step_list_header,
    parse_toml_to_json, validate_cloud_json_against_schema, validate_recipe_manifests,
};
use goodfetch_local::step_list::{
    StepListError, StepListRunContext, check_format_major, is_step_list, run_step_list,
    validate_step_list,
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
fn step_list_format_major_check_directs_newer_majors_to_goodfetch_upgrade() {
    assert!(check_format_major(Some("1")).is_ok());

    let missing = check_format_major(None).expect_err("missing format fails");
    assert_eq!(missing.exit_code(), ExitCode::InvalidInput);

    let newer = check_format_major(Some("2")).expect_err("newer major fails");
    assert_eq!(newer.exit_code(), ExitCode::InvalidInput);
    assert!(
        newer.to_string().contains("goodfetch upgrade"),
        "error must instruct user to run goodfetch upgrade, got: {newer}"
    );

    let header = inspect_raw_step_list_header(
        "format = \"2\"\nproduct = \"foxhound\"\nentry = \"steps.json\"\n",
    );
    assert_eq!(header, Some(Some("2".to_owned())));
}

#[tokio::test]
async fn step_list_dispatch_seam_validates_format_and_stubs_execution_cleanly() {
    let tmp = TempDir::new().expect("tempdir");
    std::fs::write(
        tmp.path().join("steps.json"),
        r#"{"format":"1","steps":[]}"#,
    )
    .expect("write steps.json");

    let files = BTreeMap::from([(
        CLOUD_MANIFEST_FILE.to_owned(),
        "format = \"1\"\nproduct = \"foxhound\"\nentry = \"steps.json\"\n".to_owned(),
    )]);
    let validated = validate_recipe_manifests(&files).expect("valid manifest");
    let cloud = validated.cloud.expect("cloud");
    assert!(is_step_list(&cloud));

    let val_err = validate_step_list(tmp.path(), &cloud).expect_err("stub returns unavailable");
    assert!(matches!(val_err, StepListError::RunnerUnavailable { .. }));

    let run_err = run_step_list(StepListRunContext {
        dir: tmp.path().to_path_buf(),
        manifest: cloud,
        input_json: None,
        storage_dir: tmp.path().join("storage"),
        secrets: BTreeMap::new(),
        output_mode: goodfetch_core::OutputMode::Json,
        timeout_seconds: None,
    })
    .await
    .expect_err("stub returns unavailable");
    assert!(matches!(run_err, StepListError::RunnerUnavailable { .. }));
}
