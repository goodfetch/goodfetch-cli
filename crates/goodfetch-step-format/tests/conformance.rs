#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use goodfetch_core::digest::{DigestInputFile, recipe_tree_digest};
use goodfetch_step_format::{
    CLOUD_MANIFEST_FILE, CrawlImportOptions, EMBEDDED_CONFORMANCE_VECTORS_JSON,
    EMBEDDED_STEPS_SCHEMA_JSON, INPUT_SCHEMA_FILE, PackageDataset, PackageFieldRule,
    PickedElementSnapshot, RECIPE_MANIFEST_FILE, STEPS_FILE, SequentialStepListIds, StepListCaps,
    StepListPackageOptions, StepListProduct, StepListValidationError, V1UnmappedConstruct,
    build_step_list_package, check_re2_pattern, classify_step_list_v1, clone_action_with_fresh_ids,
    clone_field_with_fresh_ids, clone_step_with_fresh_ids, compute_retry_sleep_seconds,
    derive_step_list_access, derive_step_list_inputs, host_matches_domains,
    import_crawl_package_to_step_list, select_step_list_product, step_list_identity_index,
    steps_json_schema, steps_json_schema_pretty, target_fingerprint_from_pick,
    validate_step_list_package, validate_step_list_value,
};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Debug, Deserialize)]
struct VectorSuite {
    vectors: Vec<DocumentVector>,
    identity_cases: Vec<IdentityCase>,
    packages: Vec<PackageVector>,
    crawl_imports: Vec<CrawlImportVector>,
}

#[derive(Debug, Deserialize)]
struct DocumentVector {
    name: String,
    document: Value,
    expected: DocumentExpected,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DocumentExpected {
    valid: bool,
    retry_sleep_seconds: Option<u64>,
    runnable_in_v1: Option<bool>,
    unmapped: Option<Vec<String>>,
    error_match: Option<String>,
}

#[derive(Debug, Deserialize)]
struct IdentityCase {
    name: String,
    before: Value,
    after: Value,
    expected: IdentityExpected,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IdentityExpected {
    valid: bool,
    preserved_step_ids: Vec<String>,
    preserved_field_ids: Vec<String>,
    preserved_target_ids: Vec<String>,
    replaced_field_id_before: Option<String>,
    replaced_field_id_after: Option<String>,
    replaced_target_id_before: Option<String>,
    replaced_target_id_after: Option<String>,
    drift_target_id: String,
    drift_step_id: String,
    drift_field_name_after: String,
}

#[derive(Debug, Deserialize)]
struct PackageVector {
    name: String,
    files: BTreeMap<String, String>,
    expected: PackageExpected,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PackageExpected {
    valid: bool,
    product: StepListProduct,
    has_input_schema: bool,
    digest: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CrawlImportVector {
    name: String,
    input_files: BTreeMap<String, String>,
    expected: CrawlImportExpected,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CrawlImportExpected {
    valid: bool,
    product: StepListProduct,
    step_names: Vec<String>,
    list_paginate_cap: u64,
}

fn load_suite() -> VectorSuite {
    serde_json::from_str(EMBEDDED_CONFORMANCE_VECTORS_JSON).expect("valid conformance vectors.json")
}

#[test]
fn committed_steps_schema_has_zero_drift_from_generator() {
    let generated_pretty = steps_json_schema_pretty();
    let normalized_committed = EMBEDDED_STEPS_SCHEMA_JSON.replace("\r\n", "\n");
    assert_eq!(
        normalized_committed, generated_pretty,
        "schema/steps.schema.json must match steps_json_schema_pretty() with zero drift"
    );
    let generated_val = steps_json_schema();
    let compiled = jsonschema::draft202012::new(&generated_val)
        .expect("emitted steps.schema.json must compile under Draft 2020-12");
    assert!(!compiled.is_valid(&json!({})));
}

#[test]
fn all_25_document_vectors_pass_rust_validator_and_emitted_json_schema() {
    let suite = load_suite();
    assert!(suite.vectors.len() >= 25, "expected at least 25 vectors");

    let schema = steps_json_schema();
    let compiled_schema =
        jsonschema::draft202012::new(&schema).expect("emitted schema must compile");
    let caps = StepListCaps::default();

    for vector in &suite.vectors {
        let checked = validate_step_list_value(&vector.document, &caps);
        if vector.expected.valid {
            let valid = checked.unwrap_or_else(|err| {
                panic!("vector `{}` should be valid, got: {err}", vector.name)
            });
            assert!(
                compiled_schema.is_valid(&vector.document),
                "vector `{}` must pass emitted Draft 2020-12 JSON Schema; errors: {:?}",
                vector.name,
                compiled_schema
                    .iter_errors(&vector.document)
                    .map(|e| e.to_string())
                    .collect::<Vec<_>>()
            );
            assert_eq!(
                valid.retry_sleep_seconds,
                vector.expected.retry_sleep_seconds.expect("retry_sleep"),
                "retrySleepSeconds mismatch for `{}`",
                vector.name
            );
            assert_eq!(
                valid.v1.runnable_in_v1,
                vector.expected.runnable_in_v1.expect("runnable_in_v1"),
                "runnableInV1 mismatch for `{}`",
                vector.name
            );
            let mut found_unmapped: Vec<String> = valid
                .v1
                .unmapped
                .iter()
                .map(|f| f.construct.as_str().to_owned())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let mut expected_unmapped = vector.expected.unmapped.clone().expect("unmapped");
            found_unmapped.sort();
            expected_unmapped.sort();
            assert_eq!(
                found_unmapped, expected_unmapped,
                "unmapped constructs mismatch for `{}`",
                vector.name
            );
        } else {
            let err = checked.expect_err(&format!("vector `{}` must be rejected", vector.name));
            let rendered = err.to_string();
            let expected_match = vector.expected.error_match.as_deref().expect("error_match");
            assert!(
                rendered
                    .to_lowercase()
                    .contains(&expected_match.to_lowercase()),
                "vector `{}` error `{rendered}` must contain `{expected_match}`",
                vector.name
            );
            if matches!(
                vector.name.as_str(),
                "reject-max-steps-101"
                    | "reject-max-actions-per-step-101"
                    | "reject-page-cap-null"
                    | "reject-page-cap-over-100000"
                    | "reject-url-input-missing-domains"
                    | "reject-seed-url-list-missing-domains"
                    | "reject-missing-step-id"
                    | "reject-missing-target-id"
            ) {
                assert!(
                    !compiled_schema.is_valid(&vector.document),
                    "vector `{}` must also be rejected directly by emitted steps.schema.json",
                    vector.name
                );
            }
        }
    }
}

#[test]
fn identity_cases_preserve_field_and_target_ids_through_rename_reorder_and_name_reuse() {
    let suite = load_suite();
    assert_eq!(suite.identity_cases.len(), 3);

    let schema = steps_json_schema();
    let compiled_schema = jsonschema::draft202012::new(&schema).expect("schema compiles");
    let caps = StepListCaps::default();

    for case in &suite.identity_cases {
        assert!(case.expected.valid);
        assert!(
            compiled_schema.is_valid(&case.before),
            "before doc for `{}` must satisfy emitted schema",
            case.name
        );
        assert!(
            compiled_schema.is_valid(&case.after),
            "after doc for `{}` must satisfy emitted schema",
            case.name
        );

        let before = validate_step_list_value(&case.before, &caps)
            .unwrap_or_else(|e| panic!("before `{}` invalid: {e}", case.name));
        let after = validate_step_list_value(&case.after, &caps)
            .unwrap_or_else(|e| panic!("after `{}` invalid: {e}", case.name));

        for step_id in &case.expected.preserved_step_ids {
            assert!(before.index.steps.contains_key(step_id));
            assert!(after.index.steps.contains_key(step_id));
        }
        for field_id in &case.expected.preserved_field_ids {
            assert!(before.index.fields.contains_key(field_id));
            assert!(after.index.fields.contains_key(field_id));
        }
        for target_id in &case.expected.preserved_target_ids {
            assert!(before.index.targets.contains_key(target_id));
            assert!(after.index.targets.contains_key(target_id));
        }

        if let (Some(old_fid), Some(new_fid)) = (
            &case.expected.replaced_field_id_before,
            &case.expected.replaced_field_id_after,
        ) {
            assert!(before.index.fields.contains_key(old_fid));
            assert!(!after.index.fields.contains_key(old_fid));
            assert!(after.index.fields.contains_key(new_fid));
        }
        if let (Some(old_tid), Some(new_tid)) = (
            &case.expected.replaced_target_id_before,
            &case.expected.replaced_target_id_after,
        ) {
            assert!(before.index.targets.contains_key(old_tid));
            assert!(!after.index.targets.contains_key(old_tid));
            assert!(after.index.targets.contains_key(new_tid));
        }

        let owner = after
            .index
            .targets
            .get(&case.expected.drift_target_id)
            .unwrap_or_else(|| panic!("missing drift target_id in `{}`", case.name));
        assert_eq!(owner.step_id(), case.expected.drift_step_id);
        assert_eq!(
            owner.field_name(),
            Some(case.expected.drift_field_name_after.as_str())
        );
    }
}

#[test]
fn package_vectors_validate_and_rematerialize_with_exact_1664_digests() {
    let suite = load_suite();
    assert_eq!(suite.packages.len(), 2);
    let caps = StepListCaps::default();

    for pkg in &suite.packages {
        assert!(!pkg.files.contains_key(RECIPE_MANIFEST_FILE));
        assert!(pkg.files.contains_key(CLOUD_MANIFEST_FILE));
        assert!(pkg.files.contains_key(STEPS_FILE));
        assert_eq!(
            pkg.files.contains_key(INPUT_SCHEMA_FILE),
            pkg.expected.has_input_schema
        );

        let validated = validate_step_list_package(&pkg.files, &caps)
            .unwrap_or_else(|e| panic!("package `{}` must validate: {e}", pkg.name));
        assert!(pkg.expected.valid);
        assert_eq!(validated.product, pkg.expected.product);

        let inputs: Vec<DigestInputFile<'_>> = pkg
            .files
            .iter()
            .map(|(path, content)| DigestInputFile {
                path: path.as_str(),
                bytes: content.as_bytes(),
            })
            .collect();
        let computed = recipe_tree_digest(&inputs, false).expect("valid tree digest");
        assert_eq!(
            computed.digest, pkg.expected.digest,
            "committed files digest mismatch for `{}`",
            pkg.name
        );
    }

    // Re-materialize BOTH packages from AST via build_step_list_package and verify EXACT #1664 digests!
    let collie_doc = validate_step_list_value(
        &suite
            .vectors
            .iter()
            .find(|v| v.name == "valid-minimal-collie")
            .unwrap()
            .document,
        &caps,
    )
    .unwrap()
    .document;
    let built_collie = build_step_list_package(
        &collie_doc,
        &StepListPackageOptions {
            name: Some("contact-submit".to_owned()),
            ..Default::default()
        },
    );
    assert_eq!(built_collie.product, StepListProduct::Collie);
    assert!(built_collie.input_schema.is_none());
    let collie_inputs: Vec<DigestInputFile<'_>> = built_collie
        .files
        .iter()
        .map(|(p, c)| DigestInputFile {
            path: p.as_str(),
            bytes: c.as_bytes(),
        })
        .collect();
    assert_eq!(
        recipe_tree_digest(&collie_inputs, false).unwrap().digest,
        "sha256:8178311e6193a08c7e21f0220c162b481842b5ee1af2461efb9f23b4b0e1cc36",
        "re-materialized collie package must match exact #1664 digest;\ngenerated toml:\n{}\ngenerated steps:\n{}",
        built_collie.files[CLOUD_MANIFEST_FILE],
        built_collie.files[STEPS_FILE]
    );

    let foxhound_pkg_vec = suite
        .packages
        .iter()
        .find(|p| p.name == "foxhound-crawl-3-file")
        .unwrap();
    let foxhound_doc =
        goodfetch_step_format::validate_step_list_str(&foxhound_pkg_vec.files[STEPS_FILE], &caps)
            .unwrap()
            .document;
    let mut settings = serde_json::Map::new();
    settings.insert("crawl.scope.include".to_owned(), json!(["^/p/[0-9]+$"]));
    let built_foxhound = build_step_list_package(
        &foxhound_doc,
        &StepListPackageOptions {
            name: Some("shop-prices".to_owned()),
            settings: Some(settings),
            datasets: vec![PackageDataset {
                name: "products".to_owned(),
                schema: Some(json!({ "type": "object" })),
                key: Some("page_url".to_owned()),
            }],
            field_rules: vec![PackageFieldRule::Required {
                dataset: Some("products".to_owned()),
                field: "title".to_owned(),
            }],
            ..Default::default()
        },
    );
    assert_eq!(built_foxhound.product, StepListProduct::Foxhound);
    assert!(built_foxhound.input_schema.is_some());
    let foxhound_inputs: Vec<DigestInputFile<'_>> = built_foxhound
        .files
        .iter()
        .map(|(p, c)| DigestInputFile {
            path: p.as_str(),
            bytes: c.as_bytes(),
        })
        .collect();
    assert_eq!(
        recipe_tree_digest(&foxhound_inputs, false).unwrap().digest,
        "sha256:85d9b94f01aa4b2e56715992e883e5038e6872ed7829ba36f9b99227952dbb03",
        "re-materialized foxhound package must match exact #1664 digest;\ngenerated toml:\n{}\ngenerated steps:\n{}\ngenerated input.schema:\n{}",
        built_foxhound.files[CLOUD_MANIFEST_FILE],
        built_foxhound.files[STEPS_FILE],
        built_foxhound.files[INPUT_SCHEMA_FILE],
    );
}

#[test]
fn crawl_import_vector_imports_cleanly_to_valid_step_list_package() {
    let suite = load_suite();
    assert_eq!(suite.crawl_imports.len(), 1);
    let vector = &suite.crawl_imports[0];

    let imported =
        import_crawl_package_to_step_list(&vector.input_files, &CrawlImportOptions::default())
            .expect("must recognize legacy crawl package")
            .unwrap_or_else(|e| panic!("crawl import `{}` failed: {e}", vector.name));

    assert!(vector.expected.valid);
    assert_eq!(imported.pkg.product, vector.expected.product);
    let step_names: Vec<String> = imported
        .steps
        .steps
        .iter()
        .map(|s| s.name.clone())
        .collect();
    assert_eq!(step_names, vector.expected.step_names);
    let list_cap = imported.steps.steps[0]
        .paginate
        .as_ref()
        .expect("list step has paginate")
        .cap();
    assert_eq!(list_cap, vector.expected.list_paginate_cap);
    validate_step_list_package(&imported.pkg.files, &StepListCaps::default())
        .expect("imported package validates cleanly");
}

#[test]
fn unknown_newer_format_major_refused_with_goodfetch_upgrade_guidance() {
    let v2 = json!({ "format": "2", "steps": [] });
    let err = validate_step_list_value(&v2, &StepListCaps::default())
        .expect_err("format 2 must be refused");
    assert!(matches!(
        err,
        StepListValidationError::UnsupportedFormatMajor { ref found, .. } if found == "2"
    ));
    assert!(
        err.to_string().contains("goodfetch upgrade"),
        "expected goodfetch upgrade hint, got: {err}"
    );
}

#[test]
fn custom_caps_enforced_including_600_vs_601_and_tighter_overrides() {
    let suite = load_suite();
    let retry600 = &suite
        .vectors
        .iter()
        .find(|v| v.name == "valid-retry-sleep-600s")
        .unwrap()
        .document;
    let validated = validate_step_list_value(retry600, &StepListCaps::default()).unwrap();
    assert_eq!(compute_retry_sleep_seconds(&validated.document), 600);

    let tighter = StepListCaps {
        max_retry_sleep_seconds_per_run: 599,
        ..Default::default()
    };
    assert!(validate_step_list_value(retry600, &tighter).is_err());

    let max_one_step = StepListCaps {
        max_steps: 1,
        ..Default::default()
    };
    assert!(validate_step_list_value(retry600, &max_one_step).is_err());

    let max_one_action = StepListCaps {
        max_actions_per_step: 1,
        ..Default::default()
    };
    assert!(validate_step_list_value(retry600, &max_one_action).is_err());
}

#[test]
fn package_validator_refuses_recipe_toml_coexistence_and_secret_defaults() {
    let suite = load_suite();
    let fox = suite
        .packages
        .iter()
        .find(|p| p.name == "foxhound-crawl-3-file")
        .unwrap();

    let mut with_recipe = fox.files.clone();
    with_recipe.insert(
        RECIPE_MANIFEST_FILE.to_owned(),
        "version = \"0.1\"\nname = \"shop\"\nproduct = \"foxhound\"\n\n[entry]\ncrawl = \"crawl.json\"\n"
            .to_owned(),
    );
    assert!(validate_step_list_package(&with_recipe, &StepListCaps::default()).is_err());

    let mut leaked_files = fox.files.clone();
    let mut input_schema: Value = serde_json::from_str(&leaked_files[INPUT_SCHEMA_FILE]).unwrap();
    input_schema["properties"]["shop_password"]["default"] = json!("hunter2");
    leaked_files.insert(
        INPUT_SCHEMA_FILE.to_owned(),
        serde_json::to_string_pretty(&input_schema).unwrap(),
    );
    assert!(validate_step_list_package(&leaked_files, &StepListCaps::default()).is_err());
}

#[test]
fn derive_access_inputs_product_v1_classification_cloning_and_re2_helpers_work() {
    let suite = load_suite();
    let caps = StepListCaps::default();

    let collie = validate_step_list_value(
        &suite
            .vectors
            .iter()
            .find(|v| v.name == "valid-minimal-collie")
            .unwrap()
            .document,
        &caps,
    )
    .unwrap()
    .document;
    assert_eq!(select_step_list_product(&collie), StepListProduct::Collie);

    let foxhound = validate_step_list_value(
        &suite
            .vectors
            .iter()
            .find(|v| v.name == "valid-foxhound-crawl")
            .unwrap()
            .document,
        &caps,
    )
    .unwrap()
    .document;
    assert_eq!(
        select_step_list_product(&foxhound),
        StepListProduct::Foxhound
    );

    let access = derive_step_list_access(&foxhound);
    assert_eq!(access.sites, vec!["shop.test"]);
    assert_eq!(access.secrets, vec!["shop_password"]);
    assert_eq!(access.typed_secrets, vec!["shop_password"]);

    let inputs = derive_step_list_inputs(&foxhound);
    let input_names: Vec<&str> = inputs.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(
        input_names,
        vec!["start_urls", "entry_url", "shop_password"]
    );

    let index = step_list_identity_index(&foxhound);
    assert!(index.issues.is_empty());
    assert_eq!(index.steps.len(), 2);
    assert_eq!(index.targets.len(), 3);

    // Clone with fresh IDs preserves names & fingerprints while minting new non-positional IDs
    let mut ids = SequentialStepListIds::new("fresh");
    let orig_step = &foxhound.steps[1];
    let cloned_step = clone_step_with_fresh_ids(orig_step, &mut ids);
    assert_eq!(cloned_step.name, orig_step.name);
    assert_ne!(cloned_step.id, orig_step.id);

    let orig_action = &orig_step.actions.as_ref().unwrap()[1];
    let cloned_action = clone_action_with_fresh_ids(orig_action, &mut ids);
    assert_ne!(cloned_action.id, orig_action.id);

    let orig_field = &orig_step.extract.as_ref().unwrap()[0]
        .fields
        .as_ref()
        .unwrap()["title"];
    let cloned_field = clone_field_with_fresh_ids(orig_field, &mut ids);
    assert_ne!(cloned_field.id(), orig_field.id());

    // All 12 v1-unmapped constructs recognized
    let all12 = validate_step_list_value(
        &suite
            .vectors
            .iter()
            .find(|v| v.name == "valid-all-12-v1-unmapped-constructs")
            .unwrap()
            .document,
        &caps,
    )
    .unwrap()
    .document;
    let v1 = classify_step_list_v1(&all12);
    assert!(!v1.runnable_in_v1);
    let found: BTreeSet<V1UnmappedConstruct> = v1.unmapped.iter().map(|f| f.construct).collect();
    for c in V1UnmappedConstruct::ALL {
        assert!(found.contains(&c), "missing construct {:?}", c);
    }

    // Target fingerprint from pick
    let fp = target_fingerprint_from_pick(&PickedElementSnapshot {
        tag: "button",
        role: Some("button"),
        name: "  Add to cart  ",
        text: "  Add to cart  ",
    });
    assert_eq!(fp.kind, "button");
    assert_eq!(fp.label.as_deref(), Some("Add to cart"));
    assert_eq!(fp.text.as_deref(), Some("Add to cart"));

    // Linear-time RE2 check
    assert!(check_re2_pattern(r"^/p/[0-9]+$").is_ok());
    assert!(check_re2_pattern(r"(a+)\1").is_err());
    assert!(check_re2_pattern(r"foo(?=bar)").is_err());
    assert!(check_re2_pattern(r"(?<=a)b").is_err());
}

#[test]
fn package_validator_enforces_manifest_schema_cross_checks_and_re2_rules() {
    let suite = load_suite();
    let fox = suite
        .packages
        .iter()
        .find(|p| p.name == "foxhound-crawl-3-file")
        .expect("foxhound package");
    let caps = StepListCaps::default();

    // 1. Product mismatch rejected.
    let mut wrong_product = fox.files.clone();
    wrong_product.insert(
        CLOUD_MANIFEST_FILE.to_owned(),
        fox.files[CLOUD_MANIFEST_FILE].replace("product = \"foxhound\"", "product = \"collie\""),
    );
    assert!(validate_step_list_package(&wrong_product, &caps).is_err());

    // 2. Unknown top-level key & forbidden code-recipe key (`command`) rejected.
    let mut unknown_key = fox.files.clone();
    unknown_key.insert(
        CLOUD_MANIFEST_FILE.to_owned(),
        format!("extra_flag = true\n{}", fox.files[CLOUD_MANIFEST_FILE]),
    );
    assert!(validate_step_list_package(&unknown_key, &caps).is_err());

    let mut code_key = fox.files.clone();
    code_key.insert(
        CLOUD_MANIFEST_FILE.to_owned(),
        format!("main = \"index.js\"\n{}", fox.files[CLOUD_MANIFEST_FILE]),
    );
    assert!(validate_step_list_package(&code_key, &caps).is_err());

    // 3. `[access]` mismatch & wildcard site rejected.
    let mut wildcard_site = fox.files.clone();
    wildcard_site.insert(
        CLOUD_MANIFEST_FILE.to_owned(),
        fox.files[CLOUD_MANIFEST_FILE].replace("sites = [ \"shop.test\" ]", "sites = [ \"*\" ]"),
    );
    assert!(validate_step_list_package(&wildcard_site, &caps).is_err());

    let mut missing_secret = fox.files.clone();
    missing_secret.insert(
        CLOUD_MANIFEST_FILE.to_owned(),
        fox.files[CLOUD_MANIFEST_FILE].replace("secrets = [ \"shop_password\" ]\n", ""),
    );
    assert!(validate_step_list_package(&missing_secret, &caps).is_err());

    // 4. Non-RE2 `[settings]` crawl.scope.include rejected.
    let mut bad_scope = fox.files.clone();
    bad_scope.insert(
        CLOUD_MANIFEST_FILE.to_owned(),
        fox.files[CLOUD_MANIFEST_FILE].replace("^/p/[0-9]+$", "(a+)\\1"),
    );
    assert!(validate_step_list_package(&bad_scope, &caps).is_err());

    // 5. Forbidden `$id` and non-RE2 `pattern` in Dataset JSON Schema rejected.
    let mut bad_ds_schema = fox.files.clone();
    bad_ds_schema.insert(
        CLOUD_MANIFEST_FILE.to_owned(),
        fox.files[CLOUD_MANIFEST_FILE].replace(
            "[datasets.schema]\n",
            "[datasets.schema]\n\"$id\" = \"https://evil.test/s\"\n",
        ),
    );
    assert!(validate_step_list_package(&bad_ds_schema, &caps).is_err());

    let mut bad_ds_re2 = fox.files.clone();
    bad_ds_re2.insert(
        CLOUD_MANIFEST_FILE.to_owned(),
        fox.files[CLOUD_MANIFEST_FILE].replace(
            "[datasets.schema]\n",
            "[datasets.schema]\npattern = \"(a+)\\\\1\"\n",
        ),
    );
    assert!(validate_step_list_package(&bad_ds_re2, &caps).is_err());

    // 5b. `[[inputs]]` mismatch against `steps.json` derived inputs rejected.
    let mut bad_inputs = fox.files.clone();
    bad_inputs.insert(
        CLOUD_MANIFEST_FILE.to_owned(),
        format!(
            "{}\n[[inputs]]\nname = \"unrelated\"\nlabel = \"Unrelated\"\ntype = \"text\"\n",
            fox.files[CLOUD_MANIFEST_FILE]
        ),
    );
    assert!(validate_step_list_package(&bad_inputs, &caps).is_err());

    // 6. Bad `[[field_rules]]` variant rejected.
    let mut bad_rule = fox.files.clone();
    bad_rule.insert(
        CLOUD_MANIFEST_FILE.to_owned(),
        fox.files[CLOUD_MANIFEST_FILE].replace("rule = \"required\"", "rule = \"nonexistent\""),
    );
    assert!(validate_step_list_package(&bad_rule, &caps).is_err());

    // 7. `input.schema.json` forbidden `$id` / wrong dialect rejected.
    let mut bad_input_schema = fox.files.clone();
    let mut is_val: Value = serde_json::from_str(&bad_input_schema[INPUT_SCHEMA_FILE]).unwrap();
    is_val["$schema"] = json!("http://json-schema.org/draft-07/schema#");
    bad_input_schema.insert(
        INPUT_SCHEMA_FILE.to_owned(),
        serde_json::to_string_pretty(&is_val).unwrap(),
    );
    assert!(validate_step_list_package(&bad_input_schema, &caps).is_err());
}

#[test]
fn host_matches_domains_rejects_userinfo_and_multi_dot_and_camel_case_for_each_requires_domains() {
    let domains = vec!["shop.test".to_owned()];
    assert!(host_matches_domains("https://shop.test/a", &domains));
    assert!(host_matches_domains("https://shop.test./a", &domains));
    assert!(!host_matches_domains("https://shop.test../a", &domains));
    assert!(!host_matches_domains("https://user@shop.test/a", &domains));
    assert!(!host_matches_domains(
        "https://user:pass@shop.test/a",
        &domains
    ));

    // CamelCase `for_each.input.name` used in `go.url` must require `domains`.
    let camel_doc = json!({
        "format": "1",
        "for_each": {
            "input": {
                "name": "targetUrls",
                "type": "list",
                "label": "Target URLs",
                "default": ["https://shop.test/a"]
            }
        },
        "steps": [{
            "id": "st_1",
            "name": "open",
            "do": [{ "id": "ac_1", "kind": "go", "url": "%targetUrls%" }]
        }]
    });
    assert!(validate_step_list_value(&camel_doc, &StepListCaps::default()).is_err());

    // Inline inputs inside `when_shows[].do` are derived by `derive_step_list_inputs`.
    let when_shows_doc = json!({
        "format": "1",
        "steps": [{
            "id": "st_1",
            "name": "open",
            "when_shows": [{
                "shows": {
                    "target_id": "tg_modal",
                    "frames": [],
                    "ladder": [{ "kind": "css", "value": ".modal" }]
                },
                "do": [{
                    "id": "ac_fill_modal",
                    "kind": "fill",
                    "target": {
                        "target_id": "tg_code",
                        "frames": [],
                        "ladder": [{ "kind": "css", "value": "input.code" }]
                    },
                    "value": "%promo_code%",
                    "input": {
                        "name": "promo_code",
                        "type": "text",
                        "label": "Promo code"
                    }
                }]
            }],
            "do": [{ "id": "ac_1", "kind": "go", "url": "https://shop.test/" }]
        }]
    });
    let validated = validate_step_list_value(&when_shows_doc, &StepListCaps::default())
        .expect("valid when_shows doc");
    let derived = derive_step_list_inputs(&validated.document);
    assert!(derived.iter().any(|i| i.name == "promo_code"));
}
