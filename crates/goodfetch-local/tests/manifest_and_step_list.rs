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
        proxy_server: None,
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
            proxy_server: None,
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
            proxy_server: None,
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

#[tokio::test]
async fn local_step_list_forwards_settings_headed_proxy_and_rejects_secret_input_defaults() {
    use goodfetch_step_runner::MockProtocolTransport;

    let tmp = TempDir::new().expect("tempdir");
    let cloud_toml = r#"format = "1"
product = "collie"
entry = "steps.json"

[settings]
"browser.locale" = "fr-FR"
"#;
    std::fs::write(tmp.path().join("goodfetch-cloud.toml"), cloud_toml).expect("write toml");
    std::fs::write(
        tmp.path().join("steps.json"),
        serde_json::json!({
            "format": "1",
            "steps": [{
                "id": "st_1",
                "name": "open",
                "do": [{ "id": "ac_1", "kind": "go", "url": "https://example.com/" }]
            }]
        })
        .to_string(),
    )
    .expect("write steps.json");

    let files = BTreeMap::from([(CLOUD_MANIFEST_FILE.to_owned(), cloud_toml.to_owned())]);
    let cloud = validated_cloud_copy(&files);
    assert_eq!(
        cloud.settings.get("browser.locale"),
        Some(&serde_json::json!("fr-FR"))
    );

    // 1. `[settings]`, `--headed` (`browser.headless = false`), and proxy URL (`proxy.server`) forward to run.start!
    let transport = MockProtocolTransport::new();
    let outcome = goodfetch_local::step_list::run_step_list_with_transport(
        StepListRunContext {
            dir: tmp.path().to_path_buf(),
            manifest: cloud.clone(),
            input_json: None,
            storage_dir: tmp.path().join("storage"),
            secrets: BTreeMap::new(),
            parent_env: BTreeMap::new(),
            engine_url: None,
            engine_token: None,
            engine_bin: None,
            headed: true,
            proxy_server: Some("http://goodfetch:tok@127.0.0.1:41234".to_owned()),
            timeout_seconds: None,
        },
        &transport,
    )
    .await
    .expect("run with headed + settings + proxy succeeds");
    assert_eq!(outcome.exit_code, 0);
    let run_start = transport
        .calls()
        .into_iter()
        .find(|c| c.method == "run.start")
        .expect("run.start");
    assert_eq!(
        run_start.params.pointer("/settings/browser.locale"),
        Some(&serde_json::json!("fr-FR"))
    );
    assert_eq!(
        run_start.params.pointer("/settings/browser.headless"),
        Some(&serde_json::json!(false))
    );
    assert_eq!(
        run_start.params.pointer("/settings/proxy.server"),
        Some(&serde_json::json!("http://goodfetch:tok@127.0.0.1:41234"))
    );

    // 2. `validate_step_list` delegates to `validate_step_list_package` and refuses leaked secret defaults in `input.schema.json`!
    std::fs::write(
        tmp.path().join("input.schema.json"),
        serde_json::json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {
                "api_key": {
                    "type": "string",
                    "writeOnly": true,
                    "default": "leaked-secret"
                }
            }
        })
        .to_string(),
    )
    .expect("write input.schema.json");
    let err = validate_step_list(tmp.path(), &cloud)
        .expect_err("leaked secret default in input.schema.json must be rejected");
    assert!(matches!(err, StepListError::ValidationFailed { .. }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_run_step_list_respects_purge_and_preflight_order() {
    use futures_util::{SinkExt, StreamExt};
    use goodfetch_core::{CliContext, ConfigPaths, CredentialStoreMode, OutputMode};
    use goodfetch_local::run::{RunArgs, RunError, execute_run};
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::Message;

    let tmp = TempDir::new().expect("tempdir");
    let cfg_tmp = TempDir::new().expect("cfg tempdir");
    std::fs::write(
        tmp.path().join("goodfetch-cloud.toml"),
        "format = \"1\"\nproduct = \"collie\"\nentry = \"steps.json\"\n",
    )
    .expect("write manifest");
    std::fs::write(
        tmp.path().join("steps.json"),
        serde_json::json!({
            "format": "1",
            "steps": [{
                "id": "st_1",
                "name": "open",
                "do": [{ "id": "ac_1", "kind": "go", "url": "https://example.com/" }]
            }]
        })
        .to_string(),
    )
    .expect("write steps.json");

    let storage_dir = tmp.path().join("storage");
    let ds_default = storage_dir.join("datasets").join("default");
    std::fs::create_dir_all(&ds_default).expect("create storage dataset");
    let stale_marker = ds_default.join("000000001.json");
    std::fs::write(&stale_marker, r#"{"stale":true}"#).expect("write stale");

    let args = RunArgs {
        dir: Some(tmp.path().to_path_buf()),
        docker: false,
        podman: false,
        dev: false,
        debug: None,
        memory: None,
        cpus: None,
        timeout: Some(15),
        proxy: None,
        headed: true,
        cloud_sim: false,
        input: None,
        input_file: None,
        env_file: None,
        purge: true,
        no_purge: false,
        pass_token: false,
        allow_missing_secrets: false,
        extra_args: Vec::new(),
    };
    let ctx = CliContext::new(
        ConfigPaths::from_dir(cfg_tmp.path().to_path_buf()),
        OutputMode::Json,
        CredentialStoreMode::File,
        None,
        None,
        None,
        "0.1.0",
    );

    // 1. Pre-flight EngineRequired MUST fail BEFORE `--purge` touches `./storage/`.
    let empty_env = BTreeMap::new();
    let err = execute_run(&args, &ctx, &empty_env, None)
        .await
        .expect_err("missing engine fails preflight");
    assert!(matches!(
        err,
        RunError::StepList(StepListError::EngineRequired { .. })
    ));
    assert!(
        stale_marker.exists(),
        "stale marker must NOT be wiped when preflight fails"
    );

    // 2. With a real loopback WebSocket engine stub, `--purge` wipes stale files and `--headed`
    //    sets `browser.headless = false` on `run.start`.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let saw_headless_false = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_flag = std::sync::Arc::clone(&saw_headless_false);

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let mut ws = tokio_tungstenite::accept_async(stream)
            .await
            .expect("ws handshake");
        while let Some(Ok(Message::Text(text))) = ws.next().await {
            let msg: serde_json::Value = serde_json::from_str(&text).expect("jsonrpc");
            let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
            let id = msg.get("id").cloned();
            let result = match method {
                "hello" => Some(serde_json::json!({ "ok": true })),
                "run.start" => {
                    if msg.pointer("/params/settings/browser.headless")
                        == Some(&serde_json::json!(false))
                    {
                        saw_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                    Some(serde_json::json!({
                        "run_id": "run-local-1",
                        "started_as": "new",
                        "lifecycle": "running",
                        "needs": "collie"
                    }))
                }
                "events.subscribe" | "session.on" | "page.on" => None,
                "run.new_session" => Some(serde_json::json!({ "session_id": "sess-1" })),
                "session.new_page" => {
                    Some(serde_json::json!({ "page_id": "page-1", "session_id": "sess-1" }))
                }
                "page.goto" => Some(serde_json::json!({
                    "response": {
                        "url": "https://example.com/",
                        "status": 200,
                        "status_text": "OK",
                        "headers": {},
                        "encoding": "utf-8",
                        "request_id": "req-1",
                        "from_service_worker": false,
                        "redirect_chain": []
                    }
                })),
                "session.close" => Some(serde_json::json!({})),
                "run.finish" => Some(serde_json::json!({ "finished": true })),
                _ => None,
            };
            if let (Some(id), Some(res)) = (id, result) {
                let frame = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": res
                });
                let _ = ws.send(Message::Text(frame.to_string().into())).await;
                if method == "run.finish" {
                    break;
                }
            }
        }
    });

    let mut env = BTreeMap::new();
    env.insert("GOODFETCH_URL".to_owned(), format!("ws://{addr}"));
    let report = execute_run(&args, &ctx, &env, None)
        .await
        .expect("step-list execute_run succeeds against live ws stub");
    server.await.expect("server join");

    assert_eq!(report.exit_code, 0);
    assert_eq!(report.runtime_kind, "step-list");
    assert!(report.purged);
    assert!(
        !stale_marker.exists(),
        "stale marker must be purged once preflight passes"
    );
    assert!(
        saw_headless_false.load(std::sync::atomic::Ordering::SeqCst),
        "--headed must forward browser.headless = false"
    );
}

fn validated_cloud_copy(
    files: &BTreeMap<String, String>,
) -> goodfetch_local::manifest::CloudManifest {
    validate_recipe_manifests(files)
        .expect("valid manifest")
        .cloud
        .expect("cloud")
}
