use std::collections::BTreeMap;

use futures_util::StreamExt;
use goodfetch_core::{CliContext, ConfigPaths, CredentialStoreMode, ExitCode, OutputMode};
use goodfetch_local::cloud_sim::CloudSimServer;
use goodfetch_local::field_rules::QualityVerdict;
use goodfetch_local::run::{RunArgs, execute_run};
use goodfetch_local::secrets::GOODFETCH_CLOUD_TOKEN_ENV;
use secrecy::ExposeSecret;
use serde_json::json;
use tempfile::TempDir;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cloud_sim_binds_loopback_enforces_run_token_serves_storage_and_emits_persist_state() {
    let tmp = TempDir::new().expect("tempdir");
    let storage = tmp.path().join("storage");
    let server = CloudSimServer::start(storage.clone())
        .await
        .expect("start cloud-sim");

    assert!(server.base_url().starts_with("http://127.0.0.1:"));
    assert!(server.events_ws_url().starts_with("ws://127.0.0.1:"));
    let token = server.run_token().expose_secret().to_owned();
    assert!(token.starts_with("gfr_"));
    assert!(token.len() >= 36);

    let client = reqwest::Client::new();

    // 1. Unauthenticated request is rejected with 401
    let unauth = client
        .get(format!("{}/v2/datasets/default/items", server.base_url()))
        .send()
        .await
        .expect("unauth req");
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 2. Wrong token is rejected with 401
    let wrong = client
        .get(format!("{}/v2/datasets/default/items", server.base_url()))
        .bearer_auth("gfr_wrong_token")
        .send()
        .await
        .expect("wrong token req");
    assert_eq!(wrong.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 3. Datasets push + list
    let push = client
        .post(format!("{}/v2/datasets/default/items", server.base_url()))
        .bearer_auth(&token)
        .json(&json!([{"sku": "A-1", "price": 12.5}, {"sku": "A-2", "price": 24.0}]))
        .send()
        .await
        .expect("push items");
    assert_eq!(push.status(), reqwest::StatusCode::CREATED);

    let items: serde_json::Value = client
        .get(format!("{}/v2/datasets/default/items", server.base_url()))
        .bearer_auth(&token)
        .send()
        .await
        .expect("get items")
        .json()
        .await
        .expect("json items");
    assert_eq!(items.as_array().map(Vec::len), Some(2));
    assert_eq!(items[0]["sku"], "A-1");

    // 4. Key-Value Store PUT / GET / DELETE
    let put_kv = client
        .put(format!(
            "{}/v2/key-value-stores/default/records/STATE",
            server.base_url()
        ))
        .bearer_auth(&token)
        .json(&json!({"cursor": 42}))
        .send()
        .await
        .expect("put kv");
    assert_eq!(put_kv.status(), reqwest::StatusCode::CREATED);

    let got_kv: serde_json::Value = client
        .get(format!(
            "{}/v2/key-value-stores/default/records/STATE",
            server.base_url()
        ))
        .bearer_auth(&token)
        .send()
        .await
        .expect("get kv")
        .json()
        .await
        .expect("kv json");
    assert_eq!(got_kv["cursor"], 42);

    let del_kv = client
        .delete(format!(
            "{}/v2/key-value-stores/default/records/STATE",
            server.base_url()
        ))
        .bearer_auth(&token)
        .send()
        .await
        .expect("del kv");
    assert_eq!(del_kv.status(), reqwest::StatusCode::NO_CONTENT);

    // 5. Request Queue enqueue, deduplicate, head, handle
    let enq1: serde_json::Value = client
        .post(format!(
            "{}/v2/request-queues/default/requests",
            server.base_url()
        ))
        .bearer_auth(&token)
        .json(&json!({"url": "https://example.com/1", "uniqueKey": "k1"}))
        .send()
        .await
        .expect("enq1")
        .json()
        .await
        .expect("enq1 json");
    assert_eq!(enq1["data"]["wasAlreadyPresent"], false);
    let req_id = enq1["data"]["requestId"]
        .as_str()
        .expect("req id")
        .to_owned();

    let enq2: serde_json::Value = client
        .post(format!(
            "{}/v2/request-queues/default/requests",
            server.base_url()
        ))
        .bearer_auth(&token)
        .json(&json!({"url": "https://example.com/1", "uniqueKey": "k1"}))
        .send()
        .await
        .expect("enq2")
        .json()
        .await
        .expect("enq2 json");
    assert_eq!(enq2["data"]["wasAlreadyPresent"], true);

    let head: serde_json::Value = client
        .get(format!(
            "{}/v2/request-queues/default/head",
            server.base_url()
        ))
        .bearer_auth(&token)
        .send()
        .await
        .expect("head")
        .json()
        .await
        .expect("head json");
    assert_eq!(head["data"]["items"].as_array().map(Vec::len), Some(1));

    let upd = client
        .put(format!(
            "{}/v2/request-queues/default/requests/{req_id}",
            server.base_url()
        ))
        .bearer_auth(&token)
        .json(&json!({"handledAt": "2026-12-16T00:00:00Z"}))
        .send()
        .await
        .expect("mark handled");
    assert_eq!(upd.status(), reqwest::StatusCode::OK);

    let head_after: serde_json::Value = client
        .get(format!(
            "{}/v2/request-queues/default/head",
            server.base_url()
        ))
        .bearer_auth(&token)
        .send()
        .await
        .expect("head after")
        .json()
        .await
        .expect("head after json");
    assert_eq!(
        head_after["data"]["items"].as_array().map(Vec::len),
        Some(0)
    );

    // 6. Events WebSocket delivers `persistState` graceful-stop event
    let ws_url = format!("{}?token={token}", server.events_ws_url());
    let (mut ws_stream, _) = tokio_tungstenite::connect_async(&ws_url)
        .await
        .expect("connect ws");

    server.trigger_persist_state(true);
    let msg = tokio::time::timeout(std::time::Duration::from_secs(2), ws_stream.next())
        .await
        .expect("ws event within timeout")
        .expect("ws frame")
        .expect("ws ok");
    let event: serde_json::Value =
        serde_json::from_str(msg.to_text().expect("text frame")).expect("json event");
    assert_eq!(event["eventType"], "persistState");
    assert_eq!(event["eventData"]["isMigrating"], true);

    server.shutdown().await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_run_preserves_input_json_masks_secrets_strips_cloud_token_and_evaluates_verdict() {
    let tmp = TempDir::new().expect("tempdir");
    let recipe_dir = tmp.path().join("recipe");
    std::fs::create_dir_all(&recipe_dir).expect("mkdir recipe");

    // Pre-existing saved INPUT.json + stale dataset + stale KVS file to test --purge default=true
    let kvs_dir = recipe_dir.join("storage/key_value_stores/default");
    let ds_dir = recipe_dir.join("storage/datasets/default");
    std::fs::create_dir_all(&kvs_dir).expect("mkdir kvs");
    std::fs::create_dir_all(&ds_dir).expect("mkdir ds");
    std::fs::write(kvs_dir.join("INPUT.json"), r#"{"query":"saved-original"}"#)
        .expect("write INPUT");
    std::fs::write(kvs_dir.join("STALE.json"), r#"{"stale":true}"#).expect("write STALE");
    std::fs::write(ds_dir.join("000000001.json"), r#"{"sku":"STALE"}"#).expect("write stale row");

    // Canary trap binary to prove third-party code Recipe NEVER invokes Collie/Foxhound!
    let trap_marker = tmp.path().join("engine-was-called");
    let trap_bin = tmp.path().join("fake-collie.sh");
    std::fs::write(
        &trap_bin,
        format!(
            "#!/bin/sh\necho called > \"{}\"\nexit 99\n",
            trap_marker.display()
        ),
    )
    .expect("write trap");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&trap_bin, std::fs::Permissions::from_mode(0o755))
            .expect("chmod trap");
    }

    // Third-party manifest (NO product field!), declaring a Secret and Dataset schema + field_rules
    std::fs::write(
        recipe_dir.join("goodfetch-cloud.toml"),
        r#"name = "shell-prices"
command = ["sh", "run.sh"]

[access]
handed = ["SHOP_API_KEY"]

[[datasets]]
name = "products"
key = ["sku"]

[datasets.schema]
type = "object"
required = ["sku", "price"]

[datasets.schema.properties.sku]
type = "string"

[datasets.schema.properties.price]
type = "number"
minimum = 0

[[field_rules]]
rule = "required"
dataset = "products"
field = "sku"

[[field_rules]]
rule = "range"
dataset = "products"
field = "price"
min = 1

[[field_rules]]
rule = "row_count"
dataset = "products"
min = 1
"#,
    )
    .expect("write cloud toml");

    std::fs::write(
        recipe_dir.join("input.schema.json"),
        r#"{"type":"object","required":["query"],"properties":{"query":{"type":"string"}}}"#,
    )
    .expect("write input schema");

    // Script logs secret (should be masked), echoes GOODFETCH_CLOUD_TOKEN & APIFY_IS_AT_HOME,
    // reads GOODFETCH_INPUT_FILE, and emits valid dataset row to storage/datasets/products/000000001.json.
    std::fs::write(
        recipe_dir.join("run.sh"),
        r#"#!/bin/sh
set -eu
echo "leaked-secret=$SHOP_API_KEY"
echo "cloud-token=${GOODFETCH_CLOUD_TOKEN:-ABSENT}"
echo "apify-at-home=${APIFY_IS_AT_HOME:-ABSENT}"
echo "input-body=$(cat "$GOODFETCH_INPUT_FILE")"
mkdir -p "$CRAWLEE_STORAGE_DIR/datasets/products"
printf '{"sku":"SKU-100","price":42.5}\n' > "$CRAWLEE_STORAGE_DIR/datasets/products/000000001.json"
"#,
    )
    .expect("write run.sh");

    let env_file = tmp.path().join(".env");
    std::fs::write(&env_file, "SHOP_API_KEY=super_secret_key_999\n").expect("write .env");

    let cfg_dir = tmp.path().join("cfg");
    let ctx = CliContext::new(
        ConfigPaths::from_dir(&cfg_dir),
        OutputMode::Json,
        CredentialStoreMode::File,
        None,
        None,
        None,
        "0.1.0",
    );

    let parent_env = BTreeMap::from([
        (
            "PATH".to_owned(),
            std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_owned()),
        ),
        (
            GOODFETCH_CLOUD_TOKEN_ENV.to_owned(),
            "gft_should_be_stripped_012345678901234567890123456".to_owned(),
        ),
        (
            "GOODFETCH_COLLIE_BIN".to_owned(),
            trap_bin.display().to_string(),
        ),
        (
            "GOODFETCH_FOXHOUND_BIN".to_owned(),
            trap_bin.display().to_string(),
        ),
    ]);

    let args = RunArgs {
        dir: Some(recipe_dir.clone()),
        docker: false,
        podman: false,
        dev: false,
        debug: None,
        memory: None,
        cpus: None,
        timeout: Some(15),
        proxy: None,
        headed: false,
        cloud_sim: false,
        input: Some(r#"{"query":"override-input"}"#.to_owned()),
        input_file: None,
        env_file: Some(env_file),
        purge: false,
        no_purge: false,
        pass_token: false,
        allow_missing_secrets: false,
        extra_args: Vec::new(),
    };

    let report = execute_run(&args, &ctx, &parent_env, None)
        .await
        .expect("run succeeds");

    assert_eq!(report.exit_code, ExitCode::Success.as_u8());
    assert!(
        !trap_marker.exists(),
        "third-party code Recipe must NEVER spawn Collie/Foxhound"
    );
    assert!(
        !report.captured_logs.contains("super_secret_key_999"),
        "secret >= 8 bytes must be masked in logs, got: {}",
        report.captured_logs
    );
    assert!(report.captured_logs.contains("leaked-secret=[REDACTED]"));
    assert!(
        report.captured_logs.contains("cloud-token=ABSENT"),
        "GOODFETCH_CLOUD_TOKEN must be stripped unless --pass-token"
    );
    assert!(
        report.captured_logs.contains("apify-at-home=ABSENT"),
        "APIFY_IS_AT_HOME must be omitted without --cloud-sim"
    );
    assert!(
        report
            .captured_logs
            .contains(r#"input-body={"query":"override-input"}"#)
    );

    // Saved INPUT.json was preserved and NOT clobbered; STALE.json and stale dataset were purged!
    assert_eq!(
        std::fs::read_to_string(kvs_dir.join("INPUT.json")).expect("INPUT.json preserved"),
        r#"{"query":"saved-original"}"#
    );
    assert!(
        !kvs_dir.join("STALE.json").exists(),
        "stale KVS must be purged"
    );
    assert!(
        !ds_dir.join("000000001.json").exists(),
        "stale dataset row must be purged"
    );

    // Quality Verdict parity: verified!
    let quality = report.quality.expect("quality summary present");
    assert_eq!(quality.verdict, QualityVerdict::Verified);
    assert_eq!(quality.row_count, 1);
    assert_eq!(quality.rejected_count, 0);

    // Invalid input against input.schema.json fails fast with ExitCode::InvalidInput (3)
    let mut bad_input_args = args.clone();
    bad_input_args.input = Some(r#"{"query":12345}"#.to_owned());
    let err = execute_run(&bad_input_args, &ctx, &parent_env, None)
        .await
        .expect_err("invalid input must fail");
    assert_eq!(err.exit_code(), ExitCode::InvalidInput);
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_run_no_purge_pass_token_offline_vault_input_file_and_rejected_verdict() {
    use goodfetch_vault::{Namespace, Vault, VaultOpenOptions};

    let tmp = TempDir::new().expect("tempdir");
    let cfg_dir = tmp.path().join("cfg");
    let paths = ConfigPaths::from_dir(&cfg_dir);

    // Store a Secret offline in vault.enc (`Namespace::Secrets`) with zero gateway login.
    let mut warn_sink = Vec::new();
    let vault = Vault::open_with_warning_sink(
        &paths,
        VaultOpenOptions {
            mode: CredentialStoreMode::File,
            age_credentials: None,
        },
        &mut warn_sink,
    )
    .expect("open vault");
    vault
        .set(
            Namespace::Secrets,
            "VAULT_ONLY_KEY",
            b"offline_vault_secret_xyz",
        )
        .expect("store secret");

    let recipe_dir = tmp.path().join("recipe");
    let kvs_dir = recipe_dir.join("storage/key_value_stores/default");
    let ds_dir = recipe_dir.join("storage/datasets/default");
    std::fs::create_dir_all(&kvs_dir).expect("mkdir kvs");
    std::fs::create_dir_all(&ds_dir).expect("mkdir ds");
    std::fs::write(kvs_dir.join("INPUT.json"), r#"{"saved":true}"#).expect("write INPUT");
    std::fs::write(kvs_dir.join("KEEP_ME.json"), r#"{"kept":1}"#).expect("write KEEP_ME");

    std::fs::write(
        recipe_dir.join("goodfetch-cloud.toml"),
        r#"name = "vault-and-reject"
command = ["sh", "run.sh"]

[access]
handed = ["VAULT_ONLY_KEY"]

[[datasets]]
name = "default"

[[field_rules]]
rule = "range"
dataset = "default"
field = "price"
min = 10
"#,
    )
    .expect("write manifest");

    std::fs::write(
        recipe_dir.join("run.sh"),
        r#"#!/bin/sh
set -eu
echo "vault-val=$VAULT_ONLY_KEY"
echo "cloud-tok=${GOODFETCH_CLOUD_TOKEN:-ABSENT}"
echo "input-file-path=$GOODFETCH_INPUT_FILE"
echo "input-body=$(cat "$GOODFETCH_INPUT_FILE")"
printf '{"price":2}\n' > "$CRAWLEE_STORAGE_DIR/datasets/default/000000001.json"
"#,
    )
    .expect("write run.sh");

    let input_file = tmp.path().join("run-input.json");
    std::fs::write(&input_file, r#"{"from_file":true}"#).expect("write input file");

    let ctx = CliContext::new(
        paths,
        OutputMode::Json,
        CredentialStoreMode::File,
        None,
        None,
        None,
        "0.1.0",
    );
    let parent_env = BTreeMap::from([
        (
            "PATH".to_owned(),
            std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_owned()),
        ),
        (
            GOODFETCH_CLOUD_TOKEN_ENV.to_owned(),
            "gft_explicit_pass_token_01234567890123456789012345".to_owned(),
        ),
    ]);

    let args = RunArgs {
        dir: Some(recipe_dir.clone()),
        docker: false,
        podman: false,
        dev: false,
        debug: None,
        memory: None,
        cpus: None,
        timeout: Some(15),
        proxy: None,
        headed: false,
        cloud_sim: false,
        input: None,
        input_file: Some(input_file),
        env_file: None,
        purge: false,
        no_purge: true,
        pass_token: true,
        allow_missing_secrets: false,
        extra_args: Vec::new(),
    };

    let report = execute_run(&args, &ctx, &parent_env, None)
        .await
        .expect("run succeeds");

    // 1. Offline vault secret resolved and masked in logs!
    assert!(!report.captured_logs.contains("offline_vault_secret_xyz"));
    assert!(report.captured_logs.contains("vault-val=[REDACTED]"));
    // 2. `--pass-token` forwarded GOODFETCH_CLOUD_TOKEN!
    assert!(
        report
            .captured_logs
            .contains("cloud-tok=gft_explicit_pass_token_01234567890123456789012345")
    );
    // 3. `--no-purge` kept pre-existing KVS entries and saved INPUT.json untouched!
    assert!(kvs_dir.join("KEEP_ME.json").exists());
    assert_eq!(
        std::fs::read_to_string(kvs_dir.join("INPUT.json")).expect("read INPUT"),
        r#"{"saved":true}"#
    );
    // 4. Temporary input file was cleaned up on exit!
    let temp_path_line = report
        .captured_logs
        .lines()
        .find_map(|l| l.strip_prefix("input-file-path="))
        .expect("temp input path logged");
    assert!(
        !std::path::Path::new(temp_path_line).exists(),
        "ephemeral input file must be cleaned up on exit: {temp_path_line}"
    );
    // 5. Out-of-range price=2 (< min 10) yields `rejected` Verdict!
    let quality = report.quality.expect("quality summary");
    assert_eq!(quality.verdict, QualityVerdict::Rejected);
    assert_eq!(quality.row_count, 1);
    assert_eq!(quality.rejected_count, 1);
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_run_product_discriminator_requires_engine_binary_when_declared() {
    let tmp = TempDir::new().expect("tempdir");
    let recipe_dir = tmp.path().join("collie-recipe");
    std::fs::create_dir_all(&recipe_dir).expect("mkdir");
    std::fs::write(
        recipe_dir.join("goodfetch-recipe.toml"),
        "version = \"0.1\"\nname = \"collie-app\"\nproduct = \"collie\"\n\n[entry]\nprogram = \"src/main.sh\"\n\n[runtime]\nlanguage = \"node\"\nversion = \"26\"\n",
    )
    .expect("write recipe toml");

    let ctx = CliContext::new(
        ConfigPaths::from_dir(tmp.path().join("cfg")),
        OutputMode::Json,
        CredentialStoreMode::File,
        None,
        None,
        None,
        "0.1.0",
    );

    let args = RunArgs {
        dir: Some(recipe_dir.clone()),
        docker: false,
        podman: false,
        dev: false,
        debug: None,
        memory: None,
        cpus: None,
        timeout: Some(10),
        proxy: None,
        headed: false,
        cloud_sim: false,
        input: None,
        input_file: None,
        env_file: None,
        purge: false,
        no_purge: false,
        pass_token: false,
        allow_missing_secrets: false,
        extra_args: Vec::new(),
    };

    // Empty PATH + no GOODFETCH_COLLIE_BIN -> fails with NotFound (5), never auto-downloads!
    let err = execute_run(&args, &ctx, &BTreeMap::new(), None)
        .await
        .expect_err("missing collie binary must fail");
    assert_eq!(err.exit_code(), ExitCode::NotFound);
    assert!(err.to_string().contains("GOODFETCH_COLLIE_BIN"));

    // With configured local binary, engine env is injected cleanly
    let fake_collie = tmp.path().join("collie");
    std::fs::write(&fake_collie, "#!/bin/sh\nexit 0\n").expect("write fake collie");
    std::fs::write(
        recipe_dir.join("goodfetch-recipe.toml"),
        "version = \"0.1\"\nname = \"collie-app\"\nproduct = \"collie\"\n\n[entry]\nprogram = \"run.js\"\n\n[runtime]\nlanguage = \"node\"\nversion = \"26\"\n",
    )
    .expect("update recipe toml");
    std::fs::write(
        recipe_dir.join("run.js"),
        "console.log('engine=' + process.env.GOODFETCH_ENGINE_PRODUCT + ':' + process.env.GOODFETCH_ENGINE_BIN);\n",
    )
    .expect("write run.js");

    let env_with_collie = BTreeMap::from([
        (
            "PATH".to_owned(),
            std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_owned()),
        ),
        (
            "GOODFETCH_COLLIE_BIN".to_owned(),
            fake_collie.display().to_string(),
        ),
    ]);
    if goodfetch_local::run::find_in_path("node", env_with_collie.get("PATH").map(String::as_str))
        .is_some()
    {
        let report = execute_run(&args, &ctx, &env_with_collie, None)
            .await
            .expect("collie run succeeds when local binary is configured");
        assert_eq!(report.exit_code, 0);
        assert!(report.captured_logs.contains("engine=collie:"));
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_run_dispatches_step_list_and_checks_format_major_up_front() {
    let tmp = TempDir::new().expect("tempdir");
    let ctx = CliContext::new(
        ConfigPaths::from_dir(tmp.path().join("cfg")),
        OutputMode::Json,
        CredentialStoreMode::File,
        None,
        None,
        None,
        "0.1.0",
    );
    let base_args = RunArgs {
        dir: Some(tmp.path().to_path_buf()),
        docker: false,
        podman: false,
        dev: false,
        debug: None,
        memory: None,
        cpus: None,
        timeout: None,
        proxy: None,
        headed: false,
        cloud_sim: false,
        input: None,
        input_file: None,
        env_file: None,
        purge: false,
        no_purge: false,
        pass_token: false,
        allow_missing_secrets: false,
        extra_args: Vec::new(),
    };

    std::fs::write(
        tmp.path().join("goodfetch-cloud.toml"),
        "format = \"2\"\nproduct = \"foxhound\"\nentry = \"steps.json\"\n",
    )
    .expect("write v2");
    std::fs::write(
        tmp.path().join("steps.json"),
        r#"{"format":"2","steps":[]}"#,
    )
    .expect("write steps");
    let err_v2 = execute_run(&base_args, &ctx, &BTreeMap::new(), None)
        .await
        .expect_err("format 2 rejected");
    assert_eq!(err_v2.exit_code(), ExitCode::InvalidInput);
    assert!(err_v2.to_string().contains("goodfetch upgrade"));

    std::fs::write(
        tmp.path().join("goodfetch-cloud.toml"),
        "format = \"1\"\nproduct = \"foxhound\"\nentry = \"steps.json\"\n",
    )
    .expect("write v1");
    let err_v1 = execute_run(&base_args, &ctx, &BTreeMap::new(), None)
        .await
        .expect_err("format 1 hits runner-unavailable seam");
    assert_eq!(err_v1.error_code(), "step_list_unavailable");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_run_with_cloud_sim_and_timeout_and_stub_container_execution() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().expect("tempdir");
    let ctx = CliContext::new(
        ConfigPaths::from_dir(tmp.path().join("cfg")),
        OutputMode::Json,
        CredentialStoreMode::File,
        None,
        None,
        None,
        "0.1.0",
    );
    let sys_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_owned());

    // 1. Live `--cloud-sim` child integration: child pushes rows via HTTP to APIFY_API_BASE_URL
    let sim_dir = tmp.path().join("sim-recipe");
    std::fs::create_dir_all(&sim_dir).expect("mkdir sim");
    std::fs::write(
        sim_dir.join("goodfetch-cloud.toml"),
        "name = \"sim-test\"\ncommand = [\"node\", \"run.mjs\"]\n\n[[datasets]]\nname = \"default\"\n\n[[field_rules]]\nrule = \"row_count\"\ndataset = \"default\"\nmin = 1\n",
    )
    .expect("write sim manifest");
    std::fs::write(
        sim_dir.join("run.mjs"),
        r#"
console.log("at_home=" + process.env.APIFY_IS_AT_HOME);
console.log("leaked_sim_token=" + process.env.APIFY_TOKEN);
const res = await fetch(process.env.APIFY_API_BASE_URL + "/v2/datasets/default/items", {
  method: "POST",
  headers: {
    "Authorization": "Bearer " + process.env.APIFY_TOKEN,
    "Content-Type": "application/json",
  },
  body: JSON.stringify([{ ok: true }]),
});
if (!res.ok) process.exit(2);
"#,
    )
    .expect("write run.mjs");

    let env_map = BTreeMap::from([("PATH".to_owned(), sys_path.clone())]);
    if goodfetch_local::run::find_in_path("node", Some(&sys_path)).is_some() {
        let sim_args = RunArgs {
            dir: Some(sim_dir),
            docker: false,
            podman: false,
            dev: false,
            debug: None,
            memory: None,
            cpus: None,
            timeout: Some(15),
            proxy: None,
            headed: false,
            cloud_sim: true,
            input: None,
            input_file: None,
            env_file: None,
            purge: false,
            no_purge: false,
            pass_token: false,
            allow_missing_secrets: false,
            extra_args: Vec::new(),
        };
        let report = execute_run(&sim_args, &ctx, &env_map, None)
            .await
            .expect("cloud-sim run succeeds");
        assert_eq!(report.exit_code, 0);
        assert!(report.captured_logs.contains("at_home=1"));
        assert!(
            report.captured_logs.contains("leaked_sim_token=[REDACTED]"),
            "ephemeral --cloud-sim Run token must be masked in logs"
        );
        assert!(
            report
                .cloud_sim_url
                .as_deref()
                .is_some_and(|u| u.starts_with("http://127.0.0.1:"))
        );
        assert_eq!(
            report.quality.expect("quality").verdict,
            QualityVerdict::Verified
        );
    }

    // 2. Timeout enforcement returns ExitCode::Timeout (4)
    let slow_dir = tmp.path().join("slow-recipe");
    std::fs::create_dir_all(&slow_dir).expect("mkdir slow");
    std::fs::write(
        slow_dir.join("goodfetch-cloud.toml"),
        "name = \"slow-recipe\"\ncommand = [\"sh\", \"-c\", \"sleep 10\"]\n",
    )
    .expect("write slow manifest");
    let timeout_err = execute_run(
        &RunArgs {
            dir: Some(slow_dir),
            docker: false,
            podman: false,
            dev: false,
            debug: None,
            memory: None,
            cpus: None,
            timeout: Some(1),
            proxy: None,
            headed: false,
            cloud_sim: false,
            input: None,
            input_file: None,
            env_file: None,
            purge: false,
            no_purge: false,
            pass_token: false,
            allow_missing_secrets: false,
            extra_args: Vec::new(),
        },
        &ctx,
        &env_map,
        None,
    )
    .await
    .expect_err("slow run must time out");
    assert_eq!(timeout_err.exit_code(), ExitCode::Timeout);

    // 3. End-to-end `--docker` / `--podman` host orchestration via isolated stub binary on PATH
    let bin_dir = tmp.path().join("stub-bin");
    std::fs::create_dir_all(&bin_dir).expect("mkdir stub-bin");
    let docker_log = tmp.path().join("docker-argv.log");
    let stub_docker = bin_dir.join("docker");
    std::fs::write(
        &stub_docker,
        format!(
            "#!/bin/sh\necho \"$@\" >> \"{}\"\nexit 0\n",
            docker_log.display()
        ),
    )
    .expect("write stub docker");
    std::fs::set_permissions(&stub_docker, std::fs::Permissions::from_mode(0o755))
        .expect("chmod stub docker");

    let container_dir = tmp.path().join("container-recipe");
    std::fs::create_dir_all(&container_dir).expect("mkdir container");
    std::fs::write(container_dir.join("Dockerfile"), "FROM scratch\n").expect("write Dockerfile");
    std::fs::write(
        container_dir.join("goodfetch-cloud.toml"),
        "name = \"container-app\"\nmain = \"index.js\"\n",
    )
    .expect("write manifest");

    let stub_env = BTreeMap::from([(
        "PATH".to_owned(),
        format!("{}:{sys_path}", bin_dir.display()),
    )]);
    let docker_report = execute_run(
        &RunArgs {
            dir: Some(container_dir),
            docker: true,
            podman: false,
            dev: true,
            debug: Some(9229),
            memory: Some(2048),
            cpus: Some(2.0),
            timeout: Some(30),
            proxy: Some("residential-eu".to_owned()),
            headed: true,
            cloud_sim: false,
            input: None,
            input_file: None,
            env_file: None,
            purge: false,
            no_purge: false,
            pass_token: false,
            allow_missing_secrets: false,
            extra_args: Vec::new(),
        },
        &ctx,
        &stub_env,
        None,
    )
    .await
    .expect("stub docker run succeeds");

    assert_eq!(docker_report.exit_code, 0);
    assert_eq!(docker_report.runtime_kind, "docker");
    let cost = docker_report.cost_estimate.expect("cost estimate present");
    assert_eq!(cost.memory_mib, 2048);

    let recorded = std::fs::read_to_string(&docker_log).expect("read docker log");
    assert!(recorded.contains("build -t goodfetch-local:container-app"));
    assert!(recorded.contains("-p 127.0.0.1:9229:9229"));
    assert!(recorded.contains("--memory 2048m"));
    assert!(recorded.contains("--cpus 2"));
    assert!(recorded.contains("GOODFETCH_PROXY_PROFILE=residential-eu"));
    assert!(recorded.contains("GOODFETCH_HEADED=1"));
    assert!(!recorded.contains("docker.sock"));
    assert!(!recorded.contains("0.0.0.0"));
}

#[test]
fn host_command_auto_detection_covers_node_python_go_rust_and_shell() {
    use goodfetch_local::run::resolve_host_command;

    let tmp = TempDir::new().expect("tempdir");

    // Fake tools directory so PATH resolution is 100% deterministic across machines.
    let tools = tmp.path().join("tools");
    std::fs::create_dir_all(&tools).expect("mkdir tools");
    for tool in ["pnpm", "yarn", "bun", "deno", "uv", "python3"] {
        std::fs::write(tools.join(tool), "").expect("touch tool");
    }
    let env = BTreeMap::from([("PATH".to_owned(), tools.display().to_string())]);

    // pnpm
    let d_pnpm = tmp.path().join("pnpm-app");
    std::fs::create_dir_all(&d_pnpm).expect("mkdir");
    std::fs::write(
        d_pnpm.join("package.json"),
        r#"{"scripts":{"start":"node a.js"}}"#,
    )
    .expect("w");
    std::fs::write(d_pnpm.join("pnpm-lock.yaml"), "").expect("w");
    let (prog, args, kind) = resolve_host_command(&d_pnpm, None, &env).expect("pnpm");
    assert_eq!(
        (prog.as_str(), args.as_slice(), kind.as_str()),
        ("pnpm", &["start".to_owned()][..], "node")
    );

    // deno
    let d_deno = tmp.path().join("deno-app");
    std::fs::create_dir_all(&d_deno).expect("mkdir");
    std::fs::write(d_deno.join("deno.json"), "{}").expect("w");
    let (prog, _, kind) = resolve_host_command(&d_deno, None, &env).expect("deno");
    assert_eq!((prog.as_str(), kind.as_str()), ("deno", "deno"));

    // python with uv
    let d_uv = tmp.path().join("uv-app");
    std::fs::create_dir_all(&d_uv).expect("mkdir");
    std::fs::write(d_uv.join("pyproject.toml"), "").expect("w");
    std::fs::write(d_uv.join("main.py"), "print(1)").expect("w");
    let (prog, args, kind) = resolve_host_command(&d_uv, None, &env).expect("uv");
    assert_eq!(
        (prog.as_str(), args.as_slice(), kind.as_str()),
        (
            "uv",
            &["run".to_owned(), "main.py".to_owned()][..],
            "python"
        )
    );

    // go
    let d_go = tmp.path().join("go-app");
    std::fs::create_dir_all(&d_go).expect("mkdir");
    std::fs::write(d_go.join("go.mod"), "module example.com/app\n").expect("w");
    let (prog, _, kind) = resolve_host_command(&d_go, None, &env).expect("go");
    assert_eq!((prog.as_str(), kind.as_str()), ("go", "go"));

    // rust
    let d_rs = tmp.path().join("rs-app");
    std::fs::create_dir_all(&d_rs).expect("mkdir");
    std::fs::write(d_rs.join("Cargo.toml"), "[package]\nname=\"x\"\n").expect("w");
    let (prog, _, kind) = resolve_host_command(&d_rs, None, &env).expect("rust");
    assert_eq!((prog.as_str(), kind.as_str()), ("cargo", "rust"));

    // shell
    let d_sh = tmp.path().join("sh-app");
    std::fs::create_dir_all(&d_sh).expect("mkdir");
    std::fs::write(d_sh.join("run.sh"), "echo hi\n").expect("w");
    let (prog, _, kind) = resolve_host_command(&d_sh, None, &env).expect("shell");
    assert_eq!((prog.as_str(), kind.as_str()), ("sh", "shell"));
}
