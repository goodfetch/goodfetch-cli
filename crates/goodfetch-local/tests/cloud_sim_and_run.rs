use std::collections::BTreeMap;
use std::io::Write as _;
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use goodfetch_core::{CliContext, ConfigPaths, CredentialStoreMode, ExitCode, OutputMode};
use goodfetch_local::cloud_sim::CloudSimServer;
use goodfetch_local::field_rules::QualityVerdict;
use goodfetch_local::proxy::{LocalProxyBridge, ProxyError, resolve_proxy_config};
use goodfetch_local::run::{
    RunArgs, RunError, classify_program_runtime, execute_run, find_in_path_impl,
    read_piped_input_with_timeout, resolve_host_command,
};
#[cfg(unix)]
use goodfetch_local::secrets::GOODFETCH_CLOUD_TOKEN_ENV;
use goodfetch_local::secrets::SecretResolutionOptions;
use secrecy::ExposeSecret;
use serde_json::json;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn default_run_args(dir: std::path::PathBuf) -> RunArgs {
    RunArgs {
        dir: Some(dir),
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
        input_file: None,
        env_file: None,
        purge: false,
        no_purge: false,
        pass_token: false,
        allow_missing_secrets: false,
        extra_args: Vec::new(),
    }
}

fn test_ctx(cfg_dir: std::path::PathBuf) -> CliContext {
    CliContext::new(
        ConfigPaths::from_dir(cfg_dir),
        OutputMode::Json,
        CredentialStoreMode::File,
        None,
        None,
        None,
        "0.1.0",
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cloud_sim_enforces_pre_auth_401_reloads_queues_on_restart_and_emits_events() {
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

    // 1. Unauthenticated requests — including malformed JSON on queue routes — MUST return 401!
    let unauth_ds = client
        .get(format!("{}/v2/datasets/default/items", server.base_url()))
        .send()
        .await
        .expect("unauth req");
    assert_eq!(unauth_ds.status(), reqwest::StatusCode::UNAUTHORIZED);

    let unauth_enq = client
        .post(format!(
            "{}/v2/request-queues/default/requests",
            server.base_url()
        ))
        .header("content-type", "text/plain")
        .body("not-even-json{{{")
        .send()
        .await
        .expect("unauth malformed enqueue");
    assert_eq!(
        unauth_enq.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "enqueue_request must verify auth BEFORE JSON parsing"
    );

    let unauth_upd = client
        .put(format!(
            "{}/v2/request-queues/default/requests/abc",
            server.base_url()
        ))
        .body("{invalid")
        .send()
        .await
        .expect("unauth malformed update");
    assert_eq!(
        unauth_upd.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "update_queue_request must verify auth BEFORE JSON parsing"
    );

    // 2. Wrong token is rejected with 401
    let wrong = client
        .get(format!("{}/v2/datasets/default/items", server.base_url()))
        .bearer_auth("gfr_wrong_token")
        .send()
        .await
        .expect("wrong token req");
    assert_eq!(wrong.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 3. Datasets push + list (also ignores Crawlee __metadata__.json)
    std::fs::write(
        storage.join("datasets/default/__metadata__.json"),
        r#"{"id":"default"}"#,
    )
    .expect("write metadata");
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

    // 4. Key-Value Store PUT (text -> JSON overwrite + DELETE cleans both siblings!)
    let put_txt = client
        .put(format!(
            "{}/v2/key-value-stores/default/records/STATE",
            server.base_url()
        ))
        .bearer_auth(&token)
        .header("content-type", "text/plain")
        .body("plain-v1")
        .send()
        .await
        .expect("put text kv");
    assert_eq!(put_txt.status(), reqwest::StatusCode::CREATED);

    let put_kv = client
        .put(format!(
            "{}/v2/key-value-stores/default/records/STATE",
            server.base_url()
        ))
        .bearer_auth(&token)
        .json(&json!({"cursor": 42}))
        .send()
        .await
        .expect("put json kv");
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

    let after_del = client
        .get(format!(
            "{}/v2/key-value-stores/default/records/STATE",
            server.base_url()
        ))
        .bearer_auth(&token)
        .send()
        .await
        .expect("get after del");
    assert_eq!(after_del.status(), reqwest::StatusCode::NOT_FOUND);

    // 5. Request Queue enqueue, deduplicate, head, handle, plus persistence reload across restart (`--no-purge`)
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

    let enq_pending: serde_json::Value = client
        .post(format!(
            "{}/v2/request-queues/default/requests",
            server.base_url()
        ))
        .bearer_auth(&token)
        .json(&json!({"url": "https://example.com/2", "uniqueKey": "k2"}))
        .send()
        .await
        .expect("enq2")
        .json()
        .await
        .expect("enq2 json");
    assert_eq!(enq_pending["data"]["wasAlreadyPresent"], false);

    let req1_id = enq1["data"]["requestId"]
        .as_str()
        .expect("req1 id")
        .to_owned();
    let upd = client
        .put(format!(
            "{}/v2/request-queues/default/requests/{req1_id}",
            server.base_url()
        ))
        .bearer_auth(&token)
        .json(&json!({"handledAt": "2026-12-16T00:00:00Z"}))
        .send()
        .await
        .expect("mark handled");
    assert_eq!(upd.status(), reqwest::StatusCode::OK);

    // 6. Events WebSocket delivers `migrating` + `persistState`
    let ws_url = format!("{}?token={token}", server.events_ws_url());
    let (mut ws_stream, _) = tokio_tungstenite::connect_async(&ws_url)
        .await
        .expect("connect ws");

    server.trigger_migrating();
    server.trigger_persist_state(true);

    let msg1 = tokio::time::timeout(Duration::from_secs(2), ws_stream.next())
        .await
        .expect("ws migrating within timeout")
        .expect("ws frame 1")
        .expect("ws ok 1");
    let ev1: serde_json::Value =
        serde_json::from_str(msg1.to_text().expect("text 1")).expect("json 1");
    assert_eq!(ev1["eventType"], "migrating");

    let msg2 = tokio::time::timeout(Duration::from_secs(2), ws_stream.next())
        .await
        .expect("ws persistState within timeout")
        .expect("ws frame 2")
        .expect("ws ok 2");
    let ev2: serde_json::Value =
        serde_json::from_str(msg2.to_text().expect("text 2")).expect("json 2");
    assert_eq!(ev2["eventType"], "persistState");
    assert_eq!(ev2["eventData"]["isMigrating"], true);

    server.shutdown().await;

    // 7. Restart CloudSimServer on the same storage dir (`--no-purge`): persisted queues MUST reload!
    let server2 = CloudSimServer::start(storage.clone())
        .await
        .expect("restart cloud-sim");
    let token2 = server2.run_token().expose_secret().to_owned();
    let head2: serde_json::Value = client
        .get(format!(
            "{}/v2/request-queues/default/head",
            server2.base_url()
        ))
        .bearer_auth(&token2)
        .send()
        .await
        .expect("head after restart")
        .json()
        .await
        .expect("head json");
    let head_items = head2["data"]["items"].as_array().expect("items array");
    assert_eq!(
        head_items.len(),
        1,
        "unhandled persisted request k2 must reload after restart: {head_items:?}"
    );
    assert_eq!(head_items[0]["uniqueKey"], "k2");
    server2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_os_execute_run_preflight_validation_empty_input_fail_fast_before_purge_and_exit_codes()
 {
    let tmp = TempDir::new().expect("tempdir");
    let recipe_dir = tmp.path().join("preflight-recipe");
    let ds_dir = recipe_dir.join("storage/datasets/default");
    let kvs_dir = recipe_dir.join("storage/key_value_stores/default");
    std::fs::create_dir_all(&ds_dir).expect("mkdir ds");
    std::fs::create_dir_all(&kvs_dir).expect("mkdir kvs");
    std::fs::write(ds_dir.join("000000001.json"), r#"{"keep":true}"#).expect("write ds");
    std::fs::write(kvs_dir.join("KEEP.json"), r#"{"keep":true}"#).expect("write kvs");

    std::fs::write(
        recipe_dir.join("goodfetch-cloud.toml"),
        "name = \"preflight-app\"\nmain = \"index.js\"\n\n[access]\nhanded = [\"REQ_SECRET\"]\n",
    )
    .expect("write manifest");
    std::fs::write(
        recipe_dir.join("input.schema.json"),
        r#"{"type":"object","required":["query"],"properties":{"query":{"type":"string"}}}"#,
    )
    .expect("write input schema");

    let ctx = test_ctx(tmp.path().join("cfg"));

    // 1. Missing input with required `input.schema.json` validates `{}` and fails BEFORE `--purge`!
    let err_empty = execute_run(
        &default_run_args(recipe_dir.clone()),
        &ctx,
        &BTreeMap::new(),
        None,
    )
    .await
    .expect_err("empty input must fail required schema");
    assert_eq!(err_empty.exit_code(), ExitCode::InvalidInput);
    assert!(
        ds_dir.join("000000001.json").is_file() && kvs_dir.join("KEEP.json").is_file(),
        "fail-fast input validation MUST happen BEFORE --purge touches ./storage/"
    );

    // 2. Missing `--input-file` returns ExitCode::NotFound (5) and preserves storage!
    let mut missing_input_args = default_run_args(recipe_dir.clone());
    missing_input_args.input_file = Some(tmp.path().join("does-not-exist-input.json"));
    let err_no_in = execute_run(&missing_input_args, &ctx, &BTreeMap::new(), None)
        .await
        .expect_err("missing input file must fail");
    assert_eq!(err_no_in.exit_code(), ExitCode::NotFound);
    assert!(ds_dir.join("000000001.json").is_file());

    // 3. Missing `--env-file` returns ExitCode::NotFound (5) and preserves storage!
    let mut missing_env_args = default_run_args(recipe_dir.clone());
    missing_env_args.input = Some(r#"{"query":"ok"}"#.to_owned());
    missing_env_args.env_file = Some(tmp.path().join("does-not-exist.env"));
    let err_no_env = execute_run(&missing_env_args, &ctx, &BTreeMap::new(), None)
        .await
        .expect_err("missing env file must fail");
    assert_eq!(err_no_env.exit_code(), ExitCode::NotFound);
    assert!(ds_dir.join("000000001.json").is_file());

    // 4. Vault authentication failure (`--credential-store age` without age key when `vault.enc` exists)
    //    returns ExitCode::Auth (2) and preserves storage!
    let auth_cfg = tmp.path().join("locked-vault-cfg");
    std::fs::create_dir_all(&auth_cfg).expect("mkdir locked cfg");
    std::fs::write(auth_cfg.join("vault.enc"), r#"{"version":1}"#).expect("write dummy vault");
    let auth_ctx = CliContext::new(
        ConfigPaths::from_dir(&auth_cfg),
        OutputMode::Json,
        CredentialStoreMode::Age,
        None,
        None,
        None,
        "0.1.0",
    );
    let mut valid_in_args = default_run_args(recipe_dir.clone());
    valid_in_args.input = Some(r#"{"query":"ok"}"#.to_owned());
    let err_auth = execute_run(&valid_in_args, &auth_ctx, &BTreeMap::new(), None)
        .await
        .expect_err("locked age vault must fail with Auth");
    assert_eq!(err_auth.exit_code(), ExitCode::Auth);
    assert!(ds_dir.join("000000001.json").is_file());
}

#[test]
fn piped_stdin_probe_reads_real_os_pipe_and_does_not_hang_on_idle_open_pipe() {
    // 1. Real OS pipe with JSON payload written and writer closed -> returns payload cleanly
    let (reader, mut writer) = std::io::pipe().expect("create OS pipe");
    writer
        .write_all(br#"{"query":"from-real-pipe"}"#)
        .expect("write pipe");
    drop(writer);
    let got = read_piped_input_with_timeout(reader, Duration::from_millis(200))
        .expect("read pipe")
        .expect("payload present");
    assert_eq!(got, r#"{"query":"from-real-pipe"}"#);

    // 2. Real OS pipe left open with zero bytes written -> returns Ok(None) promptly without hanging
    let (idle_reader, _idle_writer) = std::io::pipe().expect("create idle pipe");
    let started = Instant::now();
    let idle = read_piped_input_with_timeout(idle_reader, Duration::from_millis(80))
        .expect("idle pipe returns Ok");
    assert_eq!(idle, None);
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "idle pipe probe must not hang: {:?}",
        started.elapsed()
    );
}

#[cfg(unix)]
#[test]
fn prepare_storage_purge_is_symlink_safe_and_never_deletes_external_targets() {
    use goodfetch_local::run::prepare_storage;

    let tmp = TempDir::new().expect("tempdir");
    let external = tmp.path().join("external-victim");
    std::fs::create_dir_all(&external).expect("mkdir external");
    std::fs::write(external.join("precious.txt"), "do-not-delete").expect("write precious");

    let storage_dir = tmp.path().join("storage");
    let kvs_root = storage_dir.join("key_value_stores");
    std::fs::create_dir_all(&kvs_root).expect("mkdir kvs_root");

    std::os::unix::fs::symlink(&external, kvs_root.join("default")).expect("symlink default kvs");

    prepare_storage(&storage_dir, true).expect("symlink-safe purge succeeds");
    assert!(
        external.join("precious.txt").is_file(),
        "purge MUST unlink symlink rather than descending into external symlink target"
    );
    assert!(kvs_root.join("default").is_dir());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_os_step_list_dispatch_checks_format_major_up_front() {
    let tmp = TempDir::new().expect("tempdir");
    let ctx = test_ctx(tmp.path().join("cfg"));
    let base_args = default_run_args(tmp.path().to_path_buf());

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
        "format = \"1\"\nproduct = \"collie\"\nentry = \"steps.json\"\n",
    )
    .expect("write v1");
    std::fs::write(
        tmp.path().join("steps.json"),
        r#"{"format":"1","steps":[{"id":"st_1","name":"open","do":[{"id":"ac_1","kind":"go","url":"https://example.com/"}]}]}"#,
    )
    .expect("write valid v1 steps");
    let err_v1 = execute_run(&base_args, &ctx, &BTreeMap::new(), None)
        .await
        .expect_err("format 1 without engine fails with engine_required");
    assert_eq!(err_v1.error_code(), "engine_required");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_os_host_run_executes_and_evaluates_files_layout_and_corrupt_dataset_error() {
    let tmp = TempDir::new().expect("tempdir");
    let recipe_dir = tmp.path().join("files-layout-recipe");
    std::fs::create_dir_all(&recipe_dir).expect("mkdir recipe");

    #[cfg(windows)]
    let (cmd_toml, script_name, script_body) = (
        r#"command = ["cmd", "/C", "run.cmd"]"#,
        "run.cmd",
        "@echo off\r\necho {\"sku\":\"SKU-1\",\"price\":19.5}> \"%GOODFETCH_OUTPUT_DIR%\\products.jsonl\"\r\necho {\"sku\":\"SKU-2\",\"price\":25.0}>> \"%GOODFETCH_OUTPUT_DIR%\\products.jsonl\"\r\n",
    );
    #[cfg(not(windows))]
    let (cmd_toml, script_name, script_body) = (
        r#"command = ["sh", "run.sh"]"#,
        "run.sh",
        "#!/bin/sh\nset -eu\nprintf '{\"sku\":\"SKU-1\",\"price\":19.5}\\n{\"sku\":\"SKU-2\",\"price\":25.0}\\n' > \"$GOODFETCH_OUTPUT_DIR/products.jsonl\"\nprintf '{\"id\":\"meta\"}' > \"$GOODFETCH_OUTPUT_DIR/__metadata__.json\"\n",
    );

    std::fs::write(
        recipe_dir.join("goodfetch-cloud.toml"),
        format!(
            r#"name = "files-layout"
{cmd_toml}

[run]
output_layout = "files"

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
minimum = 1

[[field_rules]]
rule = "row_count"
dataset = "products"
min = 2
"#
        ),
    )
    .expect("write cloud toml");
    std::fs::write(recipe_dir.join(script_name), script_body).expect("write script");

    let parent_env: BTreeMap<String, String> = std::env::vars().collect();
    let ctx = test_ctx(tmp.path().join("cfg"));
    let report = execute_run(
        &default_run_args(recipe_dir.clone()),
        &ctx,
        &parent_env,
        None,
    )
    .await
    .expect("files-layout run succeeds");
    assert_eq!(report.exit_code, 0);
    let quality = report.quality.expect("quality summary");
    assert_eq!(quality.verdict, QualityVerdict::Verified);
    assert_eq!(quality.row_count, 2);
    assert_eq!(quality.rejected_count, 0);

    // Malformed JSONL record MUST return CorruptDataset error (never silently drop and return Verified)!
    #[cfg(windows)]
    let corrupt_body =
        "@echo off\r\necho {not-valid-json> \"%GOODFETCH_OUTPUT_DIR%\\products.jsonl\"\r\n";
    #[cfg(not(windows))]
    let corrupt_body =
        "#!/bin/sh\nprintf '{not-valid-json\\n' > \"$GOODFETCH_OUTPUT_DIR/products.jsonl\"\n";
    std::fs::write(recipe_dir.join(script_name), corrupt_body).expect("write corrupt script");

    let err = execute_run(&default_run_args(recipe_dir), &ctx, &parent_env, None)
        .await
        .expect_err("corrupt JSONL row must fail");
    assert!(matches!(err, RunError::CorruptDataset { .. }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_proxy_bridge_validates_profile_enforces_ephemeral_auth_and_tunnels_zero_tls_termination()
 {
    let tmp = TempDir::new().expect("tempdir");
    let secret_opts = SecretResolutionOptions {
        env_file: None,
        allow_missing: false,
        config_paths: ConfigPaths::from_dir(tmp.path().join("cfg")),
        credential_store: CredentialStoreMode::File,
        age_identity: None,
    };

    // Invalid proxy profile name -> ExitCode::InvalidInput (3)
    let bad = resolve_proxy_config("INVALID_NAME!", &BTreeMap::new(), &secret_opts)
        .expect_err("invalid profile name rejected");
    assert!(matches!(bad, ProxyError::InvalidProfileName(_)));
    assert_eq!(bad.exit_code(), ExitCode::InvalidInput);

    // Unconfigured proxy profile -> actionable NotConfigured error
    let unconf = resolve_proxy_config("residential-eu", &BTreeMap::new(), &secret_opts)
        .expect_err("unconfigured profile fails");
    assert!(matches!(unconf, ProxyError::NotConfigured { .. }));
    assert!(
        unconf
            .to_string()
            .contains("GOODFETCH_PROXY_RESIDENTIAL_EU_URL")
    );

    // Start mock upstream proxy on 127.0.0.1:0 verifying upstream Basic auth injection & CONNECT tunnel
    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock upstream");
    let upstream_port = upstream_listener.local_addr().expect("addr").port();
    let upstream_task = tokio::spawn(async move {
        let (mut sock, _) = upstream_listener.accept().await.expect("accept upstream");
        let mut buf = [0u8; 4096];
        let n = sock.read(&mut buf).await.expect("read upstream req");
        let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
        // Confirm upstream received rewritten upstream Basic auth (base64("upuser:uppass_super_secret"))
        assert!(
            req_text.contains("Proxy-Authorization: Basic dXB1c2VyOnVwcGFzc19zdXBlcl9zZWNyZXQ="),
            "expected upstream Basic auth header, got: {req_text}"
        );
        // Reply 200 Connection Established and echo tunneled opaque bytes (proving zero TLS termination)
        sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .expect("write 200");
        let mut tunnel_buf = [0u8; 64];
        let tn = sock
            .read(&mut tunnel_buf)
            .await
            .expect("read tunneled bytes");
        sock.write_all(&tunnel_buf[..tn])
            .await
            .expect("echo tunneled bytes");
    });

    let env = BTreeMap::from([(
        "GOODFETCH_PROXY_RESIDENTIAL_EU_URL".to_owned(),
        format!("http://upuser:uppass_super_secret@127.0.0.1:{upstream_port}"),
    )]);
    let cfg = resolve_proxy_config("residential-eu", &env, &secret_opts).expect("resolve proxy");
    let bridge = LocalProxyBridge::start(cfg).await.expect("start bridge");
    assert!(bridge.proxy_url().starts_with("http://goodfetch:"));
    assert!(bridge.proxy_url().contains("@127.0.0.1:"));

    // 1. Unauthenticated client receives 407 Proxy Authentication Required
    let mut unauth_client = TcpStream::connect(format!("127.0.0.1:{}", bridge.port()))
        .await
        .expect("connect bridge unauth");
    unauth_client
        .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
        .await
        .expect("send unauth CONNECT");
    let mut unauth_resp = [0u8; 256];
    let n = unauth_client
        .read(&mut unauth_resp)
        .await
        .expect("read 407");
    let resp_str = String::from_utf8_lossy(&unauth_resp[..n]);
    assert!(
        resp_str.starts_with("HTTP/1.1 407"),
        "expected 407 on unauthenticated request, got: {resp_str}"
    );

    // 2. Authenticated client with ephemeral bridge token tunnels raw opaque bytes cleanly
    let mut auth_client = TcpStream::connect(format!("127.0.0.1:{}", bridge.port()))
        .await
        .expect("connect bridge auth");
    let raw_creds = format!("goodfetch:{}", bridge.bridge_token().expose_secret());
    let b64 = simple_base64(raw_creds.as_bytes());
    let connect_req = format!(
        "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic {b64}\r\n\r\n"
    );
    auth_client
        .write_all(connect_req.as_bytes())
        .await
        .expect("send auth CONNECT");
    let mut ok_buf = [0u8; 128];
    let ok_n = auth_client.read(&mut ok_buf).await.expect("read 200");
    assert!(
        String::from_utf8_lossy(&ok_buf[..ok_n]).starts_with("HTTP/1.1 200"),
        "expected 200 Connection Established"
    );
    // Send raw opaque binary payload (simulating TLS ClientHello bytes) and confirm lossless echo
    let opaque_tls_bytes = [0x16u8, 0x03, 0x01, 0x00, 0x05, b'h', b'e', b'l', b'l', b'o'];
    auth_client
        .write_all(&opaque_tls_bytes)
        .await
        .expect("write opaque bytes");
    let mut echoed = [0u8; 10];
    auth_client
        .read_exact(&mut echoed)
        .await
        .expect("read echoed opaque bytes");
    assert_eq!(echoed, opaque_tls_bytes);

    upstream_task.await.expect("upstream task ok");
    bridge.shutdown().await;
}

fn simple_base64(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map(u32::from).unwrap_or(0);
        let b2 = chunk.get(2).copied().map(u32::from).unwrap_or(0);
        let v = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(T[((v >> 18) & 63) as usize]));
        out.push(char::from(T[((v >> 12) & 63) as usize]));
        out.push(if chunk.len() > 1 {
            char::from(T[((v >> 6) & 63) as usize])
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            char::from(T[(v & 63) as usize])
        } else {
            '='
        });
    }
    out
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_run_preserves_input_masks_secrets_and_secret_value_inputs_and_enforces_0600_ephemeral_kvs()
 {
    use std::os::unix::fs::PermissionsExt;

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
    std::fs::set_permissions(&trap_bin, std::fs::Permissions::from_mode(0o755))
        .expect("chmod trap");

    std::fs::write(
        recipe_dir.join("goodfetch-cloud.toml"),
        r#"name = "shell-prices"
command = ["sh", "run.sh"]

[access]
handed = ["SHOP_API_KEY"]

[[inputs]]
name = "query"
label = "Query"
type = "text"

[[inputs]]
name = "sessionSecret"
label = "Session Secret"
type = "secret_value"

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
        r#"{"type":"object","required":["query"],"properties":{"query":{"type":"string"},"sessionSecret":{"type":"string","x-goodfetch-type":"secret_value"}}}"#,
    )
    .expect("write input schema");

    // Script logs secret, secret_value input, checks ephemeral KVS mode == 600, emits valid row.
    std::fs::write(
        recipe_dir.join("run.sh"),
        r#"#!/bin/sh
set -eu
echo "leaked-secret=$SHOP_API_KEY"
echo "cloud-token=${GOODFETCH_CLOUD_TOKEN:-ABSENT}"
echo "apify-at-home=${APIFY_IS_AT_HOME:-ABSENT}"
echo "input-body=$(cat "$GOODFETCH_INPUT_FILE")"
KVS_FILE="$CRAWLEE_STORAGE_DIR/key_value_stores/default/${ACTOR_INPUT_KEY}.json"
if [ -f "$KVS_FILE" ]; then
  MODE=$(ls -l "$KVS_FILE" | cut -c1-10)
  echo "kvs-mode=$MODE"
fi
mkdir -p "$CRAWLEE_STORAGE_DIR/datasets/products"
printf '{"sku":"SKU-100","price":42.5}\n' > "$CRAWLEE_STORAGE_DIR/datasets/products/000000001.json"
"#,
    )
    .expect("write run.sh");

    let env_file = tmp.path().join(".env");
    std::fs::write(&env_file, "SHOP_API_KEY=super_secret_key_999\n").expect("write .env");

    let ctx = test_ctx(tmp.path().join("cfg"));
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

    let mut args = default_run_args(recipe_dir.clone());
    args.input =
        Some(r#"{"query":"override-input","sessionSecret":"input_secret_val_98765"}"#.to_owned());
    args.env_file = Some(env_file);

    let report = execute_run(&args, &ctx, &parent_env, None)
        .await
        .expect("run succeeds");

    assert_eq!(report.exit_code, ExitCode::Success.as_u8());
    assert!(
        !trap_marker.exists(),
        "third-party code Recipe must NEVER spawn Collie/Foxhound"
    );
    assert!(!report.captured_logs.contains("super_secret_key_999"));
    assert!(report.captured_logs.contains("leaked-secret=[REDACTED]"));
    // `secret_value` input MUST be masked in captured Run logs!
    assert!(
        !report.captured_logs.contains("input_secret_val_98765"),
        "secret_value input must be masked in logs: {}",
        report.captured_logs
    );
    assert!(
        report
            .captured_logs
            .contains(r#""sessionSecret":"[REDACTED]""#)
    );
    // Ephemeral KVS file MUST be mode 0600 (`-rw-------`)!
    assert!(
        report.captured_logs.contains("kvs-mode=-rw-------"),
        "ephemeral KVS file must be 0600, got: {}",
        report.captured_logs
    );
    assert!(report.captured_logs.contains("cloud-token=ABSENT"));
    assert!(report.captured_logs.contains("apify-at-home=ABSENT"));

    // Saved INPUT.json was preserved; STALE.json and stale dataset were purged!
    assert_eq!(
        std::fs::read_to_string(kvs_dir.join("INPUT.json")).expect("INPUT.json preserved"),
        r#"{"query":"saved-original"}"#
    );
    assert!(!kvs_dir.join("STALE.json").exists());
    assert!(!ds_dir.join("000000001.json").exists());

    let quality = report.quality.expect("quality summary present");
    assert_eq!(quality.verdict, QualityVerdict::Verified);
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_run_no_purge_pass_token_masks_cloud_token_in_logs_and_evaluates_rejected_verdict() {
    use goodfetch_vault::{Namespace, Vault, VaultOpenOptions};

    let tmp = TempDir::new().expect("tempdir");
    let cfg_dir = tmp.path().join("cfg");
    let paths = ConfigPaths::from_dir(&cfg_dir);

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

    // Verify GOODFETCH_CLOUD_TOKEN was injected (check length & prefix without leaking) AND echo raw token to confirm masking!
    std::fs::write(
        recipe_dir.join("run.sh"),
        r#"#!/bin/sh
set -eu
echo "vault-val=$VAULT_ONLY_KEY"
echo "cloud-tok-len=${#GOODFETCH_CLOUD_TOKEN}"
echo "cloud-tok-raw=$GOODFETCH_CLOUD_TOKEN"
echo "input-file-path=$GOODFETCH_INPUT_FILE"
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
    let raw_token = "gft_explicit_pass_token_01234567890123456789012345";
    let parent_env = BTreeMap::from([
        (
            "PATH".to_owned(),
            std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_owned()),
        ),
        (GOODFETCH_CLOUD_TOKEN_ENV.to_owned(), raw_token.to_owned()),
    ]);

    let mut args = default_run_args(recipe_dir.clone());
    args.input_file = Some(input_file);
    args.no_purge = true;
    args.pass_token = true;

    let report = execute_run(&args, &ctx, &parent_env, None)
        .await
        .expect("run succeeds");

    // 1. Offline vault secret resolved and masked!
    assert!(!report.captured_logs.contains("offline_vault_secret_xyz"));
    assert!(report.captured_logs.contains("vault-val=[REDACTED]"));
    // 2. `--pass-token` forwarded GOODFETCH_CLOUD_TOKEN to child AND masked raw value in logs!
    assert!(
        report
            .captured_logs
            .contains(&format!("cloud-tok-len={}", raw_token.len())),
        "GOODFETCH_CLOUD_TOKEN must reach child under --pass-token: {}",
        report.captured_logs
    );
    assert!(
        !report.captured_logs.contains(raw_token),
        "raw GOODFETCH_CLOUD_TOKEN must be masked in captured logs under --pass-token!"
    );
    assert!(report.captured_logs.contains("cloud-tok-raw=[REDACTED]"));
    // 3. `--no-purge` preserved KEEP_ME.json and INPUT.json
    assert!(kvs_dir.join("KEEP_ME.json").exists());
    assert_eq!(
        std::fs::read_to_string(kvs_dir.join("INPUT.json")).expect("read INPUT"),
        r#"{"saved":true}"#
    );
    // 4. Temporary input file cleaned up on exit
    let temp_path_line = report
        .captured_logs
        .lines()
        .find_map(|l| l.strip_prefix("input-file-path="))
        .expect("temp input path logged");
    assert!(!std::path::Path::new(temp_path_line).exists());
    // 5. Out-of-range price=2 yields `rejected` Verdict
    let quality = report.quality.expect("quality summary");
    assert_eq!(quality.verdict, QualityVerdict::Rejected);
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_run_honors_existing_daemon_spawns_ephemeral_engine_and_runs_entry_crawl() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().expect("tempdir");
    let sys_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_owned());
    let ctx = test_ctx(tmp.path().join("cfg"));

    // 1. `product = "collie"` with no daemon and no binary fails with NotFound (5)
    let recipe_dir = tmp.path().join("collie-recipe");
    std::fs::create_dir_all(&recipe_dir).expect("mkdir");
    std::fs::write(
        recipe_dir.join("goodfetch-recipe.toml"),
        "version = \"0.1\"\nname = \"collie-app\"\nproduct = \"collie\"\n\n[entry]\nprogram = \"run.js\"\n\n[runtime]\nlanguage = \"node\"\nversion = \"26\"\n",
    )
    .expect("write recipe toml");
    std::fs::write(recipe_dir.join("run.js"), "// executed via stub node\n").expect("write run.js");

    // Deterministic stub `node` binary on PATH so this test never depends on host Node installation
    let stub_bin_dir = tmp.path().join("stub-node-bin");
    std::fs::create_dir_all(&stub_bin_dir).expect("mkdir stub-node-bin");
    let stub_node = stub_bin_dir.join("node");
    std::fs::write(
        &stub_node,
        "#!/bin/sh\necho \"url=$GOODFETCH_URL\"\necho \"tok=$GOODFETCH_TOKEN\"\necho \"eng_prod=${GOODFETCH_ENGINE_PRODUCT:-NONE}\"\necho \"eng_bin=${GOODFETCH_ENGINE_BIN:-NONE}\"\n",
    )
    .expect("write stub node");
    std::fs::set_permissions(&stub_node, std::fs::Permissions::from_mode(0o755))
        .expect("chmod stub node");
    let path_with_stub_node = format!("{}:{sys_path}", stub_bin_dir.display());

    let err = execute_run(
        &default_run_args(recipe_dir.clone()),
        &ctx,
        &BTreeMap::new(),
        None,
    )
    .await
    .expect_err("missing collie binary & daemon must fail");
    assert_eq!(err.exit_code(), ExitCode::NotFound);

    // 2. Existing daemon (`GOODFETCH_URL` + `GOODFETCH_TOKEN`) succeeds with NO local binary!
    let daemon_env = BTreeMap::from([
        ("PATH".to_owned(), path_with_stub_node.clone()),
        (
            "GOODFETCH_URL".to_owned(),
            "http://127.0.0.1:41999".to_owned(),
        ),
        (
            "GOODFETCH_TOKEN".to_owned(),
            "existing_daemon_secret_token_999".to_owned(),
        ),
    ]);
    let report_existing = execute_run(
        &default_run_args(recipe_dir.clone()),
        &ctx,
        &daemon_env,
        None,
    )
    .await
    .expect("existing daemon run succeeds without local binary");
    assert_eq!(report_existing.exit_code, 0);
    assert!(
        report_existing
            .captured_logs
            .contains("url=http://127.0.0.1:41999")
    );
    assert!(
        !report_existing
            .captured_logs
            .contains("existing_daemon_secret_token_999")
    );
    assert!(report_existing.captured_logs.contains("tok=[REDACTED]"));
    // Invented GOODFETCH_ENGINE_* vars must NOT be exported!
    assert!(report_existing.captured_logs.contains("eng_prod=NONE"));
    assert!(report_existing.captured_logs.contains("eng_bin=NONE"));

    // 3. Local engine binary spawns ephemeral loopback daemon (`daemon run --json`) and cleanly stops it!
    let stopped_marker = tmp.path().join("daemon-stopped");
    let fake_collie = tmp.path().join("fake-collie");
    std::fs::write(
        &fake_collie,
        format!(
            "#!/bin/sh\ntrap 'echo stopped > \"{}\"; exit 0' TERM INT\nif [ \"$1\" = \"daemon\" ] && [ \"$2\" = \"run\" ]; then\n  printf '{{\"url\":\"http://127.0.0.1:43210\",\"token\":\"ephemeral_collie_tok_12345\"}}\\n'\n  while true; do sleep 1; done\nfi\nexit 1\n",
            stopped_marker.display()
        ),
    )
    .expect("write fake collie");
    std::fs::set_permissions(&fake_collie, std::fs::Permissions::from_mode(0o755))
        .expect("chmod fake collie");

    let ephemeral_env = BTreeMap::from([
        ("PATH".to_owned(), path_with_stub_node),
        (
            "GOODFETCH_COLLIE_BIN".to_owned(),
            fake_collie.display().to_string(),
        ),
    ]);
    let report_ephemeral = execute_run(&default_run_args(recipe_dir), &ctx, &ephemeral_env, None)
        .await
        .expect("ephemeral daemon run succeeds");
    assert_eq!(report_ephemeral.exit_code, 0);
    assert!(
        report_ephemeral
            .captured_logs
            .contains("url=http://127.0.0.1:43210")
    );
    assert!(
        !report_ephemeral
            .captured_logs
            .contains("ephemeral_collie_tok_12345")
    );
    assert!(report_ephemeral.captured_logs.contains("tok=[REDACTED]"));
    assert!(
        stopped_marker.is_file(),
        "ephemeral loopback engine daemon must be cleanly stopped when run exits"
    );

    // 4. `entry.crawl` Recipe invokes `<foxhound> recipe start --recipe goodfetch-recipe.toml`
    let crawl_dir = tmp.path().join("foxhound-crawl");
    std::fs::create_dir_all(&crawl_dir).expect("mkdir crawl");
    std::fs::write(
        crawl_dir.join("goodfetch-recipe.toml"),
        "version = \"0.1\"\nname = \"fh-crawl\"\nproduct = \"foxhound\"\n\n[entry]\ncrawl = \"crawl.json\"\n",
    )
    .expect("write crawl recipe toml");
    std::fs::write(crawl_dir.join("crawl.json"), "{}").expect("write crawl.json");

    let fake_foxhound = tmp.path().join("fake-foxhound");
    std::fs::write(
        &fake_foxhound,
        "#!/bin/sh\necho \"crawl-argv=$@\"\nexit 0\n",
    )
    .expect("write fake foxhound");
    std::fs::set_permissions(&fake_foxhound, std::fs::Permissions::from_mode(0o755))
        .expect("chmod fake foxhound");
    let fh_env = BTreeMap::from([
        ("PATH".to_owned(), sys_path),
        (
            "GOODFETCH_FOXHOUND_BIN".to_owned(),
            fake_foxhound.display().to_string(),
        ),
    ]);
    let crawl_report = execute_run(&default_run_args(crawl_dir), &ctx, &fh_env, None)
        .await
        .expect("entry.crawl run succeeds");
    assert_eq!(crawl_report.exit_code, 0);
    assert!(
        crawl_report
            .captured_logs
            .contains("crawl-argv=recipe start --recipe goodfetch-recipe.toml")
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timeout_kills_grandchild_trees_without_pipe_hang_and_graceful_stop_rehearses_persist_state()
 {
    use goodfetch_local::run::{RunExecutionControls, execute_run_with_controls};
    use tokio::sync::mpsc;
    let tmp = TempDir::new().expect("tempdir");
    let ctx = test_ctx(tmp.path().join("cfg"));
    let sys_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_owned());
    let env_map = BTreeMap::from([("PATH".to_owned(), sys_path)]);

    // 1. Grandchild holding stdout/stderr open MUST NOT hang `--timeout`!
    let slow_dir = tmp.path().join("grandchild-timeout");
    std::fs::create_dir_all(&slow_dir).expect("mkdir slow");
    std::fs::write(
        slow_dir.join("goodfetch-cloud.toml"),
        "name = \"grandchild-timeout\"\ncommand = [\"sh\", \"-c\", \"(sleep 30) & sleep 30\"]\n",
    )
    .expect("write slow manifest");
    let mut slow_args = default_run_args(slow_dir);
    slow_args.timeout = Some(1);

    let started = Instant::now();
    let err = execute_run_with_controls(
        &slow_args,
        &ctx,
        &env_map,
        None,
        RunExecutionControls {
            probe_stdin: false,
            enable_os_signals: false,
            stop_trigger: None,
            grace_override: Some(Duration::from_millis(200)),
        },
    )
    .await
    .expect_err("grandchild run must time out cleanly");
    assert_eq!(err.exit_code(), ExitCode::Timeout);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "grandchild holding pipes must not stall timeout cleanup: {:?}",
        started.elapsed()
    );

    // 2. Interactive graceful stop (`stop_trigger`) delivers `[run].stop_signal` (SIGINT),
    //    lets child write checkpoint marker during grace window, returns ExitCode::Timeout (4),
    //    and cleans up ephemeral input files!
    let grace_dir = tmp.path().join("graceful-stop");
    std::fs::create_dir_all(&grace_dir).expect("mkdir grace");
    let checkpoint = tmp.path().join("checkpoint-saved");
    let ready_file = tmp.path().join("child-ready");
    std::fs::write(
        grace_dir.join("goodfetch-cloud.toml"),
        "name = \"graceful-recipe\"\ncommand = [\"sh\", \"run.sh\"]\n\n[run]\nstop_signal = \"SIGINT\"\n",
    )
    .expect("write grace manifest");
    std::fs::write(
        grace_dir.join("run.sh"),
        format!(
            "#!/bin/sh\ntrap 'echo saved > \"{}\"; exit 0' INT\necho ready > \"{}\"\nsleep 30\n",
            checkpoint.display(),
            ready_file.display()
        ),
    )
    .expect("write grace run.sh");

    let (stop_tx, stop_rx) = mpsc::channel(2);
    let ready_clone = ready_file.clone();
    tokio::spawn(async move {
        for _ in 0..100 {
            if ready_clone.is_file() {
                let _ = stop_tx.send(()).await;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });

    let mut grace_args = default_run_args(grace_dir.clone());
    grace_args.cloud_sim = true;
    grace_args.input = Some(r#"{"grace":"rehearsal"}"#.to_owned());

    let grace_err = execute_run_with_controls(
        &grace_args,
        &ctx,
        &env_map,
        None,
        RunExecutionControls {
            probe_stdin: false,
            enable_os_signals: false,
            stop_trigger: Some(stop_rx),
            grace_override: Some(Duration::from_secs(3)),
        },
    )
    .await
    .expect_err("graceful stop returns Interrupted / ExitCode::Timeout");
    assert_eq!(grace_err.exit_code(), ExitCode::Timeout);
    assert!(
        checkpoint.is_file(),
        "child must receive [run].stop_signal (SIGINT) and checkpoint before exit"
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn container_mode_supports_standard_dockerfile_cloud_sim_no_host_engine_and_zero_argv_secrets()
 {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().expect("tempdir");
    let ctx = test_ctx(tmp.path().join("cfg"));
    let sys_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_owned());

    let bin_dir = tmp.path().join("stub-bin");
    std::fs::create_dir_all(&bin_dir).expect("mkdir stub-bin");
    let docker_log = tmp.path().join("docker-argv.log");
    let docker_env_log = tmp.path().join("docker-env.log");
    let stub_docker = bin_dir.join("docker");
    std::fs::write(
        &stub_docker,
        format!(
            "#!/bin/sh\necho \"$@\" >> \"{}\"\nenv >> \"{}\"\nexit 0\n",
            docker_log.display(),
            docker_env_log.display()
        ),
    )
    .expect("write stub docker");
    std::fs::set_permissions(&stub_docker, std::fs::Permissions::from_mode(0o755))
        .expect("chmod stub docker");

    // Recipe WITHOUT Dockerfile AND declaring `product = "collie"` (with NO host `collie` binary!)
    let container_dir = tmp.path().join("container-recipe");
    std::fs::create_dir_all(container_dir.join("storage/key_value_stores/default"))
        .expect("mkdir storage");
    std::fs::write(
        container_dir.join("storage/key_value_stores/default/INPUT.json"),
        r#"{"saved":1}"#,
    )
    .expect("write saved INPUT.json");
    std::fs::write(
        container_dir.join("goodfetch-recipe.toml"),
        "version = \"0.1\"\nname = \"container-app\"\nproduct = \"collie\"\n\n[entry]\nprogram = \"index.js\"\n\n[runtime]\nlanguage = \"node\"\nversion = \"26\"\n",
    )
    .expect("write recipe manifest");
    std::fs::write(
        container_dir.join("goodfetch-cloud.toml"),
        "[access]\nhanded = [\"SHOP_API_KEY\"]\n",
    )
    .expect("write cloud companion");
    std::fs::write(
        container_dir.join("package.json"),
        r#"{"name":"container-app","main":"index.js"}"#,
    )
    .expect("write pkg");

    let env_file = tmp.path().join("container.env");
    std::fs::write(
        &env_file,
        "SHOP_API_KEY=container_secret_xyz_12345\nGOODFETCH_CLOUD_TOKEN=gft_leaked_from_envfile_should_strip\nGOODFETCH_AGE_PASSPHRASE=age_pass_should_strip\n",
    )
    .expect("write env file");

    // Start a dummy upstream listener for `--proxy residential-eu`
    let proxy_up = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let proxy_port = proxy_up.local_addr().expect("addr").port();

    let stub_env = BTreeMap::from([
        (
            "PATH".to_owned(),
            format!("{}:{sys_path}", bin_dir.display()),
        ),
        (
            GOODFETCH_CLOUD_TOKEN_ENV.to_owned(),
            "gft_parent_should_strip_01234567890123456789".to_owned(),
        ),
        (
            "GOODFETCH_PROXY_RESIDENTIAL_EU_URL".to_owned(),
            format!("http://user:upstream_proxy_pass_999@127.0.0.1:{proxy_port}"),
        ),
    ]);

    let mut docker_args = default_run_args(container_dir);
    docker_args.docker = true;
    docker_args.dev = true;
    docker_args.debug = Some(9229);
    docker_args.memory = Some(2048);
    docker_args.cpus = Some(2.0);
    docker_args.proxy = Some("residential-eu".to_owned());
    docker_args.headed = true;
    docker_args.cloud_sim = true;
    docker_args.env_file = Some(env_file);

    let docker_report = execute_run(&docker_args, &ctx, &stub_env, None)
        .await
        .expect("stub docker run succeeds without Dockerfile or host collie");

    assert_eq!(docker_report.exit_code, 0);
    assert_eq!(docker_report.runtime_kind, "docker");
    let cost = docker_report.cost_estimate.expect("cost estimate present");
    assert_eq!(cost.memory_mib, 2048);

    let recorded_argv = std::fs::read_to_string(&docker_log).expect("read docker argv log");
    let recorded_env = std::fs::read_to_string(&docker_env_log).expect("read docker env log");

    assert!(recorded_argv.contains("build -t goodfetch-local:container-app"));
    assert!(recorded_argv.contains("--name goodfetch-local-"));
    assert!(recorded_argv.contains(":/recipe/storage"));
    assert!(
        recorded_argv
            .contains("GOODFETCH_INPUT_FILE=/recipe/storage/key_value_stores/default/INPUT.json")
    );
    assert!(recorded_argv.contains("-e APIFY_IS_AT_HOME"));
    assert!(recorded_argv.contains("-e APIFY_API_BASE_URL"));
    assert!(recorded_argv.contains("-e APIFY_TOKEN"));
    assert!(recorded_argv.contains("-e SHOP_API_KEY"));
    assert!(recorded_argv.contains("-e HTTP_PROXY"));
    assert!(recorded_argv.contains("GOODFETCH_PROXY_PROFILE=residential-eu"));
    assert!(recorded_argv.contains("GOODFETCH_HEADED=1"));
    assert!(!recorded_argv.contains("docker.sock"));
    assert!(!recorded_argv.contains("0.0.0.0"));
    // CRITICAL (F1): ZERO secret or token values on docker argv!
    assert!(
        !recorded_argv.contains("container_secret_xyz_12345"),
        "secret value must NEVER appear on docker argv: {recorded_argv}"
    );
    assert!(
        !recorded_argv.contains("upstream_proxy_pass_999"),
        "proxy password must NEVER appear on docker argv: {recorded_argv}"
    );
    assert!(
        !recorded_argv.contains("gft_"),
        "cloud token must NEVER appear on docker argv: {recorded_argv}"
    );
    // CRITICAL (F1): GOODFETCH_CLOUD_TOKEN and GOODFETCH_AGE_* stripped from docker tool env!
    assert!(
        !recorded_env.contains("gft_parent_should_strip"),
        "parent GOODFETCH_CLOUD_TOKEN must be stripped from docker env"
    );
    assert!(
        !recorded_env.contains("gft_leaked_from_envfile"),
        "env-file GOODFETCH_CLOUD_TOKEN must be stripped from docker env"
    );
    assert!(
        !recorded_env.contains("age_pass_should_strip"),
        "GOODFETCH_AGE_PASSPHRASE must be stripped from docker env"
    );
    // Secret value IS delivered via docker run child env so `-e SHOP_API_KEY` forwards it cleanly!
    assert!(recorded_env.contains("SHOP_API_KEY=container_secret_xyz_12345"));
    assert!(recorded_env.contains("APIFY_IS_AT_HOME=1"));

    // Container timeout invokes `docker stop` and `docker rm -f <container_name>`!
    let slow_bin = tmp.path().join("slow-docker-bin");
    std::fs::create_dir_all(&slow_bin).expect("mkdir slow-docker-bin");
    let stop_log = tmp.path().join("docker-stop.log");
    let slow_docker = slow_bin.join("docker");
    std::fs::write(
        &slow_docker,
        format!(
            "#!/bin/sh\necho \"$@\" >> \"{}\"\nif [ \"$1\" = \"run\" ]; then\n  sleep 30\nfi\nexit 0\n",
            stop_log.display()
        ),
    )
    .expect("write slow docker");
    std::fs::set_permissions(&slow_docker, std::fs::Permissions::from_mode(0o755))
        .expect("chmod slow docker");

    let timeout_cdir = tmp.path().join("timeout-container");
    std::fs::create_dir_all(&timeout_cdir).expect("mkdir timeout container");
    std::fs::write(timeout_cdir.join("Dockerfile"), "FROM scratch\n").expect("write df");
    std::fs::write(
        timeout_cdir.join("goodfetch-cloud.toml"),
        "name = \"timeout-c\"\nmain = \"index.js\"\n",
    )
    .expect("write manifest");

    let slow_env = BTreeMap::from([(
        "PATH".to_owned(),
        format!("{}:{sys_path}", slow_bin.display()),
    )]);
    let mut t_args = default_run_args(timeout_cdir);
    t_args.docker = true;
    t_args.timeout = Some(1);
    let t_err = goodfetch_local::run::execute_run_with_controls(
        &t_args,
        &ctx,
        &slow_env,
        None,
        goodfetch_local::run::RunExecutionControls {
            probe_stdin: false,
            enable_os_signals: false,
            stop_trigger: None,
            grace_override: Some(Duration::from_millis(200)),
        },
    )
    .await
    .expect_err("timed-out container must return Timeout");
    assert_eq!(t_err.exit_code(), ExitCode::Timeout);
    let stop_recorded = std::fs::read_to_string(&stop_log).expect("read stop log");
    assert!(
        stop_recorded.contains("rm -f goodfetch-local-"),
        "timed-out container must run `docker rm -f <container_name>`, got: {stop_recorded}"
    );
}

#[test]
fn host_command_auto_detection_windows_shims_unix_exec_bit_and_node_without_start_script() {
    let tmp = TempDir::new().expect("tempdir");

    // 1. Fake executable tools directory (0o755 on Unix, .cmd on Windows)
    let tools = tmp.path().join("tools");
    std::fs::create_dir_all(&tools).expect("mkdir tools");
    for tool in ["pnpm", "yarn", "bun", "deno", "uv", "python3"] {
        #[cfg(windows)]
        let p = tools.join(format!("{tool}.cmd"));
        #[cfg(not(windows))]
        let p = tools.join(tool);
        std::fs::write(&p, "").expect("create fake tool");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755))
                .expect("chmod tool");
        }
    }
    let env = BTreeMap::from([("PATH".to_owned(), tools.display().to_string())]);

    // Unix execute-bit regression: non-executable 0644 file MUST be ignored by `find_in_path`!
    #[cfg(unix)]
    {
        use goodfetch_local::run::find_in_path;
        use std::os::unix::fs::PermissionsExt;
        let non_exec = tools.join("nonexec-tool");
        std::fs::write(&non_exec, "#!/bin/sh\n").expect("write nonexec");
        std::fs::set_permissions(&non_exec, std::fs::Permissions::from_mode(0o644))
            .expect("chmod 0644");
        assert_eq!(
            find_in_path("nonexec-tool", Some(&tools.display().to_string())),
            None,
            "Unix find_in_path must ignore non-executable 0644 files"
        );
    }

    // Windows PATHEXT regression: `.cmd` shim MUST beat extensionless POSIX `npm` wrapper!
    let win_dir = tmp.path().join("win-node");
    std::fs::create_dir_all(&win_dir).expect("mkdir win-node");
    std::fs::write(win_dir.join("npm"), "#!/bin/sh\n").expect("write posix npm");
    std::fs::write(win_dir.join("npm.cmd"), "@echo off\r\n").expect("write npm.cmd");
    let win_found = find_in_path_impl(
        "npm",
        Some(&win_dir.display().to_string()),
        Some(".EXE;.CMD;.BAT"),
        true,
    )
    .expect("windows find_in_path finds npm.cmd");
    assert_eq!(
        win_found.file_name().and_then(|n| n.to_str()),
        Some("npm.cmd"),
        "Windows lookup must prefer npm.cmd over extensionless POSIX shim"
    );

    // classify_program_runtime strips `.exe` / `.cmd` / `.bat`
    assert_eq!(classify_program_runtime("C:\\Tools\\go.exe"), "go");
    assert_eq!(classify_program_runtime("pnpm.cmd"), "node");
    assert_eq!(classify_program_runtime("cargo.exe"), "rust");
    assert_eq!(classify_program_runtime("tsx.CMD"), "node");
    assert_eq!(classify_program_runtime("python.exe"), "python");

    // pnpm WITH scripts.start -> `pnpm start`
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

    // pnpm WITHOUT scripts.start -> falls back to `pkg.main` instead of failing `pnpm start`!
    let d_no_start = tmp.path().join("pnpm-no-start");
    std::fs::create_dir_all(&d_no_start).expect("mkdir");
    std::fs::write(d_no_start.join("package.json"), r#"{"main":"app.js"}"#).expect("w");
    std::fs::write(d_no_start.join("pnpm-lock.yaml"), "").expect("w");
    let (prog, args, kind) = resolve_host_command(&d_no_start, None, &env).expect("fallback main");
    assert_eq!(
        (prog.as_str(), args.as_slice(), kind.as_str()),
        ("node", &["app.js".to_owned()][..], "node")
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
