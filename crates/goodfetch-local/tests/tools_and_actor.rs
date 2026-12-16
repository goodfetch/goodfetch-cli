use std::collections::BTreeMap;

use goodfetch_core::digest::{DigestInputFile, recipe_tree_digest};
use goodfetch_core::{CliContext, ConfigPaths, CredentialStoreMode, ExitCode, OutputMode};
use goodfetch_local::actor::{ActorArgs, ActorSubcommand, execute_actor};
use goodfetch_local::cloud_sim::CloudSimServer;
use goodfetch_local::doctor::collect_doctor_report;
use goodfetch_local::init::{InitArgs, execute_init};
use goodfetch_local::manifest::{MadeOf, Product};
use goodfetch_local::skill::BUNDLED_SKILL_MD;
use goodfetch_local::validate::{ValidateArgs, ValidateError, execute_validate};
use secrecy::ExposeSecret;
use serde_json::json;
use tempfile::TempDir;

#[test]
fn init_scaffolds_starters_with_storage_ignore_refuses_overwrite_and_passes_validate_and_digest() {
    let tmp = TempDir::new().expect("tempdir");

    // 1. Default third-party starter (crawlee-cheerio): no product, storage/ in .goodfetchignore
    let third_party_dir = tmp.path().join("my-scraper");
    let init_report = execute_init(&InitArgs {
        dir: Some(third_party_dir.clone()),
        template: "crawlee-cheerio".to_owned(),
        language: None,
        name: Some("my-scraper".to_owned()),
        force: false,
        list: false,
    })
    .expect("init crawlee-cheerio");

    assert_eq!(init_report.template, "crawlee-cheerio");
    let ignore_text =
        std::fs::read_to_string(third_party_dir.join(".goodfetchignore")).expect("read ignore");
    assert!(
        ignore_text.lines().any(|l| l.trim() == "storage/"),
        ".goodfetchignore must include storage/"
    );

    // Must pass `validate` offline and produce a valid #1664 sha256 digest!
    let val = execute_validate(&ValidateArgs {
        dir: Some(third_party_dir.clone()),
    })
    .expect("validate scaffolded starter");
    assert!(val.valid);
    assert_eq!(val.made_of, MadeOf::Code);
    assert_eq!(val.product, None);
    assert!(!val.needs_engine);
    assert!(val.digest.starts_with("sha256:"));
    assert_eq!(val.digest.len(), 71);

    // Cross-check digest matches #1664 tree digest independently
    let collected =
        goodfetch_core::ignore::collect_directory_files(&third_party_dir).expect("walk");
    let inputs: Vec<DigestInputFile<'_>> = collected
        .iter()
        .map(|f| DigestInputFile {
            path: &f.path,
            bytes: &f.bytes,
        })
        .collect();
    let expected_digest = recipe_tree_digest(&inputs, false).expect("digest");
    assert_eq!(val.digest, expected_digest.digest);

    // 2. Re-running init without --force MUST refuse to overwrite existing files!
    let sentinel = "// user-custom-edit\n";
    std::fs::write(third_party_dir.join("src/main.ts"), sentinel).expect("edit main");
    let err = execute_init(&InitArgs {
        dir: Some(third_party_dir.clone()),
        template: "crawlee-cheerio".to_owned(),
        language: None,
        name: Some("my-scraper".to_owned()),
        force: false,
        list: false,
    })
    .expect_err("must refuse overwrite without --force");
    assert_eq!(err.exit_code(), ExitCode::InvalidInput);
    assert_eq!(
        std::fs::read_to_string(third_party_dir.join("src/main.ts")).expect("read main"),
        sentinel
    );

    // 3. Collie & Foxhound starters declare product and pass validate
    let collie_dir = tmp.path().join("collie-starter");
    execute_init(&InitArgs {
        dir: Some(collie_dir.clone()),
        template: "browser".to_owned(),
        language: Some("typescript".to_owned()),
        name: Some("collie-starter".to_owned()),
        force: false,
        list: false,
    })
    .expect("init browser starter");
    let collie_val = execute_validate(&ValidateArgs {
        dir: Some(collie_dir),
    })
    .expect("validate collie starter");
    assert_eq!(collie_val.product, Some(Product::Collie));
    assert!(collie_val.needs_engine);

    // 4. Python empty starter passes validate with needs_engine = false
    let py_dir = tmp.path().join("py-empty");
    execute_init(&InitArgs {
        dir: Some(py_dir.clone()),
        template: "empty".to_owned(),
        language: Some("python".to_owned()),
        name: Some("py-empty".to_owned()),
        force: false,
        list: false,
    })
    .expect("init python empty");
    let py_val = execute_validate(&ValidateArgs { dir: Some(py_dir) }).expect("validate py empty");
    assert_eq!(py_val.product, None);
    assert!(!py_val.needs_engine);
}

#[test]
fn validate_dispatches_step_list_and_directs_newer_format_major_to_goodfetch_upgrade() {
    let tmp = TempDir::new().expect("tempdir");

    // Newer format major ("2") fails immediately with ExitCode::InvalidInput (3) + `goodfetch upgrade`
    std::fs::write(
        tmp.path().join("goodfetch-cloud.toml"),
        "format = \"2\"\nproduct = \"foxhound\"\nentry = \"steps.json\"\n",
    )
    .expect("write v2 manifest");
    std::fs::write(
        tmp.path().join("steps.json"),
        r#"{"format":"2","steps":[]}"#,
    )
    .expect("write steps");

    let err = execute_validate(&ValidateArgs {
        dir: Some(tmp.path().to_path_buf()),
    })
    .expect_err("format 2 must fail");
    assert_eq!(err.exit_code(), ExitCode::InvalidInput);
    assert!(err.to_string().contains("goodfetch upgrade"));

    // Format "1" dispatches through the step_list seam cleanly
    std::fs::write(
        tmp.path().join("goodfetch-cloud.toml"),
        "format = \"1\"\nproduct = \"foxhound\"\nentry = \"steps.json\"\n",
    )
    .expect("write v1 manifest");
    let err_v1 = execute_validate(&ValidateArgs {
        dir: Some(tmp.path().to_path_buf()),
    })
    .expect_err("v1 step list hits clean runner-unavailable stub");
    assert!(matches!(err_v1, ValidateError::StepList(_)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn actor_helpers_work_against_local_storage_and_live_cloud_sim() {
    let tmp = TempDir::new().expect("tempdir");
    let storage_dir = tmp.path().join("storage");
    let kvs_default = storage_dir.join("key_value_stores/default");
    std::fs::create_dir_all(&kvs_default).expect("mkdir kvs");
    std::fs::write(kvs_default.join("INPUT.json"), r#"{"query":"shoes"}"#).expect("write input");

    // 1. Local storage mode (no --cloud-sim env)
    let local_env = BTreeMap::new();
    let got_input = execute_actor(
        &ActorArgs {
            action: ActorSubcommand::GetInput {
                storage_dir: Some(storage_dir.clone()),
            },
        },
        &local_env,
    )
    .await
    .expect("actor get-input local");
    assert_eq!(got_input, json!({"query": "shoes"}));

    let pushed = execute_actor(
        &ActorArgs {
            action: ActorSubcommand::PushData {
                data: Some(r#"{"sku":"LOCAL-1","price":9.99}"#.to_owned()),
                file: None,
                dataset: None,
                storage_dir: Some(storage_dir.clone()),
            },
        },
        &local_env,
    )
    .await
    .expect("actor push-data local");
    assert_eq!(pushed["pushed"], 1);

    let set_res = execute_actor(
        &ActorArgs {
            action: ActorSubcommand::SetValue {
                key: "CURSOR".to_owned(),
                value: Some(r#"{"page":3}"#.to_owned()),
                file: None,
                store: None,
                storage_dir: Some(storage_dir.clone()),
            },
        },
        &local_env,
    )
    .await
    .expect("actor set-value local");
    assert_eq!(set_res["saved"], true);

    let get_res = execute_actor(
        &ActorArgs {
            action: ActorSubcommand::GetValue {
                key: "CURSOR".to_owned(),
                store: None,
                storage_dir: Some(storage_dir.clone()),
            },
        },
        &local_env,
    )
    .await
    .expect("actor get-value local");
    assert_eq!(get_res, json!({"page": 3}));

    // 2. Live --cloud-sim HTTP mode
    let sim_storage = tmp.path().join("sim-storage");
    let server = CloudSimServer::start(sim_storage)
        .await
        .expect("start cloud-sim");
    server.register_ephemeral_input("INPUT_TMP", br#"{"query":"from-sim"}"#.to_vec());

    let sim_env = BTreeMap::from([
        ("APIFY_IS_AT_HOME".to_owned(), "1".to_owned()),
        ("APIFY_API_BASE_URL".to_owned(), server.base_url()),
        (
            "APIFY_TOKEN".to_owned(),
            server.run_token().expose_secret().to_owned(),
        ),
        ("ACTOR_INPUT_KEY".to_owned(), "INPUT_TMP".to_owned()),
    ]);

    let sim_input = execute_actor(
        &ActorArgs {
            action: ActorSubcommand::GetInput { storage_dir: None },
        },
        &sim_env,
    )
    .await
    .expect("actor get-input via cloud-sim");
    assert_eq!(sim_input, json!({"query": "from-sim"}));

    let sim_push = execute_actor(
        &ActorArgs {
            action: ActorSubcommand::PushData {
                data: Some(r#"[{"sku":"SIM-1"},{"sku":"SIM-2"}]"#.to_owned()),
                file: None,
                dataset: None,
                storage_dir: None,
            },
        },
        &sim_env,
    )
    .await
    .expect("actor push-data via cloud-sim");
    assert_eq!(sim_push["pushed"], 2);

    execute_actor(
        &ActorArgs {
            action: ActorSubcommand::SetValue {
                key: "CHECKPOINT".to_owned(),
                value: Some(r#"{"offset":99}"#.to_owned()),
                file: None,
                store: None,
                storage_dir: None,
            },
        },
        &sim_env,
    )
    .await
    .expect("actor set-value via cloud-sim");

    let sim_val = execute_actor(
        &ActorArgs {
            action: ActorSubcommand::GetValue {
                key: "CHECKPOINT".to_owned(),
                store: None,
                storage_dir: None,
            },
        },
        &sim_env,
    )
    .await
    .expect("actor get-value via cloud-sim");
    assert_eq!(sim_val, json!({"offset": 99}));

    server.shutdown().await;
}

#[test]
fn doctor_is_read_only_and_never_creates_config_dir_or_downloads_engines() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg = tmp.path().join("never-created-cfg");
    let ctx = CliContext::new(
        ConfigPaths::from_dir(&cfg),
        OutputMode::Json,
        CredentialStoreMode::Auto,
        None,
        None,
        None,
        "0.1.0",
    );

    let report = collect_doctor_report(&ctx);
    assert!(!cfg.exists(), "doctor must be strictly read-only");
    assert_eq!(report.cli_version, "0.1.0");
    assert!(!report.os.is_empty());
    assert!(!report.arch.is_empty());
    assert!(report.runtimes.iter().any(|r| r.name == "node"));
    assert!(report.runtimes.iter().any(|r| r.name == "python3"));
    assert!(report.runtimes.iter().any(|r| r.name == "docker"));
    assert!(report.runtimes.iter().any(|r| r.name == "podman"));
    let serialized = serde_json::to_value(&report).expect("doctor json");
    assert!(serialized["engines"]["collie"].is_object());
    assert!(serialized["engines"]["foxhound"].is_object());
    assert!(serialized["credential_store"].is_object());
}

#[test]
fn bundled_skill_markdown_documents_commands_and_exit_codes_offline() {
    assert!(BUNDLED_SKILL_MD.contains("goodfetch run"));
    assert!(BUNDLED_SKILL_MD.contains("goodfetch validate"));
    assert!(BUNDLED_SKILL_MD.contains("goodfetch init"));
    assert!(BUNDLED_SKILL_MD.contains("goodfetch doctor"));
    assert!(BUNDLED_SKILL_MD.contains("goodfetch actor"));
    assert!(BUNDLED_SKILL_MD.contains("--json"));
    assert!(BUNDLED_SKILL_MD.contains("goodfetch-cloud.toml"));
    assert!(BUNDLED_SKILL_MD.contains(".goodfetchignore"));
    assert!(BUNDLED_SKILL_MD.contains("#1664"));
}
