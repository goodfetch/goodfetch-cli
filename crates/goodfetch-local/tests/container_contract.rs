use std::collections::BTreeMap;
use std::path::PathBuf;

use goodfetch_local::container::{
    ContainerEngine, ContainerError, ContainerRunSpec, STANDARD_DOCKERFILE_WORKDIR,
    build_container_run_args, estimate_cloud_cost, format_cost_estimate_line,
    prepare_container_build, rewrite_loopback_url_for_container,
};
use goodfetch_local::secrets::{
    GOODFETCH_CLOUD_TOKEN_ENV, build_child_env, is_stripped_env_key, sanitize_host_env,
};
use secrecy::SecretString;
use tempfile::TempDir;

#[test]
fn docker_and_podman_argv_never_mount_sockets_bind_loopback_only_and_never_expose_secret_values() {
    let parent_env = BTreeMap::from([
        ("PATH".to_owned(), "/usr/bin:/bin".to_owned()),
        (
            GOODFETCH_CLOUD_TOKEN_ENV.to_owned(),
            "gft_parent_cloud_token_0123456789abcdef012345".to_owned(),
        ),
        (
            "GOODFETCH_AGE_PASSPHRASE".to_owned(),
            "parent-age-passphrase-secret".to_owned(),
        ),
    ]);
    let extra_env = BTreeMap::from([
        (
            GOODFETCH_CLOUD_TOKEN_ENV.to_owned(),
            "gft_envfile_cloud_token_0123456789abcdef012345".to_owned(),
        ),
        (
            "GOODFETCH_AGE_IDENTITY".to_owned(),
            "/tmp/secret.agekey".to_owned(),
        ),
        ("PUBLIC_FLAG".to_owned(), "enabled".to_owned()),
    ]);
    let secrets = BTreeMap::from([(
        "SHOP_API_KEY".to_owned(),
        SecretString::from("super-secret-shop-value-1234".to_owned()),
    )]);

    // Exercise the real child/host sanitization pipeline with GOODFETCH_CLOUD_TOKEN & GOODFETCH_AGE_* present.
    let sanitized_host = sanitize_host_env(&parent_env, false);
    assert!(!sanitized_host.contains_key(GOODFETCH_CLOUD_TOKEN_ENV));
    assert!(!sanitized_host.contains_key("GOODFETCH_AGE_PASSPHRASE"));

    let sanitized_child = build_child_env(&parent_env, &extra_env, &secrets, false);
    assert!(!sanitized_child.contains_key(GOODFETCH_CLOUD_TOKEN_ENV));
    assert!(!sanitized_child.contains_key("GOODFETCH_AGE_PASSPHRASE"));
    assert!(!sanitized_child.contains_key("GOODFETCH_AGE_IDENTITY"));

    let mut container_env = BTreeMap::new();
    for (k, v) in &extra_env {
        if !is_stripped_env_key(k, false) {
            container_env.insert(k.clone(), v.clone());
        }
    }
    container_env.insert(
        "SHOP_API_KEY".to_owned(),
        "super-secret-shop-value-1234".to_owned(),
    );

    for engine in [ContainerEngine::Docker, ContainerEngine::Podman] {
        let spec = ContainerRunSpec {
            engine,
            recipe_dir: PathBuf::from("/tmp/my-recipe"),
            storage_dir: PathBuf::from("/tmp/my-recipe/storage"),
            image_tag: "goodfetch-local:my-recipe".to_owned(),
            container_name: Some("goodfetch-local-test1234".to_owned()),
            workdir: Some("/recipe".to_owned()),
            dev: true,
            memory_mib: Some(1024),
            cpus: Some(1.5),
            debug_port: Some(9229),
            proxy_profile: Some("residential-eu".to_owned()),
            headed: true,
            host_loopback_access: false,
            saved_input_in_storage: false,
            env: container_env.clone(),
            temp_input_file: Some(PathBuf::from("/tmp/ephemeral-input.json")),
            command_override: None,
            extra_args: vec!["--limit".to_owned(), "10".to_owned()],
        };

        let argv = build_container_run_args(&spec).expect("build container args");
        let joined = argv.join(" ");

        assert!(
            !joined.contains("docker.sock"),
            "container argv must NEVER mount /var/run/docker.sock: {joined}"
        );
        assert!(
            !joined.contains("podman.sock"),
            "container argv must NEVER mount podman.sock: {joined}"
        );
        assert!(
            !joined.contains("0.0.0.0"),
            "container argv must NEVER bind 0.0.0.0: {joined}"
        );
        // Secret values must NEVER appear on container argv (`-e KEY` name-only forwarding)!
        assert!(
            !joined.contains("super-secret-shop-value-1234"),
            "secret value must NEVER appear on docker/podman argv: {joined}"
        );
        assert!(
            argv.windows(2)
                .any(|w| w[0] == "-e" && w[1] == "SHOP_API_KEY"),
            "secret key must be forwarded by name only (`-e SHOP_API_KEY`), got: {argv:?}"
        );
        assert!(
            argv.windows(2)
                .any(|w| w[0] == "--name" && w[1] == "goodfetch-local-test1234"),
            "container must receive a deterministic --name for timeout/stop cleanup, got: {argv:?}"
        );
        assert!(
            argv.windows(2)
                .any(|w| w[0] == "-p" && w[1] == "127.0.0.1:9229:9229"),
            "debug port must bind strictly to 127.0.0.1, got: {argv:?}"
        );
        assert!(
            argv.windows(2)
                .any(|w| w[0] == "--memory" && w[1] == "1024m"),
            "expected --memory 1024m, got: {argv:?}"
        );
        assert!(
            argv.windows(2).any(|w| w[0] == "--cpus" && w[1] == "1.5"),
            "expected --cpus 1.5, got: {argv:?}"
        );
        assert!(
            argv.windows(2)
                .any(|w| w[0] == "-v" && w[1] == "/tmp/my-recipe:/recipe"),
            "expected --dev bind mount at WORKDIR /recipe, got: {argv:?}"
        );
        assert!(
            argv.windows(2)
                .any(|w| w[0] == "-v" && w[1] == "/tmp/my-recipe/storage:/recipe/storage"),
            "expected storage bind mount at /recipe/storage, got: {argv:?}"
        );
        assert!(
            argv.windows(2)
                .any(|w| w[0] == "-e" && w[1] == "GOODFETCH_PROXY_PROFILE=residential-eu"),
            "expected opt-in proxy profile env, got: {argv:?}"
        );
        assert!(
            argv.windows(2)
                .any(|w| w[0] == "-e" && w[1] == "GOODFETCH_HEADED=1"),
            "expected headed env flag, got: {argv:?}"
        );
        assert!(
            !joined.contains(GOODFETCH_CLOUD_TOKEN_ENV),
            "GOODFETCH_CLOUD_TOKEN must not be injected by default"
        );
        assert!(
            !joined.contains("GOODFETCH_AGE_"),
            "vault unlock variables must never leak to containers"
        );
    }
}

#[test]
fn standard_dockerfile_fallback_generates_recipe_workdir_and_fails_only_when_no_runtime_exists() {
    let tmp = TempDir::new().expect("tempdir");

    // Empty directory without Dockerfile or runtime files -> MissingDockerfile
    let empty_dir = tmp.path().join("empty");
    std::fs::create_dir_all(&empty_dir).expect("mkdir empty");
    let err = prepare_container_build(&empty_dir, "goodfetch-local:empty", None);
    assert!(matches!(err, Err(ContainerError::MissingDockerfile(_))));

    // Node directory without Dockerfile -> generates Standard Dockerfile with WORKDIR /recipe
    let node_dir = tmp.path().join("node-recipe");
    std::fs::create_dir_all(&node_dir).expect("mkdir node");
    std::fs::write(
        node_dir.join("package.json"),
        r#"{"name":"demo","scripts":{"start":"node index.js"}}"#,
    )
    .expect("write pkg");
    std::fs::write(node_dir.join("package-lock.json"), "{}").expect("write lock");

    let prepared = prepare_container_build(&node_dir, "goodfetch-local:node-recipe", None)
        .expect("node standard dockerfile fallback succeeds");
    assert!(prepared.used_standard_dockerfile);
    assert_eq!(prepared.workdir, STANDARD_DOCKERFILE_WORKDIR);
    let f_idx = prepared
        .build_args
        .iter()
        .position(|a| a == "-f")
        .expect("-f flag present");
    let dockerfile_path = PathBuf::from(&prepared.build_args[f_idx + 1]);
    let content = std::fs::read_to_string(&dockerfile_path).expect("read generated dockerfile");
    assert!(content.contains("WORKDIR /recipe"));
    assert!(content.contains("npm ci"));
    assert!(content.contains("USER node"));
    assert!(!content.contains("ADR"));

    // Python directory without Dockerfile -> generates Python Standard Dockerfile
    let py_dir = tmp.path().join("py-recipe");
    std::fs::create_dir_all(&py_dir).expect("mkdir py");
    std::fs::write(py_dir.join("pyproject.toml"), "[project]\nname=\"p\"\n").expect("write pyproj");
    std::fs::write(py_dir.join("uv.lock"), "version = 1\n").expect("write uv.lock");
    let py_prepared = prepare_container_build(&py_dir, "goodfetch-local:py-recipe", None)
        .expect("python standard dockerfile fallback succeeds");
    assert!(py_prepared.used_standard_dockerfile);
    assert_eq!(py_prepared.workdir, "/recipe");

    // Saved INPUT.json sets GOODFETCH_INPUT_FILE inside container storage path
    let spec = ContainerRunSpec {
        engine: ContainerEngine::Docker,
        recipe_dir: node_dir.clone(),
        storage_dir: node_dir.join("storage"),
        image_tag: "goodfetch-local:node-recipe".to_owned(),
        container_name: None,
        workdir: Some("/recipe".to_owned()),
        dev: false,
        memory_mib: Some(512),
        cpus: None,
        debug_port: None,
        proxy_profile: None,
        headed: false,
        host_loopback_access: true,
        saved_input_in_storage: true,
        env: BTreeMap::new(),
        temp_input_file: None,
        command_override: None,
        extra_args: Vec::new(),
    };
    let argv = build_container_run_args(&spec).expect("build args");
    assert!(
        argv.windows(2).any(|w| {
            w[0] == "-e"
                && w[1]
                    == "GOODFETCH_INPUT_FILE=/recipe/storage/key_value_stores/default/INPUT.json"
        }),
        "saved INPUT.json must set GOODFETCH_INPUT_FILE in container mode: {argv:?}"
    );
    let rewritten =
        rewrite_loopback_url_for_container("http://127.0.0.1:45678", ContainerEngine::Docker);
    assert!(
        rewritten == "http://127.0.0.1:45678"
            || rewritten == "http://host.docker.internal:45678/"
            || rewritten == "http://host.docker.internal:45678",
        "unexpected container loopback rewrite: {rewritten}"
    );
}

#[test]
fn cloud_cost_estimate_uses_binary_gib_hours_of_machine_time_in_eur() {
    // 2048 MiB (2 GiB) for 30 minutes = 1.0 binary GiB-hour -> €0.024 provisional EU rate.
    let one_gib_h = estimate_cloud_cost(2048, 1_800_000);
    assert_eq!(one_gib_h.memory_mib, 2048);
    assert_eq!(one_gib_h.duration_ms, 1_800_000);
    assert!((one_gib_h.gib_hours - 1.0).abs() < 1e-9);
    assert!((one_gib_h.estimated_eur - 0.024).abs() < 1e-9);
    assert!(one_gib_h.note.contains("Machine time"));
    assert!(one_gib_h.note.contains("GiB-hour"));
    assert!(one_gib_h.note.contains("€0.024"));

    // 256 MiB for 1 hour = 0.25 GiB-h -> €0.006; 8192 MiB for 1 hour = 8.0 GiB-h -> €0.192.
    let small = estimate_cloud_cost(256, 3_600_000);
    assert!((small.gib_hours - 0.25).abs() < 1e-9);
    assert!((small.estimated_eur - 0.006).abs() < 1e-9);

    let large = estimate_cloud_cost(8192, 3_600_000);
    assert!((large.gib_hours - 8.0).abs() < 1e-9);
    assert!((large.estimated_eur - 0.192).abs() < 1e-9);

    // JSON output exposes `gib_hours` + `estimated_eur` and never legacy CU / USD fields.
    let json_val = serde_json::to_value(&one_gib_h).expect("serialize estimate");
    let obj = json_val.as_object().expect("estimate object");
    assert!(obj.contains_key("gib_hours"));
    assert!(obj.contains_key("estimated_eur"));
    assert!(!obj.contains_key("compute_units"));
    assert!(!obj.contains_key("estimated_usd"));

    // Human-readable output line reports Machine time in GiB-h and EUR, never CU or USD.
    let line = format_cost_estimate_line(&one_gib_h);
    assert!(line.contains("Machine time"), "got: {line}");
    assert!(line.contains("1.000000 GiB-h"), "got: {line}");
    assert!(line.contains("€0.0240 EUR"), "got: {line}");
    assert!(
        !line.contains("CU") && !line.contains("USD") && !line.contains('$'),
        "human cost line must never use CU or USD: {line}"
    );
    assert!(
        !one_gib_h.note.to_ascii_lowercase().contains("compute unit")
            && !one_gib_h.note.contains("CU")
            && !one_gib_h.note.contains("USD")
            && !one_gib_h.note.contains('$'),
        "note must never use CU or USD: {}",
        one_gib_h.note
    );
}
