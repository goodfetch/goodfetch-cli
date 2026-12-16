use std::collections::BTreeMap;
use std::path::PathBuf;

use goodfetch_local::container::{
    ContainerEngine, ContainerRunSpec, build_container_run_args, estimate_cloud_cost,
};
use goodfetch_local::secrets::GOODFETCH_CLOUD_TOKEN_ENV;

#[test]
fn docker_and_podman_argv_never_mount_docker_sock_and_bind_debug_to_loopback_only() {
    for engine in [ContainerEngine::Docker, ContainerEngine::Podman] {
        let mut env = BTreeMap::new();
        env.insert("SHOP_API_KEY".to_owned(), "secret-value-1234".to_owned());

        let spec = ContainerRunSpec {
            engine,
            recipe_dir: PathBuf::from("/tmp/my-recipe"),
            storage_dir: PathBuf::from("/tmp/my-recipe/storage"),
            image_tag: "goodfetch-local:my-recipe".to_owned(),
            dev: true,
            memory_mib: Some(1024),
            cpus: Some(1.5),
            debug_port: Some(9229),
            proxy_profile: Some("residential-eu".to_owned()),
            headed: true,
            env,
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
                .any(|w| w[0] == "-v" && w[1] == "/tmp/my-recipe:/app"),
            "expected --dev bind mount, got: {argv:?}"
        );
        assert!(
            argv.windows(2)
                .any(|w| w[0] == "-v" && w[1] == "/tmp/my-recipe/storage:/app/storage"),
            "expected storage bind mount, got: {argv:?}"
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
    }
}

#[test]
fn cloud_cost_estimate_scales_with_memory_and_duration() {
    let estimate = estimate_cloud_cost(2048, 1_800_000); // 2 GiB for 30 minutes = 1.0 CU-hour
    assert_eq!(estimate.memory_mib, 2048);
    assert_eq!(estimate.duration_ms, 1_800_000);
    assert!((estimate.compute_units - 1.0).abs() < 1e-6);
    assert!(estimate.estimated_usd > 0.0);
}
