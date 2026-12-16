use std::io::Cursor;

use goodfetch_core::{ConfigPaths, OutputMode};
use goodfetch_telemetry::{
    CommandMetrics, ConsentState, EffectivePolicy, OPT_IN_COUNTRY_CODES, TelemetryEnv,
    TelemetryEvent, TelemetryMode, TelemetryState, TtyContext, emit_event, prepare_session,
    record_telemetry_mode_header, telemetry_mode_for_country,
};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const TTY_INTERACTIVE: TtyContext = TtyContext {
    stdin_is_tty: true,
    stderr_is_tty: true,
};
const TTY_NONE: TtyContext = TtyContext {
    stdin_is_tty: false,
    stderr_is_tty: false,
};

#[test]
fn all_40_opt_in_regions_and_unknown_codes_fail_closed_to_opt_in() {
    assert_eq!(OPT_IN_COUNTRY_CODES.len(), 40);
    for code in OPT_IN_COUNTRY_CODES {
        assert_eq!(
            telemetry_mode_for_country(Some(code)),
            TelemetryMode::OptIn,
            "code {code} must be opt-in"
        );
        assert_eq!(
            telemetry_mode_for_country(Some(&code.to_lowercase())),
            TelemetryMode::OptIn
        );
    }

    // Unknown, missing, empty, or placeholder codes MUST fail closed to opt-in
    for unknown in [
        None,
        Some(""),
        Some("  "),
        Some("XX"),
        Some("ZZ"),
        Some("EU"),
        Some("XK"),
        Some("T1"),
        Some("USA"),
    ] {
        assert_eq!(
            telemetry_mode_for_country(unknown),
            TelemetryMode::OptIn,
            "unknown code {unknown:?} must fail closed to opt-in"
        );
    }

    // Known non-opt-in ISO codes resolve to opt-out
    for opt_out in ["US", "CA", "JP", "AU", "SG"] {
        assert_eq!(
            telemetry_mode_for_country(Some(opt_out)),
            TelemetryMode::OptOut,
            "code {opt_out} must be opt-out"
        );
    }
}

#[test]
fn opt_in_and_unknown_offline_default_off_prompt_only_on_interactive_tty_and_never_block_ci_or_json()
 {
    let tmp = TempDir::new().expect("tempdir");
    let paths = ConfigPaths::from_dir(tmp.path());

    // 1. Non-interactive / CI / --json stays OFF and never reads stdin or prompts
    let env_ci = TelemetryEnv {
        is_ci: true,
        ..TelemetryEnv::empty()
    };
    let mut stderr = Vec::new();
    let mut stdin = Cursor::new(b"y\n".to_vec());
    let decision = prepare_session(
        &paths,
        &env_ci,
        OutputMode::Human,
        TTY_INTERACTIVE,
        &mut stdin,
        &mut stderr,
    )
    .expect("prepare ci");
    assert_eq!(decision.policy, EffectivePolicy::Disabled);
    assert!(stderr.is_empty(), "CI must not print interactive prompt");

    // --json also never prompts even on TTY
    let mut stderr = Vec::new();
    let mut stdin = Cursor::new(b"y\n".to_vec());
    let decision_json = prepare_session(
        &paths,
        &TelemetryEnv::empty(),
        OutputMode::Json,
        TTY_INTERACTIVE,
        &mut stdin,
        &mut stderr,
    )
    .expect("prepare json");
    assert_eq!(decision_json.policy, EffectivePolicy::Disabled);
    assert!(stderr.is_empty());

    // 2. Interactive TTY with empty Enter defaults to N (OFF) and persists Disabled
    let mut stderr = Vec::new();
    let mut stdin = Cursor::new(b"\n".to_vec());
    let decision_no = prepare_session(
        &paths,
        &TelemetryEnv::empty(),
        OutputMode::Human,
        TTY_INTERACTIVE,
        &mut stdin,
        &mut stderr,
    )
    .expect("prepare tty default N");
    assert_eq!(decision_no.policy, EffectivePolicy::Disabled);
    assert!(String::from_utf8_lossy(&stderr).contains("[y/N]"));
    let persisted = TelemetryState::load_or_init(&paths).expect("load state");
    assert_eq!(persisted.consent, ConsentState::Disabled);

    // 3. Fresh config with interactive TTY answering "y" enables and persists Enabled
    let tmp2 = TempDir::new().expect("tempdir 2");
    let paths2 = ConfigPaths::from_dir(tmp2.path());
    let mut stderr2 = Vec::new();
    let mut stdin2 = Cursor::new(b"y\n".to_vec());
    let decision_yes = prepare_session(
        &paths2,
        &TelemetryEnv::empty(),
        OutputMode::Human,
        TTY_INTERACTIVE,
        &mut stdin2,
        &mut stderr2,
    )
    .expect("prepare tty yes");
    assert_eq!(decision_yes.policy, EffectivePolicy::Enabled);
    let persisted2 = TelemetryState::load_or_init(&paths2).expect("load state 2");
    assert_eq!(persisted2.consent, ConsentState::Enabled);
}

#[test]
fn opt_out_region_enables_with_one_line_first_run_notice_and_dnt_always_disables() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = ConfigPaths::from_dir(tmp.path());

    // Organic discovery via X-Goodfetch-Telemetry-Mode header
    let recorded = record_telemetry_mode_header(&paths, Some("opt-out")).expect("record header");
    assert_eq!(recorded, Some(TelemetryMode::OptOut));

    let mut stderr = Vec::new();
    let mut stdin = Cursor::new(Vec::new());
    let first = prepare_session(
        &paths,
        &TelemetryEnv::empty(),
        OutputMode::Human,
        TTY_NONE,
        &mut stdin,
        &mut stderr,
    )
    .expect("first opt-out run");
    assert_eq!(first.policy, EffectivePolicy::Enabled);
    let notice = String::from_utf8(stderr).expect("utf8");
    assert!(notice.contains("goodfetch telemetry disable"));
    assert!(notice.contains("DO_NOT_TRACK=1"));

    // Second run does not repeat first-run notice
    let mut stderr2 = Vec::new();
    let second = prepare_session(
        &paths,
        &TelemetryEnv::empty(),
        OutputMode::Human,
        TTY_NONE,
        &mut stdin,
        &mut stderr2,
    )
    .expect("second opt-out run");
    assert_eq!(second.policy, EffectivePolicy::Enabled);
    assert!(stderr2.is_empty());

    // DO_NOT_TRACK=1 always disables even in opt-out region
    let env_dnt = TelemetryEnv {
        do_not_track: true,
        ..TelemetryEnv::empty()
    };
    let dnt_decision = prepare_session(
        &paths,
        &env_dnt,
        OutputMode::Human,
        TTY_NONE,
        &mut stdin,
        &mut stderr2,
    )
    .expect("dnt run");
    assert_eq!(dnt_decision.policy, EffectivePolicy::Disabled);

    // GOODFETCH_TELEMETRY=0 always disables
    let env_zero = TelemetryEnv {
        goodfetch_telemetry: Some("0".to_owned()),
        ..TelemetryEnv::empty()
    };
    let zero_decision = prepare_session(
        &paths,
        &env_zero,
        OutputMode::Human,
        TTY_NONE,
        &mut stdin,
        &mut stderr2,
    )
    .expect("zero run");
    assert_eq!(zero_decision.policy, EffectivePolicy::Disabled);

    // GOODFETCH_TELEMETRY=log logs JSON to stderr without sending
    let env_log = TelemetryEnv {
        goodfetch_telemetry: Some("log".to_owned()),
        ..TelemetryEnv::empty()
    };
    let log_decision = prepare_session(
        &paths,
        &env_log,
        OutputMode::Human,
        TTY_NONE,
        &mut stdin,
        &mut stderr2,
    )
    .expect("log run");
    assert_eq!(log_decision.policy, EffectivePolicy::LogOnly);
}

#[tokio::test]
async fn emits_strict_allow_listed_json_payload_on_log_and_async_eu_collector() {
    let event = TelemetryEvent::from_metrics(
        "0.1.0",
        CommandMetrics {
            command: "telemetry status".to_owned(),
            flags: vec!["--json=true".to_owned(), "positional-ignored".to_owned()],
            runtime_kind: None,
            exit_code: 0,
            duration_ms: 12,
        },
        &TelemetryEnv::empty(),
        "11111111-2222-4333-a111-555555555555".to_owned(),
    );

    // 1. LogOnly prints exact JSON to stderr and makes ZERO network calls
    let mut log_buf = Vec::new();
    emit_event(
        EffectivePolicy::LogOnly,
        &event,
        "http://127.0.0.1:1/unreachable",
        &mut log_buf,
    )
    .await;
    let logged: serde_json::Value = serde_json::from_slice(&log_buf).expect("valid logged json");
    let keys: std::collections::BTreeSet<&str> = logged
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    let expected_keys: std::collections::BTreeSet<&str> = [
        "cli_version",
        "os",
        "arch",
        "command",
        "flags",
        "runtime_kind",
        "exit_code",
        "duration_ms",
        "is_ci",
        "coding_agent",
        "install_id",
    ]
    .into_iter()
    .collect();
    assert_eq!(keys, expected_keys, "strict allow-list fields only");
    assert_eq!(logged["command"], "telemetry status");
    assert_eq!(logged["flags"], serde_json::json!(["--json"]));

    // 2. Enabled sends async POST to local mock EU collector
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut buf = vec![0u8; 4096];
        let n = stream.read(&mut buf).await.expect("read");
        let req = String::from_utf8_lossy(&buf[..n]).into_owned();
        let _ = stream
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        req
    });

    let mut sink = Vec::new();
    let endpoint = format!("http://{addr}/v1/cli/events");
    emit_event(EffectivePolicy::Enabled, &event, &endpoint, &mut sink).await;
    assert!(sink.is_empty());

    let received = server.await.expect("server join");
    assert!(received.starts_with("POST /v1/cli/events HTTP/"));
    let body = received
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .expect("http body");
    let received_json: serde_json::Value = serde_json::from_str(body).expect("json body");
    assert_eq!(received_json["cli_version"], "0.1.0");
    assert_eq!(
        received_json["install_id"],
        "11111111-2222-4333-a111-555555555555"
    );
}

#[test]
fn telemetry_state_strips_bom_fails_closed_on_corrupt_json_and_rotates_placeholder_uuids() {
    // 1. BOM-prefixed telemetry.json (such as PowerShell 5.1 output) parses cleanly
    let tmp_bom = TempDir::new().expect("tempdir bom");
    let paths_bom = ConfigPaths::from_dir(tmp_bom.path());
    let valid_uuid = "11111111-2222-4333-8444-555555555555";
    let bom_payload = format!(
        "\u{feff}{{\"install_id\":\"{valid_uuid}\",\"install_id_rotated_at\":\"2099-01-01T00:00:00Z\",\"region_mode\":\"opt-in\",\"consent\":\"enabled\",\"notice_shown\":true}}"
    );
    std::fs::write(paths_bom.telemetry_file(), bom_payload.as_bytes()).expect("write bom");
    let loaded = TelemetryState::load_or_init(&paths_bom).expect("load bom");
    assert_eq!(loaded.install_id, valid_uuid);
    assert_eq!(loaded.region_mode, Some(TelemetryMode::OptIn));
    assert_eq!(loaded.consent, ConsentState::Enabled);

    // 2. Corrupt telemetry.json fails closed to Disabled (even with opt-out region hint)
    let tmp_corrupt = TempDir::new().expect("tempdir corrupt");
    let paths_corrupt = ConfigPaths::from_dir(tmp_corrupt.path());
    std::fs::write(paths_corrupt.telemetry_file(), b"{not valid json").expect("write corrupt");
    let corrupt_state = TelemetryState::load_or_init(&paths_corrupt).expect("load corrupt");
    assert_eq!(corrupt_state.consent, ConsentState::Disabled);

    let env_opt_out = TelemetryEnv {
        region_mode_hint: Some(TelemetryMode::OptOut),
        ..TelemetryEnv::empty()
    };
    let mut stdin = Cursor::new(Vec::new());
    let mut stderr = Vec::new();
    let decision = prepare_session(
        &paths_corrupt,
        &env_opt_out,
        OutputMode::Human,
        TTY_NONE,
        &mut stdin,
        &mut stderr,
    )
    .expect("prepare corrupt");
    assert_eq!(decision.policy, EffectivePolicy::Disabled);
    assert!(stderr.is_empty());

    // 3. Placeholder / nil / invalid install_id rotates immediately even if rotated_at is fresh
    for bad_id in [
        "00000000-0000-4000-8000-000000000000",
        "00000000-0000-0000-0000-000000000000",
        "not-a-uuid",
    ] {
        let tmp_bad = TempDir::new().expect("tempdir bad id");
        let paths_bad = ConfigPaths::from_dir(tmp_bad.path());
        let payload = format!(
            "{{\"install_id\":\"{bad_id}\",\"install_id_rotated_at\":\"2099-01-01T00:00:00Z\",\"region_mode\":\"opt-in\",\"consent\":\"unset\",\"notice_shown\":false}}"
        );
        std::fs::write(paths_bad.telemetry_file(), payload.as_bytes()).expect("write bad id");
        let rotated = TelemetryState::load_or_init(&paths_bad).expect("rotate bad id");
        assert_ne!(rotated.install_id, bad_id);
        let parsed_uuid = uuid::Uuid::parse_str(&rotated.install_id).expect("valid rotated uuid");
        assert!(!parsed_uuid.is_nil());
    }
}

#[test]
fn dnt_and_env_disable_never_write_telemetry_json_and_from_metrics_validates_flag_syntax() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = ConfigPaths::from_dir(tmp.path());
    let env_dnt_opt_out = TelemetryEnv {
        do_not_track: true,
        region_mode_hint: Some(TelemetryMode::OptOut),
        ..TelemetryEnv::empty()
    };
    let mut stdin = Cursor::new(Vec::new());
    let mut stderr = Vec::new();
    let decision = prepare_session(
        &paths,
        &env_dnt_opt_out,
        OutputMode::Human,
        TTY_NONE,
        &mut stdin,
        &mut stderr,
    )
    .expect("dnt with opt-out hint");
    assert_eq!(decision.policy, EffectivePolicy::Disabled);
    assert!(
        !paths.telemetry_file().exists(),
        "DO_NOT_TRACK=1 must not write telemetry.json to disk"
    );

    let event = TelemetryEvent::from_metrics(
        "0.1.0",
        CommandMetrics {
            command: "validate".to_owned(),
            flags: vec![
                "--json".to_owned(),
                "--check".to_owned(),
                "-V".to_owned(),
                "-my-secret-value".to_owned(),
                "--SecretToken".to_owned(),
                "--".to_owned(),
                "---triple".to_owned(),
                "--bad_underscore".to_owned(),
                "--path/slash".to_owned(),
            ],
            runtime_kind: None,
            exit_code: 0,
            duration_ms: 5,
        },
        &TelemetryEnv::empty(),
        "11111111-2222-4333-8444-555555555555".to_owned(),
    );
    assert_eq!(event.flags, vec!["--check", "--json", "-V"]);
}
