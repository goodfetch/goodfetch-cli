use goodfetch_core::context::{CliContext, CommandOutcome, CredentialStoreMode};
use goodfetch_core::output::{ExitCode, JsonErrorEnvelope, OutputMode, write_error, write_json};
use goodfetch_core::paths::ConfigPaths;
use secrecy::SecretString;

#[test]
fn semantic_exit_codes_match_documented_values() {
    assert_eq!(ExitCode::Success.as_u8(), 0);
    assert_eq!(ExitCode::General.as_u8(), 1);
    assert_eq!(ExitCode::Auth.as_u8(), 2);
    assert_eq!(ExitCode::InvalidInput.as_u8(), 3);
    assert_eq!(ExitCode::Timeout.as_u8(), 4);
    assert_eq!(ExitCode::NotFound.as_u8(), 5);
}

#[test]
fn json_mode_writes_strictly_valid_json_to_stdout_and_human_errors_to_stderr() {
    let mut out = Vec::new();
    let mut err = Vec::new();

    write_json(&mut out, &serde_json::json!({ "ok": true, "count": 2 })).expect("write json");
    let parsed: serde_json::Value = serde_json::from_slice(&out).expect("valid stdout json");
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["count"], 2);

    out.clear();
    write_error(
        OutputMode::Json,
        &mut out,
        &mut err,
        "auth_required",
        "Sign in first with `goodfetch login`.",
        ExitCode::Auth,
    )
    .expect("write json error");
    assert!(err.is_empty(), "json error envelope belongs on stdout");
    let envelope: JsonErrorEnvelope =
        serde_json::from_slice(&out).expect("strict json error envelope");
    assert_eq!(envelope.error.code, "auth_required");
    assert_eq!(envelope.error.exit_code, 2);

    out.clear();
    err.clear();
    write_error(
        OutputMode::Human,
        &mut out,
        &mut err,
        "auth_required",
        "Sign in first with `goodfetch login`.",
        ExitCode::Auth,
    )
    .expect("write human error");
    assert!(out.is_empty(), "human errors belong on stderr");
    assert!(String::from_utf8_lossy(&err).contains("Sign in first"));
}

#[test]
fn cli_context_debug_redacts_token_secret() {
    let secret = "gft_0123456789abcdefghijklmnopqrstuvwxyzABCD123456";
    let ctx = CliContext::new(
        ConfigPaths::from_dir("/tmp/goodfetch-test"),
        OutputMode::Json,
        CredentialStoreMode::Auto,
        None,
        Some("prod".to_owned()),
        Some(SecretString::from(secret.to_owned())),
        "0.1.0",
    );
    let formatted = format!("{ctx:?}");
    assert!(
        !formatted.contains(secret),
        "token must never appear in Debug"
    );
    assert!(formatted.contains("REDACTED"));

    let outcome = CommandOutcome::ok()
        .with_runtime_kind("node")
        .with_flag("--json");
    assert_eq!(outcome.exit_code, ExitCode::Success);
    assert_eq!(outcome.runtime_kind.as_deref(), Some("node"));
    assert_eq!(outcome.flags, vec!["--json"]);
}
