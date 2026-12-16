use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use clap::Args;
use goodfetch_core::output::print_json;
use goodfetch_core::{CliContext, CommandOutcome, OutputMode};
use serde::{Deserialize, Serialize};

use crate::manifest::Product;
use crate::run::{discover_engine_binary, find_in_path_with_pathext};
use crate::secrets::{GOODFETCH_CLOUD_TOKEN_ENV, get_env_var};

/// Default per-binary version probe timeout so hung shims cannot stall `goodfetch doctor`.
const DEFAULT_VERSION_PROBE_TIMEOUT: Duration = Duration::from_millis(2500);

/// CLI arguments for `goodfetch doctor`.
#[derive(Debug, Clone, Args)]
pub struct DoctorArgs {}

/// Availability and version probe for one host runtime or container tool.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeCheck {
    pub name: String,
    pub available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// Presence report for an optional local engine binary (`collie` or `foxhound`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineBinaryStatus {
    pub configured: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// Presence summary for Collie and Foxhound (read-only; never auto-downloaded).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnginesReport {
    pub collie: EngineBinaryStatus,
    pub foxhound: EngineBinaryStatus,
}

/// Strictly read-only local authentication readiness summary (never opens Vault or OS keychain).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthReadinessReport {
    pub profiles_file_exists: bool,
    pub profile_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_profile: Option<String>,
    pub cloud_token_env_set: bool,
}

/// Strictly read-only local Relay link/pairing readiness summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayLinkReport {
    pub paired: bool,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
}

/// Read-only inspection of local credential-store and vault reachability.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialStoreReport {
    pub mode: String,
    pub config_dir: String,
    pub vault_file_exists: bool,
    pub os_keychain_available: bool,
    pub age_identity_configured: bool,
    pub file_key_exists: bool,
}

/// Complete read-only local diagnostic report emitted by `goodfetch doctor`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub cli_version: String,
    pub os: String,
    pub arch: String,
    pub auth: AuthReadinessReport,
    pub runtimes: Vec<RuntimeCheck>,
    pub engines: EnginesReport,
    pub relay_link: RelayLinkReport,
    pub credential_store: CredentialStoreReport,
}

/// Dispatches `goodfetch doctor` (strictly read-only, zero network calls).
pub fn dispatch_doctor(_args: DoctorArgs, ctx: &CliContext) -> CommandOutcome {
    let report = collect_doctor_report(ctx);
    match ctx.output {
        OutputMode::Json => {
            let _ = print_json(&report);
        }
        OutputMode::Human => {
            println!(
                "goodfetch {} ({}/{})",
                report.cli_version, report.os, report.arch
            );
            println!(
                "auth: profiles={} active={} cloud_token_env={}",
                report.auth.profile_count,
                report.auth.active_profile.as_deref().unwrap_or("none"),
                report.auth.cloud_token_env_set
            );
            println!("runtimes:");
            for rt in &report.runtimes {
                if rt.available {
                    println!(
                        "  [ok] {:<10} {}",
                        rt.name,
                        rt.version.as_deref().unwrap_or("available")
                    );
                } else {
                    println!("  [--] {:<10} not found", rt.name);
                }
            }
            println!("engines (optional, read-only check):");
            println!(
                "  collie:   {}",
                report
                    .engines
                    .collie
                    .path
                    .as_deref()
                    .unwrap_or("not configured")
            );
            println!(
                "  foxhound: {}",
                report
                    .engines
                    .foxhound
                    .path
                    .as_deref()
                    .unwrap_or("not configured")
            );
            println!(
                "relay link: paired={} status={}",
                report.relay_link.paired, report.relay_link.status
            );
            println!(
                "credential store: mode={} keychain_available={} vault_exists={}",
                report.credential_store.mode,
                report.credential_store.os_keychain_available,
                report.credential_store.vault_file_exists
            );
        }
    }
    CommandOutcome::ok()
}

/// Collects read-only host toolchain, auth, engine-binary, Relay-link, and vault diagnostics
/// without creating files, downloading binaries, or making any network calls.
pub fn collect_doctor_report(ctx: &CliContext) -> DoctorReport {
    let env_map: BTreeMap<String, String> = env::vars().collect();
    collect_doctor_report_with_env(ctx, &env_map)
}

/// Collects read-only diagnostics against an explicit environment map (used by CLI and tests).
pub fn collect_doctor_report_with_env(
    ctx: &CliContext,
    env_map: &BTreeMap<String, String>,
) -> DoctorReport {
    let path_ref = get_env_var(env_map, "PATH");
    let pathext_ref = get_env_var(env_map, "PATHEXT");

    let runtime_probes = [
        ("node", "--version"),
        ("npm", "--version"),
        ("pnpm", "--version"),
        ("yarn", "--version"),
        ("bun", "--version"),
        ("deno", "--version"),
        ("python3", "--version"),
        ("python", "--version"),
        ("uv", "--version"),
        ("go", "version"),
        ("cargo", "--version"),
        ("docker", "--version"),
        ("podman", "--version"),
    ];

    let runtimes = runtime_probes
        .iter()
        .map(|&(name, ver_arg)| probe_runtime(name, ver_arg, path_ref, pathext_ref))
        .collect();

    let engines = EnginesReport {
        collie: inspect_engine(Product::Collie, env_map),
        foxhound: inspect_engine(Product::Foxhound, env_map),
    };

    let auth = inspect_auth_readiness(ctx, env_map);
    let relay_link = inspect_relay_link(ctx, env_map);

    let os_keychain_available = goodfetch_vault::os_keyring_store().is_ok();
    let age_identity_configured = ctx.age_identity.is_some()
        || get_env_var(env_map, goodfetch_vault::AGE_IDENTITY_ENV).is_some_and(|v| !v.is_empty())
        || get_env_var(env_map, goodfetch_vault::AGE_PASSPHRASE_ENV).is_some_and(|v| !v.is_empty());

    let credential_store = CredentialStoreReport {
        mode: ctx.credential_store.as_str().to_owned(),
        config_dir: ctx.paths.root().display().to_string(),
        vault_file_exists: ctx.paths.vault_file().is_file(),
        os_keychain_available,
        age_identity_configured,
        file_key_exists: ctx.paths.plain_key_file().is_file(),
    };

    DoctorReport {
        cli_version: ctx.cli_version.to_owned(),
        os: env::consts::OS.to_owned(),
        arch: env::consts::ARCH.to_owned(),
        auth,
        runtimes,
        engines,
        relay_link,
        credential_store,
    }
}

fn inspect_auth_readiness(
    ctx: &CliContext,
    env_map: &BTreeMap<String, String>,
) -> AuthReadinessReport {
    let profiles_path = ctx.paths.profiles_file();
    let profiles_file_exists = profiles_path.is_file();
    let mut profile_count = 0usize;
    let mut file_active: Option<String> = None;

    if profiles_file_exists
        && let Ok(raw) = fs::read_to_string(&profiles_path)
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
    {
        if let Some(profiles) = val.get("profiles") {
            if let Some(map) = profiles.as_object() {
                profile_count = map.len();
            } else if let Some(arr) = profiles.as_array() {
                profile_count = arr.len();
            }
        }
        file_active = val
            .get("active_profile")
            .or_else(|| val.get("activeProfile"))
            .or_else(|| val.get("default_profile"))
            .or_else(|| val.get("default"))
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned);
    }

    let active_profile = ctx.profile.clone().or(file_active);
    let cloud_token_env_set = ctx.token.is_some()
        || get_env_var(env_map, GOODFETCH_CLOUD_TOKEN_ENV).is_some_and(|v| !v.trim().is_empty());

    AuthReadinessReport {
        profiles_file_exists,
        profile_count,
        active_profile,
        cloud_token_env_set,
    }
}

fn inspect_relay_link(ctx: &CliContext, env_map: &BTreeMap<String, String>) -> RelayLinkReport {
    let env_url = get_env_var(env_map, "GOODFETCH_RELAY_URL")
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned);

    for filename in ["relay.json", "relay-link.json", "pairing.json"] {
        let candidate = ctx.paths.root().join(filename);
        if candidate.is_file()
            && let Ok(raw) = fs::read_to_string(&candidate)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
        {
            let file_url = val
                .get("relay_url")
                .or_else(|| val.get("relayUrl"))
                .or_else(|| val.get("url"))
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned);
            let paired = val
                .get("paired")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or_else(|| {
                    val.get("device_id")
                        .or_else(|| val.get("deviceId"))
                        .or_else(|| val.get("pairing_id"))
                        .or_else(|| val.get("relay_url"))
                        .or_else(|| val.get("relayUrl"))
                        .is_some()
                });
            let status = if paired {
                "paired".to_owned()
            } else {
                "configured".to_owned()
            };
            return RelayLinkReport {
                paired,
                status,
                relay_url: env_url.or(file_url),
            };
        }
    }

    if let Some(url) = env_url {
        RelayLinkReport {
            paired: false,
            status: "url_configured".to_owned(),
            relay_url: Some(url),
        }
    } else {
        RelayLinkReport {
            paired: false,
            status: "not_paired".to_owned(),
            relay_url: None,
        }
    }
}

fn probe_runtime(
    name: &str,
    version_arg: &str,
    path_env: Option<&str>,
    pathext_env: Option<&str>,
) -> RuntimeCheck {
    let Some(found) = find_in_path_with_pathext(name, path_env, pathext_env) else {
        return RuntimeCheck {
            name: name.to_owned(),
            available: false,
            path: None,
            version: None,
        };
    };

    let version =
        probe_version_line_with_timeout(&found, version_arg, DEFAULT_VERSION_PROBE_TIMEOUT);
    RuntimeCheck {
        name: name.to_owned(),
        available: true,
        path: Some(found.display().to_string()),
        version,
    }
}

/// Runs `binary version_arg` with a bounded timeout so hung shims cannot stall `doctor`.
pub fn probe_version_line_with_timeout(
    binary: &Path,
    version_arg: &str,
    timeout: Duration,
) -> Option<String> {
    let mut child = Command::new(binary)
        .arg(version_arg)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let out_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stdout_pipe {
            let _ = r.take(4096).read_to_end(&mut buf);
        }
        buf
    });
    let err_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stderr_pipe {
            let _ = r.take(4096).read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let exited = loop {
        match child.try_wait() {
            Ok(Some(_)) => break true,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break false;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
        }
    };

    if !exited {
        return None;
    }

    let stdout_bytes = out_thread.join().unwrap_or_default();
    let stderr_bytes = err_thread.join().unwrap_or_default();

    let raw = if !stdout_bytes.is_empty() {
        String::from_utf8_lossy(&stdout_bytes).into_owned()
    } else {
        String::from_utf8_lossy(&stderr_bytes).into_owned()
    };
    raw.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(str::to_owned)
}

fn inspect_engine(product: Product, env_map: &BTreeMap<String, String>) -> EngineBinaryStatus {
    match discover_engine_binary(product, env_map) {
        Some(found) => EngineBinaryStatus {
            configured: true,
            source: Some(found.source),
            path: Some(found.path.display().to_string()),
        },
        None => EngineBinaryStatus {
            configured: false,
            source: None,
            path: None,
        },
    }
}
