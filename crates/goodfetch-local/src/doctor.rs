use std::env;
use std::path::Path;
use std::process::Command;

use clap::Args;
use goodfetch_core::output::print_json;
use goodfetch_core::{CliContext, CommandOutcome, OutputMode};
use serde::{Deserialize, Serialize};

use crate::run::find_in_path;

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
    pub runtimes: Vec<RuntimeCheck>,
    pub engines: EnginesReport,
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
                "credential store: mode={} keychain_available={} vault_exists={}",
                report.credential_store.mode,
                report.credential_store.os_keychain_available,
                report.credential_store.vault_file_exists
            );
        }
    }
    CommandOutcome::ok()
}

/// Collects read-only host toolchain, engine-binary presence, and vault diagnostics without
/// creating files, downloading binaries, or making any network calls.
pub fn collect_doctor_report(ctx: &CliContext) -> DoctorReport {
    let path_env = env::var("PATH").ok();
    let path_ref = path_env.as_deref();

    let runtime_probes = [
        ("node", "--version"),
        ("npm", "--version"),
        ("pnpm", "--version"),
        ("yarn", "--version"),
        ("bun", "--version"),
        ("deno", "--version"),
        ("python3", "--version"),
        ("uv", "--version"),
        ("go", "version"),
        ("cargo", "--version"),
        ("docker", "--version"),
        ("podman", "--version"),
    ];

    let runtimes = runtime_probes
        .iter()
        .map(|&(name, ver_arg)| probe_runtime(name, ver_arg, path_ref))
        .collect();

    let engines = EnginesReport {
        collie: inspect_engine_binary("GOODFETCH_COLLIE_BIN", "collie", path_ref),
        foxhound: inspect_engine_binary("GOODFETCH_FOXHOUND_BIN", "foxhound", path_ref),
    };

    let os_keychain_available = goodfetch_vault::os_keyring_store().is_ok();
    let age_identity_configured = ctx.age_identity.is_some()
        || env::var_os(goodfetch_vault::AGE_IDENTITY_ENV).is_some_and(|v| !v.is_empty())
        || env::var_os(goodfetch_vault::AGE_PASSPHRASE_ENV).is_some_and(|v| !v.is_empty());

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
        runtimes,
        engines,
        credential_store,
    }
}

fn probe_runtime(name: &str, version_arg: &str, path_env: Option<&str>) -> RuntimeCheck {
    let Some(found) = find_in_path(name, path_env) else {
        return RuntimeCheck {
            name: name.to_owned(),
            available: false,
            path: None,
            version: None,
        };
    };

    let version = probe_version_line(&found, version_arg);
    RuntimeCheck {
        name: name.to_owned(),
        available: true,
        path: Some(found.display().to_string()),
        version,
    }
}

fn probe_version_line(binary: &Path, version_arg: &str) -> Option<String> {
    let output = Command::new(binary).arg(version_arg).output().ok()?;
    let raw = if !output.stdout.is_empty() {
        String::from_utf8_lossy(&output.stdout).into_owned()
    } else {
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    raw.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(str::to_owned)
}

fn inspect_engine_binary(
    env_var: &str,
    binary_name: &str,
    path_env: Option<&str>,
) -> EngineBinaryStatus {
    if let Ok(configured) = env::var(env_var)
        && !configured.trim().is_empty()
    {
        let p = Path::new(&configured);
        if p.is_file() {
            return EngineBinaryStatus {
                configured: true,
                source: Some(format!("env:{env_var}")),
                path: Some(p.display().to_string()),
            };
        }
    }
    if let Some(found) = find_in_path(binary_name, path_env) {
        return EngineBinaryStatus {
            configured: true,
            source: Some("path".to_owned()),
            path: Some(found.display().to_string()),
        };
    }
    EngineBinaryStatus {
        configured: false,
        source: None,
        path: None,
    }
}
