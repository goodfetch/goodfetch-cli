use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Supported host container runtimes invoked directly from the host CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ContainerEngine {
    Docker,
    Podman,
}

impl ContainerEngine {
    pub const fn binary_name(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Podman => "podman",
        }
    }
}

/// Errors validating or preparing a host-orchestrated container invocation.
#[derive(Debug, Error)]
pub enum ContainerError {
    #[error("container memory limit must be positive (got {0} MiB)")]
    InvalidMemory(u32),
    #[error("container CPU limit must be a positive finite number (got {0})")]
    InvalidCpus(f64),
    #[error("container debug port must be non-zero")]
    InvalidDebugPort,
    #[error("refused unsafe container mount `{0}`: mounting a container socket is forbidden")]
    ForbiddenSocketMount(String),
    #[error("no Dockerfile found in `{0}` for container build")]
    MissingDockerfile(PathBuf),
}

/// Complete specification for invoking a Recipe container directly from the host CLI.
#[derive(Debug, Clone)]
pub struct ContainerRunSpec {
    pub engine: ContainerEngine,
    pub recipe_dir: PathBuf,
    pub storage_dir: PathBuf,
    pub image_tag: String,
    pub dev: bool,
    pub memory_mib: Option<u32>,
    pub cpus: Option<f64>,
    pub debug_port: Option<u16>,
    pub proxy_profile: Option<String>,
    pub headed: bool,
    pub env: BTreeMap<String, String>,
    pub temp_input_file: Option<PathBuf>,
    pub command_override: Option<Vec<String>>,
    pub extra_args: Vec<String>,
}

/// Illustrative local Cloud compute cost estimate printed after container runs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CloudCostEstimate {
    pub memory_mib: u32,
    pub duration_ms: u64,
    pub compute_units: f64,
    pub estimated_usd: f64,
    pub note: String,
}

/// Default memory assumed when neither `--memory` nor `[run].memory_mib` is set (1024 MiB).
pub const DEFAULT_CONTAINER_MEMORY_MIB: u32 = 1024;

/// Illustrative reference rate per compute-unit-hour (1 GiB RAM for 1 hour) for local estimates.
const ILLUSTRATIVE_USD_PER_CU_HOUR: f64 = 0.25;

/// Computes an illustrative Cloud compute estimate from container memory (MiB) and run duration.
pub fn estimate_cloud_cost(memory_mib: u32, duration_ms: u64) -> CloudCostEstimate {
    let gib = f64::from(memory_mib.max(128)) / 1024.0;
    let hours = (duration_ms as f64) / 3_600_000.0;
    let compute_units = gib * hours;
    let estimated_usd = compute_units * ILLUSTRATIVE_USD_PER_CU_HOUR;
    CloudCostEstimate {
        memory_mib,
        duration_ms,
        compute_units,
        estimated_usd,
        note: "Illustrative local compute estimate (1 CU = 1 GiB RAM for 1 hour).".to_owned(),
    }
}

/// Builds deterministic `docker build` / `podman build` arguments for a local Recipe directory.
pub fn build_container_build_args(
    recipe_dir: &Path,
    image_tag: &str,
) -> Result<Vec<String>, ContainerError> {
    let dockerfile = recipe_dir.join("Dockerfile");
    if !dockerfile.is_file() {
        return Err(ContainerError::MissingDockerfile(recipe_dir.to_path_buf()));
    }
    Ok(vec![
        "build".to_owned(),
        "-t".to_owned(),
        image_tag.to_owned(),
        "-f".to_owned(),
        dockerfile.display().to_string(),
        recipe_dir.display().to_string(),
    ])
}

/// Builds host-orchestrated `docker run` / `podman run` argv enforcing strict security invariants:
/// - NEVER mounts `/var/run/docker.sock` or `podman.sock`
/// - NEVER binds `0.0.0.0` (all `--debug` port forwards bind strictly to `127.0.0.1`)
/// - Injects `./storage` bind mount, `--dev`, `--memory`, `--cpus`, opt-in `--proxy`, `--headed`,
///   and non-clobbering temporary input mount when provided.
pub fn build_container_run_args(spec: &ContainerRunSpec) -> Result<Vec<String>, ContainerError> {
    if let Some(mem) = spec.memory_mib
        && mem == 0
    {
        return Err(ContainerError::InvalidMemory(mem));
    }
    if let Some(cpus) = spec.cpus
        && (!cpus.is_finite() || cpus <= 0.0)
    {
        return Err(ContainerError::InvalidCpus(cpus));
    }
    if let Some(port) = spec.debug_port
        && port == 0
    {
        return Err(ContainerError::InvalidDebugPort);
    }

    let mut args = vec!["run".to_owned(), "--rm".to_owned()];

    if let Some(mem) = spec.memory_mib {
        args.push("--memory".to_owned());
        args.push(format!("{mem}m"));
    }

    if let Some(cpus) = spec.cpus {
        args.push("--cpus".to_owned());
        args.push(format!("{cpus}"));
    }

    // Strictly bind debug ports to loopback `127.0.0.1` — never `0.0.0.0`.
    if let Some(port) = spec.debug_port {
        args.push("-p".to_owned());
        args.push(format!("127.0.0.1:{port}:{port}"));
        args.push("-e".to_owned());
        args.push(format!("GOODFETCH_DEBUG_PORT={port}"));
    }

    let storage_mount = format!("{}:/app/storage", spec.storage_dir.display());
    assert_safe_mount(&storage_mount)?;
    args.push("-v".to_owned());
    args.push(storage_mount);

    if spec.dev {
        let dev_mount = format!("{}:/app", spec.recipe_dir.display());
        assert_safe_mount(&dev_mount)?;
        args.push("-v".to_owned());
        args.push(dev_mount);
    }

    if let Some(temp_input) = &spec.temp_input_file {
        let input_mount = format!("{}:/tmp/goodfetch-input.json:ro", temp_input.display());
        assert_safe_mount(&input_mount)?;
        args.push("-v".to_owned());
        args.push(input_mount);
        args.push("-e".to_owned());
        args.push("GOODFETCH_INPUT_FILE=/tmp/goodfetch-input.json".to_owned());
    }

    args.push("-e".to_owned());
    args.push("GOODFETCH_OUTPUT_DIR=/app/storage".to_owned());
    args.push("-e".to_owned());
    args.push("CRAWLEE_STORAGE_DIR=/app/storage".to_owned());
    args.push("-e".to_owned());
    args.push("APIFY_LOCAL_STORAGE_DIR=/app/storage".to_owned());

    if let Some(profile) = &spec.proxy_profile {
        args.push("-e".to_owned());
        args.push(format!("GOODFETCH_PROXY_PROFILE={profile}"));
    }

    if spec.headed {
        args.push("-e".to_owned());
        args.push("GOODFETCH_HEADED=1".to_owned());
        args.push("-e".to_owned());
        args.push("HEADLESS=false".to_owned());
        if let Some(display) = spec.env.get("DISPLAY") {
            args.push("-e".to_owned());
            args.push(format!("DISPLAY={display}"));
        }
    }

    // Pass explicitly supplied Recipe env / Secrets (never host PATH/HOME/etc. blindly).
    for (key, value) in &spec.env {
        if matches!(
            key.as_str(),
            "GOODFETCH_OUTPUT_DIR"
                | "CRAWLEE_STORAGE_DIR"
                | "APIFY_LOCAL_STORAGE_DIR"
                | "GOODFETCH_INPUT_FILE"
                | "GOODFETCH_PROXY_PROFILE"
                | "GOODFETCH_HEADED"
                | "HEADLESS"
                | "DISPLAY"
        ) {
            continue;
        }
        args.push("-e".to_owned());
        args.push(format!("{key}={value}"));
    }

    args.push(spec.image_tag.clone());

    if let Some(cmd) = &spec.command_override {
        args.extend(cmd.iter().cloned());
    }
    args.extend(spec.extra_args.iter().cloned());

    Ok(args)
}

/// Generates a deterministic, Docker-valid lowercase image tag for a local Recipe directory.
pub fn derive_local_image_tag(recipe_name: Option<&str>, recipe_dir: &Path) -> String {
    let raw = recipe_name
        .map(str::to_owned)
        .or_else(|| {
            recipe_dir
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "recipe".to_owned());
    let sanitized: String = raw
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = sanitized.trim_matches(|c| matches!(c, '.' | '_' | '-'));
    let tag_part = if trimmed.is_empty() {
        "recipe"
    } else {
        trimmed
    };
    format!("goodfetch-local:{tag_part}")
}

fn assert_safe_mount(mount: &str) -> Result<(), ContainerError> {
    let lower = mount.to_ascii_lowercase();
    if lower.contains("docker.sock") || lower.contains("podman.sock") {
        return Err(ContainerError::ForbiddenSocketMount(mount.to_owned()));
    }
    Ok(())
}
