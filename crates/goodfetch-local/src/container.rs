use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use thiserror::Error;
use url::Url;

use crate::manifest::{RuntimeLanguage, SplitManifests};

/// Default working directory inside custom Dockerfiles when no `WORKDIR` directive is present.
pub const DEFAULT_CUSTOM_WORKDIR: &str = "/app";

/// Canonical working directory used by generated runtime Standard Dockerfiles.
pub const STANDARD_DOCKERFILE_WORKDIR: &str = "/recipe";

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

    /// Host alias used by containers to reach host loopback services without ever binding `0.0.0.0`.
    pub const fn host_loopback_alias(self) -> &'static str {
        if cfg!(target_os = "linux") {
            "127.0.0.1"
        } else {
            match self {
                Self::Docker => "host.docker.internal",
                Self::Podman => "host.containers.internal",
            }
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
    #[error(
        "no Dockerfile or detectable runtime (Node, Python, Rust) found in `{0}` for container build"
    )]
    MissingDockerfile(PathBuf),
    #[error("failed to write temporary Standard Dockerfile: {0}")]
    StandardDockerfileIo(#[source] std::io::Error),
}

/// Prepared container build command plus optional temporary Standard Dockerfile guard.
pub struct PreparedContainerBuild {
    pub build_args: Vec<String>,
    pub workdir: String,
    pub used_standard_dockerfile: bool,
    pub command_override: Option<Vec<String>>,
    _temp_dockerfile: Option<NamedTempFile>,
}

/// Complete specification for invoking a Recipe container directly from the host CLI.
#[derive(Debug, Clone)]
pub struct ContainerRunSpec {
    pub engine: ContainerEngine,
    pub recipe_dir: PathBuf,
    pub storage_dir: PathBuf,
    pub image_tag: String,
    pub container_name: Option<String>,
    pub workdir: Option<String>,
    pub dev: bool,
    pub memory_mib: Option<u32>,
    pub cpus: Option<f64>,
    pub debug_port: Option<u16>,
    pub proxy_profile: Option<String>,
    pub headed: bool,
    pub host_loopback_access: bool,
    pub saved_input_in_storage: bool,
    pub env: BTreeMap<String, String>,
    pub temp_input_file: Option<PathBuf>,
    pub command_override: Option<Vec<String>>,
    pub extra_args: Vec<String>,
}

/// Illustrative local Goodfetch Cloud Machine time estimate printed after container runs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CloudCostEstimate {
    pub memory_mib: u32,
    pub duration_ms: u64,
    pub gib_hours: f64,
    pub estimated_eur: f64,
    pub note: String,
}

/// Default memory assumed when neither `--memory` nor `[run].memory_mib` is set (1024 MiB).
pub const DEFAULT_CONTAINER_MEMORY_MIB: u32 = 1024;

/// Provisional EU Machine time rate in EUR per binary GiB-hour (`1,073,741,824` bytes for 1 hour).
pub const PROVISIONAL_EU_EUR_PER_GIB_HOUR: f64 = 0.024;

/// Computes an illustrative Goodfetch Cloud Machine time estimate from container memory (MiB) and run duration.
pub fn estimate_cloud_cost(memory_mib: u32, duration_ms: u64) -> CloudCostEstimate {
    let gib = f64::from(memory_mib.max(128)) / 1024.0;
    let hours = (duration_ms as f64) / 3_600_000.0;
    let gib_hours = gib * hours;
    let estimated_eur = gib_hours * PROVISIONAL_EU_EUR_PER_GIB_HOUR;
    CloudCostEstimate {
        memory_mib,
        duration_ms,
        gib_hours,
        estimated_eur,
        note: "Provisional EU Machine time estimate (€0.024 per binary GiB-hour; see goodfetch.dev/pricing)."
            .to_owned(),
    }
}

/// Formats a human-readable summary line for a local Goodfetch Cloud Machine time estimate.
pub fn format_cost_estimate_line(est: &CloudCostEstimate) -> String {
    format!(
        "estimated Cloud Machine time: {:.6} GiB-h (~€{:.4} EUR at {} MiB for {} ms; {})",
        est.gib_hours, est.estimated_eur, est.memory_mib, est.duration_ms, est.note
    )
}

/// Rewrites a host loopback URL (`127.0.0.1`) so containers on macOS/Windows reach host loopback
/// via `host.docker.internal` / `host.containers.internal` (while Linux uses `--network host` and
/// keeps `127.0.0.1`).
pub fn rewrite_loopback_url_for_container(raw: &str, engine: ContainerEngine) -> String {
    let alias = engine.host_loopback_alias();
    if alias == "127.0.0.1" {
        return raw.to_owned();
    }
    let Ok(mut parsed) = Url::parse(raw) else {
        return raw.to_owned();
    };
    if parsed.host_str() == Some("127.0.0.1") && parsed.set_host(Some(alias)).is_ok() {
        return parsed.into();
    }
    raw.to_owned()
}

/// Prepares `docker build` / `podman build` arguments for a local Recipe directory, falling back to
/// a temporary runtime Standard Dockerfile (`WORKDIR /recipe`) for Node, Python, or Rust Recipes
/// when no `Dockerfile` is checked into `recipe_dir`.
pub fn prepare_container_build(
    recipe_dir: &Path,
    image_tag: &str,
    manifests: Option<&SplitManifests>,
) -> Result<PreparedContainerBuild, ContainerError> {
    let custom_dockerfile = recipe_dir.join("Dockerfile");
    if custom_dockerfile.is_file() {
        let workdir = parse_dockerfile_workdir(&custom_dockerfile)
            .unwrap_or_else(|| DEFAULT_CUSTOM_WORKDIR.to_owned());
        return Ok(PreparedContainerBuild {
            build_args: vec![
                "build".to_owned(),
                "-t".to_owned(),
                image_tag.to_owned(),
                "-f".to_owned(),
                custom_dockerfile.display().to_string(),
                recipe_dir.display().to_string(),
            ],
            workdir,
            used_standard_dockerfile: false,
            command_override: None,
            _temp_dockerfile: None,
        });
    }

    let Some((language, version)) = detect_standard_runtime(recipe_dir, manifests) else {
        return Err(ContainerError::MissingDockerfile(recipe_dir.to_path_buf()));
    };

    let (dockerfile_contents, command_override) =
        render_standard_dockerfile(recipe_dir, language, version.as_deref(), manifests);

    let mut temp = NamedTempFile::new().map_err(ContainerError::StandardDockerfileIo)?;
    temp.write_all(dockerfile_contents.as_bytes())
        .map_err(ContainerError::StandardDockerfileIo)?;
    temp.flush().map_err(ContainerError::StandardDockerfileIo)?;

    let build_args = vec![
        "build".to_owned(),
        "-t".to_owned(),
        image_tag.to_owned(),
        "-f".to_owned(),
        temp.path().display().to_string(),
        recipe_dir.display().to_string(),
    ];

    Ok(PreparedContainerBuild {
        build_args,
        workdir: STANDARD_DOCKERFILE_WORKDIR.to_owned(),
        used_standard_dockerfile: true,
        command_override,
        _temp_dockerfile: Some(temp),
    })
}

/// Builds deterministic `docker build` / `podman build` arguments for a local Recipe directory
/// containing a `Dockerfile`.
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

/// Detects runtime `(language, version)` for Standard Dockerfile fallback from manifests or files.
pub fn detect_standard_runtime(
    recipe_dir: &Path,
    manifests: Option<&SplitManifests>,
) -> Option<(RuntimeLanguage, Option<String>)> {
    if let Some(cloud_rt) = manifests
        .and_then(|m| m.cloud.as_ref())
        .and_then(|c| c.runtime.as_ref())
    {
        return Some((cloud_rt.language, cloud_rt.version.clone()));
    }
    if let Some(recipe) = manifests.and_then(|m| m.recipe.as_ref())
        && let Some(lang) = recipe.runtime_language
    {
        return Some((lang, recipe.runtime_version.clone()));
    }
    if recipe_dir.join("package.json").is_file() {
        return Some((RuntimeLanguage::Node, None));
    }
    if recipe_dir.join("pyproject.toml").is_file()
        || recipe_dir.join("requirements.txt").is_file()
        || recipe_dir.join("main.py").is_file()
    {
        return Some((RuntimeLanguage::Python, None));
    }
    if recipe_dir.join("Cargo.toml").is_file() {
        return Some((RuntimeLanguage::Rust, None));
    }
    None
}

/// Renders a runtime Standard Dockerfile (`WORKDIR /recipe`, lockfile-aware install, non-root user)
/// plus any manifest-derived container command override.
pub fn render_standard_dockerfile(
    recipe_dir: &Path,
    language: RuntimeLanguage,
    version: Option<&str>,
    manifests: Option<&SplitManifests>,
) -> (String, Option<Vec<String>>) {
    let explicit_cmd = manifests
        .and_then(|m| m.cloud.as_ref())
        .and_then(|c| c.command.clone());
    let explicit_main = manifests
        .and_then(|m| m.cloud.as_ref())
        .and_then(|c| c.main.as_deref())
        .or_else(|| {
            manifests
                .and_then(|m| m.recipe.as_ref())
                .and_then(|r| r.entry_program.as_deref())
        });

    match language {
        RuntimeLanguage::Node => {
            let tag = sanitize_image_version(version).unwrap_or_else(|| "24".to_owned());
            let install_step = if recipe_dir.join("pnpm-lock.yaml").is_file() {
                "COPY package.json pnpm-lock.yaml ./\nRUN corepack enable && pnpm install --frozen-lockfile\n"
            } else if recipe_dir.join("yarn.lock").is_file() {
                "COPY package.json yarn.lock ./\nRUN corepack enable && yarn install --frozen-lockfile\n"
            } else if recipe_dir.join("package-lock.json").is_file() {
                "COPY package.json package-lock.json ./\nRUN npm ci\n"
            } else if recipe_dir.join("package.json").is_file() {
                "COPY package.json ./\nRUN npm install\n"
            } else {
                ""
            };
            let default_cmd = default_node_container_cmd(recipe_dir, explicit_main);
            let cmd_json = format_json_cmd_array(&default_cmd);
            let content = format!(
                "FROM node:{tag}-slim\nWORKDIR {STANDARD_DOCKERFILE_WORKDIR}\n{install_step}COPY . .\nRUN mkdir -p {STANDARD_DOCKERFILE_WORKDIR}/storage && chown -R node:node {STANDARD_DOCKERFILE_WORKDIR}\nUSER node\nCMD {cmd_json}\n"
            );
            (content, explicit_cmd)
        }
        RuntimeLanguage::Python => {
            let tag = sanitize_image_version(version).unwrap_or_else(|| "3.13".to_owned());
            let has_uv_lock = recipe_dir.join("uv.lock").is_file();
            let install_step = if has_uv_lock {
                "RUN pip install --no-cache-dir uv\nCOPY pyproject.toml uv.lock ./\nRUN uv sync --frozen --no-dev\n"
            } else if recipe_dir.join("requirements.txt").is_file() {
                "COPY requirements.txt ./\nRUN pip install --no-cache-dir -r requirements.txt\n"
            } else if recipe_dir.join("pyproject.toml").is_file() {
                "COPY pyproject.toml ./\nRUN pip install --no-cache-dir .\n"
            } else {
                ""
            };
            let entry = explicit_main.unwrap_or("main.py");
            let default_cmd = if has_uv_lock {
                vec!["uv".to_owned(), "run".to_owned(), entry.to_owned()]
            } else {
                vec!["python".to_owned(), entry.to_owned()]
            };
            let cmd_json = format_json_cmd_array(&default_cmd);
            let content = format!(
                "FROM python:{tag}-slim\nWORKDIR {STANDARD_DOCKERFILE_WORKDIR}\n{install_step}COPY . .\nRUN useradd --create-home --uid 10001 recipe && mkdir -p {STANDARD_DOCKERFILE_WORKDIR}/storage && chown -R recipe:recipe {STANDARD_DOCKERFILE_WORKDIR}\nUSER recipe\nCMD {cmd_json}\n"
            );
            (content, explicit_cmd)
        }
        RuntimeLanguage::Rust => {
            let tag = sanitize_image_version(version).unwrap_or_else(|| "1".to_owned());
            let build_flag = if recipe_dir.join("Cargo.lock").is_file() {
                "--release --locked"
            } else {
                "--release"
            };
            let content = format!(
                "FROM rust:{tag}-slim\nWORKDIR {STANDARD_DOCKERFILE_WORKDIR}\nCOPY . .\nRUN cargo build {build_flag}\nRUN useradd --create-home --uid 10001 recipe && mkdir -p {STANDARD_DOCKERFILE_WORKDIR}/storage && chown -R recipe:recipe {STANDARD_DOCKERFILE_WORKDIR}\nUSER recipe\nCMD [\"cargo\", \"run\", \"--release\"]\n"
            );
            (content, explicit_cmd)
        }
    }
}

fn default_node_container_cmd(recipe_dir: &Path, explicit_main: Option<&str>) -> Vec<String> {
    if let Some(main) = explicit_main {
        if main.ends_with(".ts") || main.ends_with(".mts") {
            return vec![
                "node".to_owned(),
                "--experimental-strip-types".to_owned(),
                main.to_owned(),
            ];
        }
        return vec!["node".to_owned(), main.to_owned()];
    }
    if let Ok(raw) = fs::read_to_string(recipe_dir.join("package.json"))
        && let Ok(pkg) = serde_json::from_str::<serde_json::Value>(&raw)
    {
        if pkg
            .get("scripts")
            .and_then(|s| s.get("start"))
            .and_then(serde_json::Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
        {
            if recipe_dir.join("pnpm-lock.yaml").is_file() {
                return vec!["pnpm".to_owned(), "start".to_owned()];
            }
            if recipe_dir.join("yarn.lock").is_file() {
                return vec!["yarn".to_owned(), "start".to_owned()];
            }
            return vec!["npm".to_owned(), "start".to_owned()];
        }
        if let Some(main_js) = pkg.get("main").and_then(serde_json::Value::as_str) {
            return vec!["node".to_owned(), main_js.to_owned()];
        }
    }
    vec!["node".to_owned(), "index.js".to_owned()]
}

fn format_json_cmd_array(cmd: &[String]) -> String {
    serde_json::to_string(cmd).unwrap_or_else(|_| "[]".to_owned())
}

fn sanitize_image_version(version: Option<&str>) -> Option<String> {
    let raw = version?.trim();
    if !raw.is_empty()
        && raw.len() <= 16
        && raw.chars().all(|c| c.is_ascii_digit() || c == '.')
        && raw.chars().next().is_some_and(|c| c.is_ascii_digit())
    {
        Some(raw.to_owned())
    } else {
        None
    }
}

fn parse_dockerfile_workdir(dockerfile: &Path) -> Option<String> {
    let text = fs::read_to_string(dockerfile).ok()?;
    let mut found: Option<String> = None;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        if let Some(kw) = parts.next()
            && kw.eq_ignore_ascii_case("WORKDIR")
            && let Some(dir) = parts.next()
        {
            let trimmed = dir.trim_matches('"').trim_end_matches('/');
            if trimmed.starts_with('/') && trimmed.len() > 1 {
                found = Some(trimmed.to_owned());
            }
        }
    }
    found
}

/// Validates container resource/port constraints up front before mutating storage or building.
pub fn validate_container_limits(
    memory_mib: Option<u32>,
    cpus: Option<f64>,
    debug_port: Option<u16>,
) -> Result<(), ContainerError> {
    if let Some(mem) = memory_mib
        && mem == 0
    {
        return Err(ContainerError::InvalidMemory(mem));
    }
    if let Some(cpus) = cpus
        && (!cpus.is_finite() || cpus <= 0.0)
    {
        return Err(ContainerError::InvalidCpus(cpus));
    }
    if let Some(port) = debug_port
        && port == 0
    {
        return Err(ContainerError::InvalidDebugPort);
    }
    Ok(())
}

/// Builds host-orchestrated `docker run` / `podman run` argv enforcing strict security invariants:
/// - NEVER mounts `/var/run/docker.sock` or `podman.sock`
/// - NEVER binds `0.0.0.0` (all `--debug` port forwards bind strictly to `127.0.0.1`)
/// - NEVER places secret or `spec.env` values on argv (`-e KEY` name-only forwarding so values
///   travel strictly via the sanitized child environment of `docker`/`podman`)
/// - Injects `./storage` bind mount, `--dev`, `--name`, `--memory`, `--cpus`, opt-in `--proxy`,
///   `--headed`, host-loopback reachability for `--cloud-sim`/`--proxy`, and input mounts.
pub fn build_container_run_args(spec: &ContainerRunSpec) -> Result<Vec<String>, ContainerError> {
    validate_container_limits(spec.memory_mib, spec.cpus, spec.debug_port)?;

    let workdir = spec
        .workdir
        .as_deref()
        .unwrap_or(DEFAULT_CUSTOM_WORKDIR)
        .trim_end_matches('/');
    let container_storage = format!("{workdir}/storage");

    let mut args = vec!["run".to_owned(), "--rm".to_owned()];

    if let Some(ref name) = spec.container_name
        && !name.is_empty()
    {
        args.push("--name".to_owned());
        args.push(name.clone());
    }

    if let Some(mem) = spec.memory_mib {
        args.push("--memory".to_owned());
        args.push(format!("{mem}m"));
    }

    if let Some(cpus) = spec.cpus {
        args.push("--cpus".to_owned());
        args.push(format!("{cpus}"));
    }

    let uses_linux_host_net = cfg!(target_os = "linux") && spec.host_loopback_access;
    if spec.host_loopback_access {
        if uses_linux_host_net {
            args.push("--network".to_owned());
            args.push("host".to_owned());
        } else {
            let alias = spec.engine.host_loopback_alias();
            args.push("--add-host".to_owned());
            args.push(format!("{alias}:host-gateway"));
        }
    }

    // Strictly bind debug ports to loopback `127.0.0.1` — never `0.0.0.0`.
    if let Some(port) = spec.debug_port {
        if !uses_linux_host_net {
            args.push("-p".to_owned());
            args.push(format!("127.0.0.1:{port}:{port}"));
        }
        args.push("-e".to_owned());
        args.push(format!("GOODFETCH_DEBUG_PORT={port}"));
    }

    let storage_mount = format!("{}:{container_storage}", spec.storage_dir.display());
    assert_safe_mount(&storage_mount)?;
    args.push("-v".to_owned());
    args.push(storage_mount);

    if spec.dev {
        let dev_mount = format!("{}:{workdir}", spec.recipe_dir.display());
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
    } else if spec.saved_input_in_storage {
        args.push("-e".to_owned());
        args.push(format!(
            "GOODFETCH_INPUT_FILE={container_storage}/key_value_stores/default/INPUT.json"
        ));
    }

    args.push("-e".to_owned());
    args.push(format!("GOODFETCH_OUTPUT_DIR={container_storage}"));
    args.push("-e".to_owned());
    args.push(format!("CRAWLEE_STORAGE_DIR={container_storage}"));
    args.push("-e".to_owned());
    args.push(format!("APIFY_LOCAL_STORAGE_DIR={container_storage}"));

    if let Some(profile) = &spec.proxy_profile {
        args.push("-e".to_owned());
        args.push(format!("GOODFETCH_PROXY_PROFILE={profile}"));
    }

    if spec.headed {
        args.push("-e".to_owned());
        args.push("GOODFETCH_HEADED=1".to_owned());
        args.push("-e".to_owned());
        args.push("HEADLESS=false".to_owned());
        if spec.env.contains_key("DISPLAY") {
            args.push("-e".to_owned());
            args.push("DISPLAY".to_owned());
        }
    }

    // Forward every explicitly supplied Recipe env / Secret / token by NAME ONLY (`-e KEY`),
    // never `-e KEY=VALUE`, so process argv never exposes secrets or tokens.
    for key in spec.env.keys() {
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
        args.push(key.clone());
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
