use std::fs;
use std::io::{self, Read, Write};
use std::path::PathBuf;

use clap::Args;
use goodfetch_core::output::{write_error, write_json};
use goodfetch_core::{CliContext, CommandOutcome, OutputMode};
use reqwest::Method;
use reqwest::header::{HeaderName, HeaderValue};

use crate::http::{
    CloudClientError, DEFAULT_HTTP_TIMEOUT, build_http_client, generate_traceparent,
    map_transport_error, resolve_auth,
};
use crate::registry::parse_gateway_http_error;
use crate::token::redact_secrets;

const MAX_API_INPUT_BYTES: u64 = 50_000_000;

/// CLI arguments for `goodfetch api [METHOD] <path>`.
#[derive(Debug, Args)]
pub struct ApiArgs {
    /// HTTP method (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`).
    #[arg(short = 'X', long = "method")]
    pub method: Option<String>,

    /// Additional HTTP request header (`Name: Value`, repeatable).
    #[arg(short = 'H', long = "header")]
    pub headers: Vec<String>,

    /// Raw request body string.
    #[arg(short = 'd', long = "data")]
    pub data: Option<String>,

    /// Read request body bytes from a file path (or `-` for stdin).
    #[arg(long = "input")]
    pub input: Option<PathBuf>,

    /// Suppress printing the response body to stdout.
    #[arg(short = 'q', long = "quiet")]
    pub quiet: bool,

    /// Override the Goodfetch Cloud gateway URL.
    #[arg(long = "url", alias = "gateway-url")]
    pub gateway_url: Option<String>,

    /// Either `<path>` or `<METHOD> <path>` (relative to the active gateway URL).
    #[arg(required = true, num_args = 1..=2)]
    pub target: Vec<String>,
}

/// Executes `goodfetch api [METHOD] <path>`.
pub async fn dispatch_api(args: ApiArgs, ctx: &CliContext) -> CommandOutcome {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let outcome = dispatch_api_with_io(args, ctx, &mut out, &mut err).await;
    if !out.is_empty() {
        let stdout = io::stdout();
        let mut handle = stdout.lock();
        let _ = handle.write_all(&out);
        let _ = handle.flush();
    }
    if !err.is_empty() {
        let stderr = io::stderr();
        let mut handle = stderr.lock();
        let _ = handle.write_all(&err);
        let _ = handle.flush();
    }
    outcome
}

/// Executes `goodfetch api [METHOD] <path>`, writing output into caller-provided `stdout`/`stderr`.
pub async fn dispatch_api_with_io<WOut: Write, WErr: Write>(
    args: ApiArgs,
    ctx: &CliContext,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> CommandOutcome {
    let mut flags = Vec::new();
    if args.quiet {
        flags.push("--quiet".to_owned());
    }

    match run_api(args, ctx, stdout).await {
        Ok(outcome) => outcome.with_flags(flags),
        Err(err) => {
            let code = err.exit_code();
            let _ = write_error(
                ctx.output,
                stdout,
                stderr,
                err.error_code(),
                &err.to_string(),
                code,
            );
            CommandOutcome::with_exit(code).with_flags(flags)
        }
    }
}

async fn run_api<WOut: Write>(
    args: ApiArgs,
    ctx: &CliContext,
    stdout: &mut WOut,
) -> Result<CommandOutcome, CloudClientError> {
    if args.data.is_some() && args.input.is_some() {
        return Err(CloudClientError::invalid_input(
            "conflicting_arguments",
            "cannot combine `-d`/`--data` with `--input`",
        ));
    }

    let (positional_method, raw_path) = match args.target.as_slice() {
        [path] => (None, path.as_str()),
        [method, path] => (Some(method.as_str()), path.as_str()),
        _ => {
            return Err(CloudClientError::invalid_input(
                "invalid_arguments",
                "expected `<path>` or `<METHOD> <path>`",
            ));
        }
    };

    if positional_method.is_some() && args.method.is_some() {
        return Err(CloudClientError::invalid_input(
            "conflicting_arguments",
            "specify HTTP method either positionally or with `-X`/`--method`, not both",
        ));
    }

    let normalized_path = normalize_api_path(raw_path)?;

    let body_bytes: Option<Vec<u8>> = if let Some(ref raw_data) = args.data {
        Some(raw_data.as_bytes().to_vec())
    } else if let Some(ref input_path) = args.input {
        if input_path.as_os_str() == "-" {
            let mut buf = Vec::new();
            io::stdin()
                .take(MAX_API_INPUT_BYTES + 1)
                .read_to_end(&mut buf)
                .map_err(|err| {
                    CloudClientError::general(
                        "input_read_error",
                        format!("failed to read request body from stdin: {err}"),
                    )
                })?;
            if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_API_INPUT_BYTES {
                return Err(CloudClientError::invalid_input(
                    "body_too_large",
                    format!("request body exceeds {MAX_API_INPUT_BYTES} bytes"),
                ));
            }
            Some(buf)
        } else {
            let meta = fs::metadata(input_path).map_err(|err| {
                CloudClientError::not_found(
                    "input_not_found",
                    format!("failed to read `{}`: {err}", input_path.display()),
                )
            })?;
            if meta.len() > MAX_API_INPUT_BYTES {
                return Err(CloudClientError::invalid_input(
                    "body_too_large",
                    format!("request body exceeds {MAX_API_INPUT_BYTES} bytes"),
                ));
            }
            let bytes = fs::read(input_path).map_err(|err| {
                CloudClientError::general(
                    "input_read_error",
                    format!("failed to read `{}`: {err}", input_path.display()),
                )
            })?;
            Some(bytes)
        }
    } else {
        None
    };

    let method_str = positional_method
        .or(args.method.as_deref())
        .unwrap_or(if body_bytes.is_some() { "POST" } else { "GET" });
    let method =
        Method::from_bytes(method_str.trim().to_ascii_uppercase().as_bytes()).map_err(|_| {
            CloudClientError::invalid_input(
                "invalid_http_method",
                format!("invalid HTTP method `{method_str}`"),
            )
        })?;

    let mut parsed_headers: Vec<(HeaderName, HeaderValue)> = Vec::with_capacity(args.headers.len());
    let mut sensitive_values: Vec<String> = Vec::new();
    let mut has_content_type = false;

    for raw_header in &args.headers {
        let Some((name_raw, value_raw)) = raw_header.split_once(':') else {
            return Err(CloudClientError::invalid_input(
                "invalid_header",
                format!("header `{raw_header}` must be formatted as `Name: Value`"),
            ));
        };
        let name_trimmed = name_raw.trim();
        let value_trimmed = value_raw.trim();
        if name_trimmed.eq_ignore_ascii_case("authorization") {
            return Err(CloudClientError::invalid_input(
                "authorization_header_refused",
                "custom `Authorization` headers are refused; `goodfetch api` authenticates automatically with your active profile or `--token`",
            ));
        }
        if name_trimmed.eq_ignore_ascii_case("content-type") {
            has_content_type = true;
        }
        if name_trimmed.to_ascii_lowercase().contains("token")
            || name_trimmed.to_ascii_lowercase().contains("secret")
            || name_trimmed.to_ascii_lowercase().contains("cookie")
            || name_trimmed.to_ascii_lowercase().contains("key")
        {
            sensitive_values.push(value_trimmed.to_owned());
        }
        let name = HeaderName::from_bytes(name_trimmed.as_bytes()).map_err(|_| {
            CloudClientError::invalid_input(
                "invalid_header",
                format!("invalid HTTP header name `{name_trimmed}`"),
            )
        })?;
        let value = HeaderValue::from_str(value_trimmed).map_err(|_| {
            CloudClientError::invalid_input(
                "invalid_header",
                format!("invalid HTTP header value for `{name_trimmed}`"),
            )
        })?;
        parsed_headers.push((name, value));
    }

    let client = build_http_client(ctx.cli_version, DEFAULT_HTTP_TIMEOUT)?;
    let auth = resolve_auth(ctx, None, args.gateway_url.as_deref(), true, &client).await?;
    let bearer_token = auth.expose_token();

    let mut secret_refs: Vec<&str> = Vec::with_capacity(sensitive_values.len() + 1);
    secret_refs.push(bearer_token);
    for val in &sensitive_values {
        secret_refs.push(val.as_str());
    }

    let url = format!("{}{normalized_path}", auth.gateway_url);
    let mut req = client
        .request(method, &url)
        .header("Authorization", format!("Bearer {bearer_token}"))
        .header("traceparent", generate_traceparent());

    for (name, value) in parsed_headers {
        req = req.header(name, value);
    }

    if let Some(body) = body_bytes {
        if !has_content_type && serde_json::from_slice::<serde_json::Value>(&body).is_ok() {
            req = req.header("Content-Type", "application/json");
        }
        req = req.body(body);
    }

    let resp = req
        .send()
        .await
        .map_err(|err| map_transport_error(&err, &secret_refs))?;

    let status = resp.status();
    let resp_bytes = resp
        .bytes()
        .await
        .map_err(|err| map_transport_error(&err, &secret_refs))?;

    if !status.is_success() {
        let body_text = String::from_utf8_lossy(&resp_bytes);
        return Err(parse_gateway_http_error(status, &body_text, &secret_refs));
    }

    if args.quiet {
        return Ok(CommandOutcome::ok());
    }

    match ctx.output {
        OutputMode::Json => {
            if resp_bytes.is_empty() {
                let _ = write_json(stdout, &serde_json::json!({ "status": status.as_u16() }));
            } else if let Ok(json_val) = serde_json::from_slice::<serde_json::Value>(&resp_bytes) {
                let _ = write_json(stdout, &json_val);
            } else {
                let text = redact_secrets(&String::from_utf8_lossy(&resp_bytes), &secret_refs);
                let _ = write_json(
                    stdout,
                    &serde_json::json!({
                        "status": status.as_u16(),
                        "body": text,
                    }),
                );
            }
        }
        OutputMode::Human => {
            if !resp_bytes.is_empty() {
                let _ = stdout.write_all(&resp_bytes);
                if !resp_bytes.ends_with(b"\n") {
                    let _ = stdout.write_all(b"\n");
                }
                let _ = stdout.flush();
            }
        }
    }

    Ok(CommandOutcome::ok())
}

fn normalize_api_path(raw: &str) -> Result<String, CloudClientError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CloudClientError::invalid_input(
            "invalid_api_path",
            "API path must not be empty",
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || trimmed.starts_with("//")
        || trimmed.contains("://")
    {
        return Err(CloudClientError::invalid_input(
            "external_url_refused",
            "pass a relative API path (for example `/v1/recipes/my-recipe/versions`), not a full URL; use `--url` or `GOODFETCH_URL` to target a different gateway",
        ));
    }
    if trimmed.starts_with('/') {
        Ok(trimmed.to_owned())
    } else {
        Ok(format!("/{trimmed}"))
    }
}
