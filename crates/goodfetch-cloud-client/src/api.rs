use std::borrow::Cow;
use std::fs;
use std::io::{self, Read, Write};
use std::path::PathBuf;

use clap::Args;
use goodfetch_core::output::{write_error, write_json};
use goodfetch_core::{CliContext, CommandOutcome, OutputMode};
use reqwest::Method;
use reqwest::header::{HeaderName, HeaderValue};
use secrecy::{ExposeSecret, SecretString};
use serde::de::IgnoredAny;

use crate::http::{
    CloudClientError, DEFAULT_HTTP_TIMEOUT, MAX_API_JSON_RESPONSE_BYTES, MAX_API_RESPONSE_BYTES,
    build_http_client, generate_traceparent, map_transport_error, parse_gateway_http_error,
    read_bounded_bytes, resolve_auth,
};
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
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    dispatch_api_with_io(args, ctx, &mut stdout, &mut stderr).await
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
            Some(read_bounded_input(
                io::stdin(),
                MAX_API_INPUT_BYTES,
                "stdin",
            )?)
        } else {
            let file = fs::File::open(input_path).map_err(|err| {
                if err.kind() == io::ErrorKind::NotFound {
                    CloudClientError::not_found(
                        "input_not_found",
                        format!("input file `{}` was not found: {err}", input_path.display()),
                    )
                } else {
                    CloudClientError::general(
                        "input_read_error",
                        format!("failed to open `{}`: {err}", input_path.display()),
                    )
                }
            })?;
            Some(read_bounded_input(
                file,
                MAX_API_INPUT_BYTES,
                &input_path.display().to_string(),
            )?)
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
    let mut sensitive_values: Vec<SecretString> = Vec::new();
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
        if name_trimmed.eq_ignore_ascii_case("authorization")
            || name_trimmed.eq_ignore_ascii_case("proxy-authorization")
        {
            return Err(CloudClientError::invalid_input(
                "authorization_header_refused",
                "custom `Authorization` and `Proxy-Authorization` headers are refused; `goodfetch api` authenticates automatically with your active profile or `--token`",
            ));
        }
        if name_trimmed.eq_ignore_ascii_case("content-type") {
            has_content_type = true;
        }
        let lower_name = name_trimmed.to_ascii_lowercase();
        if (lower_name.contains("token")
            || lower_name.contains("secret")
            || lower_name.contains("cookie")
            || lower_name.contains("key")
            || lower_name.contains("auth")
            || lower_name.contains("pass"))
            && !value_trimmed.is_empty()
        {
            sensitive_values.push(SecretString::from(value_trimmed));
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
        secret_refs.push(val.expose_secret());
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
        if !has_content_type && serde_json::from_slice::<IgnoredAny>(&body).is_ok() {
            req = req.header("Content-Type", "application/json");
        }
        req = req.body(body);
    }

    let resp = req
        .send()
        .await
        .map_err(|err| map_transport_error(&err, &secret_refs))?;

    let status = resp.status();
    let max_response_bytes = if status.is_success() {
        MAX_API_RESPONSE_BYTES
    } else {
        MAX_API_JSON_RESPONSE_BYTES
    };
    let resp_bytes =
        read_bounded_bytes(resp, max_response_bytes, "response_too_large", &secret_refs).await?;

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
            } else if let Ok(mut json_val) =
                serde_json::from_slice::<serde_json::Value>(&resp_bytes)
            {
                redact_json_value(&mut json_val, &secret_refs);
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
                if let Ok(text) = std::str::from_utf8(&resp_bytes) {
                    let scrubbed = redact_secrets(text, &secret_refs);
                    let _ = stdout.write_all(scrubbed.as_bytes());
                    if !scrubbed.ends_with('\n') {
                        let _ = stdout.write_all(b"\n");
                    }
                } else {
                    let output = redact_binary_bytes(&resp_bytes, &secret_refs);
                    let _ = stdout.write_all(&output);
                }
                let _ = stdout.flush();
            }
        }
    }

    Ok(CommandOutcome::ok())
}

fn read_bounded_input<R: Read>(
    reader: R,
    max_bytes: u64,
    label: &str,
) -> Result<Vec<u8>, CloudClientError> {
    let mut buf = Vec::new();
    reader
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| {
            CloudClientError::general(
                "input_read_error",
                format!("failed to read request body from `{label}`: {err}"),
            )
        })?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(CloudClientError::invalid_input(
            "body_too_large",
            format!("request body exceeds {max_bytes} bytes"),
        ));
    }
    Ok(buf)
}

fn redact_json_value(value: &mut serde_json::Value, secrets: &[&str]) {
    match value {
        serde_json::Value::String(s) => {
            *s = redact_secrets(s, secrets);
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_json_value(item, secrets);
            }
        }
        serde_json::Value::Object(map) => {
            let needs_key_redaction = map.keys().any(|k| redact_secrets(k, secrets) != *k);
            if needs_key_redaction {
                let old = std::mem::take(map);
                for (k, mut v) in old {
                    redact_json_value(&mut v, secrets);
                    map.insert(redact_secrets(&k, secrets), v);
                }
            } else {
                for val in map.values_mut() {
                    redact_json_value(val, secrets);
                }
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

fn redact_binary_bytes<'a>(bytes: &'a [u8], secrets: &[&str]) -> Cow<'a, [u8]> {
    let active_needles: Vec<&[u8]> = secrets
        .iter()
        .filter(|s| !s.is_empty())
        .map(|s| s.as_bytes())
        .collect();
    if active_needles.is_empty() {
        return Cow::Borrowed(bytes);
    }
    let has_any = active_needles
        .iter()
        .any(|needle| bytes.windows(needle.len()).any(|w| w == *needle));
    if !has_any {
        return Cow::Borrowed(bytes);
    }
    let mut current = bytes.to_vec();
    for needle in active_needles {
        let mut next = Vec::with_capacity(current.len());
        let mut i = 0;
        while i < current.len() {
            if current[i..].starts_with(needle) {
                next.extend_from_slice(b"[REDACTED]");
                i += needle.len();
            } else {
                next.push(current[i]);
                i += 1;
            }
        }
        current = next;
    }
    Cow::Owned(current)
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
            "pass a relative API path (for example `/v1/recipes/my-recipe/versions`), not a full URL; use `--url` or `GOODFETCH_CLOUD_URL` to target a different gateway",
        ));
    }
    if trimmed.starts_with('/') {
        Ok(trimmed.to_owned())
    } else {
        Ok(format!("/{trimmed}"))
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use goodfetch_core::ExitCode;

    use super::read_bounded_input;

    #[test]
    fn read_bounded_input_enforces_byte_cap_without_reading_unbounded_streams() {
        let exact = read_bounded_input(Cursor::new(vec![b'a'; 16]), 16, "test")
            .expect("exact limit accepted");
        assert_eq!(exact.len(), 16);

        let err = read_bounded_input(Cursor::new(vec![b'b'; 17]), 16, "test")
            .expect_err("over limit rejected");
        assert_eq!(err.exit_code(), ExitCode::InvalidInput);
        assert_eq!(err.error_code(), "body_too_large");
    }
}
