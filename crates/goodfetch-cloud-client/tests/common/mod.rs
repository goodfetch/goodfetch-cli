use std::collections::HashMap;

use goodfetch_core::{CliContext, ConfigPaths, CredentialStoreMode, OutputMode};
use secrecy::SecretString;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const VALID_TOKEN_A: &str = "gft_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcd0omAup";

pub struct CapturedHttpRequest {
    pub method: String,
    pub target: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

pub async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Option<CapturedHttpRequest> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let req_line = lines.next()?;
    let mut req_parts = req_line.split_whitespace();
    let method = req_parts.next()?.to_owned();
    let target = req_parts.next()?.to_owned();

    let mut headers = HashMap::new();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if key == "content-length" {
                content_len = val.parse::<usize>().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }

    let body_start = header_end + 4;
    let target_len = body_start.saturating_add(content_len);
    while buf.len() < target_len {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body_end = target_len.min(buf.len());
    let body = buf[body_start..body_end].to_vec();
    Some(CapturedHttpRequest {
        method,
        target,
        headers,
        body,
    })
}

pub async fn write_http_response(
    stream: &mut tokio::net::TcpStream,
    status: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) {
    let mut resp = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        resp.push_str(&format!("{k}: {v}\r\n"));
    }
    resp.push_str("\r\n");
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.write_all(body).await;
}

pub fn make_ctx(
    dir: &TempDir,
    output: OutputMode,
    store: CredentialStoreMode,
    profile: Option<&str>,
    token: Option<&str>,
) -> CliContext {
    CliContext::new(
        ConfigPaths::from_dir(dir.path()),
        output,
        store,
        None,
        profile.map(str::to_owned),
        token.map(|t| SecretString::from(t.to_owned())),
        "0.1.0-test",
    )
}
