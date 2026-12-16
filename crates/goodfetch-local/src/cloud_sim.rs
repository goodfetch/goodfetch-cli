use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use goodfetch_core::paths::write_atomic;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, oneshot};
use uuid::Uuid;

/// Errors starting or operating the local `--cloud-sim` loopback server.
#[derive(Debug, Error)]
pub enum CloudSimError {
    #[error("failed to bind loopback --cloud-sim listener on 127.0.0.1:0: {0}")]
    Bind(#[source] io::Error),
    #[error("failed to generate ephemeral --cloud-sim Run token: {0}")]
    Entropy(String),
    #[error("failed to initialize --cloud-sim storage directory `{path}`: {source}")]
    StorageInit {
        path: String,
        #[source]
        source: io::Error,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct QueueRequestRecord {
    id: String,
    url: String,
    unique_key: String,
    #[serde(default = "default_method")]
    method: String,
    #[serde(default)]
    user_data: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    handled_at: Option<String>,
}

fn default_method() -> String {
    "GET".to_owned()
}

#[derive(Default)]
struct QueueIndex {
    order: Vec<String>,
    by_unique_key: HashMap<String, String>,
    records: HashMap<String, QueueRequestRecord>,
}

struct SimState {
    storage_dir: PathBuf,
    run_token: SecretString,
    events_tx: broadcast::Sender<String>,
    ephemeral_inputs: Mutex<BTreeMap<String, Vec<u8>>>,
    dataset_counters: Mutex<HashMap<String, u64>>,
    queues: Mutex<HashMap<String, QueueIndex>>,
}

impl SimState {
    fn verify_token(&self, headers: &HeaderMap, query_token: Option<&str>) -> bool {
        let presented = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .or(query_token);
        let Some(candidate) = presented else {
            return false;
        };
        constant_time_eq(
            candidate.as_bytes(),
            self.run_token.expose_secret().as_bytes(),
        )
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_safe_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg.len() <= 128
        && seg != "."
        && seg != ".."
        && !seg.contains('/')
        && !seg.contains('\\')
        && !seg.contains('\0')
        && !seg.chars().any(char::is_control)
}

fn mint_ephemeral_run_token() -> Result<SecretString, CloudSimError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|err| CloudSimError::Entropy(err.to_string()))?;
    let mut token = String::with_capacity(4 + 32);
    token.push_str("gfr_");
    for byte in bytes {
        let _ = write!(&mut token, "{byte:02x}");
    }
    Ok(SecretString::from(token))
}

#[derive(Deserialize)]
struct AuthQuery {
    token: Option<String>,
    limit: Option<usize>,
}

/// Running local `--cloud-sim` HTTP + WebSocket server bound strictly to `127.0.0.1:<ephemeral>`.
pub struct CloudSimServer {
    addr: SocketAddr,
    state: Arc<SimState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl CloudSimServer {
    /// Starts a new `--cloud-sim` server bound strictly to `127.0.0.1:0` with a freshly minted
    /// ephemeral per-run Run token backed by `storage_dir`.
    pub async fn start(storage_dir: PathBuf) -> Result<Self, CloudSimError> {
        for sub in [
            storage_dir.join("datasets/default"),
            storage_dir.join("key_value_stores/default"),
            storage_dir.join("request_queues/default"),
        ] {
            fs::create_dir_all(&sub).map_err(|source| CloudSimError::StorageInit {
                path: sub.display().to_string(),
                source,
            })?;
        }

        let run_token = mint_ephemeral_run_token()?;
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(CloudSimError::Bind)?;
        let addr = listener.local_addr().map_err(CloudSimError::Bind)?;

        let (events_tx, _) = broadcast::channel(32);
        let state = Arc::new(SimState {
            storage_dir,
            run_token,
            events_tx,
            ephemeral_inputs: Mutex::new(BTreeMap::new()),
            dataset_counters: Mutex::new(HashMap::new()),
            queues: Mutex::new(HashMap::new()),
        });

        let app = Router::new()
            .route(
                "/v2/datasets/{id}/items",
                post(push_dataset_items).get(get_dataset_items),
            )
            .route(
                "/v2/key-value-stores/{id}/records/{key}",
                get(get_kvs_record)
                    .put(put_kvs_record)
                    .delete(delete_kvs_record),
            )
            .route("/v2/request-queues/{id}/requests", post(enqueue_request))
            .route("/v2/request-queues/{id}/head", get(get_queue_head))
            .route(
                "/v2/request-queues/{id}/requests/{req_id}",
                get(get_queue_request).put(update_queue_request),
            )
            .route("/v2/actor-runs/local/events", get(events_ws))
            .with_state(Arc::clone(&state));

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let server = axum::serve(listener, app).with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            });
            let _ = server.await;
        });

        Ok(Self {
            addr,
            state,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        })
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    pub fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    pub fn events_ws_url(&self) -> String {
        format!(
            "ws://127.0.0.1:{}/v2/actor-runs/local/events",
            self.addr.port()
        )
    }

    pub fn run_token(&self) -> &SecretString {
        &self.state.run_token
    }

    /// Registers an in-memory ephemeral input record under `key` (for `--input` / `--input-file`)
    /// so it is served via KVS without ever overwriting saved `./storage/.../INPUT.json`.
    pub fn register_ephemeral_input(&self, key: impl Into<String>, body: Vec<u8>) {
        if let Ok(mut guard) = self.state.ephemeral_inputs.lock() {
            guard.insert(key.into(), body);
        }
    }

    /// Broadcasts a `persistState` event to all connected WebSocket clients (for graceful-stop rehearsal).
    pub fn trigger_persist_state(&self, is_migrating: bool) {
        let payload = json!({
            "eventType": "persistState",
            "eventData": {
                "isMigrating": is_migrating
            }
        });
        let _ = self.state.events_tx.send(payload.to_string());
    }

    /// Shuts down the loopback server cleanly.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for CloudSimServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

fn unauthorized_response() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        axum::Json(json!({
            "error": {
                "type": "unauthorized",
                "message": "Missing or invalid ephemeral Run token."
            }
        })),
    )
        .into_response()
}

fn bad_request_response(msg: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        axum::Json(json!({
            "error": {
                "type": "invalid_request",
                "message": msg
            }
        })),
    )
        .into_response()
}

async fn push_dataset_items(
    State(state): State<Arc<SimState>>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<AuthQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !state.verify_token(&headers, query.token.as_deref()) {
        return unauthorized_response();
    }
    if !is_safe_segment(&id) {
        return bad_request_response("Invalid dataset identifier.");
    }
    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => return bad_request_response(&format!("Body must be valid JSON: {err}")),
    };
    let items: Vec<Value> = match parsed {
        Value::Array(arr) => arr,
        Value::Object(_) => vec![parsed],
        _ => return bad_request_response("Dataset items must be a JSON object or array."),
    };

    let ds_dir = state.storage_dir.join("datasets").join(&id);
    if let Err(err) = fs::create_dir_all(&ds_dir) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            axum::Json(json!({"error": {"message": err.to_string()}})),
        )
            .into_response();
    }

    let start_seq = {
        let Ok(mut counters) = state.dataset_counters.lock() else {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        let entry = counters
            .entry(id.clone())
            .or_insert_with(|| next_dataset_sequence(&ds_dir));
        let start = *entry;
        *entry += items.len() as u64;
        start
    };

    for (offset, item) in items.iter().enumerate() {
        let seq = start_seq + (offset as u64);
        let file_path = ds_dir.join(format!("{seq:09}.json"));
        let Ok(encoded) = serde_json::to_vec_pretty(item) else {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        if let Err(err) = write_atomic(&file_path, &encoded, false) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                axum::Json(json!({"error": {"message": err.to_string()}})),
            )
                .into_response();
        }
    }

    (
        StatusCode::CREATED,
        axum::Json(json!({ "data": { "count": items.len() } })),
    )
        .into_response()
}

fn next_dataset_sequence(ds_dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(ds_dir) else {
        return 1;
    };
    let mut max_seq = 0u64;
    for entry in entries.flatten() {
        let name = entry.file_name();
        if let Some(stem) = name.to_str().and_then(|s| s.strip_suffix(".json"))
            && let Ok(n) = stem.parse::<u64>()
        {
            max_seq = max_seq.max(n);
        }
    }
    max_seq + 1
}

async fn get_dataset_items(
    State(state): State<Arc<SimState>>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<AuthQuery>,
    headers: HeaderMap,
) -> Response {
    if !state.verify_token(&headers, query.token.as_deref()) {
        return unauthorized_response();
    }
    if !is_safe_segment(&id) {
        return bad_request_response("Invalid dataset identifier.");
    }
    let ds_dir = state.storage_dir.join("datasets").join(&id);
    let mut items = Vec::new();
    if let Ok(read_dir) = fs::read_dir(&ds_dir) {
        let mut paths: Vec<PathBuf> = read_dir
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
            .collect();
        paths.sort();
        for path in paths {
            if let Ok(bytes) = fs::read(&path)
                && let Ok(val) = serde_json::from_slice::<Value>(&bytes)
            {
                items.push(val);
            }
        }
    }
    (StatusCode::OK, axum::Json(Value::Array(items))).into_response()
}

fn resolve_kvs_read_path(store_dir: &Path, key: &str) -> Option<PathBuf> {
    let direct = store_dir.join(key);
    if direct.is_file() {
        return Some(direct);
    }
    if !key.contains('.') {
        let with_json = store_dir.join(format!("{key}.json"));
        if with_json.is_file() {
            return Some(with_json);
        }
    }
    None
}

async fn get_kvs_record(
    State(state): State<Arc<SimState>>,
    AxumPath((id, key)): AxumPath<(String, String)>,
    Query(query): Query<AuthQuery>,
    headers: HeaderMap,
) -> Response {
    if !state.verify_token(&headers, query.token.as_deref()) {
        return unauthorized_response();
    }
    if !is_safe_segment(&id) || !is_safe_segment(&key) {
        return bad_request_response("Invalid key-value store or record key.");
    }

    if id == "default"
        && let Ok(ephemeral) = state.ephemeral_inputs.lock()
        && let Some(bytes) = ephemeral.get(&key)
    {
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            bytes.clone(),
        )
            .into_response();
    }

    let store_dir = state.storage_dir.join("key_value_stores").join(&id);
    let Some(path) = resolve_kvs_read_path(&store_dir, &key) else {
        return (
            StatusCode::NOT_FOUND,
            axum::Json(json!({"error": {"type": "record_not_found"}})),
        )
            .into_response();
    };
    match fs::read(&path) {
        Ok(bytes) => {
            let ct = if path.extension().and_then(|e| e.to_str()) == Some("json")
                || serde_json::from_slice::<Value>(&bytes).is_ok()
            {
                "application/json"
            } else {
                "application/octet-stream"
            };
            (StatusCode::OK, [(header::CONTENT_TYPE, ct)], bytes).into_response()
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            axum::Json(json!({"error": {"message": err.to_string()}})),
        )
            .into_response(),
    }
}

async fn put_kvs_record(
    State(state): State<Arc<SimState>>,
    AxumPath((id, key)): AxumPath<(String, String)>,
    Query(query): Query<AuthQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !state.verify_token(&headers, query.token.as_deref()) {
        return unauthorized_response();
    }
    if !is_safe_segment(&id) || !is_safe_segment(&key) {
        return bad_request_response("Invalid key-value store or record key.");
    }
    let store_dir = state.storage_dir.join("key_value_stores").join(&id);
    if let Err(err) = fs::create_dir_all(&store_dir) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            axum::Json(json!({"error": {"message": err.to_string()}})),
        )
            .into_response();
    }
    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.contains("json"));
    let filename = if !key.contains('.') && is_json {
        format!("{key}.json")
    } else {
        key
    };
    let target = store_dir.join(filename);
    if let Err(err) = write_atomic(&target, &body, false) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            axum::Json(json!({"error": {"message": err.to_string()}})),
        )
            .into_response();
    }
    StatusCode::CREATED.into_response()
}

async fn delete_kvs_record(
    State(state): State<Arc<SimState>>,
    AxumPath((id, key)): AxumPath<(String, String)>,
    Query(query): Query<AuthQuery>,
    headers: HeaderMap,
) -> Response {
    if !state.verify_token(&headers, query.token.as_deref()) {
        return unauthorized_response();
    }
    if !is_safe_segment(&id) || !is_safe_segment(&key) {
        return bad_request_response("Invalid key-value store or record key.");
    }
    let store_dir = state.storage_dir.join("key_value_stores").join(&id);
    if let Some(path) = resolve_kvs_read_path(&store_dir, &key) {
        let _ = fs::remove_file(path);
    }
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EnqueuePayload {
    url: String,
    unique_key: Option<String>,
    method: Option<String>,
    user_data: Option<Value>,
}

async fn enqueue_request(
    State(state): State<Arc<SimState>>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<AuthQuery>,
    headers: HeaderMap,
    axum::Json(payload): axum::Json<EnqueuePayload>,
) -> Response {
    if !state.verify_token(&headers, query.token.as_deref()) {
        return unauthorized_response();
    }
    if !is_safe_segment(&id) {
        return bad_request_response("Invalid request queue identifier.");
    }

    let unique_key = payload.unique_key.unwrap_or_else(|| payload.url.clone());

    let (record, was_present, was_handled) = {
        let Ok(mut queues) = state.queues.lock() else {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        let queue = queues.entry(id.clone()).or_default();
        if let Some(existing_id) = queue.by_unique_key.get(&unique_key).cloned() {
            if let Some(existing) = queue.records.get(&existing_id) {
                (existing.clone(), true, existing.handled_at.is_some())
            } else {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        } else {
            let req_id = Uuid::new_v4().simple().to_string();
            let rec = QueueRequestRecord {
                id: req_id.clone(),
                url: payload.url,
                unique_key: unique_key.clone(),
                method: payload.method.unwrap_or_else(default_method),
                user_data: payload.user_data.unwrap_or_else(|| json!({})),
                handled_at: None,
            };
            queue.order.push(req_id.clone());
            queue.by_unique_key.insert(unique_key, req_id.clone());
            queue.records.insert(req_id, rec.clone());
            (rec, false, false)
        }
    };

    if !was_present {
        let q_dir = state.storage_dir.join("request_queues").join(&id);
        let _ = fs::create_dir_all(&q_dir);
        if let Ok(bytes) = serde_json::to_vec_pretty(&record) {
            let _ = write_atomic(&q_dir.join(format!("{}.json", record.id)), &bytes, false);
        }
    }

    (
        StatusCode::CREATED,
        axum::Json(json!({
            "data": {
                "requestId": record.id,
                "wasAlreadyPresent": was_present,
                "wasAlreadyHandled": was_handled
            }
        })),
    )
        .into_response()
}

async fn get_queue_head(
    State(state): State<Arc<SimState>>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<AuthQuery>,
    headers: HeaderMap,
) -> Response {
    if !state.verify_token(&headers, query.token.as_deref()) {
        return unauthorized_response();
    }
    if !is_safe_segment(&id) {
        return bad_request_response("Invalid request queue identifier.");
    }
    let limit = query.limit.unwrap_or(100);
    let items: Vec<QueueRequestRecord> = {
        let Ok(queues) = state.queues.lock() else {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        match queues.get(&id) {
            Some(q) => q
                .order
                .iter()
                .filter_map(|req_id| q.records.get(req_id))
                .filter(|r| r.handled_at.is_none())
                .take(limit)
                .cloned()
                .collect(),
            None => Vec::new(),
        }
    };
    (
        StatusCode::OK,
        axum::Json(json!({ "data": { "items": items } })),
    )
        .into_response()
}

async fn get_queue_request(
    State(state): State<Arc<SimState>>,
    AxumPath((id, req_id)): AxumPath<(String, String)>,
    Query(query): Query<AuthQuery>,
    headers: HeaderMap,
) -> Response {
    if !state.verify_token(&headers, query.token.as_deref()) {
        return unauthorized_response();
    }
    if !is_safe_segment(&id) || !is_safe_segment(&req_id) {
        return bad_request_response("Invalid request queue or request identifier.");
    }
    let found = {
        let Ok(queues) = state.queues.lock() else {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        queues
            .get(&id)
            .and_then(|q| q.records.get(&req_id))
            .cloned()
    };
    match found {
        Some(rec) => (StatusCode::OK, axum::Json(json!({ "data": rec }))).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateRequestPayload {
    handled_at: Option<String>,
    user_data: Option<Value>,
}

async fn update_queue_request(
    State(state): State<Arc<SimState>>,
    AxumPath((id, req_id)): AxumPath<(String, String)>,
    Query(query): Query<AuthQuery>,
    headers: HeaderMap,
    axum::Json(payload): axum::Json<UpdateRequestPayload>,
) -> Response {
    if !state.verify_token(&headers, query.token.as_deref()) {
        return unauthorized_response();
    }
    if !is_safe_segment(&id) || !is_safe_segment(&req_id) {
        return bad_request_response("Invalid request queue or request identifier.");
    }

    let updated = {
        let Ok(mut queues) = state.queues.lock() else {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        let Some(q) = queues.get_mut(&id) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let Some(rec) = q.records.get_mut(&req_id) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        if let Some(handled) = payload.handled_at {
            rec.handled_at = Some(handled);
        }
        if let Some(ud) = payload.user_data {
            rec.user_data = ud;
        }
        rec.clone()
    };

    let q_dir = state.storage_dir.join("request_queues").join(&id);
    if let Ok(bytes) = serde_json::to_vec_pretty(&updated) {
        let _ = write_atomic(&q_dir.join(format!("{}.json", updated.id)), &bytes, false);
    }

    (StatusCode::OK, axum::Json(json!({ "data": updated }))).into_response()
}

async fn events_ws(
    State(state): State<Arc<SimState>>,
    Query(query): Query<AuthQuery>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    if !state.verify_token(&headers, query.token.as_deref()) {
        return unauthorized_response();
    }
    // Subscribe BEFORE completing the upgrade so events broadcast right after connect are never missed.
    let rx = state.events_tx.subscribe();
    ws.on_upgrade(move |socket| handle_events_socket(socket, rx))
}

async fn handle_events_socket(mut socket: WebSocket, mut rx: broadcast::Receiver<String>) {
    let mut heartbeat = tokio::time::interval(std::time::Duration::from_secs(60));
    heartbeat.tick().await; // consume immediate first tick

    loop {
        tokio::select! {
            recv = rx.recv() => {
                match recv {
                    Ok(msg) => {
                        if socket.send(Message::Text(msg.into())).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                }
            }
            _ = heartbeat.tick() => {
                let periodic = json!({
                    "eventType": "persistState",
                    "eventData": { "isMigrating": false }
                });
                if socket.send(Message::Text(periodic.to_string().into())).await.is_err() {
                    break;
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(Message::Ping(payload))) => {
                        let _ = socket.send(Message::Pong(payload)).await;
                    }
                    Some(Ok(_)) => {}
                    Some(Err(_)) => break,
                }
            }
        }
    }
}
