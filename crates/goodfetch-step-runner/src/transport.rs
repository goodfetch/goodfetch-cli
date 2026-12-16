use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use futures_util::{SinkExt, StreamExt};
use goodfetch_protocol::catalog::{Form, Product};
use goodfetch_protocol::connection::{HelloParams, ProductVersion, Surface};
use goodfetch_protocol::download::{DownloadId, DownloadSaveAsParams, DownloadSaved};
use goodfetch_protocol::effect::{
    EffectCloseParams, EffectClosed, EffectOpenParams, EffectOpened, EffectOutcome,
};
use goodfetch_protocol::foxhound::crawl::{
    CrawlRequestHandleParams, CrawlStartParams, CrawlStarted,
};
use goodfetch_protocol::foxhound::dataset::CrawlRequestPushParams;
use goodfetch_protocol::foxhound::fetch::FetchTier;
use goodfetch_protocol::foxhound::frontier::{
    CrawlRequest, CrawlRequestEnqueueLinksParams, CrawlRequestEnqueueParams, CrawlRequestLinks,
    CrawlRequestLinksParams, HttpMethod, MatchedLink, Seed,
};
use goodfetch_protocol::foxhound::session_pool::{ProxyTier, ServingSession};
use goodfetch_protocol::jsonrpc::{Request, RequestId, Version};
use goodfetch_protocol::page::dialog::{
    DialogAcceptParams, DialogDismissParams, DialogHandleParams, PageOnDialogParams,
};
use goodfetch_protocol::page::events::{PageOnParams, ResponseBodyParams};
use goodfetch_protocol::page::functions::{LocatorScrollCollectParams, ScrollCollected};
use goodfetch_protocol::page::input::KeyboardPressParams;
use goodfetch_protocol::page::pause::{HumanPauseResult, PagePauseParams};
use goodfetch_protocol::page::read::{PageRead, PageReadParams, UnreadField, UnreadReason};
use goodfetch_protocol::page::recovery::{SessionLoginHandleParams, SessionOnLoginParams};
use goodfetch_protocol::page::request::PageRequestParams;
use goodfetch_protocol::page::session::{
    IdentitySaved, NewSessionPageParams, NewSessionParams, SaveIdentityParams, SessionClosed,
    SessionOpened, SessionParams,
};
use goodfetch_protocol::page::session_pages::{
    PageCloseParams, PagePopup, SessionOnParams, SessionPages,
};
use goodfetch_protocol::page::waits::{
    Counted, LocatorWaitForParams, WaitForCountParams, WaitForExchangeParams,
    WaitForLoadStateParams, WaitForUrlParams,
};
use goodfetch_protocol::page::{
    Acted, BodyHandle, ClickParams, FillParams, GotoParams, LocatorBool, LocatorQueryParams,
    PageBodyParams, PageDownload, PageId, PageOpened, PageResponse, PressParams, SessionId,
};
use goodfetch_protocol::run::{
    Lifecycle, RunFinishParams, RunId, RunStartParams, RunStarted, StartedAs,
};
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;

use crate::error::{FORBIDDEN_V1_METHODS, TransportError};

/// Boxed `Send` future used by the object-safe `ProtocolTransport` trait.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Enforces the v1 step-list native-ops boundary: page JS injection operations are refused.
pub fn assert_v1_method_allowed(method: &str) -> Result<(), TransportError> {
    if FORBIDDEN_V1_METHODS.contains(&method) {
        return Err(TransportError::ForbiddenMethod {
            method: method.to_owned(),
        });
    }
    Ok(())
}

/// Asynchronous engine notification or engine-to-client handler request.
#[derive(Debug, Clone)]
pub enum ProtocolEvent {
    PagePopup(PagePopup),
    SessionPage(PageOpened),
    PageDownload {
        download_id: Option<DownloadId>,
        event: PageDownload,
    },
    DialogHandle {
        request_id: RequestId,
        params: DialogHandleParams,
    },
    SessionLogin {
        request_id: RequestId,
        params: SessionLoginHandleParams,
    },
    CrawlRequestHandle {
        request_id: RequestId,
        params: Box<CrawlRequestHandleParams>,
    },
}

/// Lean transport abstraction over `goodfetch-protocol` JSON-RPC 2.0 wire exchanges.
pub trait ProtocolTransport: Send + Sync {
    fn call<'a>(
        &'a self,
        method: &'a str,
        params: Value,
    ) -> BoxFuture<'a, Result<Value, TransportError>>;

    fn poll_events<'a>(&'a self) -> BoxFuture<'a, Result<Vec<ProtocolEvent>, TransportError>>;

    fn reply_handler<'a>(
        &'a self,
        request_id: RequestId,
        result: Value,
    ) -> BoxFuture<'a, Result<(), TransportError>>;

    fn reply_handler_error<'a>(
        &'a self,
        request_id: RequestId,
        code: &'a str,
        message: &'a str,
    ) -> BoxFuture<'a, Result<(), TransportError>>;

    fn read_body_bytes<'a>(
        &'a self,
        handle: &'a BodyHandle,
    ) -> BoxFuture<'a, Result<Vec<u8>, TransportError>> {
        Box::pin(async move {
            let path = Path::new(&handle.path);
            if !handle.path.is_empty() && path.is_file() {
                return std::fs::read(path).map_err(|err| TransportError::Io(err.to_string()));
            }
            let params = serde_json::to_value(PageBodyParams {
                run_id: handle.run_id.clone(),
                body: handle.body.clone(),
            })
            .map_err(|err| TransportError::Codec {
                method: "page.body".to_owned(),
                reason: err.to_string(),
            })?;
            let resp = self.call("page.body", params).await?;
            if let Some(text) = resp.get("text").and_then(Value::as_str) {
                return Ok(text.as_bytes().to_vec());
            }
            if let Some(raw) = resp.get("body") {
                return serde_json::to_vec(raw).map_err(|err| TransportError::Codec {
                    method: "page.body".to_owned(),
                    reason: err.to_string(),
                });
            }
            Ok(Vec::new())
        })
    }
}

/// Typed `goodfetch-protocol` client enforcing strict v1 native-ops rules on every call.
pub struct ProtocolClient<'a, T: ProtocolTransport + ?Sized> {
    transport: &'a T,
}

impl<'a, T: ProtocolTransport + ?Sized> ProtocolClient<'a, T> {
    pub const fn new(transport: &'a T) -> Self {
        Self { transport }
    }

    /// Raw call guarded by `assert_v1_method_allowed`.
    pub async fn call_raw(&self, method: &str, params: Value) -> Result<Value, TransportError> {
        assert_v1_method_allowed(method)?;
        self.transport.call(method, params).await
    }

    async fn call_typed<P: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        params: &P,
    ) -> Result<R, TransportError> {
        assert_v1_method_allowed(method)?;
        let raw_params = serde_json::to_value(params).map_err(|err| TransportError::Codec {
            method: method.to_owned(),
            reason: err.to_string(),
        })?;
        let raw_result = self.transport.call(method, raw_params).await?;
        serde_json::from_value(raw_result).map_err(|err| TransportError::Codec {
            method: method.to_owned(),
            reason: err.to_string(),
        })
    }

    pub async fn poll_events(&self) -> Result<Vec<ProtocolEvent>, TransportError> {
        self.transport.poll_events().await
    }

    pub async fn reply_handler<R: Serialize>(
        &self,
        request_id: RequestId,
        result: &R,
    ) -> Result<(), TransportError> {
        let value = serde_json::to_value(result).map_err(|err| TransportError::Codec {
            method: "handler.reply".to_owned(),
            reason: err.to_string(),
        })?;
        self.transport.reply_handler(request_id, value).await
    }

    pub async fn reply_handler_error(
        &self,
        request_id: RequestId,
        code: &str,
        message: &str,
    ) -> Result<(), TransportError> {
        self.transport
            .reply_handler_error(request_id, code, message)
            .await
    }

    pub async fn read_body_bytes(&self, handle: &BodyHandle) -> Result<Vec<u8>, TransportError> {
        self.transport.read_body_bytes(handle).await
    }

    pub async fn hello(&self, params: &HelloParams) -> Result<Value, TransportError> {
        self.call_typed("hello", params).await
    }

    pub async fn run_start(&self, params: &RunStartParams) -> Result<RunStarted, TransportError> {
        self.call_typed("run.start", params).await
    }

    pub async fn run_finish(&self, params: &RunFinishParams) -> Result<Value, TransportError> {
        self.call_typed("run.finish", params).await
    }

    pub async fn run_new_session(
        &self,
        params: &NewSessionParams,
    ) -> Result<SessionOpened, TransportError> {
        self.call_typed("run.new_session", params).await
    }

    pub async fn session_close(
        &self,
        params: &SessionParams,
    ) -> Result<SessionClosed, TransportError> {
        self.call_typed("session.close", params).await
    }

    pub async fn session_new_page(
        &self,
        params: &NewSessionPageParams,
    ) -> Result<PageOpened, TransportError> {
        self.call_typed("session.new_page", params).await
    }

    pub async fn session_on(&self, params: &SessionOnParams) -> Result<Value, TransportError> {
        self.call_typed("session.on", params).await
    }

    pub async fn session_pages(
        &self,
        params: &SessionParams,
    ) -> Result<SessionPages, TransportError> {
        self.call_typed("session.pages", params).await
    }

    pub async fn session_on_login(
        &self,
        params: &SessionOnLoginParams,
    ) -> Result<Value, TransportError> {
        self.call_typed("session.on_login", params).await
    }

    pub async fn session_save_identity(
        &self,
        params: &SaveIdentityParams,
    ) -> Result<IdentitySaved, TransportError> {
        self.call_typed("session.save_identity", params).await
    }

    pub async fn page_goto(&self, params: &GotoParams) -> Result<PageResponse, TransportError> {
        self.call_typed("page.goto", params).await
    }

    pub async fn page_close(&self, params: &PageCloseParams) -> Result<Value, TransportError> {
        self.call_typed("page.close", params).await
    }

    pub async fn page_keyboard_press(
        &self,
        params: &KeyboardPressParams,
    ) -> Result<Acted, TransportError> {
        self.call_typed("page.keyboard.press", params).await
    }

    pub async fn page_on_dialog(
        &self,
        params: &PageOnDialogParams,
    ) -> Result<Value, TransportError> {
        self.call_typed("page.on_dialog", params).await
    }

    pub async fn dialog_accept(
        &self,
        params: &DialogAcceptParams,
    ) -> Result<Acted, TransportError> {
        self.call_typed("dialog.accept", params).await
    }

    pub async fn dialog_dismiss(
        &self,
        params: &DialogDismissParams,
    ) -> Result<Acted, TransportError> {
        self.call_typed("dialog.dismiss", params).await
    }

    pub async fn page_on(&self, params: &PageOnParams) -> Result<Value, TransportError> {
        self.call_typed("page.on", params).await
    }

    pub async fn download_save_as(
        &self,
        params: &DownloadSaveAsParams,
    ) -> Result<DownloadSaved, TransportError> {
        self.call_typed("download.save_as", params).await
    }

    pub async fn page_wait_for_url(
        &self,
        params: &WaitForUrlParams,
    ) -> Result<Value, TransportError> {
        self.call_typed("page.wait_for_url", params).await
    }

    pub async fn page_wait_for_response(
        &self,
        params: &WaitForExchangeParams,
    ) -> Result<PageResponse, TransportError> {
        self.call_typed("page.wait_for_response", params).await
    }

    pub async fn page_wait_for_load_state(
        &self,
        params: &WaitForLoadStateParams,
    ) -> Result<Value, TransportError> {
        self.call_typed("page.wait_for_load_state", params).await
    }

    pub async fn page_pause(
        &self,
        params: &PagePauseParams,
    ) -> Result<HumanPauseResult, TransportError> {
        self.call_typed("page.pause", params).await
    }

    pub async fn page_read(&self, params: &PageReadParams) -> Result<PageRead, TransportError> {
        self.call_typed("page.read", params).await
    }

    pub async fn page_request(
        &self,
        params: &PageRequestParams,
    ) -> Result<PageResponse, TransportError> {
        self.call_typed("page.request", params).await
    }

    pub async fn response_body(
        &self,
        params: &ResponseBodyParams,
    ) -> Result<BodyHandle, TransportError> {
        self.call_typed("response.body", params).await
    }

    pub async fn locator_click(&self, params: &ClickParams) -> Result<Acted, TransportError> {
        self.call_typed("locator.click", params).await
    }

    pub async fn locator_fill(&self, params: &FillParams) -> Result<Acted, TransportError> {
        self.call_typed("locator.fill", params).await
    }

    pub async fn locator_press(&self, params: &PressParams) -> Result<Acted, TransportError> {
        self.call_typed("locator.press", params).await
    }

    pub async fn locator_wait_for(
        &self,
        params: &LocatorWaitForParams,
    ) -> Result<Value, TransportError> {
        self.call_typed("locator.wait_for", params).await
    }

    pub async fn locator_wait_for_count(
        &self,
        params: &WaitForCountParams,
    ) -> Result<Counted, TransportError> {
        self.call_typed("locator.wait_for_count", params).await
    }

    pub async fn locator_is_visible(
        &self,
        params: &LocatorQueryParams,
    ) -> Result<LocatorBool, TransportError> {
        self.call_typed("locator.is_visible", params).await
    }

    pub async fn locator_count(
        &self,
        params: &LocatorQueryParams,
    ) -> Result<Counted, TransportError> {
        self.call_typed("locator.count", params).await
    }

    pub async fn locator_scroll_collect(
        &self,
        params: &LocatorScrollCollectParams,
    ) -> Result<ScrollCollected, TransportError> {
        self.call_typed("locator.scroll_collect", params).await
    }

    pub async fn effect_open(
        &self,
        params: &EffectOpenParams,
    ) -> Result<EffectOpened, TransportError> {
        self.call_typed("effect.open", params).await
    }

    pub async fn effect_close(
        &self,
        params: &EffectCloseParams,
    ) -> Result<EffectClosed, TransportError> {
        self.call_typed("effect.close", params).await
    }

    pub async fn crawl_start(
        &self,
        params: &CrawlStartParams,
    ) -> Result<CrawlStarted, TransportError> {
        self.call_typed("crawl.start", params).await
    }

    pub async fn crawl_request_push(
        &self,
        params: &CrawlRequestPushParams,
    ) -> Result<Value, TransportError> {
        self.call_typed("crawl_request.push", params).await
    }

    pub async fn crawl_request_enqueue(
        &self,
        params: &CrawlRequestEnqueueParams,
    ) -> Result<Value, TransportError> {
        self.call_typed("crawl_request.enqueue", params).await
    }

    pub async fn crawl_request_links(
        &self,
        params: &CrawlRequestLinksParams,
    ) -> Result<CrawlRequestLinks, TransportError> {
        self.call_typed("crawl_request.links", params).await
    }

    pub async fn crawl_request_enqueue_links(
        &self,
        params: &CrawlRequestEnqueueLinksParams,
    ) -> Result<Value, TransportError> {
        self.call_typed("crawl_request.enqueue_links", params).await
    }
}

/// Builds a standard `HelloParams` for the step runner targeting `product`.
pub fn build_hello_params(product: Product, token: Option<String>) -> HelloParams {
    let version = ProductVersion::parse(crate::error::STEP_RUNNER_VERSION).unwrap_or_else(|_| {
        match ProductVersion::parse("0.1.0") {
            Ok(v) => v,
            Err(_) => unreachable!("static semver 0.1.0 is valid"),
        }
    });
    HelloParams {
        form: Some(Form::Cli),
        token,
        needs: Some(product),
        ..HelloParams::new(Surface::Cli, version)
    }
}

type PendingMap = Arc<Mutex<HashMap<RequestId, oneshot::Sender<Result<Value, TransportError>>>>>;
type EventQueue = Arc<Mutex<VecDeque<ProtocolEvent>>>;

fn parse_incoming_frame(
    text: &str,
    pending: &PendingMap,
    events: &EventQueue,
) -> Result<(), TransportError> {
    let parsed: Value = serde_json::from_str(text).map_err(|err| TransportError::Codec {
        method: "jsonrpc".to_owned(),
        reason: err.to_string(),
    })?;
    let Some(obj) = parsed.as_object() else {
        return Ok(());
    };

    // Response to an outbound request (has `id` and either `result` or `error`, no `method`).
    if !obj.contains_key("method") && obj.contains_key("id") {
        let id: RequestId = serde_json::from_value(obj.get("id").cloned().unwrap_or(Value::Null))
            .map_err(|err| TransportError::Codec {
            method: "jsonrpc.id".to_owned(),
            reason: err.to_string(),
        })?;
        let tx = pending.lock().ok().and_then(|mut map| map.remove(&id));
        if let Some(sender) = tx {
            if let Some(err_val) = obj.get("error") {
                let code = err_val
                    .pointer("/data/code")
                    .and_then(Value::as_str)
                    .unwrap_or("protocol_error")
                    .to_owned();
                let message = err_val
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("engine protocol error")
                    .to_owned();
                let retryable = err_val
                    .pointer("/data/retryable")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let _ = sender.send(Err(TransportError::Protocol {
                    code,
                    message,
                    retryable,
                }));
            } else {
                let result = obj.get("result").cloned().unwrap_or(Value::Null);
                let _ = sender.send(Ok(result));
            }
        }
        return Ok(());
    }

    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Ok(());
    };
    let params = obj.get("params").cloned().unwrap_or(Value::Null);

    let maybe_event = if let Some(id_val) = obj.get("id") {
        let request_id: RequestId =
            serde_json::from_value(id_val.clone()).map_err(|err| TransportError::Codec {
                method: method.to_owned(),
                reason: err.to_string(),
            })?;
        match method {
            "dialog.handle" => serde_json::from_value::<DialogHandleParams>(params)
                .ok()
                .map(|p| ProtocolEvent::DialogHandle {
                    request_id,
                    params: p,
                }),
            "session.login" => serde_json::from_value::<SessionLoginHandleParams>(params)
                .ok()
                .map(|p| ProtocolEvent::SessionLogin {
                    request_id,
                    params: p,
                }),
            "crawl_request.handle" => serde_json::from_value::<CrawlRequestHandleParams>(params)
                .ok()
                .map(|p| ProtocolEvent::CrawlRequestHandle {
                    request_id,
                    params: Box::new(p),
                }),
            _ => None,
        }
    } else {
        match method {
            "page.popup" => serde_json::from_value::<PagePopup>(params)
                .ok()
                .map(ProtocolEvent::PagePopup),
            "session.page" => serde_json::from_value::<PageOpened>(params)
                .ok()
                .map(ProtocolEvent::SessionPage),
            "page.download" => {
                let download_id = params
                    .get("download_id")
                    .and_then(Value::as_str)
                    .map(|s| DownloadId(s.to_owned()));
                serde_json::from_value::<PageDownload>(params)
                    .ok()
                    .map(|event| ProtocolEvent::PageDownload { download_id, event })
            }
            _ => None,
        }
    };

    if let Some(ev) = maybe_event
        && let Ok(mut queue) = events.lock()
    {
        queue.push_back(ev);
    }
    Ok(())
}

/// Normalizes `http://`/`https://` URLs to `ws://`/`wss://` for engine WebSocket RPC connections.
pub fn normalize_ws_url(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix("http://") {
        format!("ws://{rest}")
    } else if let Some(rest) = raw.strip_prefix("https://") {
        format!("wss://{rest}")
    } else {
        raw.to_owned()
    }
}

/// Real WebSocket JSON-RPC 2.0 transport connecting to a Collie or Foxhound daemon endpoint.
pub struct WebSocketTransport {
    tx: mpsc::UnboundedSender<String>,
    pending: PendingMap,
    events: EventQueue,
    next_id: AtomicI64,
}

impl WebSocketTransport {
    /// Connects to `engine_url` (`ws://`, `wss://`, `http://`, or `https://`) with an optional
    /// Bearer token, then completes the `hello` handshake for `product`.
    pub async fn connect(
        engine_url: &str,
        token: Option<&SecretString>,
        product: Product,
    ) -> Result<Self, TransportError> {
        let ws_url = normalize_ws_url(engine_url);
        let mut req = ws_url
            .into_client_request()
            .map_err(|err| TransportError::Io(format!("invalid engine URL: {err}")))?;
        if let Some(secret) = token {
            let value = format!("Bearer {}", secret.expose_secret());
            let header = HeaderValue::from_str(&value)
                .map_err(|err| TransportError::Io(format!("invalid auth header: {err}")))?;
            req.headers_mut().insert("Authorization", header);
        }

        let (stream, _) = tokio_tungstenite::connect_async(req)
            .await
            .map_err(|err| TransportError::Io(format!("WebSocket connect failed: {err}")))?;
        let (mut writer, mut reader) = stream.split();

        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
        let events: EventQueue = Arc::new(Mutex::new(VecDeque::new()));

        tokio::spawn(async move {
            while let Some(frame) = rx.recv().await {
                if writer.send(WsMessage::Text(frame.into())).await.is_err() {
                    break;
                }
            }
        });

        let reader_pending = Arc::clone(&pending);
        let reader_events = Arc::clone(&events);
        tokio::spawn(async move {
            while let Some(Ok(msg)) = reader.next().await {
                if let WsMessage::Text(text) = msg {
                    let _ = parse_incoming_frame(text.as_str(), &reader_pending, &reader_events);
                }
            }
        });

        let transport = Self {
            tx,
            pending,
            events,
            next_id: AtomicI64::new(1),
        };

        let hello_params = build_hello_params(product, token.map(|s| s.expose_secret().to_owned()));
        let client = ProtocolClient::new(&transport);
        client.hello(&hello_params).await?;
        Ok(transport)
    }

    fn send_json_frame(&self, frame: &Value) -> Result<(), TransportError> {
        let encoded = serde_json::to_string(frame).map_err(|err| TransportError::Codec {
            method: "jsonrpc".to_owned(),
            reason: err.to_string(),
        })?;
        self.tx
            .send(encoded)
            .map_err(|err| TransportError::Io(format!("WebSocket send closed: {err}")))
    }
}

impl ProtocolTransport for WebSocketTransport {
    fn call<'a>(
        &'a self,
        method: &'a str,
        params: Value,
    ) -> BoxFuture<'a, Result<Value, TransportError>> {
        Box::pin(async move {
            assert_v1_method_allowed(method)?;
            let id = RequestId::Number(self.next_id.fetch_add(1, Ordering::Relaxed));
            let (resp_tx, resp_rx) = oneshot::channel();
            if let Ok(mut map) = self.pending.lock() {
                map.insert(id.clone(), resp_tx);
            }
            let req = Request {
                jsonrpc: Version,
                id: id.clone(),
                method: method.to_owned(),
                params: Some(params),
            };
            let req_val = serde_json::to_value(&req).map_err(|err| TransportError::Codec {
                method: method.to_owned(),
                reason: err.to_string(),
            })?;
            if let Err(err) = self.send_json_frame(&req_val) {
                if let Ok(mut map) = self.pending.lock() {
                    map.remove(&id);
                }
                return Err(err);
            }
            resp_rx.await.map_err(|_| {
                TransportError::Io("engine connection closed before reply".to_owned())
            })?
        })
    }

    fn poll_events<'a>(&'a self) -> BoxFuture<'a, Result<Vec<ProtocolEvent>, TransportError>> {
        Box::pin(async move {
            let mut out = Vec::new();
            if let Ok(mut queue) = self.events.lock() {
                while let Some(ev) = queue.pop_front() {
                    out.push(ev);
                }
            }
            Ok(out)
        })
    }

    fn reply_handler<'a>(
        &'a self,
        request_id: RequestId,
        result: Value,
    ) -> BoxFuture<'a, Result<(), TransportError>> {
        Box::pin(async move {
            let frame = json!({
                "jsonrpc": "2.0",
                "id": request_id,
                "result": result,
            });
            self.send_json_frame(&frame)
        })
    }

    fn reply_handler_error<'a>(
        &'a self,
        request_id: RequestId,
        code: &'a str,
        message: &'a str,
    ) -> BoxFuture<'a, Result<(), TransportError>> {
        Box::pin(async move {
            let frame = json!({
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {
                    "code": -32000,
                    "message": message,
                    "data": { "code": code }
                }
            });
            self.send_json_frame(&frame)
        })
    }
}

/// Newline-delimited JSON-RPC 2.0 transport over a spawned local engine binary's stdin/stdout.
pub struct StdioTransport {
    tx: mpsc::UnboundedSender<String>,
    pending: PendingMap,
    events: EventQueue,
    next_id: AtomicI64,
    child: AsyncMutex<Child>,
}

impl StdioTransport {
    /// Spawns `engine_bin` with `args`, connects newline-delimited JSON-RPC 2.0, and performs the
    /// `hello` handshake for `product`.
    pub async fn spawn(
        engine_bin: &Path,
        args: &[&str],
        product: Product,
    ) -> Result<Self, TransportError> {
        let mut child = Command::new(engine_bin)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .map_err(|err| {
                TransportError::Io(format!(
                    "failed to spawn engine binary `{}`: {err}",
                    engine_bin.display()
                ))
            })?;

        let Some(mut stdin) = child.stdin.take() else {
            return Err(TransportError::Io("engine stdin unavailable".to_owned()));
        };
        let Some(stdout) = child.stdout.take() else {
            return Err(TransportError::Io("engine stdout unavailable".to_owned()));
        };

        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
        let events: EventQueue = Arc::new(Mutex::new(VecDeque::new()));

        tokio::spawn(async move {
            while let Some(mut line) = rx.recv().await {
                line.push('\n');
                if stdin.write_all(line.as_bytes()).await.is_err() {
                    break;
                }
                let _ = stdin.flush().await;
            }
        });

        let reader_pending = Arc::clone(&pending);
        let reader_events = Arc::clone(&events);
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    let _ = parse_incoming_frame(trimmed, &reader_pending, &reader_events);
                }
            }
        });

        let transport = Self {
            tx,
            pending,
            events,
            next_id: AtomicI64::new(1),
            child: AsyncMutex::new(child),
        };

        let hello_params = build_hello_params(product, None);
        let client = ProtocolClient::new(&transport);
        client.hello(&hello_params).await?;
        Ok(transport)
    }

    pub async fn shutdown(&self) {
        let mut guard = self.child.lock().await;
        let _ = guard.kill().await;
    }

    fn send_json_frame(&self, frame: &Value) -> Result<(), TransportError> {
        let encoded = serde_json::to_string(frame).map_err(|err| TransportError::Codec {
            method: "jsonrpc".to_owned(),
            reason: err.to_string(),
        })?;
        self.tx
            .send(encoded)
            .map_err(|err| TransportError::Io(format!("stdio writer closed: {err}")))
    }
}

impl ProtocolTransport for StdioTransport {
    fn call<'a>(
        &'a self,
        method: &'a str,
        params: Value,
    ) -> BoxFuture<'a, Result<Value, TransportError>> {
        Box::pin(async move {
            assert_v1_method_allowed(method)?;
            let id = RequestId::Number(self.next_id.fetch_add(1, Ordering::Relaxed));
            let (resp_tx, resp_rx) = oneshot::channel();
            if let Ok(mut map) = self.pending.lock() {
                map.insert(id.clone(), resp_tx);
            }
            let req = Request {
                jsonrpc: Version,
                id: id.clone(),
                method: method.to_owned(),
                params: Some(params),
            };
            let req_val = serde_json::to_value(&req).map_err(|err| TransportError::Codec {
                method: method.to_owned(),
                reason: err.to_string(),
            })?;
            if let Err(err) = self.send_json_frame(&req_val) {
                if let Ok(mut map) = self.pending.lock() {
                    map.remove(&id);
                }
                return Err(err);
            }
            resp_rx
                .await
                .map_err(|_| TransportError::Io("engine stdio closed before reply".to_owned()))?
        })
    }

    fn poll_events<'a>(&'a self) -> BoxFuture<'a, Result<Vec<ProtocolEvent>, TransportError>> {
        Box::pin(async move {
            let mut out = Vec::new();
            if let Ok(mut queue) = self.events.lock() {
                while let Some(ev) = queue.pop_front() {
                    out.push(ev);
                }
            }
            Ok(out)
        })
    }

    fn reply_handler<'a>(
        &'a self,
        request_id: RequestId,
        result: Value,
    ) -> BoxFuture<'a, Result<(), TransportError>> {
        Box::pin(async move {
            let frame = json!({
                "jsonrpc": "2.0",
                "id": request_id,
                "result": result,
            });
            self.send_json_frame(&frame)
        })
    }

    fn reply_handler_error<'a>(
        &'a self,
        request_id: RequestId,
        code: &'a str,
        message: &'a str,
    ) -> BoxFuture<'a, Result<(), TransportError>> {
        Box::pin(async move {
            let frame = json!({
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {
                    "code": -32000,
                    "message": message,
                    "data": { "code": code }
                }
            });
            self.send_json_frame(&frame)
        })
    }
}

/// One recorded wire call observed by `MockProtocolTransport`.
#[derive(Debug, Clone, PartialEq)]
pub struct RecordedCall {
    pub method: String,
    pub params: Value,
}

#[derive(Debug, Default)]
struct MockState {
    calls: Vec<RecordedCall>,
    method_counts: BTreeMap<String, u64>,
    forbidden_attempts: u64,
    queued_responses: HashMap<String, VecDeque<Result<Value, TransportError>>>,
    events: VecDeque<ProtocolEvent>,
    handler_replies: Vec<(RequestId, Result<Value, String>)>,
    failing_selectors: HashSet<String>,
    hidden_selectors: HashSet<String>,
    locator_counts: HashMap<String, u64>,
    page_read_by_url: HashMap<String, VecDeque<PageRead>>,
    page_read_default: Option<PageRead>,
    page_request_bodies_by_url: HashMap<String, Vec<u8>>,
    body_bytes_by_id: HashMap<String, Vec<u8>>,
    links_by_url: HashMap<String, Vec<MatchedLink>>,
    effect_journal: HashMap<String, Option<Value>>,
    active_effects: HashMap<String, String>,
    open_pages: Vec<PageId>,
    current_url_by_page: HashMap<String, String>,
    next_seq: u64,
}

/// Deterministic, instrumented in-memory `ProtocolTransport` for unit tests and counted-work
/// benchmarks.
#[derive(Debug, Default)]
pub struct MockProtocolTransport {
    state: Mutex<MockState>,
}

impl MockProtocolTransport {
    pub fn new() -> Self {
        Self::default()
    }

    /// Queues a deterministic response or error for the next call to `method`.
    pub fn push_response(&self, method: &str, response: Result<Value, TransportError>) {
        if let Ok(mut guard) = self.state.lock() {
            guard
                .queued_responses
                .entry(method.to_owned())
                .or_default()
                .push_back(response);
        }
    }

    /// Enqueues an engine event or handler request to be returned by `poll_events`.
    pub fn push_event(&self, event: ProtocolEvent) {
        if let Ok(mut guard) = self.state.lock() {
            guard.events.push_back(event);
        }
    }

    /// Marks `selector` as missing (`target_not_found`) on `locator.*` calls so fallback ladders
    /// and Drift reporting can be exercised deterministically.
    pub fn fail_selector(&self, selector: &str) {
        if let Ok(mut guard) = self.state.lock() {
            guard.failing_selectors.insert(selector.to_owned());
        }
    }

    /// Marks `selector` as not visible on `locator.is_visible`.
    pub fn hide_selector(&self, selector: &str) {
        if let Ok(mut guard) = self.state.lock() {
            guard.hidden_selectors.insert(selector.to_owned());
        }
    }

    /// Overrides the count returned by `locator.count` for `selector`.
    pub fn set_locator_count(&self, selector: &str, count: u64) {
        if let Ok(mut guard) = self.state.lock() {
            guard.locator_counts.insert(selector.to_owned(), count);
        }
    }

    /// Scripts the `PageRead` result for a specific page URL.
    pub fn push_page_read_for_url(&self, url: &str, read: PageRead) {
        if let Ok(mut guard) = self.state.lock() {
            guard
                .page_read_by_url
                .entry(url.to_owned())
                .or_default()
                .push_back(read);
        }
    }

    /// Scripts a default `PageRead` returned when no URL-specific entry is queued.
    pub fn set_default_page_read(&self, read: PageRead) {
        if let Ok(mut guard) = self.state.lock() {
            guard.page_read_default = Some(read);
        }
    }

    /// Scripts the HTTP response body returned by `page.request` + `response.body` for `url`.
    pub fn set_page_request_json(&self, url: &str, body: &Value) {
        if let Ok(bytes) = serde_json::to_vec(body)
            && let Ok(mut guard) = self.state.lock()
        {
            guard
                .page_request_bodies_by_url
                .insert(url.to_owned(), bytes);
        }
    }

    /// Scripts the links returned by `crawl_request.links` for a page at `url`.
    pub fn set_links_for_url(&self, url: &str, links: Vec<MatchedLink>) {
        if let Ok(mut guard) = self.state.lock() {
            guard.links_by_url.insert(url.to_owned(), links);
        }
    }

    /// Pre-populates the in-memory Effect journal so restarts observe `EffectOpened::Journal`.
    pub fn seed_effect_journal(&self, key: &str, output: Option<Value>) {
        if let Ok(mut guard) = self.state.lock() {
            guard.effect_journal.insert(key.to_owned(), output);
        }
    }

    /// Returns a snapshot of every recorded wire call in order.
    pub fn calls(&self) -> Vec<RecordedCall> {
        self.state
            .lock()
            .map(|g| g.calls.clone())
            .unwrap_or_default()
    }

    /// Returns the total number of calls made to `method`.
    pub fn call_count(&self, method: &str) -> u64 {
        self.state
            .lock()
            .ok()
            .and_then(|g| g.method_counts.get(method).copied())
            .unwrap_or(0)
    }

    /// Returns a copy of per-method call counts.
    pub fn method_counts(&self) -> BTreeMap<String, u64> {
        self.state
            .lock()
            .map(|g| g.method_counts.clone())
            .unwrap_or_default()
    }

    /// Returns how many times a forbidden v1 method (`page.evaluate` etc.) was attempted.
    pub fn forbidden_attempts(&self) -> u64 {
        self.state.lock().map(|g| g.forbidden_attempts).unwrap_or(0)
    }

    /// Returns every `(request_id, reply)` sent back via `reply_handler`.
    pub fn handler_replies(&self) -> Vec<(RequestId, Result<Value, String>)> {
        self.state
            .lock()
            .map(|g| g.handler_replies.clone())
            .unwrap_or_default()
    }
}

fn next_id_num(state: &mut MockState) -> u64 {
    state.next_seq += 1;
    state.next_seq
}

fn mock_run_id(seq: u64) -> RunId {
    let raw = format!("run-{seq:04}");
    match RunId::parse(&raw) {
        Ok(id) => id,
        Err(_) => unreachable!("mock run id is valid"),
    }
}

fn mock_page_response(url: String, request_id: String) -> PageResponse {
    PageResponse {
        url,
        status: 200,
        status_text: "OK".to_owned(),
        headers: BTreeMap::new(),
        encoding: Some("utf-8".to_owned()),
        request_id,
        from_service_worker: false,
        redirect_chain: Vec::new(),
    }
}

fn selector_from_locator_value(val: &Value) -> String {
    if let Some(sel) = val.get("selector").and_then(Value::as_str)
        && !sel.is_empty()
    {
        return sel.to_owned();
    }
    if let Some(test_id) = val
        .pointer("/by/test_id")
        .and_then(|v| v.as_str().or_else(|| v.get("text").and_then(Value::as_str)))
    {
        return format!("test_id:{test_id}");
    }
    String::new()
}

fn default_mock_dispatch(
    state: &mut MockState,
    method: &str,
    params: &Value,
) -> Result<Value, TransportError> {
    if let Some(queue) = state.queued_responses.get_mut(method)
        && let Some(next) = queue.pop_front()
    {
        return next;
    }

    match method {
        "hello" => Ok(json!({ "ok": true })),
        "run.start" => {
            let seq = next_id_num(state);
            let run_id = params
                .get("run_id")
                .and_then(Value::as_str)
                .and_then(|s| RunId::parse(s).ok())
                .unwrap_or_else(|| mock_run_id(seq));
            let started = RunStarted {
                run_id,
                started_as: StartedAs::New,
                lifecycle: Lifecycle::Running,
                needs: Product::Collie,
            };
            serde_json::to_value(started).map_err(|err| TransportError::Codec {
                method: method.to_owned(),
                reason: err.to_string(),
            })
        }
        "run.finish" => Ok(json!({ "finished": true })),
        "run.new_session" => {
            let seq = next_id_num(state);
            let opened = SessionOpened {
                session_id: SessionId(format!("sess-{seq}")),
            };
            serde_json::to_value(opened).map_err(|err| TransportError::Codec {
                method: method.to_owned(),
                reason: err.to_string(),
            })
        }
        "session.close" => {
            serde_json::to_value(SessionClosed {}).map_err(|err| TransportError::Codec {
                method: method.to_owned(),
                reason: err.to_string(),
            })
        }
        "session.new_page" => {
            let seq = next_id_num(state);
            let session_id = params
                .get("session_id")
                .and_then(Value::as_str)
                .unwrap_or("sess-1")
                .to_owned();
            let page_id = PageId(format!("page-{seq}"));
            state.open_pages.push(page_id.clone());
            let opened = PageOpened {
                page_id,
                session_id: SessionId(session_id),
            };
            serde_json::to_value(opened).map_err(|err| TransportError::Codec {
                method: method.to_owned(),
                reason: err.to_string(),
            })
        }
        "session.on" | "session.on_login" | "page.on" | "page.on_dialog" => {
            Ok(json!({ "subscribed": true }))
        }
        "session.pages" => {
            let pages = SessionPages {
                pages: state.open_pages.clone(),
            };
            serde_json::to_value(pages).map_err(|err| TransportError::Codec {
                method: method.to_owned(),
                reason: err.to_string(),
            })
        }
        "session.save_identity" => {
            let name = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("default")
                .to_owned();
            serde_json::to_value(IdentitySaved { name }).map_err(|err| TransportError::Codec {
                method: method.to_owned(),
                reason: err.to_string(),
            })
        }
        "page.close" => {
            if let Some(pid) = params.get("page_id").and_then(Value::as_str) {
                state.open_pages.retain(|p| p.0 != pid);
            }
            Ok(json!({ "closed": true }))
        }
        "page.goto" => {
            let seq = next_id_num(state);
            let page_id = params
                .get("page_id")
                .and_then(Value::as_str)
                .unwrap_or("page-1")
                .to_owned();
            let url = params
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or("https://example.com/")
                .to_owned();
            state.current_url_by_page.insert(page_id, url.clone());
            let resp = mock_page_response(url, format!("req-{seq}"));
            serde_json::to_value(resp).map_err(|err| TransportError::Codec {
                method: method.to_owned(),
                reason: err.to_string(),
            })
        }
        "locator.click" | "locator.fill" | "locator.press" | "locator.wait_for" => {
            let locator = params.get("locator").unwrap_or(&Value::Null);
            let sel = selector_from_locator_value(locator);
            if state.failing_selectors.contains(&sel) {
                return Err(TransportError::protocol(
                    "target_not_found",
                    format!("selector `{sel}` matched no element"),
                    false,
                ));
            }
            serde_json::to_value(Acted {}).map_err(|err| TransportError::Codec {
                method: method.to_owned(),
                reason: err.to_string(),
            })
        }
        "locator.is_visible" => {
            let locator = params.get("locator").unwrap_or(&Value::Null);
            let sel = selector_from_locator_value(locator);
            let visible =
                !state.failing_selectors.contains(&sel) && !state.hidden_selectors.contains(&sel);
            serde_json::to_value(LocatorBool { value: visible }).map_err(|err| {
                TransportError::Codec {
                    method: method.to_owned(),
                    reason: err.to_string(),
                }
            })
        }
        "locator.count" | "locator.wait_for_count" => {
            let locator = params.get("locator").unwrap_or(&Value::Null);
            let sel = selector_from_locator_value(locator);
            let count = if state.failing_selectors.contains(&sel) {
                0
            } else {
                state.locator_counts.get(&sel).copied().unwrap_or(1)
            };
            serde_json::to_value(Counted { count }).map_err(|err| TransportError::Codec {
                method: method.to_owned(),
                reason: err.to_string(),
            })
        }
        "page.keyboard.press" | "dialog.accept" | "dialog.dismiss" => {
            serde_json::to_value(Acted {}).map_err(|err| TransportError::Codec {
                method: method.to_owned(),
                reason: err.to_string(),
            })
        }
        "page.wait_for_url" | "page.wait_for_load_state" => Ok(json!({ "ok": true })),
        "page.wait_for_response" => {
            let seq = next_id_num(state);
            let page_id = params
                .get("page_id")
                .and_then(Value::as_str)
                .unwrap_or("page-1");
            let url = state
                .current_url_by_page
                .get(page_id)
                .cloned()
                .unwrap_or_else(|| "https://example.com/api".to_owned());
            let resp = mock_page_response(url, format!("req-{seq}"));
            serde_json::to_value(resp).map_err(|err| TransportError::Codec {
                method: method.to_owned(),
                reason: err.to_string(),
            })
        }
        "page.pause" => {
            let res = HumanPauseResult {
                resolved_by: goodfetch_protocol::page::pause::PauseResolvedBy::Person,
                person: Some("operator".to_owned()),
                waited: 1,
            };
            serde_json::to_value(res).map_err(|err| TransportError::Codec {
                method: method.to_owned(),
                reason: err.to_string(),
            })
        }
        "download.save_as" => {
            let saved = DownloadSaved {
                size: 0,
                sha256: "0".repeat(64),
                written: true,
            };
            serde_json::to_value(saved).map_err(|err| TransportError::Codec {
                method: method.to_owned(),
                reason: err.to_string(),
            })
        }
        "locator.scroll_collect" => {
            let collected = ScrollCollected {
                rows: Vec::new(),
                ended: goodfetch_protocol::page::functions::ListEnded::EndOfList,
                declared: None,
            };
            serde_json::to_value(collected).map_err(|err| TransportError::Codec {
                method: method.to_owned(),
                reason: err.to_string(),
            })
        }
        "page.read" => {
            let page_id = params
                .get("page_id")
                .and_then(Value::as_str)
                .unwrap_or("page-1");
            let url = state
                .current_url_by_page
                .get(page_id)
                .cloned()
                .unwrap_or_default();
            if let Some(queue) = state.page_read_by_url.get_mut(&url)
                && let Some(read) = queue.pop_front()
            {
                return serde_json::to_value(read).map_err(|err| TransportError::Codec {
                    method: method.to_owned(),
                    reason: err.to_string(),
                });
            }
            if let Some(default_read) = state.page_read_default.clone() {
                return serde_json::to_value(default_read).map_err(|err| TransportError::Codec {
                    method: method.to_owned(),
                    reason: err.to_string(),
                });
            }
            // Synthesize values for requested fields unless ALL rungs fail.
            let mut values = Map::new();
            let mut unread = Vec::new();
            if let Some(fields) = params.get("fields").and_then(Value::as_object) {
                for (name, spec) in fields {
                    let all_selectors = extract_page_field_selectors(spec);
                    let any_ok = !all_selectors.is_empty()
                        && all_selectors
                            .iter()
                            .any(|s| !state.failing_selectors.contains(s));
                    if !any_ok && !all_selectors.is_empty() {
                        values.insert(name.clone(), Value::Null);
                        unread.push(UnreadField {
                            field: format!("/{name}"),
                            reason: UnreadReason::NoElement,
                            text: None,
                        });
                    } else if spec.get("list").is_some() {
                        values.insert(name.clone(), json!([format!("mock-{name}")]));
                    } else {
                        values.insert(name.clone(), Value::String(format!("mock-{name}")));
                    }
                }
            }
            serde_json::to_value(PageRead { values, unread }).map_err(|err| TransportError::Codec {
                method: method.to_owned(),
                reason: err.to_string(),
            })
        }
        "page.request" => {
            let seq = next_id_num(state);
            let url = params
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or("https://example.com/api")
                .to_owned();
            let req_id = format!("api-req-{seq}");
            if let Some(bytes) = state.page_request_bodies_by_url.get(&url).cloned() {
                state.body_bytes_by_id.insert(req_id.clone(), bytes);
            }
            let resp = mock_page_response(url, req_id);
            serde_json::to_value(resp).map_err(|err| TransportError::Codec {
                method: method.to_owned(),
                reason: err.to_string(),
            })
        }
        "response.body" => {
            let req_id = params
                .get("request_id")
                .and_then(Value::as_str)
                .unwrap_or("api-req-1")
                .to_owned();
            let size = state
                .body_bytes_by_id
                .get(&req_id)
                .map_or(0, |b| b.len() as u64);
            let body_hex = format!("{:064x}", next_id_num(state));
            if let Some(bytes) = state.body_bytes_by_id.get(&req_id).cloned() {
                state.body_bytes_by_id.insert(body_hex.clone(), bytes);
            }
            let handle = BodyHandle {
                run_id: mock_run_id(1),
                body: body_hex,
                path: String::new(),
                size,
            };
            serde_json::to_value(handle).map_err(|err| TransportError::Codec {
                method: method.to_owned(),
                reason: err.to_string(),
            })
        }
        "effect.open" => {
            let key = params
                .get("key")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let opened = if let Some(prev_out) = state.effect_journal.get(&key) {
                EffectOpened::Journal {
                    output: prev_out.clone(),
                    performed_at: SystemTime::UNIX_EPOCH,
                }
            } else {
                let seq = next_id_num(state);
                let entry = format!("entry-{seq}");
                state.active_effects.insert(entry.clone(), key);
                EffectOpened::Perform {
                    entry,
                    idempotency_key: format!("idem-{seq}"),
                }
            };
            serde_json::to_value(opened).map_err(|err| TransportError::Codec {
                method: method.to_owned(),
                reason: err.to_string(),
            })
        }
        "effect.close" => {
            let entry = params
                .get("entry")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let outcome: EffectOutcome =
                serde_json::from_value(params.get("outcome").cloned().unwrap_or(Value::Null))
                    .unwrap_or(EffectOutcome::Threw);
            let closed = match outcome {
                EffectOutcome::Returned { output } => {
                    if let Some(key) = state.active_effects.remove(&entry) {
                        state.effect_journal.insert(key, output);
                    }
                    EffectClosed::Done {
                        performed_at: SystemTime::UNIX_EPOCH,
                    }
                }
                EffectOutcome::Threw | EffectOutcome::CutShort => {
                    let _ = state.active_effects.remove(&entry);
                    EffectClosed::Dropped { sent: false }
                }
            };
            serde_json::to_value(closed).map_err(|err| TransportError::Codec {
                method: method.to_owned(),
                reason: err.to_string(),
            })
        }
        "crawl.start" => {
            let seq = next_id_num(state);
            let parsed: CrawlStartParams =
                serde_json::from_value(params.clone()).map_err(|err| TransportError::Codec {
                    method: method.to_owned(),
                    reason: err.to_string(),
                })?;
            let run_id = parsed
                .run_id
                .as_deref()
                .and_then(|s| RunId::parse(s).ok())
                .unwrap_or_else(|| mock_run_id(seq));
            for seed in parsed.seeds.iter() {
                if let Seed::Request(req_seed) = seed {
                    let item_seq = next_id_num(state);
                    let page_id = PageId(format!("crawl-page-{item_seq}"));
                    state
                        .current_url_by_page
                        .insert(page_id.0.clone(), req_seed.url.clone());
                    let handle = CrawlRequestHandleParams {
                        run_id: run_id.clone(),
                        crawl_request: CrawlRequest {
                            id: format!("cr-{item_seq}"),
                            url: req_seed.url.clone(),
                            label: req_seed.label.clone(),
                            payload: req_seed.payload.clone(),
                            depth: 0,
                            method: req_seed.method.clone(),
                            headers: req_seed.headers.clone(),
                            body: req_seed.body.clone(),
                        },
                        attempt: 1,
                        lease_epoch: 1,
                        session: ServingSession {
                            id: SessionId(format!("crawl-sess-{item_seq}")),
                            proxy_tier: ProxyTier::None,
                            revalidate: false,
                        },
                        tier: FetchTier::Browser,
                        page_id,
                        response: Some(mock_page_response(
                            req_seed.url.clone(),
                            format!("crawl-req-{item_seq}"),
                        )),
                    };
                    state.events.push_back(ProtocolEvent::CrawlRequestHandle {
                        request_id: RequestId::Number(item_seq as i64),
                        params: Box::new(handle),
                    });
                }
            }
            let started = CrawlStarted {
                started: RunStarted {
                    run_id,
                    started_as: StartedAs::New,
                    lifecycle: Lifecycle::Running,
                    needs: Product::Foxhound,
                },
                seeds: Vec::new(),
                partitions: Vec::new(),
            };
            serde_json::to_value(started).map_err(|err| TransportError::Codec {
                method: method.to_owned(),
                reason: err.to_string(),
            })
        }
        "crawl_request.push" => Ok(json!({ "pushed": true })),
        "crawl_request.enqueue" => {
            let run_id = params
                .get("run_id")
                .and_then(Value::as_str)
                .and_then(|s| RunId::parse(s).ok())
                .unwrap_or_else(|| mock_run_id(1));
            let url = params
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let label = params
                .get("label")
                .and_then(Value::as_str)
                .unwrap_or("page")
                .to_owned();
            let payload = params.get("payload").cloned();
            let item_seq = next_id_num(state);
            let page_id = PageId(format!("crawl-page-{item_seq}"));
            state
                .current_url_by_page
                .insert(page_id.0.clone(), url.clone());
            let handle = CrawlRequestHandleParams {
                run_id,
                crawl_request: CrawlRequest {
                    id: format!("cr-{item_seq}"),
                    url: url.clone(),
                    label,
                    payload,
                    depth: 1,
                    method: HttpMethod::get(),
                    headers: BTreeMap::new(),
                    body: None,
                },
                attempt: 1,
                lease_epoch: 1,
                session: ServingSession {
                    id: SessionId(format!("crawl-sess-{item_seq}")),
                    proxy_tier: ProxyTier::None,
                    revalidate: false,
                },
                tier: FetchTier::Browser,
                page_id,
                response: Some(mock_page_response(
                    url.clone(),
                    format!("crawl-req-{item_seq}"),
                )),
            };
            state.events.push_back(ProtocolEvent::CrawlRequestHandle {
                request_id: RequestId::Number(item_seq as i64),
                params: Box::new(handle),
            });
            Ok(json!({ "added": true, "url": url }))
        }
        "crawl_request.links" => {
            let page_id = params
                .pointer("/locator/page_id")
                .and_then(Value::as_str)
                .unwrap_or("page-1");
            let url = state
                .current_url_by_page
                .get(page_id)
                .cloned()
                .unwrap_or_default();
            let links = state.links_by_url.get(&url).cloned().unwrap_or_default();
            serde_json::to_value(CrawlRequestLinks { links }).map_err(|err| TransportError::Codec {
                method: method.to_owned(),
                reason: err.to_string(),
            })
        }
        "crawl_request.enqueue_links" => Ok(json!({ "links": [] })),
        _ => Ok(json!({ "ok": true })),
    }
}

fn extract_page_field_selectors(spec: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let target = spec.get("list").unwrap_or(spec);
    if let Some(sel) = target.pointer("/locator/selector").and_then(Value::as_str) {
        out.push(sel.to_owned());
    }
    if let Some(fallbacks) = target.get("fallbacks").and_then(Value::as_array) {
        for fb in fallbacks {
            if let Some(sel) = fb.get("selector").and_then(Value::as_str) {
                out.push(sel.to_owned());
            }
        }
    }
    out
}

impl ProtocolTransport for MockProtocolTransport {
    fn call<'a>(
        &'a self,
        method: &'a str,
        params: Value,
    ) -> BoxFuture<'a, Result<Value, TransportError>> {
        Box::pin(async move {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| TransportError::Io("mock transport lock poisoned".to_owned()))?;
            if FORBIDDEN_V1_METHODS.contains(&method) {
                guard.forbidden_attempts += 1;
                return Err(TransportError::ForbiddenMethod {
                    method: method.to_owned(),
                });
            }
            guard.calls.push(RecordedCall {
                method: method.to_owned(),
                params: params.clone(),
            });
            *guard.method_counts.entry(method.to_owned()).or_insert(0) += 1;
            default_mock_dispatch(&mut guard, method, &params)
        })
    }

    fn poll_events<'a>(&'a self) -> BoxFuture<'a, Result<Vec<ProtocolEvent>, TransportError>> {
        Box::pin(async move {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| TransportError::Io("mock transport lock poisoned".to_owned()))?;
            let mut out = Vec::new();
            while let Some(ev) = guard.events.pop_front() {
                out.push(ev);
            }
            Ok(out)
        })
    }

    fn reply_handler<'a>(
        &'a self,
        request_id: RequestId,
        result: Value,
    ) -> BoxFuture<'a, Result<(), TransportError>> {
        Box::pin(async move {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| TransportError::Io("mock transport lock poisoned".to_owned()))?;
            guard.handler_replies.push((request_id, Ok(result)));
            Ok(())
        })
    }

    fn reply_handler_error<'a>(
        &'a self,
        request_id: RequestId,
        code: &'a str,
        message: &'a str,
    ) -> BoxFuture<'a, Result<(), TransportError>> {
        Box::pin(async move {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| TransportError::Io("mock transport lock poisoned".to_owned()))?;
            guard
                .handler_replies
                .push((request_id, Err(format!("{code}: {message}"))));
            Ok(())
        })
    }

    fn read_body_bytes<'a>(
        &'a self,
        handle: &'a BodyHandle,
    ) -> BoxFuture<'a, Result<Vec<u8>, TransportError>> {
        Box::pin(async move {
            let guard = self
                .state
                .lock()
                .map_err(|_| TransportError::Io("mock transport lock poisoned".to_owned()))?;
            Ok(guard
                .body_bytes_by_id
                .get(&handle.body)
                .cloned()
                .unwrap_or_else(|| b"{}".to_vec()))
        })
    }
}
