use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use futures_util::{SinkExt, StreamExt};
use goodfetch_protocol::catalog::{Form, Product};
use goodfetch_protocol::connection::{CANCEL, CancelParams, HelloParams, ProductVersion, Surface};
use goodfetch_protocol::download::{DownloadId, DownloadSaveAsParams, DownloadSaved};
use goodfetch_protocol::effect::{EffectCloseParams, EffectClosed, EffectOpenParams, EffectOpened};
use goodfetch_protocol::events::{CREDIT, CreditParams, EVENTS, EventBatch, EventsSubscribeParams};
use goodfetch_protocol::foxhound::crawl::{
    CrawlRequestHandleParams, CrawlStartParams, CrawlStarted,
};
use goodfetch_protocol::foxhound::dataset::CrawlRequestPushParams;
use goodfetch_protocol::foxhound::frontier::{
    CrawlRequestEnqueueLinksParams, CrawlRequestEnqueueParams, CrawlRequestLinks,
    CrawlRequestLinksParams,
};
use goodfetch_protocol::jsonrpc::{Request, RequestId, Version};
use goodfetch_protocol::page::dialog::{
    DialogAcceptParams, DialogDismissParams, DialogHandleParams, PageOnDialogParams,
};
use goodfetch_protocol::page::events::{PageExchange, PageOnParams, ResponseBodyParams};
use goodfetch_protocol::page::functions::{LocatorScrollCollectParams, ScrollCollected};
use goodfetch_protocol::page::input::KeyboardPressParams;
use goodfetch_protocol::page::pause::{HumanPauseResult, PagePauseParams};
use goodfetch_protocol::page::read::{PageRead, PageReadParams};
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
    Acted, BodyHandle, CHUNK, Chunk, ClickParams, FillParams, GotoParams, LocatorBool,
    LocatorQueryParams, Navigated, PageBodyParams, PageDownload, PageOpened, PageResponse,
    PressParams,
};
use goodfetch_protocol::run::{RunFinishParams, RunStartParams, RunStarted};
use goodfetch_protocol::secrets::SecretsResolveParams;
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc, oneshot, watch};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;

use crate::error::{FORBIDDEN_V1_METHODS, TransportError};

/// Hidden subcommand used to launch a local engine binary in attached stdio mode.
pub const ATTACHED_ENGINE_SUBCOMMAND: &str = goodfetch_protocol::cli::ATTACHED_ENGINE;

/// Canonical environment variable for the Goodfetch engine daemon URL.
pub const ENGINE_URL_ENV: &str = goodfetch_protocol::settings::URL_VARIABLE;

/// Canonical environment variable for the Goodfetch engine bearer token.
pub const ENGINE_TOKEN_ENV: &str = goodfetch_protocol::settings::TOKEN_VARIABLE;

/// Default bounded RPC call timeout (overridden for long-lived crawl finish / human pauses).
const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(120);

/// Outbound bounded writer channel capacity.
const OUTBOUND_CHANNEL_CAPACITY: usize = 256;

/// Maximum buffered incoming events/handler requests before backpressure drops non-handler notices.
const MAX_EVENT_QUEUE_LEN: usize = 2048;

/// Maximum JSON-RPC line length accepted over stdio (16 MiB).
const MAX_STDIO_LINE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum streamed response body or download byte count (64 MiB).
pub const MAX_STREAMED_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Initial credit grant for event subscriptions (`events.subscribe`, `page.on`).
const INITIAL_EVENT_CREDITS: u32 = 64;

/// Initial credit grant for `$/chunk` streams (`page.body`, remote `download.save_as`).
const INITIAL_CHUNK_CREDITS: u32 = 16;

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
    SecretsResolve {
        request_id: RequestId,
        params: SecretsResolveParams,
    },
    CrawlRequestHandle {
        request_id: RequestId,
        params: Box<CrawlRequestHandleParams>,
    },
}

/// Guard for an in-flight long-lived subscription (`events.subscribe`, `session.on`, `page.on`,
/// `page.on_dialog`, `session.on_login`). Dropping it cancels the subscription via `$/cancel`.
pub struct SubscriptionHandle {
    id: RequestId,
    cancel_fn: Option<Box<dyn FnOnce(RequestId) + Send + Sync>>,
}

impl SubscriptionHandle {
    pub fn noop(id: RequestId) -> Self {
        Self {
            id,
            cancel_fn: None,
        }
    }

    pub fn with_cancel<F>(id: RequestId, cancel_fn: F) -> Self
    where
        F: FnOnce(RequestId) + Send + Sync + 'static,
    {
        Self {
            id,
            cancel_fn: Some(Box::new(cancel_fn)),
        }
    }

    pub fn id(&self) -> &RequestId {
        &self.id
    }

    pub fn cancel(mut self) {
        if let Some(cancel) = self.cancel_fn.take() {
            cancel(self.id.clone());
        }
    }
}

impl Drop for SubscriptionHandle {
    fn drop(&mut self) {
        if let Some(cancel) = self.cancel_fn.take() {
            cancel(self.id.clone());
        }
    }
}

/// Lean transport abstraction over `goodfetch-protocol` JSON-RPC 2.0 wire exchanges.
pub trait ProtocolTransport: Send + Sync {
    fn call<'a>(
        &'a self,
        method: &'a str,
        params: Value,
    ) -> BoxFuture<'a, Result<Value, TransportError>>;

    /// Performs a call with an explicit timeout (`None` disables the per-RPC timeout for
    /// long-lived calls such as `run.finish` or `page.pause`).
    fn call_with_timeout<'a>(
        &'a self,
        method: &'a str,
        params: Value,
        _timeout: Option<Duration>,
    ) -> BoxFuture<'a, Result<Value, TransportError>> {
        self.call(method, params)
    }

    /// Opens a long-lived event/sequence subscription without awaiting its closing reply.
    /// Grants `initial_credits` via `$/credit` when `Some(n)` and cancels via `$/cancel` on drop.
    fn open_subscription<'a>(
        &'a self,
        method: &'a str,
        params: Value,
        _initial_credits: Option<u32>,
    ) -> BoxFuture<'a, Result<SubscriptionHandle, TransportError>> {
        Box::pin(async move {
            let _ = self.call(method, params).await?;
            Ok(SubscriptionHandle::noop(RequestId::Number(0)))
        })
    }

    /// Invokes a streaming RPC (`page.body`, remote `download.save_as`) that delivers `$/chunk`
    /// notifications under `$/credit` flow control before answering its final result.
    fn call_chunked<'a>(
        &'a self,
        method: &'a str,
        params: Value,
        _max_bytes: usize,
    ) -> BoxFuture<'a, Result<(Value, Vec<u8>), TransportError>> {
        Box::pin(async move {
            let res = self.call(method, params).await?;
            Ok((res, Vec::new()))
        })
    }

    /// Drains currently queued events without blocking.
    fn poll_events<'a>(&'a self) -> BoxFuture<'a, Result<Vec<ProtocolEvent>, TransportError>>;

    /// Waits asynchronously for the next incoming notification or handler request.
    fn next_event<'a>(&'a self) -> BoxFuture<'a, Result<Option<ProtocolEvent>, TransportError>>;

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
            if !handle.path.is_empty() {
                let path = Path::new(&handle.path);
                if let Ok(meta) = tokio::fs::metadata(path).await
                    && meta.is_file()
                {
                    if meta.len() > MAX_STREAMED_BODY_BYTES as u64 {
                        return Err(TransportError::Io(format!(
                            "response body file exceeds {MAX_STREAMED_BODY_BYTES} byte limit"
                        )));
                    }
                    return tokio::fs::read(path)
                        .await
                        .map_err(|err| TransportError::Io(err.to_string()));
                }
            }
            let params = serde_json::to_value(PageBodyParams {
                run_id: handle.run_id.clone(),
                body: handle.body.clone(),
            })
            .map_err(|err| TransportError::Codec {
                method: "page.body".to_owned(),
                reason: err.to_string(),
            })?;
            let (resp, chunks) = self
                .call_chunked("page.body", params, MAX_STREAMED_BODY_BYTES)
                .await?;
            if !chunks.is_empty() {
                return Ok(chunks);
            }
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

impl<T: ProtocolTransport + ?Sized> Clone for ProtocolClient<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: ProtocolTransport + ?Sized> Copy for ProtocolClient<'_, T> {}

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

    async fn call_typed_with_timeout<P: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        params: &P,
        timeout: Option<Duration>,
    ) -> Result<R, TransportError> {
        assert_v1_method_allowed(method)?;
        let raw_params = serde_json::to_value(params).map_err(|err| TransportError::Codec {
            method: method.to_owned(),
            reason: err.to_string(),
        })?;
        let raw_result = self
            .transport
            .call_with_timeout(method, raw_params, timeout)
            .await?;
        serde_json::from_value(raw_result).map_err(|err| TransportError::Codec {
            method: method.to_owned(),
            reason: err.to_string(),
        })
    }

    async fn open_subscription_typed<P: Serialize>(
        &self,
        method: &str,
        params: &P,
        initial_credits: Option<u32>,
    ) -> Result<SubscriptionHandle, TransportError> {
        assert_v1_method_allowed(method)?;
        let raw_params = serde_json::to_value(params).map_err(|err| TransportError::Codec {
            method: method.to_owned(),
            reason: err.to_string(),
        })?;
        self.transport
            .open_subscription(method, raw_params, initial_credits)
            .await
    }

    pub async fn poll_events(&self) -> Result<Vec<ProtocolEvent>, TransportError> {
        self.transport.poll_events().await
    }

    pub async fn next_event(&self) -> Result<Option<ProtocolEvent>, TransportError> {
        self.transport.next_event().await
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

    pub async fn events_subscribe(
        &self,
        params: &EventsSubscribeParams,
    ) -> Result<SubscriptionHandle, TransportError> {
        self.open_subscription_typed("events.subscribe", params, Some(INITIAL_EVENT_CREDITS))
            .await
    }

    pub async fn run_start(&self, params: &RunStartParams) -> Result<RunStarted, TransportError> {
        self.call_typed("run.start", params).await
    }

    pub async fn run_finish(
        &self,
        params: &RunFinishParams,
        timeout: Option<Duration>,
    ) -> Result<Value, TransportError> {
        self.call_typed_with_timeout("run.finish", params, timeout)
            .await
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

    pub async fn session_on(
        &self,
        params: &SessionOnParams,
    ) -> Result<SubscriptionHandle, TransportError> {
        self.open_subscription_typed("session.on", params, None)
            .await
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
    ) -> Result<SubscriptionHandle, TransportError> {
        self.open_subscription_typed("session.on_login", params, None)
            .await
    }

    pub async fn session_save_identity(
        &self,
        params: &SaveIdentityParams,
    ) -> Result<IdentitySaved, TransportError> {
        self.call_typed("session.save_identity", params).await
    }

    pub async fn page_goto(&self, params: &GotoParams) -> Result<Navigated, TransportError> {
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
    ) -> Result<SubscriptionHandle, TransportError> {
        self.open_subscription_typed("page.on_dialog", params, None)
            .await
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

    pub async fn page_on(
        &self,
        params: &PageOnParams,
    ) -> Result<SubscriptionHandle, TransportError> {
        self.open_subscription_typed("page.on", params, Some(INITIAL_EVENT_CREDITS))
            .await
    }

    pub async fn download_save_as_streamed(
        &self,
        params: &DownloadSaveAsParams,
    ) -> Result<(DownloadSaved, Vec<u8>), TransportError> {
        assert_v1_method_allowed("download.save_as")?;
        let raw_params = serde_json::to_value(params).map_err(|err| TransportError::Codec {
            method: "download.save_as".to_owned(),
            reason: err.to_string(),
        })?;
        let (raw_result, bytes) = self
            .transport
            .call_chunked("download.save_as", raw_params, MAX_STREAMED_BODY_BYTES)
            .await?;
        let saved: DownloadSaved =
            serde_json::from_value(raw_result).map_err(|err| TransportError::Codec {
                method: "download.save_as".to_owned(),
                reason: err.to_string(),
            })?;
        Ok((saved, bytes))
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
    ) -> Result<PageExchange, TransportError> {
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
        timeout: Option<Duration>,
    ) -> Result<HumanPauseResult, TransportError> {
        self.call_typed_with_timeout("page.pause", params, timeout)
            .await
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

// ============================================================================
// Shared JsonRpcChannel core (used by both WebSocketTransport & StdioTransport)
// ============================================================================

struct ChunkCollector {
    bytes: Vec<u8>,
    max_bytes: usize,
    exceeded: bool,
}

struct ChannelState {
    pending: HashMap<RequestId, oneshot::Sender<Result<Value, TransportError>>>,
    active_subscriptions: HashSet<RequestId>,
    chunk_streams: HashMap<RequestId, ChunkCollector>,
    events: VecDeque<ProtocolEvent>,
    closed_reason: Option<String>,
}

impl ChannelState {
    fn new() -> Self {
        Self {
            pending: HashMap::new(),
            active_subscriptions: HashSet::new(),
            chunk_streams: HashMap::new(),
            events: VecDeque::new(),
            closed_reason: None,
        }
    }

    fn push_event(&mut self, ev: ProtocolEvent) {
        if self.events.len() >= MAX_EVENT_QUEUE_LEN {
            // Preserve handler requests (engine awaits replies); drop oldest non-handler notice if full.
            if let Some(pos) = self.events.iter().position(|e| {
                matches!(
                    e,
                    ProtocolEvent::PagePopup(_)
                        | ProtocolEvent::SessionPage(_)
                        | ProtocolEvent::PageDownload { .. }
                )
            }) {
                let _ = self.events.remove(pos);
            } else {
                let _ = self.events.pop_front();
            }
        }
        self.events.push_back(ev);
    }

    fn mark_closed(&mut self, reason: String) {
        if self.closed_reason.is_none() {
            self.closed_reason = Some(reason.clone());
        }
        for (_, tx) in self.pending.drain() {
            let _ = tx.send(Err(TransportError::Io(reason.clone())));
        }
        self.active_subscriptions.clear();
        self.chunk_streams.clear();
    }
}

struct ChannelShared {
    state: Mutex<ChannelState>,
    event_notify: Notify,
}

impl ChannelShared {
    fn new() -> Self {
        Self {
            state: Mutex::new(ChannelState::new()),
            event_notify: Notify::new(),
        }
    }

    fn mark_closed(&self, reason: String) {
        if let Ok(mut guard) = self.state.lock() {
            guard.mark_closed(reason);
        }
        self.event_notify.notify_waiters();
    }
}

/// Shared bidirectional JSON-RPC 2.0 channel supporting round-trip RPCs, long-lived event/sequence
/// subscriptions (`$/events`, `$/credit`, `$/cancel`), chunked byte streams (`$/chunk`), bounded
/// queues, EOF pending cleanup, timeouts, and cancellation.
pub struct JsonRpcChannel {
    tx: mpsc::Sender<String>,
    shared: Arc<ChannelShared>,
    next_id: AtomicI64,
    cancel_tx: watch::Sender<bool>,
    call_timeout: Duration,
}

impl JsonRpcChannel {
    fn new(
        tx: mpsc::Sender<String>,
        shared: Arc<ChannelShared>,
        cancel_tx: watch::Sender<bool>,
    ) -> Self {
        Self {
            tx,
            shared,
            next_id: AtomicI64::new(1),
            cancel_tx,
            call_timeout: DEFAULT_CALL_TIMEOUT,
        }
    }

    /// Overrides the default per-RPC call timeout (useful in tests and custom embeds).
    pub fn with_call_timeout(mut self, timeout: Duration) -> Self {
        self.call_timeout = timeout;
        self
    }

    /// Signals background reader/writer tasks to stop and fails any remaining pending calls.
    pub fn close(&self) {
        let _ = self.cancel_tx.send(true);
        self.shared
            .mark_closed("transport closed by client".to_owned());
    }

    fn encode_frame(frame: &Value) -> Result<String, TransportError> {
        serde_json::to_string(frame).map_err(|err| TransportError::Codec {
            method: "jsonrpc".to_owned(),
            reason: err.to_string(),
        })
    }

    async fn send_frame(&self, frame: &Value) -> Result<(), TransportError> {
        let encoded = Self::encode_frame(frame)?;
        self.tx
            .send(encoded)
            .await
            .map_err(|err| TransportError::Io(format!("transport send closed: {err}")))
    }

    fn try_send_cancel(tx: &mpsc::Sender<String>, id: RequestId) {
        let frame = json!({
            "jsonrpc": "2.0",
            "method": CANCEL,
            "params": CancelParams { id },
        });
        if let Ok(encoded) = serde_json::to_string(&frame) {
            let _ = tx.try_send(encoded);
        }
    }

    fn allocate_id(&self) -> RequestId {
        RequestId::Number(self.next_id.fetch_add(1, Ordering::Relaxed))
    }

    async fn call_inner(
        &self,
        method: &str,
        params: Value,
        timeout: Option<Duration>,
    ) -> Result<Value, TransportError> {
        assert_v1_method_allowed(method)?;
        let id = self.allocate_id();
        let (resp_tx, resp_rx) = oneshot::channel();
        {
            let mut guard = self
                .shared
                .state
                .lock()
                .map_err(|_| TransportError::Io("channel state lock poisoned".to_owned()))?;
            if let Some(reason) = &guard.closed_reason {
                return Err(TransportError::Io(reason.clone()));
            }
            guard.pending.insert(id.clone(), resp_tx);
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
        if let Err(err) = self.send_frame(&req_val).await {
            if let Ok(mut guard) = self.shared.state.lock() {
                guard.pending.remove(&id);
            }
            return Err(err);
        }

        match timeout {
            Some(dur) => match tokio::time::timeout(dur, resp_rx).await {
                Ok(inner) => inner.map_err(|_| {
                    TransportError::Io("engine connection closed before reply".to_owned())
                })?,
                Err(_) => {
                    if let Ok(mut guard) = self.shared.state.lock() {
                        guard.pending.remove(&id);
                    }
                    Self::try_send_cancel(&self.tx, id);
                    Err(TransportError::protocol(
                        "deadline_exceeded",
                        format!("RPC `{method}` timed out after {}ms", dur.as_millis()),
                        true,
                    ))
                }
            },
            None => resp_rx.await.map_err(|_| {
                TransportError::Io("engine connection closed before reply".to_owned())
            })?,
        }
    }
}

impl Drop for JsonRpcChannel {
    fn drop(&mut self) {
        let _ = self.cancel_tx.send(true);
    }
}

impl ProtocolTransport for JsonRpcChannel {
    fn call<'a>(
        &'a self,
        method: &'a str,
        params: Value,
    ) -> BoxFuture<'a, Result<Value, TransportError>> {
        Box::pin(async move {
            self.call_inner(method, params, Some(self.call_timeout))
                .await
        })
    }

    fn call_with_timeout<'a>(
        &'a self,
        method: &'a str,
        params: Value,
        timeout: Option<Duration>,
    ) -> BoxFuture<'a, Result<Value, TransportError>> {
        Box::pin(async move { self.call_inner(method, params, timeout).await })
    }

    fn open_subscription<'a>(
        &'a self,
        method: &'a str,
        params: Value,
        initial_credits: Option<u32>,
    ) -> BoxFuture<'a, Result<SubscriptionHandle, TransportError>> {
        Box::pin(async move {
            assert_v1_method_allowed(method)?;
            let id = self.allocate_id();
            {
                let mut guard =
                    self.shared.state.lock().map_err(|_| {
                        TransportError::Io("channel state lock poisoned".to_owned())
                    })?;
                if let Some(reason) = &guard.closed_reason {
                    return Err(TransportError::Io(reason.clone()));
                }
                guard.active_subscriptions.insert(id.clone());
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
            if let Err(err) = self.send_frame(&req_val).await {
                if let Ok(mut guard) = self.shared.state.lock() {
                    guard.active_subscriptions.remove(&id);
                }
                return Err(err);
            }

            if let Some(credits) = initial_credits
                && credits > 0
            {
                let credit_frame = json!({
                    "jsonrpc": "2.0",
                    "method": CREDIT,
                    "params": CreditParams {
                        id: id.clone(),
                        credits,
                    },
                });
                let _ = self.send_frame(&credit_frame).await;
            }

            let tx_clone = self.tx.clone();
            let shared_clone = Arc::clone(&self.shared);
            Ok(SubscriptionHandle::with_cancel(id, move |sub_id| {
                if let Ok(mut guard) = shared_clone.state.lock() {
                    guard.active_subscriptions.remove(&sub_id);
                }
                Self::try_send_cancel(&tx_clone, sub_id);
            }))
        })
    }

    fn call_chunked<'a>(
        &'a self,
        method: &'a str,
        params: Value,
        max_bytes: usize,
    ) -> BoxFuture<'a, Result<(Value, Vec<u8>), TransportError>> {
        Box::pin(async move {
            assert_v1_method_allowed(method)?;
            let id = self.allocate_id();
            let (resp_tx, resp_rx) = oneshot::channel();
            {
                let mut guard =
                    self.shared.state.lock().map_err(|_| {
                        TransportError::Io("channel state lock poisoned".to_owned())
                    })?;
                if let Some(reason) = &guard.closed_reason {
                    return Err(TransportError::Io(reason.clone()));
                }
                guard.pending.insert(id.clone(), resp_tx);
                guard.chunk_streams.insert(
                    id.clone(),
                    ChunkCollector {
                        bytes: Vec::new(),
                        max_bytes,
                        exceeded: false,
                    },
                );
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
            if let Err(err) = self.send_frame(&req_val).await {
                if let Ok(mut guard) = self.shared.state.lock() {
                    guard.pending.remove(&id);
                    guard.chunk_streams.remove(&id);
                }
                return Err(err);
            }

            let credit_frame = json!({
                "jsonrpc": "2.0",
                "method": CREDIT,
                "params": CreditParams {
                    id: id.clone(),
                    credits: INITIAL_CHUNK_CREDITS,
                },
            });
            let _ = self.send_frame(&credit_frame).await;

            let rpc_res = match tokio::time::timeout(self.call_timeout, resp_rx).await {
                Ok(inner) => inner.map_err(|_| {
                    TransportError::Io("engine connection closed before chunked reply".to_owned())
                })?,
                Err(_) => {
                    if let Ok(mut guard) = self.shared.state.lock() {
                        guard.pending.remove(&id);
                        guard.chunk_streams.remove(&id);
                    }
                    Self::try_send_cancel(&self.tx, id);
                    return Err(TransportError::protocol(
                        "deadline_exceeded",
                        format!("chunked RPC `{method}` timed out"),
                        true,
                    ));
                }
            };

            let collector = self
                .shared
                .state
                .lock()
                .ok()
                .and_then(|mut guard| guard.chunk_streams.remove(&id));

            let value = rpc_res?;
            if let Some(c) = collector {
                if c.exceeded {
                    return Err(TransportError::Io(format!(
                        "streamed `{method}` payload exceeded {max_bytes} byte limit"
                    )));
                }
                Ok((value, c.bytes))
            } else {
                Ok((value, Vec::new()))
            }
        })
    }

    fn poll_events<'a>(&'a self) -> BoxFuture<'a, Result<Vec<ProtocolEvent>, TransportError>> {
        Box::pin(async move {
            let mut out = Vec::new();
            let mut guard = self
                .shared
                .state
                .lock()
                .map_err(|_| TransportError::Io("channel state lock poisoned".to_owned()))?;
            while let Some(ev) = guard.events.pop_front() {
                out.push(ev);
            }
            Ok(out)
        })
    }

    fn next_event<'a>(&'a self) -> BoxFuture<'a, Result<Option<ProtocolEvent>, TransportError>> {
        Box::pin(async move {
            loop {
                let notified = self.shared.event_notify.notified();
                {
                    let mut guard = self.shared.state.lock().map_err(|_| {
                        TransportError::Io("channel state lock poisoned".to_owned())
                    })?;
                    if let Some(ev) = guard.events.pop_front() {
                        return Ok(Some(ev));
                    }
                    if let Some(reason) = &guard.closed_reason {
                        return Err(TransportError::Io(reason.clone()));
                    }
                }
                notified.await;
            }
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
            self.send_frame(&frame).await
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
            self.send_frame(&frame).await
        })
    }
}

fn format_jsonrpc_error_frame(
    request_id: &RequestId,
    jsonrpc_code: i64,
    error_code: &str,
    message: &str,
) -> Option<String> {
    serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {
            "code": jsonrpc_code,
            "message": message,
            "data": { "code": error_code }
        }
    }))
    .ok()
}

fn decode_notification_event(method: &str, params: Value) -> Option<ProtocolEvent> {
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
}

/// Parses one incoming JSON-RPC frame, updates shared channel state, wakes event waiters, and
/// returns any immediate outbound frames to send (`$/credit` replenishments, `$/cancel`, or
/// JSON-RPC error replies for malformed/unknown engine-to-client handler requests).
fn handle_incoming_frame(text: &str, shared: &ChannelShared) -> Vec<String> {
    let mut outbound = Vec::new();
    let Ok(parsed) = serde_json::from_str::<Value>(text) else {
        return outbound;
    };
    let Some(obj) = parsed.as_object() else {
        return outbound;
    };

    // 1. Response to an outbound request (has `id`, no `method`).
    if !obj.contains_key("method") && obj.contains_key("id") {
        let Ok(id) =
            serde_json::from_value::<RequestId>(obj.get("id").cloned().unwrap_or(Value::Null))
        else {
            return outbound;
        };
        let sender = shared.state.lock().ok().and_then(|mut guard| {
            guard.active_subscriptions.remove(&id);
            guard.pending.remove(&id)
        });
        if let Some(tx) = sender {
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
                let _ = tx.send(Err(TransportError::Protocol {
                    code,
                    message,
                    retryable,
                }));
            } else {
                let result = obj.get("result").cloned().unwrap_or(Value::Null);
                let _ = tx.send(Ok(result));
            }
        }
        return outbound;
    }

    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return outbound;
    };
    let params = obj.get("params").cloned().unwrap_or(Value::Null);

    // 2. Engine-to-client handler request (has both `id` and `method`).
    if let Some(id_val) = obj.get("id") {
        let Ok(request_id) = serde_json::from_value::<RequestId>(id_val.clone()) else {
            return outbound;
        };
        let parsed_handler: Result<ProtocolEvent, (i64, &'static str, String)> = match method {
            "dialog.handle" => serde_json::from_value::<DialogHandleParams>(params)
                .map(|p| ProtocolEvent::DialogHandle {
                    request_id: request_id.clone(),
                    params: p,
                })
                .map_err(|err| {
                    (
                        -32602,
                        "invalid_params",
                        format!("invalid `dialog.handle` params: {err}"),
                    )
                }),
            "session.login" => serde_json::from_value::<SessionLoginHandleParams>(params)
                .map(|p| ProtocolEvent::SessionLogin {
                    request_id: request_id.clone(),
                    params: p,
                })
                .map_err(|err| {
                    (
                        -32602,
                        "invalid_params",
                        format!("invalid `session.login` params: {err}"),
                    )
                }),
            "secrets.resolve" => serde_json::from_value::<SecretsResolveParams>(params)
                .map(|p| ProtocolEvent::SecretsResolve {
                    request_id: request_id.clone(),
                    params: p,
                })
                .map_err(|err| {
                    (
                        -32602,
                        "invalid_params",
                        format!("invalid `secrets.resolve` params: {err}"),
                    )
                }),
            "crawl_request.handle" => serde_json::from_value::<CrawlRequestHandleParams>(params)
                .map(|p| ProtocolEvent::CrawlRequestHandle {
                    request_id: request_id.clone(),
                    params: Box::new(p),
                })
                .map_err(|err| {
                    (
                        -32602,
                        "invalid_params",
                        format!("invalid `crawl_request.handle` params: {err}"),
                    )
                }),
            other => Err((
                -32601,
                "method_not_found",
                format!("unsupported handler request `{other}`"),
            )),
        };

        match parsed_handler {
            Ok(ev) => {
                if let Ok(mut guard) = shared.state.lock() {
                    guard.push_event(ev);
                }
                shared.event_notify.notify_waiters();
            }
            Err((rpc_code, err_code, msg)) => {
                if let Some(frame) =
                    format_jsonrpc_error_frame(&request_id, rpc_code, err_code, &msg)
                {
                    outbound.push(frame);
                }
            }
        }
        return outbound;
    }

    // 3. Notifications (no `id`).
    match method {
        EVENTS => {
            if let Ok(batch) = serde_json::from_value::<EventBatch>(params) {
                let count = u32::try_from(batch.events.len().max(1)).unwrap_or(u32::MAX);
                let mut pushed_any = false;
                let mut should_credit = false;
                if let Ok(mut guard) = shared.state.lock() {
                    should_credit = guard.active_subscriptions.contains(&batch.id);
                    for env in batch.events {
                        if let Some(ev) = decode_notification_event(&env.event, env.data) {
                            guard.push_event(ev);
                            pushed_any = true;
                        }
                    }
                }
                if pushed_any {
                    shared.event_notify.notify_waiters();
                }
                if should_credit
                    && let Ok(frame) = serde_json::to_string(&json!({
                        "jsonrpc": "2.0",
                        "method": CREDIT,
                        "params": CreditParams {
                            id: batch.id,
                            credits: count,
                        },
                    }))
                {
                    outbound.push(frame);
                }
            }
        }
        CHUNK => {
            if let Ok(chunk) = serde_json::from_value::<Chunk>(params) {
                let mut cancel_stream = false;
                let mut grant_credit = false;
                if let Ok(decoded) = BASE64_STANDARD.decode(chunk.data.as_bytes())
                    && let Ok(mut guard) = shared.state.lock()
                    && let Some(collector) = guard.chunk_streams.get_mut(&chunk.id)
                {
                    let end = (chunk.offset as usize).saturating_add(decoded.len());
                    if end > collector.max_bytes {
                        collector.exceeded = true;
                        cancel_stream = true;
                    } else {
                        let start = chunk.offset as usize;
                        if start == collector.bytes.len() {
                            collector.bytes.extend_from_slice(&decoded);
                        } else {
                            if end > collector.bytes.len() {
                                collector.bytes.resize(end, 0);
                            }
                            collector.bytes[start..end].copy_from_slice(&decoded);
                        }
                        grant_credit = true;
                    }
                }
                if cancel_stream {
                    if let Ok(frame) = serde_json::to_string(&json!({
                        "jsonrpc": "2.0",
                        "method": CANCEL,
                        "params": CancelParams { id: chunk.id },
                    })) {
                        outbound.push(frame);
                    }
                } else if grant_credit
                    && let Ok(frame) = serde_json::to_string(&json!({
                        "jsonrpc": "2.0",
                        "method": CREDIT,
                        "params": CreditParams {
                            id: chunk.id,
                            credits: 1,
                        },
                    }))
                {
                    outbound.push(frame);
                }
            }
        }
        other => {
            if let Some(ev) = decode_notification_event(other, params) {
                if let Ok(mut guard) = shared.state.lock() {
                    guard.push_event(ev);
                }
                shared.event_notify.notify_waiters();
            }
        }
    }

    outbound
}

/// Reads a single newline-delimited UTF-8 line up to `max_bytes`, refusing runaway frames.
async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, String> {
    let mut buf = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|err| format!("stdio read error: {err}"))?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return String::from_utf8(buf)
                .map(Some)
                .map_err(|err| format!("invalid UTF-8 on stdio: {err}"));
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let take = nl_pos;
            if buf.len().saturating_add(take) > max_bytes {
                reader.consume(nl_pos + 1);
                return Err(format!("stdio frame exceeded {max_bytes} byte limit"));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(nl_pos + 1);
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return String::from_utf8(buf)
                .map(Some)
                .map_err(|err| format!("invalid UTF-8 on stdio: {err}"));
        }
        let chunk_len = available.len();
        if buf.len().saturating_add(chunk_len) > max_bytes {
            return Err(format!("stdio frame exceeded {max_bytes} byte limit"));
        }
        buf.extend_from_slice(available);
        reader.consume(chunk_len);
    }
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
    channel: JsonRpcChannel,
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

        let (tx, mut rx) = mpsc::channel::<String>(OUTBOUND_CHANNEL_CAPACITY);
        let shared = Arc::new(ChannelShared::new());
        let (cancel_tx, mut writer_cancel) = watch::channel(false);
        let mut reader_cancel = cancel_tx.subscribe();

        let writer_shared = Arc::clone(&shared);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = writer_cancel.changed() => {
                        if *writer_cancel.borrow() {
                            break;
                        }
                    }
                    maybe_frame = rx.recv() => {
                        let Some(frame) = maybe_frame else { break; };
                        if let Err(err) = writer.send(WsMessage::Text(frame.into())).await {
                            writer_shared.mark_closed(format!("WebSocket write failed: {err}"));
                            break;
                        }
                    }
                }
            }
        });

        let reader_shared = Arc::clone(&shared);
        let reader_tx = tx.clone();
        tokio::spawn(async move {
            let reason = loop {
                tokio::select! {
                    _ = reader_cancel.changed() => {
                        if *reader_cancel.borrow() {
                            break "WebSocket transport cancelled".to_owned();
                        }
                    }
                    next_msg = reader.next() => {
                        match next_msg {
                            Some(Ok(WsMessage::Text(text))) => {
                                let replies = handle_incoming_frame(text.as_str(), &reader_shared);
                                for frame in replies {
                                    if reader_tx.send(frame).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            Some(Ok(WsMessage::Close(_))) | None => {
                                break "WebSocket closed by engine".to_owned();
                            }
                            Some(Ok(_)) => {}
                            Some(Err(err)) => {
                                break format!("WebSocket read error: {err}");
                            }
                        }
                    }
                }
            };
            reader_shared.mark_closed(reason);
        });

        let transport = Self {
            channel: JsonRpcChannel::new(tx, shared, cancel_tx),
        };

        let hello_params = build_hello_params(product, token.map(|s| s.expose_secret().to_owned()));
        let client = ProtocolClient::new(&transport);
        client.hello(&hello_params).await?;
        Ok(transport)
    }

    pub fn with_call_timeout(mut self, timeout: Duration) -> Self {
        self.channel = self.channel.with_call_timeout(timeout);
        self
    }

    pub fn close(&self) {
        self.channel.close();
    }
}

impl ProtocolTransport for WebSocketTransport {
    fn call<'a>(
        &'a self,
        method: &'a str,
        params: Value,
    ) -> BoxFuture<'a, Result<Value, TransportError>> {
        self.channel.call(method, params)
    }

    fn call_with_timeout<'a>(
        &'a self,
        method: &'a str,
        params: Value,
        timeout: Option<Duration>,
    ) -> BoxFuture<'a, Result<Value, TransportError>> {
        self.channel.call_with_timeout(method, params, timeout)
    }

    fn open_subscription<'a>(
        &'a self,
        method: &'a str,
        params: Value,
        initial_credits: Option<u32>,
    ) -> BoxFuture<'a, Result<SubscriptionHandle, TransportError>> {
        self.channel
            .open_subscription(method, params, initial_credits)
    }

    fn call_chunked<'a>(
        &'a self,
        method: &'a str,
        params: Value,
        max_bytes: usize,
    ) -> BoxFuture<'a, Result<(Value, Vec<u8>), TransportError>> {
        self.channel.call_chunked(method, params, max_bytes)
    }

    fn poll_events<'a>(&'a self) -> BoxFuture<'a, Result<Vec<ProtocolEvent>, TransportError>> {
        self.channel.poll_events()
    }

    fn next_event<'a>(&'a self) -> BoxFuture<'a, Result<Option<ProtocolEvent>, TransportError>> {
        self.channel.next_event()
    }

    fn reply_handler<'a>(
        &'a self,
        request_id: RequestId,
        result: Value,
    ) -> BoxFuture<'a, Result<(), TransportError>> {
        self.channel.reply_handler(request_id, result)
    }

    fn reply_handler_error<'a>(
        &'a self,
        request_id: RequestId,
        code: &'a str,
        message: &'a str,
    ) -> BoxFuture<'a, Result<(), TransportError>> {
        self.channel.reply_handler_error(request_id, code, message)
    }
}

/// Newline-delimited JSON-RPC 2.0 transport over a spawned local engine binary's stdin/stdout.
pub struct StdioTransport {
    channel: JsonRpcChannel,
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
        Self::spawn_with_env(engine_bin, args, None, product).await
    }

    /// Spawns `engine_bin` with `args` and optional sanitized environment variables, connects
    /// newline-delimited JSON-RPC 2.0, and completes the `hello` handshake.
    pub async fn spawn_with_env(
        engine_bin: &Path,
        args: &[&str],
        env_vars: Option<&BTreeMap<String, String>>,
        product: Product,
    ) -> Result<Self, TransportError> {
        let mut cmd = Command::new(engine_bin);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        if let Some(vars) = env_vars {
            cmd.env_clear();
            cmd.envs(vars);
        }
        let mut child = cmd.spawn().map_err(|err| {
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

        let (tx, mut rx) = mpsc::channel::<String>(OUTBOUND_CHANNEL_CAPACITY);
        let shared = Arc::new(ChannelShared::new());
        let (cancel_tx, mut writer_cancel) = watch::channel(false);
        let mut reader_cancel = cancel_tx.subscribe();

        let writer_shared = Arc::clone(&shared);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = writer_cancel.changed() => {
                        if *writer_cancel.borrow() {
                            break;
                        }
                    }
                    maybe_line = rx.recv() => {
                        let Some(mut line) = maybe_line else { break; };
                        line.push('\n');
                        if let Err(err) = stdin.write_all(line.as_bytes()).await {
                            writer_shared.mark_closed(format!("stdio write failed: {err}"));
                            break;
                        }
                        if let Err(err) = stdin.flush().await {
                            writer_shared.mark_closed(format!("stdio flush failed: {err}"));
                            break;
                        }
                    }
                }
            }
        });

        let reader_shared = Arc::clone(&shared);
        let reader_tx = tx.clone();
        tokio::spawn(async move {
            let mut reader = BufReader::new(stdout);
            let reason = loop {
                tokio::select! {
                    _ = reader_cancel.changed() => {
                        if *reader_cancel.borrow() {
                            break "stdio transport cancelled".to_owned();
                        }
                    }
                    line_res = read_bounded_line(&mut reader, MAX_STDIO_LINE_BYTES) => {
                        match line_res {
                            Ok(Some(line)) => {
                                let trimmed = line.trim();
                                if !trimmed.is_empty() {
                                    let replies = handle_incoming_frame(trimmed, &reader_shared);
                                    for frame in replies {
                                        if reader_tx.send(frame).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                            Ok(None) => break "engine stdio closed (EOF)".to_owned(),
                            Err(err) => break err,
                        }
                    }
                }
            };
            reader_shared.mark_closed(reason);
        });

        let transport = Self {
            channel: JsonRpcChannel::new(tx, shared, cancel_tx),
            child: AsyncMutex::new(child),
        };

        let hello_params = build_hello_params(product, None);
        let client = ProtocolClient::new(&transport);
        client.hello(&hello_params).await?;
        Ok(transport)
    }

    pub fn with_call_timeout(mut self, timeout: Duration) -> Self {
        self.channel = self.channel.with_call_timeout(timeout);
        self
    }

    pub async fn shutdown(&self) {
        self.channel.close();
        let mut guard = self.child.lock().await;
        let _ = guard.kill().await;
    }
}

impl ProtocolTransport for StdioTransport {
    fn call<'a>(
        &'a self,
        method: &'a str,
        params: Value,
    ) -> BoxFuture<'a, Result<Value, TransportError>> {
        self.channel.call(method, params)
    }

    fn call_with_timeout<'a>(
        &'a self,
        method: &'a str,
        params: Value,
        timeout: Option<Duration>,
    ) -> BoxFuture<'a, Result<Value, TransportError>> {
        self.channel.call_with_timeout(method, params, timeout)
    }

    fn open_subscription<'a>(
        &'a self,
        method: &'a str,
        params: Value,
        initial_credits: Option<u32>,
    ) -> BoxFuture<'a, Result<SubscriptionHandle, TransportError>> {
        self.channel
            .open_subscription(method, params, initial_credits)
    }

    fn call_chunked<'a>(
        &'a self,
        method: &'a str,
        params: Value,
        max_bytes: usize,
    ) -> BoxFuture<'a, Result<(Value, Vec<u8>), TransportError>> {
        self.channel.call_chunked(method, params, max_bytes)
    }

    fn poll_events<'a>(&'a self) -> BoxFuture<'a, Result<Vec<ProtocolEvent>, TransportError>> {
        self.channel.poll_events()
    }

    fn next_event<'a>(&'a self) -> BoxFuture<'a, Result<Option<ProtocolEvent>, TransportError>> {
        self.channel.next_event()
    }

    fn reply_handler<'a>(
        &'a self,
        request_id: RequestId,
        result: Value,
    ) -> BoxFuture<'a, Result<(), TransportError>> {
        self.channel.reply_handler(request_id, result)
    }

    fn reply_handler_error<'a>(
        &'a self,
        request_id: RequestId,
        code: &'a str,
        message: &'a str,
    ) -> BoxFuture<'a, Result<(), TransportError>> {
        self.channel.reply_handler_error(request_id, code, message)
    }
}

// ============================================================================
// Feature-gated test-support MockProtocolTransport (excluded from production builds)
// ============================================================================

#[cfg(feature = "test-support")]
mod mock_transport {
    use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
    use std::sync::{Arc, Mutex};
    use std::time::SystemTime;

    use goodfetch_protocol::catalog::Product;
    use goodfetch_protocol::download::DownloadSaved;
    use goodfetch_protocol::effect::{EffectClosed, EffectOpened, EffectOutcome};
    use goodfetch_protocol::foxhound::crawl::{
        CrawlRequestHandleParams, CrawlStartParams, CrawlStarted,
    };
    use goodfetch_protocol::foxhound::fetch::FetchTier;
    use goodfetch_protocol::foxhound::frontier::{
        CrawlRequest, CrawlRequestLinks, HttpMethod, MatchedLink, Seed,
    };
    use goodfetch_protocol::foxhound::session_pool::{ProxyTier, ServingSession};
    use goodfetch_protocol::jsonrpc::RequestId;
    use goodfetch_protocol::page::events::{PageExchange, PageRequest};
    use goodfetch_protocol::page::functions::ScrollCollected;
    use goodfetch_protocol::page::pause::HumanPauseResult;
    use goodfetch_protocol::page::read::{PageRead, UnreadField, UnreadReason};
    use goodfetch_protocol::page::session::{IdentitySaved, SessionClosed, SessionOpened};
    use goodfetch_protocol::page::session_pages::SessionPages;
    use goodfetch_protocol::page::waits::Counted;
    use goodfetch_protocol::page::{
        Acted, BodyHandle, LocatorBool, Navigated, PageId, PageOpened, PageResponse,
        ResponseRedirect, SessionId,
    };
    use goodfetch_protocol::run::{Lifecycle, RunId, RunStarted, StartedAs};
    use serde_json::{Map, Value, json};
    use tokio::sync::Notify;

    use super::{BoxFuture, ProtocolEvent, ProtocolTransport, SubscriptionHandle};
    use crate::error::{FORBIDDEN_V1_METHODS, TransportError};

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
        in_flight_crawl_requests: HashSet<RequestId>,
        handler_replies: Vec<(RequestId, Result<Value, String>)>,
        failing_selectors: HashSet<String>,
        hidden_selectors: HashSet<String>,
        non_unique_selectors: HashSet<String>,
        locator_counts: HashMap<String, u64>,
        page_read_by_url: HashMap<String, VecDeque<PageRead>>,
        page_read_default: Option<PageRead>,
        page_request_bodies_by_url: HashMap<String, Vec<u8>>,
        body_bytes_by_id: HashMap<String, Vec<u8>>,
        redirect_by_url: HashMap<String, (String, Vec<ResponseRedirect>)>,
        download_chunks_by_id: HashMap<String, Vec<u8>>,
        scroll_collected_by_url: HashMap<String, ScrollCollected>,
        links_by_url: HashMap<String, Vec<MatchedLink>>,
        effect_journal: HashMap<String, Option<Value>>,
        active_effects: HashMap<String, String>,
        open_pages: Vec<PageId>,
        current_url_by_page: HashMap<String, String>,
        next_seq: u64,
        next_sub_seq: i64,
    }

    /// Deterministic, instrumented in-memory `ProtocolTransport` for unit tests and counted-work
    /// benchmarks.
    #[derive(Debug, Default)]
    pub struct MockProtocolTransport {
        state: Mutex<MockState>,
        event_notify: Arc<Notify>,
        crawl_idle_notify: Arc<Notify>,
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

        /// Enqueues an engine event or handler request to be returned by `poll_events`/`next_event`.
        pub fn push_event(&self, event: ProtocolEvent) {
            if let Ok(mut guard) = self.state.lock() {
                if let ProtocolEvent::CrawlRequestHandle { ref request_id, .. } = event {
                    guard.in_flight_crawl_requests.insert(request_id.clone());
                }
                guard.events.push_back(event);
            }
            self.event_notify.notify_waiters();
        }

        /// Marks `selector` as missing (`deadline_exceeded`) on `locator.*` calls so fallback
        /// ladders and Drift reporting can be exercised deterministically.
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

        /// Marks `selector` as matching multiple elements (`target_not_unique` unless narrowed with
        /// `LocatorStep::First`).
        pub fn mark_selector_non_unique(&self, selector: &str) {
            if let Ok(mut guard) = self.state.lock() {
                guard.non_unique_selectors.insert(selector.to_owned());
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

        /// Scripts the HTTP response body returned for `url` (both `crawl_request.handle`
        /// document responses and `page.request` + `response.body`).
        pub fn set_page_request_json(&self, url: &str, body: &Value) {
            if let Ok(bytes) = serde_json::to_vec(body)
                && let Ok(mut guard) = self.state.lock()
            {
                guard
                    .page_request_bodies_by_url
                    .insert(url.to_owned(), bytes);
            }
        }

        /// Scripts a redirect response (final URL + redirect chain) for `url`.
        pub fn set_redirect_for_url(
            &self,
            url: &str,
            final_url: &str,
            chain: Vec<ResponseRedirect>,
        ) {
            if let Ok(mut guard) = self.state.lock() {
                guard
                    .redirect_by_url
                    .insert(url.to_owned(), (final_url.to_owned(), chain));
            }
        }

        /// Scripts streamed `$/chunk` bytes returned by remote `download.save_as` (`written: false`).
        pub fn set_remote_download_bytes(&self, download_id: &str, bytes: Vec<u8>) {
            if let Ok(mut guard) = self.state.lock() {
                guard
                    .download_chunks_by_id
                    .insert(download_id.to_owned(), bytes);
            }
        }

        /// Scripts `ScrollCollected` returned by `locator.scroll_collect` for `url`.
        pub fn set_scroll_collected_for_url(&self, url: &str, collected: ScrollCollected) {
            if let Ok(mut guard) = self.state.lock() {
                guard
                    .scroll_collected_by_url
                    .insert(url.to_owned(), collected);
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

        /// Returns every `(request_id, reply)` sent back via `reply_handler` / `reply_handler_error`.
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

    fn mock_page_response(
        state: &MockState,
        requested_url: &str,
        request_id: String,
    ) -> PageResponse {
        let (final_url, redirect_chain) = state
            .redirect_by_url
            .get(requested_url)
            .cloned()
            .unwrap_or_else(|| (requested_url.to_owned(), Vec::new()));
        PageResponse {
            url: final_url,
            status: 200,
            status_text: "OK".to_owned(),
            headers: BTreeMap::new(),
            encoding: Some("utf-8".to_owned()),
            request_id,
            from_service_worker: false,
            redirect_chain,
        }
    }

    fn selector_from_locator_value(val: &Value) -> String {
        // When composed with `LocatorStep::Locator`, inspect the innermost nested locator too if root isn't failing.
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

    fn all_selectors_in_locator(val: &Value) -> Vec<String> {
        let mut out = Vec::new();
        let root = selector_from_locator_value(val);
        if !root.is_empty() {
            out.push(root);
        }
        if let Some(steps) = val.get("steps").and_then(Value::as_array) {
            for step in steps {
                if let Some(nested) = step.get("locator") {
                    let s = selector_from_locator_value(nested);
                    if !s.is_empty() {
                        out.push(s);
                    }
                }
            }
        }
        out
    }

    fn locator_has_first_step(val: &Value) -> bool {
        val.get("steps")
            .and_then(Value::as_array)
            .is_some_and(|steps| {
                steps.iter().any(|s| {
                    s.as_str() == Some("first")
                        || s.get("kind").and_then(Value::as_str) == Some("first")
                        || s.get("first").is_some()
                })
            })
    }

    fn default_mock_dispatch(
        state: &mut MockState,
        method: &str,
        params: &Value,
    ) -> Result<(Value, Vec<u8>, bool), TransportError> {
        if let Some(queue) = state.queued_responses.get_mut(method)
            && let Some(next) = queue.pop_front()
        {
            return next.map(|v| (v, Vec::new(), false));
        }

        let mut notify_events = false;
        let (val, chunks) = match method {
            "hello" | "events.subscribe" | "session.on" | "session.on_login" | "page.on"
            | "page.on_dialog" => (json!({ "ok": true }), Vec::new()),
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
                (
                    serde_json::to_value(started).map_err(|err| TransportError::Codec {
                        method: method.to_owned(),
                        reason: err.to_string(),
                    })?,
                    Vec::new(),
                )
            }
            "run.finish" => (json!({ "finished": true }), Vec::new()),
            "run.new_session" => {
                let seq = next_id_num(state);
                let opened = SessionOpened {
                    session_id: SessionId(format!("sess-{seq}")),
                };
                (
                    serde_json::to_value(opened).map_err(|err| TransportError::Codec {
                        method: method.to_owned(),
                        reason: err.to_string(),
                    })?,
                    Vec::new(),
                )
            }
            "session.close" => (
                serde_json::to_value(SessionClosed {}).map_err(|err| TransportError::Codec {
                    method: method.to_owned(),
                    reason: err.to_string(),
                })?,
                Vec::new(),
            ),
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
                (
                    serde_json::to_value(opened).map_err(|err| TransportError::Codec {
                        method: method.to_owned(),
                        reason: err.to_string(),
                    })?,
                    Vec::new(),
                )
            }
            "session.pages" => {
                let pages = SessionPages {
                    pages: state.open_pages.clone(),
                };
                (
                    serde_json::to_value(pages).map_err(|err| TransportError::Codec {
                        method: method.to_owned(),
                        reason: err.to_string(),
                    })?,
                    Vec::new(),
                )
            }
            "session.save_identity" => {
                let name = params
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("default")
                    .to_owned();
                (
                    serde_json::to_value(IdentitySaved { name }).map_err(|err| {
                        TransportError::Codec {
                            method: method.to_owned(),
                            reason: err.to_string(),
                        }
                    })?,
                    Vec::new(),
                )
            }
            "page.close" => {
                if let Some(pid) = params.get("page_id").and_then(Value::as_str) {
                    state.open_pages.retain(|p| p.0 != pid);
                }
                (json!({ "closed": true }), Vec::new())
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
                let resp = mock_page_response(state, &url, format!("req-{seq}"));
                state.current_url_by_page.insert(page_id, resp.url.clone());
                let navigated = Navigated {
                    response: Some(resp),
                };
                (
                    serde_json::to_value(navigated).map_err(|err| TransportError::Codec {
                        method: method.to_owned(),
                        reason: err.to_string(),
                    })?,
                    Vec::new(),
                )
            }
            "locator.click" | "locator.fill" | "locator.press" | "locator.wait_for" => {
                let locator = params.get("locator").unwrap_or(&Value::Null);
                let selectors = all_selectors_in_locator(locator);
                for sel in &selectors {
                    if state.failing_selectors.contains(sel) {
                        return Err(TransportError::protocol(
                            "deadline_exceeded",
                            format!("selector `{sel}` matched no element before deadline"),
                            true,
                        ));
                    }
                    if state.non_unique_selectors.contains(sel) && !locator_has_first_step(locator)
                    {
                        return Err(TransportError::protocol(
                            "target_not_unique",
                            format!("selector `{sel}` matched multiple elements"),
                            false,
                        ));
                    }
                }
                (
                    serde_json::to_value(Acted {}).map_err(|err| TransportError::Codec {
                        method: method.to_owned(),
                        reason: err.to_string(),
                    })?,
                    Vec::new(),
                )
            }
            "locator.is_visible" => {
                let locator = params.get("locator").unwrap_or(&Value::Null);
                let selectors = all_selectors_in_locator(locator);
                for sel in &selectors {
                    if state.non_unique_selectors.contains(sel) && !locator_has_first_step(locator)
                    {
                        return Err(TransportError::protocol(
                            "target_not_unique",
                            format!("selector `{sel}` matched multiple elements"),
                            false,
                        ));
                    }
                }
                let visible = !selectors.iter().any(|s| {
                    state.failing_selectors.contains(s) || state.hidden_selectors.contains(s)
                });
                (
                    serde_json::to_value(LocatorBool { value: visible }).map_err(|err| {
                        TransportError::Codec {
                            method: method.to_owned(),
                            reason: err.to_string(),
                        }
                    })?,
                    Vec::new(),
                )
            }
            "locator.count" | "locator.wait_for_count" => {
                let locator = params.get("locator").unwrap_or(&Value::Null);
                let selectors = all_selectors_in_locator(locator);
                let count = if selectors
                    .iter()
                    .any(|s| state.failing_selectors.contains(s))
                {
                    0
                } else {
                    selectors
                        .iter()
                        .find_map(|s| state.locator_counts.get(s).copied())
                        .unwrap_or(1)
                };
                (
                    serde_json::to_value(Counted { count }).map_err(|err| {
                        TransportError::Codec {
                            method: method.to_owned(),
                            reason: err.to_string(),
                        }
                    })?,
                    Vec::new(),
                )
            }
            "page.keyboard.press" | "dialog.accept" | "dialog.dismiss" => (
                serde_json::to_value(Acted {}).map_err(|err| TransportError::Codec {
                    method: method.to_owned(),
                    reason: err.to_string(),
                })?,
                Vec::new(),
            ),
            "page.wait_for_url" | "page.wait_for_load_state" => (json!({ "ok": true }), Vec::new()),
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
                let req_id = format!("req-{seq}");
                let resp = mock_page_response(state, &url, req_id.clone());
                let exchange = PageExchange {
                    request: PageRequest {
                        page_id: PageId(page_id.to_owned()),
                        request_id: req_id,
                        url,
                        method: "GET".to_owned(),
                        headers: BTreeMap::new(),
                        post_data: None,
                        resource_type: "fetch".to_owned(),
                        is_navigation_request: false,
                        redirect_chain: Vec::new(),
                        redirected_from: None,
                        failure: None,
                    },
                    response: resp,
                };
                (
                    serde_json::to_value(exchange).map_err(|err| TransportError::Codec {
                        method: method.to_owned(),
                        reason: err.to_string(),
                    })?,
                    Vec::new(),
                )
            }
            "page.pause" => {
                let res = HumanPauseResult {
                    resolved_by: goodfetch_protocol::page::pause::PauseResolvedBy::Person,
                    person: Some("operator".to_owned()),
                    waited: 1,
                };
                (
                    serde_json::to_value(res).map_err(|err| TransportError::Codec {
                        method: method.to_owned(),
                        reason: err.to_string(),
                    })?,
                    Vec::new(),
                )
            }
            "download.save_as" => {
                let dl_id = params
                    .get("download_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if let Some(bytes) = state.download_chunks_by_id.get(dl_id).cloned() {
                    let saved = DownloadSaved {
                        size: bytes.len() as u64,
                        sha256: "0".repeat(64),
                        written: false,
                    };
                    (
                        serde_json::to_value(saved).map_err(|err| TransportError::Codec {
                            method: method.to_owned(),
                            reason: err.to_string(),
                        })?,
                        bytes,
                    )
                } else {
                    let saved = DownloadSaved {
                        size: 0,
                        sha256: "0".repeat(64),
                        written: true,
                    };
                    (
                        serde_json::to_value(saved).map_err(|err| TransportError::Codec {
                            method: method.to_owned(),
                            reason: err.to_string(),
                        })?,
                        Vec::new(),
                    )
                }
            }
            "locator.scroll_collect" => {
                let page_id = params
                    .pointer("/locator/page_id")
                    .and_then(Value::as_str)
                    .unwrap_or("page-1");
                let url = state
                    .current_url_by_page
                    .get(page_id)
                    .cloned()
                    .unwrap_or_default();
                let collected =
                    state
                        .scroll_collected_by_url
                        .get(&url)
                        .cloned()
                        .unwrap_or(ScrollCollected {
                            rows: Vec::new(),
                            ended: goodfetch_protocol::page::functions::ListEnded::EndOfList,
                            declared: None,
                        });
                (
                    serde_json::to_value(collected).map_err(|err| TransportError::Codec {
                        method: method.to_owned(),
                        reason: err.to_string(),
                    })?,
                    Vec::new(),
                )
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
                    return Ok((
                        serde_json::to_value(read).map_err(|err| TransportError::Codec {
                            method: method.to_owned(),
                            reason: err.to_string(),
                        })?,
                        Vec::new(),
                        false,
                    ));
                }
                if let Some(default_read) = state.page_read_default.clone() {
                    return Ok((
                        serde_json::to_value(default_read).map_err(|err| {
                            TransportError::Codec {
                                method: method.to_owned(),
                                reason: err.to_string(),
                            }
                        })?,
                        Vec::new(),
                        false,
                    ));
                }
                let mut values = Map::new();
                let mut unread = Vec::new();
                if let Some(fields) = params.get("fields").and_then(Value::as_object) {
                    for (name, spec) in fields {
                        if let Some(row_fields) = spec.get("fields").and_then(Value::as_object) {
                            let row_sel = spec
                                .pointer("/rows/selector")
                                .and_then(Value::as_str)
                                .unwrap_or_default();
                            if !row_sel.is_empty() && state.failing_selectors.contains(row_sel) {
                                values.insert(name.clone(), json!([]));
                            } else {
                                let mut row_obj = Map::new();
                                for (fname, fspec) in row_fields {
                                    let sels = extract_page_field_selectors(fspec);
                                    let ok = !sels.is_empty()
                                        && sels
                                            .iter()
                                            .any(|s| !state.failing_selectors.contains(s));
                                    if !ok && !sels.is_empty() {
                                        row_obj.insert(fname.clone(), Value::Null);
                                        unread.push(UnreadField {
                                            field: format!("/{name}/0/{fname}"),
                                            reason: UnreadReason::NoElement,
                                            text: None,
                                        });
                                    } else {
                                        row_obj.insert(
                                            fname.clone(),
                                            Value::String(format!("mock-{fname}")),
                                        );
                                    }
                                }
                                values.insert(name.clone(), json!([Value::Object(row_obj)]));
                            }
                            continue;
                        }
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
                (
                    serde_json::to_value(PageRead { values, unread }).map_err(|err| {
                        TransportError::Codec {
                            method: method.to_owned(),
                            reason: err.to_string(),
                        }
                    })?,
                    Vec::new(),
                )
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
                let resp = mock_page_response(state, &url, req_id);
                (
                    serde_json::to_value(resp).map_err(|err| TransportError::Codec {
                        method: method.to_owned(),
                        reason: err.to_string(),
                    })?,
                    Vec::new(),
                )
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
                (
                    serde_json::to_value(handle).map_err(|err| TransportError::Codec {
                        method: method.to_owned(),
                        reason: err.to_string(),
                    })?,
                    Vec::new(),
                )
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
                (
                    serde_json::to_value(opened).map_err(|err| TransportError::Codec {
                        method: method.to_owned(),
                        reason: err.to_string(),
                    })?,
                    Vec::new(),
                )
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
                (
                    serde_json::to_value(closed).map_err(|err| TransportError::Codec {
                        method: method.to_owned(),
                        reason: err.to_string(),
                    })?,
                    Vec::new(),
                )
            }
            "crawl.start" => {
                let seq = next_id_num(state);
                let parsed: CrawlStartParams =
                    serde_json::from_value(params.clone()).map_err(|err| {
                        TransportError::Codec {
                            method: method.to_owned(),
                            reason: err.to_string(),
                        }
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
                        let crawl_req_id = format!("crawl-req-{item_seq}");
                        if let Some(bytes) =
                            state.page_request_bodies_by_url.get(&req_seed.url).cloned()
                        {
                            state.body_bytes_by_id.insert(crawl_req_id.clone(), bytes);
                        }
                        let resp = mock_page_response(state, &req_seed.url, crawl_req_id);
                        state
                            .current_url_by_page
                            .insert(page_id.0.clone(), resp.url.clone());
                        let req_id_wire = RequestId::Number(item_seq as i64);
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
                            response: Some(resp),
                        };
                        state.in_flight_crawl_requests.insert(req_id_wire.clone());
                        state.events.push_back(ProtocolEvent::CrawlRequestHandle {
                            request_id: req_id_wire,
                            params: Box::new(handle),
                        });
                        notify_events = true;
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
                (
                    serde_json::to_value(started).map_err(|err| TransportError::Codec {
                        method: method.to_owned(),
                        reason: err.to_string(),
                    })?,
                    Vec::new(),
                )
            }
            "crawl_request.push" => (json!({ "pushed": true }), Vec::new()),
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
                let crawl_req_id = format!("crawl-req-{item_seq}");
                if let Some(bytes) = state.page_request_bodies_by_url.get(&url).cloned() {
                    state.body_bytes_by_id.insert(crawl_req_id.clone(), bytes);
                }
                let resp = mock_page_response(state, &url, crawl_req_id);
                state
                    .current_url_by_page
                    .insert(page_id.0.clone(), resp.url.clone());
                let req_id_wire = RequestId::Number(item_seq as i64);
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
                    response: Some(resp),
                };
                state.in_flight_crawl_requests.insert(req_id_wire.clone());
                state.events.push_back(ProtocolEvent::CrawlRequestHandle {
                    request_id: req_id_wire,
                    params: Box::new(handle),
                });
                notify_events = true;
                (json!({ "added": true, "url": url }), Vec::new())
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
                (
                    serde_json::to_value(CrawlRequestLinks { links }).map_err(|err| {
                        TransportError::Codec {
                            method: method.to_owned(),
                            reason: err.to_string(),
                        }
                    })?,
                    Vec::new(),
                )
            }
            "crawl_request.enqueue_links" => (json!({ "links": [] }), Vec::new()),
            _ => (json!({ "ok": true }), Vec::new()),
        };

        Ok((val, chunks, notify_events))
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
                let (res, _, notify_events) = {
                    let mut guard = self.state.lock().map_err(|_| {
                        TransportError::Io("mock transport lock poisoned".to_owned())
                    })?;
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
                    default_mock_dispatch(&mut guard, method, &params)?
                };
                if notify_events {
                    self.event_notify.notify_waiters();
                }
                Ok(res)
            })
        }

        fn call_with_timeout<'a>(
            &'a self,
            method: &'a str,
            params: Value,
            _timeout: Option<std::time::Duration>,
        ) -> BoxFuture<'a, Result<Value, TransportError>> {
            Box::pin(async move {
                // Match real Foxhound engine semantics: `run.finish` resolves only after every
                // queued and in-flight `crawl_request.handle` has been answered!
                if method == "run.finish" {
                    loop {
                        let notified = self.crawl_idle_notify.notified();
                        let idle = self
                            .state
                            .lock()
                            .map(|g| g.in_flight_crawl_requests.is_empty())
                            .unwrap_or(true);
                        if idle {
                            break;
                        }
                        notified.await;
                    }
                }
                self.call(method, params).await
            })
        }

        fn open_subscription<'a>(
            &'a self,
            method: &'a str,
            params: Value,
            _initial_credits: Option<u32>,
        ) -> BoxFuture<'a, Result<SubscriptionHandle, TransportError>> {
            Box::pin(async move {
                let seq = {
                    let mut guard = self.state.lock().map_err(|_| {
                        TransportError::Io("mock transport lock poisoned".to_owned())
                    })?;
                    if FORBIDDEN_V1_METHODS.contains(&method) {
                        guard.forbidden_attempts += 1;
                        return Err(TransportError::ForbiddenMethod {
                            method: method.to_owned(),
                        });
                    }
                    guard.calls.push(RecordedCall {
                        method: method.to_owned(),
                        params,
                    });
                    *guard.method_counts.entry(method.to_owned()).or_insert(0) += 1;
                    guard.next_sub_seq += 1;
                    guard.next_sub_seq
                };
                Ok(SubscriptionHandle::noop(RequestId::Number(seq)))
            })
        }

        fn call_chunked<'a>(
            &'a self,
            method: &'a str,
            params: Value,
            _max_bytes: usize,
        ) -> BoxFuture<'a, Result<(Value, Vec<u8>), TransportError>> {
            Box::pin(async move {
                let (res, chunks, notify_events) = {
                    let mut guard = self.state.lock().map_err(|_| {
                        TransportError::Io("mock transport lock poisoned".to_owned())
                    })?;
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
                    default_mock_dispatch(&mut guard, method, &params)?
                };
                if notify_events {
                    self.event_notify.notify_waiters();
                }
                Ok((res, chunks))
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

        fn next_event<'a>(
            &'a self,
        ) -> BoxFuture<'a, Result<Option<ProtocolEvent>, TransportError>> {
            Box::pin(async move {
                loop {
                    let notified = self.event_notify.notified();
                    {
                        let mut guard = self.state.lock().map_err(|_| {
                            TransportError::Io("mock transport lock poisoned".to_owned())
                        })?;
                        if let Some(ev) = guard.events.pop_front() {
                            return Ok(Some(ev));
                        }
                    }
                    notified.await;
                }
            })
        }

        fn reply_handler<'a>(
            &'a self,
            request_id: RequestId,
            result: Value,
        ) -> BoxFuture<'a, Result<(), TransportError>> {
            Box::pin(async move {
                let became_idle = {
                    let mut guard = self.state.lock().map_err(|_| {
                        TransportError::Io("mock transport lock poisoned".to_owned())
                    })?;
                    guard.in_flight_crawl_requests.remove(&request_id);
                    guard.handler_replies.push((request_id, Ok(result)));
                    guard.in_flight_crawl_requests.is_empty()
                };
                if became_idle {
                    self.crawl_idle_notify.notify_waiters();
                }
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
                let became_idle = {
                    let mut guard = self.state.lock().map_err(|_| {
                        TransportError::Io("mock transport lock poisoned".to_owned())
                    })?;
                    guard.in_flight_crawl_requests.remove(&request_id);
                    guard
                        .handler_replies
                        .push((request_id, Err(format!("{code}: {message}"))));
                    guard.in_flight_crawl_requests.is_empty()
                };
                if became_idle {
                    self.crawl_idle_notify.notify_waiters();
                }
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
}

#[cfg(feature = "test-support")]
pub use mock_transport::{MockProtocolTransport, RecordedCall};

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;
    use tokio_tungstenite::accept_async;

    #[tokio::test]
    async fn json_rpc_channel_handles_subscriptions_events_chunks_malformed_handler_and_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let ws = accept_async(stream).await.expect("ws handshake");
            let (mut write, mut read) = ws.split();

            let mut saw_credit_for_sub = false;
            let mut saw_credit_for_chunk = false;
            let mut saw_invalid_params_reply = false;
            let mut saw_cancel = false;

            while let Some(Ok(WsMessage::Text(raw))) = read.next().await {
                let msg: Value = serde_json::from_str(&raw).expect("json");
                if let Some(method) = msg.get("method").and_then(Value::as_str) {
                    let id = msg.get("id").cloned();
                    match method {
                        "hello" => {
                            let reply = json!({"jsonrpc": "2.0", "id": id, "result": {"ok": true}});
                            write
                                .send(WsMessage::Text(reply.to_string().into()))
                                .await
                                .expect("send hello");
                        }
                        "events.subscribe" => {
                            // Never replies immediately! Wait for $/credit then emit $/events!
                            let sub_id = id.expect("sub id");
                            let batch = json!({
                                "jsonrpc": "2.0",
                                "method": "$/events",
                                "params": {
                                    "id": sub_id,
                                    "events": [{
                                        "position": 1,
                                        "event": "page.download",
                                        "data": {
                                            "page_id": "p-1",
                                            "url": "https://shop.test/a.pdf",
                                            "suggested_filename": "a.pdf"
                                        }
                                    }]
                                }
                            });
                            write
                                .send(WsMessage::Text(batch.to_string().into()))
                                .await
                                .expect("send batch");

                            // Also send a malformed handler request -> client MUST reply invalid_params!
                            let bad_handler = json!({
                                "jsonrpc": "2.0",
                                "id": 999,
                                "method": "dialog.handle",
                                "params": { "bogus": true }
                            });
                            write
                                .send(WsMessage::Text(bad_handler.to_string().into()))
                                .await
                                .expect("send bad handler");
                        }
                        "$/credit" => {
                            if msg.pointer("/params/credits").and_then(Value::as_u64) == Some(64) {
                                saw_credit_for_sub = true;
                            } else {
                                saw_credit_for_chunk = true;
                            }
                        }
                        "$/cancel" => {
                            saw_cancel = true;
                        }
                        "page.body" => {
                            let call_id = id.expect("body id");
                            let chunk = json!({
                                "jsonrpc": "2.0",
                                "method": "$/chunk",
                                "params": {
                                    "id": call_id,
                                    "offset": 0,
                                    "data": BASE64_STANDARD.encode(b"hello-chunk")
                                }
                            });
                            write
                                .send(WsMessage::Text(chunk.to_string().into()))
                                .await
                                .expect("send chunk");
                            let reply = json!({
                                "jsonrpc": "2.0",
                                "id": call_id,
                                "result": { "size": 11 }
                            });
                            write
                                .send(WsMessage::Text(reply.to_string().into()))
                                .await
                                .expect("send body result");
                        }
                        "hang.forever" => {
                            // Drop connection abruptly to test EOF cleanup (must not hang!).
                            break;
                        }
                        _ => {}
                    }
                } else if msg.get("id").and_then(Value::as_i64) == Some(999)
                    && msg.pointer("/error/data/code").and_then(Value::as_str)
                        == Some("invalid_params")
                {
                    saw_invalid_params_reply = true;
                }
            }

            (
                saw_credit_for_sub,
                saw_credit_for_chunk,
                saw_invalid_params_reply,
                saw_cancel,
            )
        });

        let url = format!("ws://{addr}");
        let ws = WebSocketTransport::connect(&url, None, Product::Collie)
            .await
            .expect("connect");
        let client = ProtocolClient::new(&ws);

        // 1. Non-blocking subscription returns immediately and receives $/events!
        let sub = client
            .events_subscribe(&EventsSubscribeParams::default())
            .await
            .expect("open events.subscribe without deadlock");
        let ev = client
            .next_event()
            .await
            .expect("next_event")
            .expect("download event");
        assert!(matches!(ev, ProtocolEvent::PageDownload { .. }));
        drop(sub);

        // 2. Chunked `page.body` collects $/chunk Base64 bytes cleanly!
        let handle = BodyHandle {
            run_id: goodfetch_protocol::run::RunId::parse("run-chunk-1").expect("run id"),
            body: "0".repeat(64),
            path: String::new(),
            size: 11,
        };
        let body = client.read_body_bytes(&handle).await.expect("chunked body");
        assert_eq!(body, b"hello-chunk");

        // 3. Abrupt server EOF immediately fails pending RPC instead of hanging forever!
        let eof_err = client
            .call_raw("hang.forever", json!({}))
            .await
            .expect_err("EOF must wake and fail pending RPC");
        assert!(matches!(eof_err, TransportError::Io(_)));

        let (saw_sub_credit, saw_chunk_credit, saw_bad_reply, saw_cancel) =
            server.await.expect("server join");
        assert!(saw_sub_credit, "expected initial $/credit on subscription");
        assert!(saw_chunk_credit, "expected $/credit on chunked stream");
        assert!(
            saw_bad_reply,
            "expected invalid_params reply on malformed handler request"
        );
        assert!(saw_cancel, "expected $/cancel when subscription dropped");
    }
}
