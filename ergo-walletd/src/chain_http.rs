//! HTTP chain adapter for the standalone daemon.
//!
//! # What the wire proves
//!
//! Every block and every snapshot header arrives with its raw serialized
//! header. This adapter recomputes each id as `blake2b256(header_bytes)` and
//! reads the height and parent (and, for snapshot headers, the timestamp) out
//! of the decoded header, so a node cannot serve a block under an id its header
//! does not hash to, or place a genuine header at a height or parent it does
//! not carry. ErgoBox bytes are parsed canonically and every recomputable box
//! field is checked.
//!
//! Every header's proof of work is checked against its own `nBits`. Every
//! transaction arrives with its serialized bytes: the adapter recomputes each
//! transaction id and witness id, checks the structured inputs and outputs
//! against the parsed transaction, and recomputes the block's transactions
//! root against its header. A node therefore cannot alter, add or drop a
//! transaction inside a block it serves.
//!
//! What is still taken from the authenticated node on trust: that the
//! difficulty a header states is the one required at its height (the adapter
//! does not follow difficulty adjustment), that the served chain is the best
//! chain, that no block is withheld, mempool contents, and transaction
//! admission.
//!
//! # Bounded pages
//!
//! Every response body is capped at [`MAX_RESPONSE_BODY_BYTES`]. For
//! `blocks-since` that cap is what bounds the *page size*, so a page the node
//! cannot fit is reported here as the typed `PageTooLarge` error and not retried
//! by the client: the sync loop answers it by asking for half the page, and only
//! a one-block page over the cap is terminal (a single block larger than the
//! budget), failing the pass closed with an error naming both the cap and the
//! page size. See [`crate::sync::DEFAULT_BLOCKS_PER_PAGE`].

use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ergo_ser::ergo_box::serialize_ergo_box;
use ergo_wallet_protocol::chain as wire;
use ergo_wallet_service::chain::read_chain_box;
use ergo_wallet_service::{
    AddressHistory, AddressUsage, ChainBlock, ChainBox, ChainClient, ChainClientError, ChainInput,
    ChainOutput, ChainSnapshot, ChainTransaction, CommittedTip, IndexedTransaction,
    ReemissionInput, SubmitRequest, SubmitResponse, UtxoLookup,
};
use reqwest::blocking::{Client, Response};
use reqwest::header::HeaderValue;
use reqwest::{StatusCode, Url};
use serde::de::DeserializeOwned;

use crate::config::ApiKey;

const API_KEY_HEADER: &str = "api_key";
/// Hard ceiling on any response body the daemon will buffer. `blocks-since`
/// pages are the reason it exists: the wire form hex-encodes every output box,
/// so a page's body is roughly twice the blocks it carries, and an unbounded
/// page would grow with `sync_batch` until it hit this.
pub const MAX_RESPONSE_BODY_BYTES: usize = 16 * 1024 * 1024;
/// How far a page of a single block may go over that ceiling. There is no
/// smaller request to fall back to.
const SINGLE_BLOCK_BODY_FACTOR: usize = 8;
/// Most transactions per page when reading an address from the node's index.
/// Each listed transaction carries its full boxes, so a page of large ones is
/// asked for again with fewer.
const INDEX_PAGE: usize = 50;
/// Times an address listing is re-read when the index moves under it.
const INDEX_READ_ATTEMPTS: usize = 3;
const SPENDING_CONTEXT_PATH: &str = "api/v1/wallet-sync/spending-context";
/// How long a node that answered the spending-context `POST` with `404` or
/// `405` is assumed to still lack that form before it is asked again.
pub const SPENDING_REQUEST_FORM_RETRY: Duration = Duration::from_secs(60 * 60);
/// How long the spending-context `POST` is not sent again after it was not
/// delivered: its connection failed, was reset while the request was sent, or
/// did not open within the connect timeout, as when a node or proxy drops a
/// large request body.
pub const SPENDING_REQUEST_TRANSPORT_RETRY: Duration = Duration::from_secs(5 * 60);
/// The most of a `503` spending-context error body read to find its reason.
const SPENDING_ERROR_BODY_BYTES: usize = 16 * 1024;
/// How long the body of a `503` spending-context answer is read to find its
/// reason. A body that does not arrive by then leaves the answer unavailable.
const SPENDING_ERROR_BODY_DEADLINE: Duration = Duration::from_secs(2);
/// Longest wait before a request is repeated, whatever `Retry-After` says.
pub(crate) const LONGEST_WAIT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(30);

pub struct HttpChainClient {
    client: Client,
    cancelled: AtomicBool,
    base_url: Url,
    api_key: ApiKey,
    max_response_body_bytes: usize,
    /// Until when the spending-context `POST` is not sent: after the node
    /// answered it with `404` or `405` ([`SPENDING_REQUEST_FORM_RETRY`]), or
    /// its connection failed or did not open in time, or a proxy refused its
    /// size with `413` ([`SPENDING_REQUEST_TRANSPORT_RETRY`]), so such a node
    /// is not sent a request body on every command. Cleared on every
    /// daemon start and by a `POST` that is answered.
    spending_request_paused_until: parking_lot::Mutex<Option<Instant>>,
}

impl std::fmt::Debug for HttpChainClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HttpChainClient")
            .field("base_url", &self.base_url)
            .field("api_key", &"[REDACTED]")
            .field("max_response_body_bytes", &self.max_response_body_bytes)
            .finish()
    }
}

impl HttpChainClient {
    /// Blocking constructor. **Must be called from a thread that is not inside
    /// an async context** — see [`Self::new_in_runtime`] for the async-safe
    /// form and [`crate::prepare`] for how the daemon avoids the trap.
    pub fn new(base_url: Url, api_key: ApiKey) -> Result<Self, ChainClientError> {
        Self::with_timeouts(base_url, api_key, CONNECT_TIMEOUT, TOTAL_TIMEOUT)
    }

    /// Same client as [`Self::new`], built from a thread that *is* inside a
    /// Tokio runtime.
    ///
    /// # Why the blocking constructor cannot be used from async code
    ///
    /// `reqwest`'s blocking client owns a private Tokio runtime, created and
    /// dropped inside `ClientBuilder::build`. Tokio refuses to drop a runtime on
    /// a thread that is inside an async context, and `reqwest` drops a shell
    /// runtime while it is *entered* in exactly that situation, so `build`
    /// **panics** on a runtime worker. (The abort is `debug_assertions`-gated on
    /// the `reqwest` side, which is why it only reproduces in a dev/test build.)
    /// The daemon therefore builds the client in [`crate::prepare`], before its
    /// own runtime exists, and never from an `async fn`.
    ///
    /// A `#[tokio::test]` (or any embedder already inside a runtime) has no such
    /// window, so this constructor provides one: the build is handed to the
    /// runtime's blocking pool, whose threads are *not* inside an async context,
    /// and the finished client — `Send + Sync`, like the one `prepare` builds —
    /// is moved back. Pinned by `tests/it/daemon_boot.rs`.
    pub async fn new_in_runtime(base_url: Url, api_key: ApiKey) -> Result<Self, ChainClientError> {
        Self::with_timeouts_on_blocking_pool(base_url, api_key, CONNECT_TIMEOUT, TOTAL_TIMEOUT)
            .await
    }

    /// [`Self::new_in_runtime`] with explicit timeouts, for tests that need a
    /// short ceiling.
    pub async fn with_timeouts_in_runtime(
        base_url: Url,
        api_key: ApiKey,
        connect_timeout: Duration,
        total_timeout: Duration,
    ) -> Result<Self, ChainClientError> {
        Self::with_timeouts_on_blocking_pool(base_url, api_key, connect_timeout, total_timeout)
            .await
    }

    async fn with_timeouts_on_blocking_pool(
        base_url: Url,
        api_key: ApiKey,
        connect_timeout: Duration,
        total_timeout: Duration,
    ) -> Result<Self, ChainClientError> {
        tokio::task::spawn_blocking(move || {
            Self::with_timeouts(base_url, api_key, connect_timeout, total_timeout)
        })
        .await
        .map_err(|error| {
            ChainClientError::Transport(format!("HTTP client initialization task failed: {error}"))
        })?
    }

    /// Blocking constructor. **Must be called from a thread that is not inside
    /// an async context** — a `#[tokio::test]` body, an `async fn`, or anything
    /// under `#[tokio::main]` will make `reqwest` panic. Use
    /// [`Self::with_timeouts_in_runtime`] there, and [`Self::new`] in
    /// [`crate::prepare`], which the binary calls before it starts a runtime.
    ///
    /// There is deliberately no runtime check here. `Handle::try_current()`
    /// cannot tell the two apart: it is `Ok` on a blocking-pool thread (where
    /// the build is safe) as well as on an entered worker (where it panics), so
    /// a check built on it would reject the one context that works. The
    /// invariant is documented, structurally enforced by `main`, and exercised
    /// end-to-end by `tests/it/daemon_boot.rs`.
    pub fn with_timeouts(
        base_url: Url,
        api_key: ApiKey,
        connect_timeout: Duration,
        total_timeout: Duration,
    ) -> Result<Self, ChainClientError> {
        Self::build(base_url, api_key, connect_timeout, total_timeout, None)
    }

    /// Blocking constructor for an `https` node whose certificate must chain
    /// to `roots`; the system roots are not trusted. Same threading contract
    /// as [`Self::with_timeouts`].
    pub fn with_trusted_roots(
        base_url: Url,
        api_key: ApiKey,
        roots: Vec<reqwest::Certificate>,
    ) -> Result<Self, ChainClientError> {
        Self::build(
            base_url,
            api_key,
            CONNECT_TIMEOUT,
            TOTAL_TIMEOUT,
            Some(roots),
        )
    }

    fn build(
        mut base_url: Url,
        api_key: ApiKey,
        connect_timeout: Duration,
        total_timeout: Duration,
        roots: Option<Vec<reqwest::Certificate>>,
    ) -> Result<Self, ChainClientError> {
        if !base_url.path().ends_with('/') {
            let path = format!("{}/", base_url.path());
            base_url.set_path(&path);
        }
        let mut builder = Client::builder()
            .connect_timeout(connect_timeout)
            .timeout(total_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .pool_max_idle_per_host(2);
        if let Some(roots) = roots {
            builder = builder.tls_built_in_root_certs(false).https_only(true);
            for root in roots {
                builder = builder.add_root_certificate(root);
            }
        }
        let client = builder.build().map_err(|_| {
            ChainClientError::Transport("HTTP client initialization failed".to_string())
        })?;
        Ok(Self {
            client,
            cancelled: AtomicBool::new(false),
            base_url,
            api_key,
            max_response_body_bytes: MAX_RESPONSE_BODY_BYTES,
            spending_request_paused_until: parking_lot::Mutex::new(None),
        })
    }

    /// Whether the spending-context `POST` recently found no such form or
    /// failed to connect; the daemon then does not build or send the request.
    pub fn spending_request_paused(&self) -> bool {
        self.spending_request_paused_until
            .lock()
            .is_some_and(|until| Instant::now() < until)
    }

    fn pause_spending_request(&self, period: Duration) {
        *self.spending_request_paused_until.lock() = Some(Instant::now() + period);
    }

    pub fn base_url(&self) -> &Url {
        &self.base_url
    }

    fn get_bytes(&self, path: &str) -> Result<Vec<u8>, ChainClientError> {
        self.request_bytes(path, None)
    }

    /// `deadline` overrides the client's total timeout for this one request.
    /// Read paths use it so a local API read cannot inherit the sync path's
    /// 30s budget.
    fn request_bytes(
        &self,
        path: &str,
        deadline: Option<Duration>,
    ) -> Result<Vec<u8>, ChainClientError> {
        self.outside_runtime(|| {
            let response = self.send(path, deadline)?;
            if response.status().is_success() {
                return read_body(response, self.max_response_body_bytes).map_err(Into::into);
            }
            Err(self.status_error(response)?)
        })
    }

    /// The answer to a box lookup. `None` only when the node itself says that it
    /// has no such box: any other `404`, such as that of a proxy which does not
    /// know the address, says nothing about the box.
    fn box_answer(&self, path: &str) -> Result<Option<Vec<u8>>, ChainClientError> {
        self.outside_runtime(|| {
            let response = self.send(path, None)?;
            let status = response.status();
            if !status.is_success() && status != StatusCode::NOT_FOUND {
                return Err(self.status_error(response)?);
            }
            let body = read_body(response, self.max_response_body_bytes)
                .map_err(ChainClientError::from)?;
            if status.is_success() {
                return Ok(Some(body));
            }
            match native_reason(&body).as_deref() {
                Some(NO_SUCH_BOX) => Ok(None),
                _ => Err(unexpected_not_found(&body)),
            }
        })
    }

    /// Send one GET and hand back the raw response, so callers that need a
    /// different *body* policy (see [`Self::page_bytes`]) can share the URL,
    /// header, and transport handling instead of duplicating it.
    fn send(&self, path: &str, deadline: Option<Duration>) -> Result<Response, ChainClientError> {
        self.send_request(reqwest::Method::GET, path, None, deadline)
    }

    /// [`Self::send`] with any method and an optional JSON body.
    fn send_request(
        &self,
        method: reqwest::Method,
        path: &str,
        json_body: Option<Vec<u8>>,
        deadline: Option<Duration>,
    ) -> Result<Response, ChainClientError> {
        self.send_request_with(method, path, json_body, deadline, map_transport_error)
    }

    /// [`Self::send_request`] with the caller's mapping of a failed send.
    fn send_request_with(
        &self,
        method: reqwest::Method,
        path: &str,
        json_body: Option<Vec<u8>>,
        deadline: Option<Duration>,
        send_error: impl FnOnce(reqwest::Error) -> ChainClientError,
    ) -> Result<Response, ChainClientError> {
        if self.cancelled.load(Ordering::SeqCst) {
            return Err(ChainClientError::ShuttingDown(
                "wallet daemon shutdown".to_string(),
            ));
        }
        let url = self
            .base_url
            .join(path)
            .map_err(|_| ChainClientError::Protocol("invalid chain endpoint URL".to_string()))?;
        let value = HeaderValue::from_bytes(self.api_key.expose())
            .map_err(|_| ChainClientError::Protocol("API key is not a valid header".to_string()))?;
        let mut request = self
            .client
            .request(method, url)
            .header(API_KEY_HEADER, value);
        if let Some(deadline) = deadline {
            request = request.timeout(deadline);
        }
        if let Some(body) = json_body {
            request = request
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body);
        }
        let response = request.send().map_err(send_error)?;
        if self.cancelled.load(Ordering::SeqCst) {
            return Err(ChainClientError::ShuttingDown(
                "wallet daemon shutdown".to_string(),
            ));
        }
        Ok(response)
    }

    /// Map a non-success response onto the typed error. Consumes the response
    /// because a refusal is told apart by its body: what the node itself says is
    /// an answer, and anything else, such as the page of a proxy, a fault that
    /// passes ([`ChainClientError::Unavailable`]). The body is parsed into a
    /// typed shape and never surfaced as text, so a node cannot smuggle a body
    /// into a log line.
    fn status_error(&self, response: Response) -> Result<ChainClientError, ChainClientError> {
        let status = response.status();
        match status {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                return Ok(ChainClientError::Unauthorized)
            }
            StatusCode::CONFLICT => return Ok(ChainClientError::Conflict),
            StatusCode::TOO_MANY_REQUESTS => {
                return Ok(ChainClientError::Overloaded {
                    detail: "the node limits the requests of this daemon".into(),
                    retry_after: retry_after(&response),
                })
            }
            StatusCode::REQUEST_TIMEOUT => {
                return Ok(ChainClientError::Unavailable(format!(
                    "node returned HTTP {status}"
                )))
            }
            _ => {}
        }
        let of_the_node = response.url().path().contains(wire::WALLET_SYNC_PATH);
        let body =
            read_body(response, self.max_response_body_bytes).map_err(ChainClientError::from)?;
        if status.is_server_error() {
            let reason = native_reason(&body).filter(|reason| is_reason(reason));
            return Ok(ChainClientError::Unavailable(match reason {
                Some(reason) => format!("node returned HTTP {status}: {reason}"),
                None => format!("node returned HTTP {status}"),
            }));
        }
        if of_the_node && status == StatusCode::NOT_FOUND {
            return Ok(match native_reason(&body).as_deref() {
                Some(UNKNOWN_BLOCK) => ChainClientError::UnsupportedHistory {
                    reason: "the node has never seen that block".into(),
                },
                _ => unexpected_not_found(&body),
            });
        }
        if of_the_node && status == StatusCode::GONE {
            return pruned_history(&body);
        }
        // Only the node's own refusal says that the request was wrong. Its
        // reason is a code of ours, never free text.
        Ok(match native_reason(&body) {
            Some(reason) if is_reason(&reason) => {
                ChainClientError::Protocol(format!("the node refused with {status}: {reason}"))
            }
            _ => foreign(status),
        })
    }

    /// Body fetch for one `blocks-since` page.
    ///
    /// Identical to [`Self::request_bytes`] except for the body policy, and the
    /// difference is the whole point: the sync loop bounds a page by block
    /// count (`crate::sync::DEFAULT_BLOCKS_PER_PAGE`), and the byte cap is what
    /// stops a page from being unbounded. A body over the cap is reported as
    /// `PageTooLarge`, naming both numbers; the sync loop retries it with a
    /// smaller page, and terminally only when the page is already one block.
    /// Such a page may be [`SINGLE_BLOCK_BODY_FACTOR`] times larger.
    fn page_bytes(&self, path: &str, blocks: u32) -> Result<Vec<u8>, ChainClientError> {
        self.outside_runtime(|| {
            let response = self.send(path, None)?;
            if !response.status().is_success() {
                return Err(self.status_error(response)?);
            }
            let limit = if blocks == 1 {
                self.max_response_body_bytes
                    .saturating_mul(SINGLE_BLOCK_BODY_FACTOR)
            } else {
                self.max_response_body_bytes
            };
            read_page(response, limit, blocks)
        })
    }

    pub(crate) fn get_json<T: DeserializeOwned>(&self, path: &str) -> Result<T, ChainClientError> {
        let body = self.get_bytes(path)?;
        parse_json(&body)
    }

    /// Bounded authenticated RPC transport for spend and private-queue ports.
    /// Callers parse the typed success/error body; credentials never enter it.
    pub(crate) fn rpc(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<serde_json::Value>,
        timeout: Duration,
    ) -> Result<(StatusCode, Vec<u8>), ChainClientError> {
        self.outside_runtime(move || self.rpc_blocking(method, path, body, timeout))
    }

    fn rpc_blocking(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<serde_json::Value>,
        timeout: Duration,
    ) -> Result<(StatusCode, Vec<u8>), ChainClientError> {
        if self.cancelled.load(Ordering::SeqCst) {
            return Err(ChainClientError::ShuttingDown(
                "wallet daemon shutdown".into(),
            ));
        }
        let url = self
            .base_url
            .join(path)
            .map_err(|_| ChainClientError::Protocol("invalid chain RPC URL".into()))?;
        let value = HeaderValue::from_bytes(self.api_key.expose())
            .map_err(|_| ChainClientError::Protocol("API key is not a valid header".into()))?;
        let mut request = self
            .client
            .request(method, url)
            .header(API_KEY_HEADER, value)
            .timeout(timeout);
        if let Some(body) = body {
            let bytes = serde_json::to_vec(&body)
                .map_err(|_| ChainClientError::Protocol("invalid chain RPC request".into()))?;
            if bytes.len() > MAX_RESPONSE_BODY_BYTES {
                return Err(ChainClientError::Protocol(
                    "chain RPC request exceeds byte cap".into(),
                ));
            }
            request = request
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(bytes);
        }
        let response = request.send().map_err(map_transport_error)?;
        if self.cancelled.load(Ordering::SeqCst) {
            return Err(ChainClientError::ShuttingDown(
                "wallet daemon shutdown".into(),
            ));
        }
        let status = response.status();
        let bytes =
            read_body(response, self.max_response_body_bytes).map_err(ChainClientError::from)?;
        Ok((status, bytes))
    }

    /// Engine send futures also call synchronous chain ports. Even a host
    /// blocking-pool thread is inside Tokio while `Handle::block_on` polls
    /// that future, where reqwest's blocking transport would panic. Keep the
    /// complete request and response lifetime on a scoped worker in that case;
    /// the existing per-request deadline still bounds the operation.
    fn outside_runtime<T, F>(&self, operation: F) -> Result<T, ChainClientError>
    where
        T: Send,
        F: FnOnce() -> Result<T, ChainClientError> + Send,
    {
        if tokio::runtime::Handle::try_current().is_err() {
            return operation();
        }
        std::thread::scope(|scope| {
            std::thread::Builder::new()
                .name("wallet-chain-http".into())
                .stack_size(ergo_ser::decode_stack::DECODE_THREAD_STACK_BYTES)
                .spawn_scoped(scope, operation)
                .map_err(|_| ChainClientError::Transport("HTTP worker could not start".into()))?
                .join()
                .map_err(|_| ChainClientError::Transport("HTTP worker failed".into()))?
        })
    }

    /// One GET against the node's address index. `Ok(None)` is the node saying
    /// it has no index to ask (route absent, still syncing or halted, address
    /// not accepted), which is a reason to scan blocks, never an error.
    fn index_get<T: DeserializeOwned + Send>(
        &self,
        path: &str,
    ) -> Result<Option<T>, ChainClientError> {
        Ok(match self.index_request(path)? {
            IndexAnswer::Found(value) => Some(value),
            IndexAnswer::Refused | IndexAnswer::Unusable => None,
        })
    }

    fn index_request<T: DeserializeOwned + Send>(
        &self,
        path: &str,
    ) -> Result<IndexAnswer<T>, ChainClientError> {
        self.outside_runtime(|| {
            let response = self.send(path, None)?;
            match response.status() {
                status if status.is_success() => {
                    match read_body(response, self.max_response_body_bytes) {
                        // A body the daemon cannot read is an index it cannot
                        // use.
                        Ok(body) => {
                            Ok(parse_json(&body).map_or(IndexAnswer::Unusable, IndexAnswer::Found))
                        }
                        Err(BodyError::TooLarge { .. }) => Ok(IndexAnswer::Refused),
                        Err(error) => Err(error.into()),
                    }
                }
                StatusCode::BAD_REQUEST => Ok(IndexAnswer::Refused),
                StatusCode::NOT_FOUND
                | StatusCode::SERVICE_UNAVAILABLE
                | StatusCode::UNAUTHORIZED
                | StatusCode::FORBIDDEN => Ok(IndexAnswer::Unusable),
                _ => Err(self.status_error(response)?),
            }
        })
    }

    /// The index's height, or `None` unless it is caught up with the node.
    fn indexed_height(&self) -> Result<Option<u32>, ChainClientError> {
        let Some(status) = self.index_get::<IndexedHeightBody>("blockchain/indexedHeight")? else {
            return Ok(None);
        };
        if status.status != "caughtUp" || !self.index_healthy()? {
            return Ok(None);
        }
        Ok(u32::try_from(status.indexed_height).ok())
    }

    /// True only when `/api/v1/indexer/status` says the index is complete: no
    /// rebuild pending and no boxes skipped. Health the wallet cannot read
    /// (401/403/404/503, or a body that does not parse) is NOT healthy: the
    /// worst outcome of trusting a damaged index is a silently missed coin,
    /// while the fallback only costs time. The node key needs read access to
    /// that route for the fast paths.
    fn index_healthy(&self) -> Result<bool, ChainClientError> {
        let status = self.outside_runtime(|| {
            let response = self.send("api/v1/indexer/status", None)?;
            if !response.status().is_success() {
                return Ok(None);
            }
            let body = read_body(response, self.max_response_body_bytes)
                .map_err(ChainClientError::from)?;
            Ok(parse_json::<IndexerHealthBody>(&body).ok())
        })?;
        Ok(status.is_some_and(|status| !status.repair.pending && status.repair.skipped == 0))
    }

    fn index_address(
        network: ergo_ser::address::NetworkPrefix,
        tree: &[u8],
    ) -> Result<String, ChainClientError> {
        ergo_ser::address::encode_address_from_tree_bytes(network, tree)
            .map_err(|_| ChainClientError::Protocol("tracked script has no address".to_string()))
    }

    /// Every transaction the index lists for `address`, paged. The listing is
    /// newest first, so a block arriving mid-read shifts the pages: the total
    /// is compared across pages and the read repeated when it moved. `None`
    /// when the index cannot answer or never holds still.
    fn index_transactions(
        &self,
        address: &str,
    ) -> Result<Option<Vec<IndexedTransaction>>, ChainClientError> {
        'attempt: for _ in 0..INDEX_READ_ATTEMPTS {
            let mut found = Vec::new();
            let mut total = None;
            let mut limit = INDEX_PAGE;
            loop {
                let path = format!(
                    "blockchain/transaction/byAddress/{address}?offset={}&limit={limit}",
                    found.len()
                );
                let page: IndexedTxPage = match self.index_request(&path)? {
                    IndexAnswer::Found(page) => page,
                    // Large transactions on this page: the node would not send
                    // it, or it went over the response cap.
                    IndexAnswer::Refused if limit > 1 => {
                        limit /= 2;
                        continue;
                    }
                    IndexAnswer::Refused | IndexAnswer::Unusable => return Ok(None),
                };
                limit = (limit * 2).min(INDEX_PAGE);
                match total {
                    None => total = Some(page.total),
                    Some(first) if first != page.total => continue 'attempt,
                    Some(_) => {}
                }
                if page.items.is_empty() {
                    break;
                }
                for item in page.items {
                    // An item the daemon cannot make sense of means an index it
                    // cannot trust: scan the blocks instead.
                    let (Ok(tx_id), Ok(height), Ok(block_id)) = (
                        decode_id(&item.id, "indexed transaction id"),
                        u32::try_from(item.inclusion_height),
                        decode_id(&item.block_id, "indexed block id"),
                    ) else {
                        return Ok(None);
                    };
                    found.push(IndexedTransaction {
                        tx_id,
                        height,
                        block_id,
                    });
                }
                if found.len() as i64 >= page.total {
                    break;
                }
            }
            if found.len() as i64 != total.unwrap_or(0) {
                continue;
            }
            return Ok(Some(found));
        }
        Ok(None)
    }
}

/// What came back from one GET against the node's address index.
enum IndexAnswer<T> {
    Found(T),
    /// The request was refused, or its answer went over the response cap. For
    /// a page of a listing, fewer items may do.
    Refused,
    /// There is no index to ask, or not one the daemon can read.
    Unusable,
}

/// The parts of `GET /blockchain/indexedHeight` the daemon reads.
#[derive(serde::Deserialize)]
struct IndexedHeightBody {
    #[serde(rename = "indexedHeight")]
    indexed_height: u64,
    status: String,
}

/// The parts of `GET /api/v1/indexer/status` that say the index is incomplete.
#[derive(serde::Deserialize)]
struct IndexerHealthBody {
    repair: IndexerRepairBody,
}

#[derive(serde::Deserialize)]
struct IndexerRepairBody {
    pending: bool,
    skipped: u64,
}

/// The parts of the index's `{items, total}` transaction listing the daemon
/// reads. The rest of each item (its boxes) is ignored: the wallet gets the
/// block itself from the chain and trusts nothing else here.
#[derive(serde::Deserialize)]
struct IndexedTxPage {
    items: Vec<IndexedTxItem>,
    total: i64,
}

#[derive(serde::Deserialize)]
struct IndexedTxItem {
    id: String,
    #[serde(rename = "inclusionHeight")]
    inclusion_height: i64,
    #[serde(rename = "blockId")]
    block_id: String,
}

impl ChainClient for HttpChainClient {
    fn address_history(
        &self,
        network: ergo_ser::address::NetworkPrefix,
        ergo_trees: &[Vec<u8>],
    ) -> Result<Option<AddressHistory>, ChainClientError> {
        let Some(indexed_height) = self.indexed_height()? else {
            return Ok(None);
        };
        let mut transactions = std::collections::BTreeMap::new();
        for tree in ergo_trees {
            let address = Self::index_address(network, tree)?;
            let Some(listed) = self.index_transactions(&address)? else {
                return Ok(None);
            };
            for transaction in listed {
                transactions.insert(transaction.tx_id, transaction);
            }
        }
        Ok(Some(AddressHistory {
            indexed_height,
            transactions: transactions.into_values().collect(),
        }))
    }

    fn addresses_used(
        &self,
        network: ergo_ser::address::NetworkPrefix,
        ergo_trees: &[Vec<u8>],
    ) -> Result<Option<AddressUsage>, ChainClientError> {
        let Some(indexed_height) = self.indexed_height()? else {
            return Ok(None);
        };
        let mut used = Vec::with_capacity(ergo_trees.len());
        for tree in ergo_trees {
            let address = Self::index_address(network, tree)?;
            // Only the total is wanted; a listed transaction may be large.
            let path = format!("blockchain/transaction/byAddress/{address}?offset=0&limit=0");
            let Some(page) = self.index_get::<IndexedTxPage>(&path)? else {
                return Ok(None);
            };
            used.push(page.total > 0);
        }
        Ok(Some(AddressUsage {
            indexed_height,
            used,
        }))
    }

    /// The plain `GET`. A `503` whose bounded body names
    /// [`wire::SPENDING_CONTEXT_OVER_BUDGET_REASON`] is
    /// [`ChainClientError::SpendingContextOverBudget`]; any other `503`, or
    /// one whose body does not arrive within two seconds, is unavailable, as
    /// before.
    fn spending_context(&self) -> Result<wire::SpendingContext, ChainClientError> {
        let body = self.outside_runtime(|| {
            let response = self.send(SPENDING_CONTEXT_PATH, None)?;
            let status = response.status();
            if status.is_success() {
                return read_body(response, self.max_response_body_bytes).map_err(Into::into);
            }
            if status == StatusCode::SERVICE_UNAVAILABLE {
                return Err(
                    match read_body_within(
                        response,
                        SPENDING_ERROR_BODY_BYTES,
                        SPENDING_ERROR_BODY_DEADLINE,
                    ) {
                        Some(Ok(body)) if names_over_budget(&body) => {
                            ChainClientError::SpendingContextOverBudget(
                                "the node's pool does not fit the spending context budget".into(),
                            )
                        }
                        _ => ChainClientError::Unavailable(format!("node returned HTTP {status}")),
                    },
                );
            }
            Err(self.status_error(response)?)
        })?;
        parse_json(&body)
    }

    /// `POST`s the request. A node that predates that form answers `404` or
    /// `405`; that answer is [`ChainClientError::Unsupported`] and pauses the
    /// request for [`SPENDING_REQUEST_FORM_RETRY`]. A request that is not
    /// delivered, because its connection is refused, does not open within the
    /// connect timeout, or is closed or reset while the request is sent, or a
    /// `413` from a proxy that limits request bodies, pauses it for
    /// [`SPENDING_REQUEST_TRANSPORT_RETRY`]. Once the request is sent, a
    /// timeout waiting for the answer and a failure or timeout while reading
    /// its body do not pause it. A node busy with another context answers
    /// before reading the body, which can also arrive as a connection reset
    /// while the request is sent and pause the request; the `GET` answer is
    /// kept meanwhile. While paused the request is not sent and the answer is
    /// `Unsupported`.
    fn spending_context_for(
        &self,
        request: &wire::SpendingContextRequest,
    ) -> Result<wire::SpendingContext, ChainClientError> {
        if self.spending_request_paused() {
            return Err(ChainClientError::Unsupported);
        }
        let body = serde_json::to_vec(request)
            .map_err(|_| ChainClientError::Protocol("invalid spending context request".into()))?;
        if body.len() > wire::MAX_SPENDING_CONTEXT_REQUEST_BYTES {
            return Err(ChainClientError::Protocol(
                "spending context request exceeds its body limit".into(),
            ));
        }
        let answered = self.outside_runtime(|| {
            let response = self.send_request_with(
                reqwest::Method::POST,
                SPENDING_CONTEXT_PATH,
                Some(body),
                None,
                |error| {
                    // The request was not delivered: its connection failed,
                    // or did not open within the connect timeout (still
                    // reported as a timeout). A timeout waiting for the
                    // answer to a sent request does not pause it.
                    if !error.is_timeout() || error.is_connect() {
                        self.pause_spending_request(SPENDING_REQUEST_TRANSPORT_RETRY);
                    }
                    map_transport_error(error)
                },
            )?;
            match response.status() {
                status if status.is_success() => {
                    read_body(response, self.max_response_body_bytes).map_err(Into::into)
                }
                StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED => {
                    self.pause_spending_request(SPENDING_REQUEST_FORM_RETRY);
                    Err(ChainClientError::Unsupported)
                }
                StatusCode::PAYLOAD_TOO_LARGE => {
                    self.pause_spending_request(SPENDING_REQUEST_TRANSPORT_RETRY);
                    Err(ChainClientError::Unsupported)
                }
                _ => Err(self.status_error(response)?),
            }
        });
        // A failure while reading the answer's body does not pause it: the
        // node answered.
        let body = answered?;
        *self.spending_request_paused_until.lock() = None;
        parse_json(&body)
    }

    fn block_at(&self, height: u32, tip: CommittedTip) -> Result<ChainBlock, ChainClientError> {
        let path = format!(
            "api/v1/wallet-sync/wallet-blocks/{height}?tip={}&tipHeight={}",
            hex::encode(tip.header_id),
            tip.height
        );
        // As large as a page of one block, so what the sync reads is read here.
        let response: wire::BlockAtResponse = parse_json(&self.page_bytes(&path, 1)?)?;
        let actual = neutral_tip(response.tip)?;
        if actual != tip {
            return Err(ChainClientError::stale_tip(tip, actual));
        }
        let block = neutral_block(response.block, true)?;
        if block.height != height {
            return Err(ChainClientError::Protocol(
                "block-at returned wrong height".into(),
            ));
        }
        Ok(block)
    }

    fn admit_transaction(
        &self,
        request: wire::SubmitRequest,
    ) -> Result<wire::AdmissionResponse, ChainClientError> {
        let (status, bytes) = self.rpc(
            reqwest::Method::POST,
            "api/v1/wallet-sync/admission",
            Some(
                serde_json::to_value(request)
                    .map_err(|_| ChainClientError::Protocol("invalid admission request".into()))?,
            ),
            Duration::from_secs(10),
        )?;
        if !status.is_success() {
            return Err(if no_such_address(&bytes) {
                ChainClientError::VersionMismatch
            } else {
                rpc_status_error(status)
            });
        }
        parse_json(&bytes)
    }
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    fn committed_tip(&self) -> Result<CommittedTip, ChainClientError> {
        let tip: wire::ChainTip = self.get_json("api/v1/wallet-sync/tip")?;
        neutral_tip(tip)
    }

    fn snapshot(&self) -> Result<ChainSnapshot, ChainClientError> {
        let snapshot: wire::ChainSnapshot = self.get_json("api/v1/wallet-sync/snapshot")?;
        neutral_snapshot(snapshot)
    }

    fn committed_tip_within(&self, timeout: Duration) -> Result<CommittedTip, ChainClientError> {
        let body = self.request_bytes("api/v1/wallet-sync/tip", Some(timeout))?;
        let tip: wire::ChainTip = parse_json(&body)?;
        neutral_tip(tip)
    }

    fn blocks_since(
        &self,
        request: ergo_wallet_service::BlocksSinceRequest,
    ) -> Result<ergo_wallet_service::BlocksSinceResponse, ChainClientError> {
        if request.limit == 0 || request.limit > 1024 {
            return Err(ChainClientError::Protocol(
                "blocks-since limit must be between 1 and 1024".to_string(),
            ));
        }
        let mut url = self
            .base_url
            .join("api/v1/wallet-sync/blocks-since")
            .map_err(|_| ChainClientError::Protocol("invalid chain endpoint URL".to_string()))?;
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("height", &request.cursor.height.to_string());
            query.append_pair("id", &hex::encode(request.cursor.header_id));
            query.append_pair("limit", &request.limit.to_string());
        }
        let url = url.to_string();
        let path = url.strip_prefix(self.base_url.as_str()).ok_or_else(|| {
            ChainClientError::Protocol("chain endpoint URL escaped base".to_string())
        })?;
        let body = self.page_bytes(path, request.limit)?;
        let response: wire::BlocksSinceResponse = parse_json(&body)?;
        neutral_blocks_since(response, request.cursor, request.limit)
    }

    fn lookup_utxo(
        &self,
        box_id: [u8; 32],
        expected_tip: CommittedTip,
    ) -> Result<UtxoLookup, ChainClientError> {
        let mut url = self
            .base_url
            .join(&format!("api/v1/wallet-sync/boxes/{}", hex::encode(box_id)))
            .map_err(|_| ChainClientError::Protocol("invalid box endpoint URL".to_string()))?;
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("tip", &hex::encode(expected_tip.header_id));
            query.append_pair("height", &expected_tip.height.to_string());
        }
        let path = url
            .to_string()
            .strip_prefix(self.base_url.as_str())
            .ok_or_else(|| ChainClientError::Protocol("box endpoint URL escaped base".to_string()))?
            .to_string();
        let answer = match self.box_answer(&path) {
            Err(ChainClientError::Conflict) => {
                let actual = self.committed_tip_within(Duration::from_secs(5))?;
                if actual != expected_tip {
                    return Err(ChainClientError::stale_tip(expected_tip, actual));
                }
                return Err(ChainClientError::Conflict);
            }
            result => result?,
        };
        // The node looks at its tip before and after the box, and answers `409`
        // unless it is the one asked for: a missing box is missing there.
        let Some(answer) = answer else {
            return Ok(UtxoLookup {
                tip: expected_tip,
                utxo: None,
            });
        };
        let response: wire::BoxLookupResponse = parse_json(&answer)?;
        let tip = neutral_tip(response.tip)?;
        if tip != expected_tip {
            return Err(ChainClientError::stale_tip(expected_tip, tip));
        }
        let box_info = response.box_info;
        if box_info.box_id != hex::encode(box_id) {
            return Err(ChainClientError::Protocol(
                "box lookup returned a different box id".to_string(),
            ));
        }
        Ok(UtxoLookup {
            tip,
            utxo: Some(neutral_box(box_info)?),
        })
    }

    fn submit(&self, request: SubmitRequest) -> Result<SubmitResponse, ChainClientError> {
        let (status, bytes) = self.rpc(
            reqwest::Method::POST,
            "api/v1/wallet-sync/transactions",
            Some(
                serde_json::json!({"transaction": hex::encode(request.transaction),
                "snapshotId": request.snapshot_id.map(hex::encode)}),
            ),
            Duration::from_secs(10),
        )?;
        if !status.is_success() && status != StatusCode::BAD_REQUEST {
            return Err(if no_such_address(&bytes) {
                ChainClientError::VersionMismatch
            } else {
                rpc_status_error(status)
            });
        }
        let response: wire::SubmitResponse = parse_json(&bytes)?;
        match response {
            wire::SubmitResponse::Accepted { tip, tx_id } => Ok(SubmitResponse::Accepted {
                tip: neutral_tip(tip)?,
                tx_id: decode_id(&tx_id, "transaction id")?,
            }),
            wire::SubmitResponse::Duplicate { tip, tx_id } => Ok(SubmitResponse::Duplicate {
                tip: neutral_tip(tip)?,
                tx_id: decode_id(&tx_id, "transaction id")?,
            }),
            wire::SubmitResponse::Rejected {
                tip,
                reason,
                detail,
            } => Ok(SubmitResponse::Rejected {
                tip: neutral_tip(tip)?,
                reason: match reason {
                    wire::SubmitError::Duplicate => {
                        ergo_wallet_service::chain::SubmitError::Duplicate
                    }
                    wire::SubmitError::Invalid => ergo_wallet_service::chain::SubmitError::Invalid,
                    wire::SubmitError::Fee => ergo_wallet_service::chain::SubmitError::Fee,
                },
                detail,
            }),
        }
    }
}

/// Whether a V1 error body names the over-budget spending-context reason.
/// Only the reason is compared; the body is never surfaced.
fn names_over_budget(body: &[u8]) -> bool {
    #[derive(serde::Deserialize)]
    struct Envelope {
        error: Inner,
    }
    #[derive(serde::Deserialize)]
    struct Inner {
        reason: String,
    }
    serde_json::from_slice::<Envelope>(body)
        .is_ok_and(|envelope| envelope.error.reason == wire::SPENDING_CONTEXT_OVER_BUDGET_REASON)
}

/// The seconds of `Retry-After`. Its other form, a date, is not used by nodes.
fn retry_after(response: &Response) -> Option<Duration> {
    let value = response.headers().get(reqwest::header::RETRY_AFTER)?;
    let seconds = value.to_str().ok()?.trim().parse().ok()?;
    Some(Duration::from_secs(seconds))
}

/// Ask again while the node limits this daemon's requests, as long as the wait
/// it asks for ends before `until`. Blocks.
pub(crate) fn ask_patiently<T>(
    until: Instant,
    ask: impl FnMut() -> Result<T, ChainClientError>,
) -> Result<T, ChainClientError> {
    let limited = |error: &ChainClientError| matches!(error, ChainClientError::Overloaded { .. });
    ask_while(limited, until, ask)
}

/// Ask again after an error that `passes`, with growing waits, as long as the
/// next one ends before `until`. Blocks.
pub(crate) fn ask_while<T>(
    passes: impl Fn(&ChainClientError) -> bool,
    until: Instant,
    mut ask: impl FnMut() -> Result<T, ChainClientError>,
) -> Result<T, ChainClientError> {
    let mut own = Duration::from_millis(200);
    loop {
        let error = match ask() {
            Err(ChainClientError::ShuttingDown(reason)) => {
                return Err(ChainClientError::ShuttingDown(reason))
            }
            Err(error) if passes(&error) => error,
            answer => return answer,
        };
        let wait = error.retry_after().unwrap_or(own).clamp(own, LONGEST_WAIT);
        if Instant::now() + wait > until {
            return Err(error);
        }
        tracing::debug!(%error, wait_ms = wait.as_millis() as u64, "asking the node again");
        std::thread::sleep(wait);
        own = (own * 2).min(LONGEST_WAIT);
    }
}

pub(crate) fn rpc_status_error(status: StatusCode) -> ChainClientError {
    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => ChainClientError::Unauthorized,
        StatusCode::CONFLICT => ChainClientError::Conflict,
        StatusCode::REQUEST_TIMEOUT | StatusCode::GATEWAY_TIMEOUT => {
            ChainClientError::Timeout("node RPC timed out".into())
        }
        StatusCode::TOO_MANY_REQUESTS => ChainClientError::Overloaded {
            detail: "node RPC overloaded".into(),
            retry_after: None,
        },
        _ => ChainClientError::Unavailable(format!("node RPC returned HTTP {status}")),
    }
}

fn map_transport_error(error: reqwest::Error) -> ChainClientError {
    if error.is_timeout() {
        ChainClientError::Timeout("chain request timed out".to_string())
    } else {
        ChainClientError::Transport("chain request failed".to_string())
    }
}

/// Why a response body could not be used. Kept distinct from
/// `ChainClientError` so each caller can report the failure in terms of what it
/// asked for — a `blocks-since` page names its page size, everything else does
/// not — without the two call sites having to recognise each other's message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyError {
    /// The body was larger than the cap. Only a smaller request can help,
    /// where there is one.
    TooLarge { limit: usize },
    /// The connection ended before the body was complete.
    Incomplete,
}

impl From<BodyError> for ChainClientError {
    fn from(error: BodyError) -> Self {
        match error {
            BodyError::TooLarge { limit } => {
                Self::Unavailable(format!("chain response body exceeds the {limit}-byte cap"))
            }
            BodyError::Incomplete => Self::Transport("chain response read failed".to_string()),
        }
    }
}

/// Read at most `limit` bytes, from the declared `Content-Length` when there is
/// one and from the stream itself otherwise, so a lying or absent length
/// cannot get past the cap.
fn read_body(response: Response, limit: usize) -> Result<Vec<u8>, BodyError> {
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        return Err(BodyError::TooLarge { limit });
    }
    let mut body = Vec::new();
    response
        .take((limit as u64).saturating_add(1))
        .read_to_end(&mut body)
        .map_err(|_| BodyError::Incomplete)?;
    if body.len() > limit {
        return Err(BodyError::TooLarge { limit });
    }
    Ok(body)
}

/// [`read_body`] within `deadline`, or `None` when the body has not arrived
/// by then. The read runs on its own thread; one that is still waiting ends
/// with the request's own timeout or when the connection closes.
fn read_body_within(
    response: Response,
    limit: usize,
    deadline: Duration,
) -> Option<Result<Vec<u8>, BodyError>> {
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("wallet-chain-error-body".into())
        .spawn(move || {
            let _ = sender.send(read_body(response, limit));
        })
        .ok()?;
    receiver.recv_timeout(deadline).ok()
}

/// Body fetch for one `blocks-since` page: the same ceiling as every other
/// endpoint, reported in terms of the page.
///
/// The error names both numbers on purpose. The sync loop bounds a page by
/// block count (`crate::sync::DEFAULT_BLOCKS_PER_PAGE`) and this cap bounds it
/// by bytes; when the bytes run out first the loop halves the page and asks
/// again, and a one-block page that still runs out can only be a block larger
/// than the cap, which it reports as an operator-actionable terminal error
/// instead of an anonymous "body too large".
fn read_page(response: Response, limit: usize, blocks: u32) -> Result<Vec<u8>, ChainClientError> {
    read_body(response, limit).map_err(|error| match error {
        BodyError::TooLarge { limit } => ChainClientError::PageTooLarge { blocks, limit },
        other => other.into(),
    })
}

/// The reason with which the node's native API says that a box is not in the
/// state it was asked for.
const NO_SUCH_BOX: &str = "box_not_found";
/// The reason of a `404` for a block to go on from that the node never saw.
const UNKNOWN_BLOCK: &str = "unknown_block";

/// The reason in a native error, `{"error": {"reason": …}}`. Other members are
/// for people, and a newer node may add some.
fn native_reason(body: &[u8]) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct Envelope {
        error: Inner,
    }
    #[derive(serde::Deserialize)]
    struct Inner {
        reason: String,
    }
    let envelope: Envelope = serde_json::from_slice(body).ok()?;
    Some(envelope.error.reason)
}

/// Whether a text is a reason code of the node's API.
pub(crate) fn is_reason(text: &str) -> bool {
    (1..=64).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

/// An answer that cannot be read as the node's: it says nothing about what was
/// asked, and passes when whatever gave it does.
fn foreign(status: StatusCode) -> ChainClientError {
    ChainClientError::Unavailable(format!(
        "HTTP {status} with a body that cannot be read as the node's; is there a proxy before \
         it, or is it of another version?"
    ))
}

/// A `404` that is no answer to what was asked: from a node of another version,
/// or from something between it and the daemon. The latter passes, as an outage
/// does, so the sync tries again.
fn unexpected_not_found(body: &[u8]) -> ChainClientError {
    if no_such_address(body) {
        return ChainClientError::VersionMismatch;
    }
    ChainClientError::Unavailable(
        "HTTP 404 that is not the node's answer; a proxy before the node has to pass on \
         /api/v1/wallet-sync"
            .into(),
    )
}

/// Whether a `404` body says the node has no such address: a node of another
/// version.
fn no_such_address(body: &[u8]) -> bool {
    let Ok(body) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    // `{"error": 404, "reason": "not-found"}` is a path no route serves; the
    // native API names a missing value in `error.reason`.
    let reason = match &body["error"] {
        serde_json::Value::Number(_) => &body["reason"],
        error => &error["reason"],
    };
    matches!(reason.as_str(), Some("not-found"))
}

/// The error of a `410`: the node no longer has the blocks asked for. It says so
/// for a page of blocks with its lowest height, and for one block as an error.
fn pruned_history(body: &[u8]) -> Result<ChainClientError, ChainClientError> {
    if no_such_address(body) {
        return Ok(ChainClientError::VersionMismatch);
    }
    if native_reason(body).as_deref() == Some("history_pruned") {
        return Ok(ChainClientError::HistoryPruned {
            minimum_height: None,
        });
    }
    let Ok(wire::BlocksSinceResponse::Pruned(pruned)) = serde_json::from_slice(body) else {
        return Ok(foreign(StatusCode::GONE));
    };
    let tip = neutral_tip(pruned.tip)?;
    if pruned.minimum_height > tip.height {
        return Err(ChainClientError::Protocol(
            "410 response has a pruned floor above its tip".to_string(),
        ));
    }
    Ok(ChainClientError::HistoryPruned {
        minimum_height: Some(pruned.minimum_height),
    })
}

/// Read a successful answer. An empty body, one that was cut off and the page of
/// a proxy are not the node's answer. One that reads but contradicts itself or
/// the request is a [`ChainClientError::Protocol`], which its callers find.
fn parse_json<T: DeserializeOwned>(body: &[u8]) -> Result<T, ChainClientError> {
    serde_json::from_slice(body).map_err(|_| foreign(StatusCode::OK))
}

pub(crate) fn decode_id(value: &str, field: &str) -> Result<[u8; 32], ChainClientError> {
    wire::validate_id32(value, field)
        .map_err(|_| ChainClientError::Protocol(format!("invalid {field} in chain response")))?;
    hex::decode(value)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| {
            ChainClientError::Protocol(format!("invalid {field} length in chain response"))
        })
}

pub(crate) fn decode_hex(value: &str, field: &str) -> Result<Vec<u8>, ChainClientError> {
    wire::validate_hex_bytes(value, field)
        .map_err(|_| ChainClientError::Protocol(format!("invalid {field} in chain response")))?;
    hex::decode(value)
        .map_err(|_| ChainClientError::Protocol(format!("invalid {field} in chain response")))
}

/// [`read_chain_box`] with the errors of this client.
pub(crate) fn chain_box(
    bytes: &[u8],
    box_id: &[u8; 32],
    field: &str,
) -> Result<Option<ergo_ser::ergo_box::ErgoBox>, ChainClientError> {
    if bytes.is_empty() {
        return Err(ChainClientError::Protocol(format!("{field} are empty")));
    }
    read_chain_box(bytes, box_id).map_err(|error| {
        ChainClientError::Protocol(format!("invalid {field} in chain response: {error}"))
    })
}

fn box_assets_match(ergo_box: &ergo_ser::ergo_box::ErgoBox, right: &[([u8; 32], u64)]) -> bool {
    ergo_box.candidate.tokens.len() == right.len()
        && ergo_box
            .candidate
            .tokens
            .iter()
            .zip(right)
            .all(|(token, (token_id, amount))| {
                *token.token_id.as_bytes() == *token_id && token.amount == *amount
            })
}

pub(crate) fn neutral_tip(tip: wire::ChainTip) -> Result<CommittedTip, ChainClientError> {
    let header_id = decode_id(&tip.header_id, "header_id")?;
    if tip.height > 0 && header_id == [0; 32] {
        return Err(ChainClientError::Protocol(
            "positive-height tip has a zero header id".to_string(),
        ));
    }
    Ok(CommittedTip::new(tip.height, header_id))
}

fn neutral_snapshot(snapshot: wire::ChainSnapshot) -> Result<ChainSnapshot, ChainClientError> {
    if !snapshot.active_parameters.is_object() {
        return Err(ChainClientError::Protocol(
            "snapshot active parameters must be an object".to_string(),
        ));
    }
    let tip = neutral_tip(snapshot.tip)?;
    let mut headers = Vec::with_capacity(snapshot.headers.len());
    let mut ids = std::collections::BTreeSet::new();
    let mut previous: Option<ergo_wallet_service::ChainHeader> = None;
    for header in snapshot.headers {
        let header_id = decode_id(&header.header_id, "header_id")?;
        let parent_id = decode_id(&header.parent_id, "parent_id")?;
        if header.height > 0 && header_id == [0; 32] {
            return Err(ChainClientError::Protocol(
                "positive-height snapshot header has a zero id".to_string(),
            ));
        }
        if !ids.insert(header_id) {
            return Err(ChainClientError::Protocol(
                "snapshot contains duplicate headers".to_string(),
            ));
        }
        if let Some(previous) = &previous {
            if previous.height.checked_sub(1) != Some(header.height) {
                return Err(ChainClientError::Protocol(
                    "snapshot headers are not height-contiguous".to_string(),
                ));
            }
            if previous.parent_id != header_id {
                return Err(ChainClientError::Protocol(
                    "snapshot header parent continuity is invalid".to_string(),
                ));
            }
        }
        let value = ergo_wallet_service::ChainHeader {
            height: header.height,
            header_id,
            parent_id,
            timestamp_unix_ms: header.timestamp_unix_ms,
            header_bytes: decode_hex(&header.header_bytes, "header_bytes")?,
        };
        let decoded = value.authenticate().map_err(|error| {
            ChainClientError::Protocol(format!(
                "snapshot header {} at height {}: {error}",
                hex::encode(header_id),
                header.height
            ))
        })?;
        verify_header_pow(&decoded, &header_id)?;
        previous = Some(value.clone());
        headers.push(value);
    }
    if let Some(first) = headers.first() {
        if first.height != tip.height || first.header_id != tip.header_id {
            return Err(ChainClientError::Protocol(
                "snapshot tip does not match its first header".to_string(),
            ));
        }
    }
    let reemission_inputs = snapshot
        .reemission_inputs
        .into_iter()
        .map(|input| {
            Ok(ReemissionInput {
                token_id: decode_id(&input.token_id, "token_id")?,
                amount: input.amount.parse::<u64>().map_err(|_| {
                    ChainClientError::Protocol("invalid reemission amount".to_string())
                })?,
                box_ids: input
                    .box_ids
                    .unwrap_or_default()
                    .into_iter()
                    .map(|id| decode_id(&id, "box_id"))
                    .collect::<Result<Vec<_>, _>>()?,
            })
        })
        .collect::<Result<Vec<_>, ChainClientError>>()?;
    let snapshot_id = decode_id(&snapshot.snapshot_id, "snapshot_id")?;
    if snapshot_id == [0; 32] || snapshot_id == [0xff; 32] {
        return Err(ChainClientError::Protocol(
            "snapshot_id is reserved".to_string(),
        ));
    }
    Ok(ChainSnapshot {
        tip,
        headers,
        active_parameters: snapshot.active_parameters,
        reemission_inputs,
        snapshot_id,
    })
}

fn neutral_box(box_info: wire::ChainBox) -> Result<ChainBox, ChainClientError> {
    let bytes = decode_hex(&box_info.bytes, "box bytes")?;
    let box_id = decode_id(&box_info.box_id, "box_id")?;
    let parsed = chain_box(&bytes, &box_id, "box bytes")?.ok_or_else(|| {
        ChainClientError::Protocol("the box in the answer cannot be read".to_string())
    })?;
    let creation_tx_id = decode_id(&box_info.creation_tx_id, "creation_tx_id")?;
    if parsed.transaction_id.as_bytes() != &creation_tx_id {
        return Err(ChainClientError::Protocol(
            "box transaction id does not match canonical box bytes".to_string(),
        ));
    }
    if parsed.index != box_info.creation_output_index {
        return Err(ChainClientError::Protocol(
            "box output index does not match canonical box bytes".to_string(),
        ));
    }
    if parsed.candidate.value != box_info.value {
        return Err(ChainClientError::Protocol(
            "box value does not match canonical box bytes".to_string(),
        ));
    }
    let assets: Vec<([u8; 32], u64)> = box_info
        .assets
        .into_iter()
        .map(|asset| {
            Ok((
                decode_id(&asset.token_id, "token_id")?,
                asset
                    .amount
                    .parse::<u64>()
                    .map_err(|_| ChainClientError::Protocol("invalid asset amount".to_string()))?,
            ))
        })
        .collect::<Result<Vec<_>, ChainClientError>>()?;
    if !box_assets_match(&parsed, &assets) {
        return Err(ChainClientError::Protocol(
            "box assets do not match canonical box bytes".to_string(),
        ));
    }
    if parsed.candidate.creation_height != box_info.creation_height {
        return Err(ChainClientError::Protocol(
            "box creation height does not match canonical box bytes".to_string(),
        ));
    }
    Ok(ChainBox {
        box_id,
        bytes,
        value: box_info.value,
        assets: assets
            .into_iter()
            .map(|(token_id, amount)| ergo_wallet_service::chain::ChainAsset { token_id, amount })
            .collect(),
        creation_tx_id,
        creation_output_index: box_info.creation_output_index,
        creation_height: box_info.creation_height,
    })
}

/// Check the header's proof of work against its own `nBits`. This proves the
/// work the header claims; whether that difficulty was the one required at
/// its height is not checked here.
fn verify_header_pow(
    header: &ergo_ser::header::Header,
    block_id: &[u8; 32],
) -> Result<(), ChainClientError> {
    ergo_crypto::pow::verify_pow_solution(header).map_err(|error| {
        ChainClientError::Protocol(format!(
            "block {} at height {}: proof of work: {error}",
            hex::encode(block_id),
            header.height
        ))
    })
}

/// Bind every transaction of a block to its header: recompute each
/// transaction id and witness id from the serialized transaction, check the
/// structured inputs and outputs against it, and recompute the transactions
/// root. A node can then omit a whole block but cannot alter, add or drop a
/// transaction within one.
fn bind_transactions(
    header: &ergo_ser::header::Header,
    block_id: &[u8; 32],
    transactions: &[wire::ChainTransaction],
) -> Result<(), ChainClientError> {
    let fail = |message: String| {
        ChainClientError::Protocol(format!(
            "block {} at height {}: {message}",
            hex::encode(block_id),
            header.height
        ))
    };
    let mut tx_ids = Vec::with_capacity(transactions.len());
    let mut witness_ids = Vec::with_capacity(transactions.len());
    for transaction in transactions {
        let bytes = transaction
            .bytes
            .as_deref()
            .ok_or_else(|| fail("the node did not supply transaction bytes".to_string()))?;
        let bytes = decode_hex(bytes, "transaction bytes")?;
        let parsed = ergo_ser::block_transactions::read_transaction_of_block(
            &bytes,
            header.version,
            &ergo_primitives::digest::ModifierId::from_bytes(*block_id),
        )
        .map_err(|error| fail(format!("transaction bytes do not decode: {error}")))?;
        let tx_id = *ergo_ser::transaction::transaction_id(&parsed)
            .map_err(|error| fail(format!("transaction id: {error}")))?
            .as_bytes();
        if hex::encode(tx_id) != transaction.tx_id {
            return Err(fail(format!(
                "transaction {} hashes to {}",
                transaction.tx_id,
                hex::encode(tx_id)
            )));
        }
        let inputs_match = parsed.inputs.len() == transaction.inputs.len()
            && parsed
                .inputs
                .iter()
                .zip(&transaction.inputs)
                .all(|(input, claimed)| hex::encode(input.box_id.as_bytes()) == claimed.box_id);
        if !inputs_match {
            return Err(fail(format!(
                "transaction {} inputs differ",
                transaction.tx_id
            )));
        }
        if parsed.output_candidates.len() != transaction.outputs.len() {
            return Err(fail(format!(
                "transaction {} outputs differ",
                transaction.tx_id
            )));
        }
        for (index, (candidate, claimed)) in parsed
            .output_candidates
            .iter()
            .zip(&transaction.outputs)
            .enumerate()
        {
            let output = ergo_ser::ergo_box::ErgoBox {
                candidate: candidate.clone(),
                transaction_id: ergo_primitives::digest::ModifierId::from_bytes(tx_id),
                index: index as u16,
            };
            let encoded = serialize_ergo_box(&output)
                .map_err(|error| fail(format!("output encode: {error}")))?;
            if hex::encode(encoded) != claimed.bytes {
                return Err(fail(format!(
                    "transaction {} output {index} differs",
                    transaction.tx_id
                )));
            }
        }
        let mut proofs = Vec::new();
        for input in &parsed.inputs {
            proofs.extend_from_slice(&input.spending_proof.proof);
        }
        witness_ids.push(ergo_crypto::autolykos::common::blake2b256(&proofs)[1..].to_vec());
        tx_ids.push(tx_id.to_vec());
    }
    let id_refs: Vec<&[u8]> = tx_ids.iter().map(Vec::as_slice).collect();
    let witness_refs: Vec<&[u8]> = witness_ids.iter().map(Vec::as_slice).collect();
    let root = ergo_crypto::merkle::transactions_root(
        &id_refs,
        header
            .commits_to_witnesses()
            .then_some(witness_refs.as_slice()),
    );
    if root != *header.transactions_root.as_bytes() {
        return Err(fail(
            "transactions do not match the header's transactions root".to_string(),
        ));
    }
    Ok(())
}

/// `keep_bytes` keeps the serialized transactions, which a scan does not need.
fn neutral_block(
    block: wire::ChainBlock,
    keep_bytes: bool,
) -> Result<ChainBlock, ChainClientError> {
    let block_id = decode_id(&block.block_id, "block_id")?;
    if block.height > 0 && block_id == [0; 32] {
        return Err(ChainClientError::Protocol(
            "positive-height block has a zero block id".to_string(),
        ));
    }
    let parent_id = decode_id(&block.parent_id, "parent_id")?;
    let header_bytes = decode_hex(&block.header_bytes, "header_bytes")?;
    let header = ergo_wallet_service::authenticate_header(
        &header_bytes,
        &block_id,
        block.height,
        &parent_id,
    )
    .map_err(|error| {
        ChainClientError::Protocol(format!(
            "block {} at height {}: {error}",
            hex::encode(block_id),
            block.height
        ))
    })?;
    verify_header_pow(&header, &block_id)?;
    bind_transactions(&header, &block_id, &block.transactions)?;
    let mut tx_ids = std::collections::BTreeSet::new();
    let mut block_box_ids = std::collections::BTreeSet::new();
    let mut transactions = Vec::with_capacity(block.transactions.len());
    for transaction in block.transactions {
        let tx_id = decode_id(&transaction.tx_id, "tx_id")?;
        if !tx_ids.insert(tx_id) {
            return Err(ChainClientError::Protocol(
                "block contains duplicate transactions".to_string(),
            ));
        }
        let mut inputs = Vec::with_capacity(transaction.inputs.len());
        for (position, input) in transaction.inputs.into_iter().enumerate() {
            if input.index as usize != position {
                return Err(ChainClientError::Protocol(
                    "transaction input indices are not contiguous".to_string(),
                ));
            }
            inputs.push(ChainInput {
                box_id: decode_id(&input.box_id, "input box_id")?,
                index: input.index,
            });
        }
        let mut outputs = Vec::with_capacity(transaction.outputs.len());
        for (position, output) in transaction.outputs.into_iter().enumerate() {
            if output.index as usize != position {
                return Err(ChainClientError::Protocol(
                    "transaction output indices are not contiguous".to_string(),
                ));
            }
            let bytes = decode_hex(&output.bytes, "output bytes")?;
            let output_id = decode_id(&output.box_id, "output box_id")?;
            // `bind_transactions` compared the bytes with the transaction's.
            let parsed = chain_box(&bytes, &output_id, "output bytes")?;
            if parsed.is_some_and(|parsed| {
                parsed.transaction_id.as_bytes() != &tx_id || parsed.index != output.index
            }) {
                return Err(ChainClientError::Protocol(format!(
                    "chain output identity mismatch at {}:{}",
                    hex::encode(tx_id),
                    output.index
                )));
            }
            if !block_box_ids.insert(output_id) {
                return Err(ChainClientError::Protocol(
                    "block contains duplicate output boxes".to_string(),
                ));
            }
            outputs.push(ChainOutput {
                box_id: output_id,
                index: output.index,
                bytes,
            });
        }
        transactions.push(ChainTransaction {
            tx_id,
            inputs,
            outputs,
            bytes: transaction
                .bytes
                .filter(|_| keep_bytes)
                .map(|bytes| decode_hex(&bytes, "transaction bytes"))
                .transpose()?,
        });
    }
    Ok(ChainBlock {
        block_id,
        height: block.height,
        parent_id,
        header_bytes,
        transactions,
    })
}

fn neutral_blocks_since(
    response: wire::BlocksSinceResponse,
    cursor: ergo_wallet_service::ChainCursor,
    limit: u32,
) -> Result<ergo_wallet_service::BlocksSinceResponse, ChainClientError> {
    match response {
        wire::BlocksSinceResponse::Forward(forward) => {
            let tip = neutral_tip(forward.tip)?;
            if tip.height < cursor.height {
                return Err(ChainClientError::Protocol(
                    "chain response tip is behind the requested cursor".to_string(),
                ));
            }
            if forward.blocks.len() > limit as usize || forward.blocks.len() > 1024 {
                return Err(ChainClientError::Protocol(
                    "chain returned more blocks than requested".to_string(),
                ));
            }
            let mut expected_height = cursor.height.saturating_add(1);
            let mut expected_parent = (cursor.height > 0).then_some(cursor.header_id);
            let mut block_ids = std::collections::BTreeSet::new();
            let mut blocks = Vec::with_capacity(forward.blocks.len());
            for block in forward.blocks {
                let block = neutral_block(block, false)?;
                if block.height != expected_height {
                    return Err(ChainClientError::Protocol(format!(
                        "chain block height {} does not match expected {expected_height}",
                        block.height
                    )));
                }
                if !block_ids.insert(block.block_id) {
                    return Err(ChainClientError::Protocol(
                        "chain page contains duplicate block ids".to_string(),
                    ));
                }
                if expected_parent.is_some_and(|parent| block.parent_id != parent) {
                    return Err(ChainClientError::Protocol(
                        "chain block parent continuity is invalid".to_string(),
                    ));
                }
                expected_parent = Some(block.block_id);
                expected_height = expected_height.saturating_add(1);
                blocks.push(block);
            }
            if let Some(last) = blocks.last() {
                if last.height == tip.height && last.block_id != tip.header_id {
                    return Err(ChainClientError::Protocol(
                        "chain page tip block id does not match the response tip".to_string(),
                    ));
                }
            } else if cursor.height == tip.height && cursor.header_id != tip.header_id {
                return Err(ChainClientError::Protocol(
                    "empty chain page does not match the response tip".to_string(),
                ));
            }
            Ok(ergo_wallet_service::BlocksSinceResponse::Forward(
                ergo_wallet_service::ForwardBlocksSince { tip, blocks },
            ))
        }
        wire::BlocksSinceResponse::Ancestor(ancestor) => {
            let tip = neutral_tip(ancestor.tip)?;
            let ancestor_id = decode_id(&ancestor.ancestor.header_id, "ancestor header_id")?;
            if ancestor.ancestor.height > tip.height {
                return Err(ChainClientError::Protocol(
                    "chain ancestor is ahead of its tip".to_string(),
                ));
            }
            if ancestor.ancestor.height == 0 && ancestor_id != [0; 32] {
                return Err(ChainClientError::Protocol(
                    "genesis ancestor must use the genesis cursor id".to_string(),
                ));
            }
            if ancestor.ancestor.height > 0 && ancestor_id == [0; 32] {
                return Err(ChainClientError::Protocol(
                    "positive-height ancestor has a zero header id".to_string(),
                ));
            }
            Ok(ergo_wallet_service::BlocksSinceResponse::Ancestor(
                ergo_wallet_service::AncestorBlocksSince {
                    tip,
                    ancestor: ergo_wallet_service::ChainCursor {
                        height: ancestor.ancestor.height,
                        header_id: ancestor_id,
                    },
                },
            ))
        }
        wire::BlocksSinceResponse::Pruned(pruned) => {
            let tip = neutral_tip(pruned.tip)?;
            if pruned.minimum_height > tip.height {
                return Err(ChainClientError::Protocol(
                    "pruned floor is above the chain tip".to_string(),
                ));
            }
            Ok(ergo_wallet_service::BlocksSinceResponse::Pruned(
                ergo_wallet_service::PrunedBlocksSince {
                    tip,
                    minimum_height: pruned.minimum_height,
                },
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn cancelled_http_client_does_not_start_another_request() {
        use ergo_wallet_service::ChainClient;
        let client = super::HttpChainClient::new(
            "http://127.0.0.1:1/".parse().unwrap(),
            crate::config::ApiKey::from_test(b"key".to_vec()),
        )
        .unwrap();
        client.cancel();
        assert!(matches!(
            client.committed_tip(),
            Err(ergo_wallet_service::ChainClientError::ShuttingDown(_))
        ));
    }

    use super::*;
    use ergo_primitives::digest::ModifierId;
    use ergo_ser::ergo_box::{serialize_ergo_box, ErgoBox, ErgoBoxCandidate};
    use ergo_ser::ergo_tree::ErgoTree;
    use ergo_ser::opcode::Expr;
    use ergo_ser::register::AdditionalRegisters;
    use ergo_ser::sigma_type::SigmaType;
    use ergo_ser::sigma_value::SigmaValue;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    fn id(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    /// A real serialized header at `height` under `parent`, with its id and
    /// timestamp. `nonce` varies the PoW solution, so two calls that differ
    /// only in `nonce` give two genuine headers with different ids.
    fn header(height: u32, parent: [u8; 32], nonce: u8) -> (Vec<u8>, [u8; 32], u64) {
        use ergo_primitives::digest::{ADDigest, Digest32};
        use ergo_primitives::group_element::GroupElement;
        use ergo_ser::autolykos::AutolykosSolution;
        let timestamp = 1_700_000_000_000 + u64::from(height);
        let header = ergo_ser::header::Header {
            version: 2,
            parent_id: ModifierId::from_bytes(parent),
            ad_proofs_root: Digest32::from_bytes([1; 32]),
            // The root of an empty transaction list, matching the bodies below.
            transactions_root: Digest32::from_bytes(ergo_crypto::merkle::transactions_root(
                &[],
                Some(&[]),
            )),
            state_root: ADDigest::from_bytes([3; 33]),
            timestamp,
            extension_root: Digest32::from_bytes([4; 32]),
            n_bits: 16842752,
            height,
            votes: [0; 3],
            unparsed_bytes: Vec::new(),
            solution: AutolykosSolution::V2 {
                pk: GroupElement::from([2; 33]),
                nonce: [nonce; 8],
            },
        };
        let (bytes, header_id) = ergo_ser::header::serialize_header(&header).unwrap();
        (bytes, *header_id.as_bytes(), timestamp)
    }

    fn blocks_since_body(tip: (u32, [u8; 32]), block: (u32, [u8; 32], [u8; 32], &[u8])) -> String {
        let (tip_height, tip_id) = tip;
        let (height, block_id, parent_id, header_bytes) = block;
        serde_json::json!({
            "type": "forward",
            "tip": { "height": tip_height, "headerId": hex::encode(tip_id) },
            "blocks": [{
                "blockId": hex::encode(block_id),
                "height": height,
                "parentId": hex::encode(parent_id),
                "headerBytes": hex::encode(header_bytes),
                "transactions": []
            }]
        })
        .to_string()
    }

    fn blocks_since_from(
        body: String,
    ) -> Result<ergo_wallet_service::BlocksSinceResponse, ChainClientError> {
        let (url, handle) = serve_once(move |path, _| {
            assert!(path.starts_with("/api/v1/wallet-sync/blocks-since"));
            body
        });
        let client = HttpChainClient::with_timeouts(
            Url::parse(&url).unwrap(),
            ApiKey::from_test(b"secret".to_vec()),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let response = client.blocks_since(ergo_wallet_service::BlocksSinceRequest {
            cursor: ergo_wallet_service::ChainCursor::genesis(),
            limit: 1,
        });
        handle.join().unwrap();
        response
    }

    fn sample_box(tx_id: [u8; 32], index: u16) -> (Vec<u8>, [u8; 32]) {
        let tree = ErgoTree {
            version: 0,
            reserved_header_bits: 0,
            has_deserialize: Default::default(),
            read_types: Default::default(),
            has_size: true,
            constant_segregation: true,
            constants: vec![(SigmaType::SBoolean, SigmaValue::Boolean(true))],
            body: Expr::Const {
                tpe: SigmaType::SBoolean,
                val: SigmaValue::Boolean(true),
            },
        };
        let candidate = ErgoBoxCandidate::new(1, tree, 1, Vec::new(), AdditionalRegisters::empty())
            .expect("valid test box");
        let ergo_box = ErgoBox {
            candidate,
            transaction_id: ModifierId::from_bytes(tx_id),
            index,
        };
        let box_id = *ergo_box.box_id().expect("valid test box id").as_bytes();
        (
            serialize_ergo_box(&ergo_box).expect("serializable test box"),
            box_id,
        )
    }

    fn serve_once<F>(handler: F) -> (String, thread::JoinHandle<()>)
    where
        F: FnOnce(&str, &str) -> String + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 4096];
            let count = stream.read(&mut buffer).unwrap();
            let request = String::from_utf8_lossy(&buffer[..count]);
            let mut lines = request.lines();
            let first = lines.next().unwrap_or_default().to_string();
            let path = first
                .split_whitespace()
                .nth(1)
                .unwrap_or_default()
                .to_string();
            let header = request
                .lines()
                .find(|line| line.to_ascii_lowercase().starts_with("api_key:"))
                .unwrap_or_default()
                .to_string();
            let body = handler(&path, &header);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes());
        });
        (format!("http://{address}/"), handle)
    }

    #[test]
    fn sends_api_key_and_rejects_unauthorized() {
        let (url, handle) = serve_once(|path, header| {
            assert!(path.starts_with("/api/v1/wallet-sync/tip"));
            assert!(header.to_ascii_lowercase().contains("secret"));
            format!(r#"{{"height":1,"headerId":"{}"}}"#, id(1))
        });
        let client = HttpChainClient::with_timeouts(
            Url::parse(&url).unwrap(),
            ApiKey::from_test(b"secret".to_vec()),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        assert_eq!(client.committed_tip().unwrap().height, 1);
        handle.join().unwrap();
    }

    #[test]
    fn maps_status_codes_without_exposing_body() {
        for (status, expected) in [
            (401u16, "unauthorized"),
            (409, "conflict"),
            (429, "overloaded"),
            (503, "unavailable"),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let handle = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buffer = [0u8; 1024];
                let _ = stream.read(&mut buffer).unwrap();
                let body = "secret-value-that-must-not-escape";
                let response = format!(
                    "HTTP/1.1 {status} X\r\nRetry-After: 2\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
            });
            let client = HttpChainClient::with_timeouts(
                Url::parse(&format!("http://{address}/")).unwrap(),
                ApiKey::from_test(b"secret".to_vec()),
                Duration::from_secs(1),
                Duration::from_secs(1),
            )
            .unwrap();
            let error = client.committed_tip().unwrap_err();
            let asked = (status == 429).then_some(Duration::from_secs(2));
            assert_eq!(error.retry_after(), asked);
            let error = error.to_string();
            assert!(error.contains(expected), "{error}");
            assert!(!error.contains("secret-value"));
            handle.join().unwrap();
        }
    }

    /// A structurally valid one-input, one-output transaction and its wire
    /// form, plus a version-2 header committing to it.
    fn bound_block() -> (ergo_ser::header::Header, wire::ChainTransaction) {
        use ergo_primitives::digest::{ADDigest, Digest32};
        use ergo_ser::ergo_box::{ErgoBox, ErgoBoxCandidate};
        use ergo_ser::ergo_tree::ErgoTree;
        use ergo_ser::input::{ContextExtension, Input, SpendingProof};
        use ergo_ser::opcode::Expr;
        use ergo_ser::register::AdditionalRegisters;
        use ergo_ser::sigma_type::SigmaType;
        use ergo_ser::sigma_value::SigmaValue;
        let tree = ErgoTree {
            version: 0,
            reserved_header_bits: 0,
            has_deserialize: Default::default(),
            read_types: Default::default(),
            has_size: true,
            constant_segregation: true,
            constants: vec![(SigmaType::SBoolean, SigmaValue::Boolean(true))],
            body: Expr::Const {
                tpe: SigmaType::SBoolean,
                val: SigmaValue::Boolean(true),
            },
        };
        let tx = ergo_ser::transaction::Transaction {
            inputs: vec![Input {
                box_id: Digest32::from_bytes([5; 32]),
                spending_proof: SpendingProof::new(vec![1, 2, 3], ContextExtension::empty())
                    .unwrap(),
            }],
            data_inputs: Vec::new(),
            output_candidates: vec![ErgoBoxCandidate::new(
                1_000_000,
                tree,
                1,
                Vec::new(),
                AdditionalRegisters::empty(),
            )
            .unwrap()],
        };
        let tx_id = ergo_ser::transaction::transaction_id(&tx).unwrap();
        let mut writer = ergo_primitives::writer::VlqWriter::new();
        ergo_ser::transaction::write_transaction(&mut writer, &tx).unwrap();
        let output = ErgoBox {
            candidate: tx.output_candidates[0].clone(),
            transaction_id: tx_id,
            index: 0,
        };
        let witness = &ergo_crypto::autolykos::common::blake2b256(&[1, 2, 3])[1..];
        let root = ergo_crypto::merkle::transactions_root(&[tx_id.as_bytes()], Some(&[witness]));
        let header = ergo_ser::header::Header {
            version: 2,
            parent_id: ModifierId::from_bytes([0; 32]),
            ad_proofs_root: Digest32::from_bytes([1; 32]),
            transactions_root: Digest32::from_bytes(root),
            state_root: ADDigest::from_bytes([3; 33]),
            timestamp: 1_700_000_000_001,
            extension_root: Digest32::from_bytes([4; 32]),
            n_bits: 16842752,
            height: 1,
            votes: [0; 3],
            unparsed_bytes: Vec::new(),
            solution: ergo_ser::autolykos::AutolykosSolution::V2 {
                pk: ergo_primitives::group_element::GroupElement::from([2; 33]),
                nonce: [1; 8],
            },
        };
        let wire_tx = wire::ChainTransaction {
            tx_id: hex::encode(tx_id.as_bytes()),
            inputs: vec![wire::ChainInput {
                box_id: hex::encode([5; 32]),
                index: 0,
            }],
            outputs: vec![wire::ChainOutput {
                box_id: hex::encode(output.box_id().unwrap().as_bytes()),
                index: 0,
                bytes: hex::encode(serialize_ergo_box(&output).unwrap()),
            }],
            bytes: Some(hex::encode(writer.result())),
        };
        (header, wire_tx)
    }

    #[test]
    fn block_transactions_are_bound_to_the_header() {
        let (header, transaction) = bound_block();
        bind_transactions(&header, &[9; 32], std::slice::from_ref(&transaction)).unwrap();
        let refused =
            |transactions: &[wire::ChainTransaction], expected: &str| match bind_transactions(
                &header,
                &[9; 32],
                transactions,
            ) {
                Err(ChainClientError::Protocol(message)) => {
                    assert!(message.contains(expected), "{expected}: {message}")
                }
                other => panic!("{expected}: expected a protocol error, got {other:?}"),
            };
        let mut missing = transaction.clone();
        missing.bytes = None;
        refused(&[missing], "did not supply transaction bytes");
        let mut wrong_id = transaction.clone();
        wrong_id.tx_id = hex::encode([7; 32]);
        refused(&[wrong_id], "hashes to");
        let mut wrong_input = transaction.clone();
        wrong_input.inputs[0].box_id = hex::encode([6; 32]);
        refused(&[wrong_input], "inputs differ");
        let mut wrong_output = transaction.clone();
        let mut bytes = hex::decode(&wrong_output.outputs[0].bytes).unwrap();
        bytes[0] ^= 1;
        wrong_output.outputs[0].bytes = hex::encode(bytes);
        refused(&[wrong_output], "output 0 differs");
        // Dropping the transaction leaves a root that no longer matches.
        refused(&[], "transactions root");
        // A changed proof keeps the id but changes the witness id.
        let mut other_proof = transaction.clone();
        let mut tx_bytes = hex::decode(other_proof.bytes.as_ref().unwrap()).unwrap();
        let position = tx_bytes
            .windows(3)
            .position(|window| window == [1, 2, 3])
            .unwrap();
        tx_bytes[position] = 9;
        other_proof.bytes = Some(hex::encode(tx_bytes));
        refused(&[other_proof], "transactions root");
    }

    #[test]
    fn headers_need_their_proof_of_work() {
        let (header, _) = bound_block();
        verify_header_pow(&header, &[9; 32]).unwrap();
        let mut harder = header.clone();
        // Difficulty 2^24: this header's one nonce misses the target.
        harder.n_bits = 0x0401_0000;
        assert!(verify_header_pow(&harder, &[9; 32]).is_err());
    }

    #[test]
    fn parses_blocks_since_and_rejects_invalid_continuity() {
        let (bytes, block_id, _) = header(1, [0; 32], 1);
        let response = blocks_since_from(blocks_since_body(
            (1, block_id),
            (1, block_id, [0; 32], &bytes),
        ))
        .unwrap();
        match response {
            ergo_wallet_service::BlocksSinceResponse::Forward(forward) => {
                assert_eq!(forward.blocks[0].header_bytes, bytes);
            }
            other => panic!("expected a forward page, got {other:?}"),
        }

        // A genuine height-2 header does not continue a genesis cursor.
        let (bytes, block_id, _) = header(2, [1; 32], 1);
        assert!(matches!(
            blocks_since_from(blocks_since_body(
                (2, block_id),
                (2, block_id, [1; 32], &bytes),
            )),
            Err(ChainClientError::Protocol(_))
        ));
    }

    #[test]
    fn rejects_blocks_whose_header_bytes_do_not_authenticate() {
        let (bytes, block_id, _) = header(1, [0; 32], 1);
        let (other_bytes, _, _) = header(1, [0; 32], 2);
        let cases: [(&str, String); 4] = [
            // A different genuine header served under this block's id.
            (
                "hash to",
                blocks_since_body((1, block_id), (1, block_id, [0; 32], &other_bytes)),
            ),
            (
                "empty",
                blocks_since_body((1, block_id), (1, block_id, [0; 32], &[])),
            ),
            (
                "decode",
                blocks_since_body((1, block_id), (1, block_id, [0; 32], &bytes[..40])),
            ),
            (
                "trailing",
                blocks_since_body(
                    (1, block_id),
                    (1, block_id, [0; 32], &[bytes.as_slice(), &[0]].concat()),
                ),
            ),
        ];
        for (expected, body) in cases {
            match blocks_since_from(body) {
                Err(ChainClientError::Protocol(message)) => {
                    assert!(message.contains(expected), "{expected}: {message}");
                }
                other => panic!("{expected}: expected a protocol error, got {other:?}"),
            }
        }

        // The wire field is required: a node that omits it is refused.
        let mut missing: serde_json::Value = serde_json::from_str(&blocks_since_body(
            (1, block_id),
            (1, block_id, [0; 32], &bytes),
        ))
        .unwrap();
        missing["blocks"][0]
            .as_object_mut()
            .unwrap()
            .remove("headerBytes");
        assert!(blocks_since_from(missing.to_string()).is_err());
    }

    #[test]
    fn snapshot_checks_descending_height_parent_and_tip_identity() {
        let (bytes2, id2, time2) = header(2, [1; 32], 1);
        let (bytes3, id3, time3) = header(3, id2, 1);
        let (other3, _, _) = header(3, id2, 2);
        let valid = serde_json::json!({
            "tip": { "height": 3, "headerId": hex::encode(id3) },
            "headers": [
                {
                    "height": 3,
                    "headerId": hex::encode(id3),
                    "parentId": hex::encode(id2),
                    "timestampUnixMs": time3,
                    "headerBytes": hex::encode(&bytes3)
                },
                {
                    "height": 2,
                    "headerId": hex::encode(id2),
                    "parentId": id(1),
                    "timestampUnixMs": time2,
                    "headerBytes": hex::encode(&bytes2)
                }
            ],
            "activeParameters": {},
            "reemissionInputs": [],
            "snapshotId": id(9)
        });
        let parsed = neutral_snapshot(serde_json::from_value(valid.clone()).unwrap()).unwrap();
        assert_eq!(parsed.headers[0].header_bytes, bytes3);
        for (field, replacement) in [
            ("/headers/1/height", serde_json::json!(1)),
            ("/headers/0/parentId", serde_json::json!(id(8))),
            ("/tip/headerId", serde_json::json!(id(8))),
            ("/tip/height", serde_json::json!(4)),
            (
                "/headers/0/headerBytes",
                serde_json::json!(hex::encode(&other3)),
            ),
            ("/headers/0/timestampUnixMs", serde_json::json!(time3 + 1)),
        ] {
            let mut invalid = valid.clone();
            *invalid.pointer_mut(field).unwrap() = replacement;
            assert!(
                matches!(
                    neutral_snapshot(serde_json::from_value(invalid).unwrap()),
                    Err(ChainClientError::Protocol(_))
                ),
                "invalid snapshot field accepted: {field}"
            );
        }
    }

    #[test]
    fn parses_snapshot_and_box_lookup() {
        let (url, handle) = serve_once(|path, _| {
            assert_eq!(path, "/api/v1/wallet-sync/snapshot");
            format!(
                r#"{{"tip":{{"height":1,"headerId":"{}"}},"headers":[],"activeParameters":{{}},"reemissionInputs":[],"snapshotId":"{}"}}"#,
                id(1),
                id(2)
            )
        });
        let client = HttpChainClient::with_timeouts(
            Url::parse(&url).unwrap(),
            ApiKey::from_test(b"secret".to_vec()),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        assert_eq!(client.snapshot().unwrap().snapshot_id, [2; 32]);
        handle.join().unwrap();

        let (box_bytes, box_id) = sample_box([4; 32], 0);
        let (url, handle) = serve_once(move |path, _| {
            assert!(path.starts_with("/api/v1/wallet-sync/boxes/"));
            format!(
                r#"{{"tip":{{"height":1,"headerId":"{}"}},"box":{{"boxId":"{}","bytes":"{}","value":"1","assets":[],"creationTxId":"{}","creationOutputIndex":0,"creationHeight":1}}}}"#,
                id(1),
                hex::encode(box_id),
                hex::encode(&box_bytes),
                id(4)
            )
        });
        let client = HttpChainClient::with_timeouts(
            Url::parse(&url).unwrap(),
            ApiKey::from_test(b"secret".to_vec()),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let lookup = client
            .lookup_utxo(box_id, CommittedTip::new(1, [1; 32]))
            .unwrap();
        assert_eq!(lookup.utxo.unwrap().box_id, box_id);
        handle.join().unwrap();
    }

    #[test]
    fn legacy_submit_sends_authenticated_anchored_bytes_and_parses_acceptance() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let server_calls = calls.clone();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            server_calls.fetch_add(1, Ordering::SeqCst);
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = Vec::new();
            let (header_end, body_length) = loop {
                let mut buffer = [0; 1024];
                let count = stream.read(&mut buffer).unwrap();
                assert!(count > 0, "request must contain headers and body");
                request.extend_from_slice(&buffer[..count]);
                assert!(request.len() <= 4096);
                if let Some(end) = request.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                    let headers = std::str::from_utf8(&request[..end]).unwrap();
                    let length = headers
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().unwrap())
                        })
                        .expect("submission has a bounded Content-Length");
                    if request.len() >= end + 4 + length {
                        break (end + 4, length);
                    }
                }
            };
            let headers = std::str::from_utf8(&request[..header_end]).unwrap();
            assert!(headers.starts_with("POST /api/v1/wallet-sync/transactions HTTP/1.1\r\n"));
            assert!(headers
                .lines()
                .any(|line| line.eq_ignore_ascii_case("api_key: secret")));
            let body: serde_json::Value =
                serde_json::from_slice(&request[header_end..header_end + body_length]).unwrap();
            assert_eq!(
                body,
                serde_json::json!({"transaction":"aabb", "snapshotId":id(1)})
            );
            let body = serde_json::json!({"status":"accepted", "tip":{"height":1,"headerId":id(1)}, "txId":id(7)}).to_string();
            stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).unwrap();
        });
        let client = HttpChainClient::with_timeouts(
            Url::parse(&format!("http://{address}/")).unwrap(),
            ApiKey::from_test(b"secret".to_vec()),
            Duration::from_secs(1),
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(
            client
                .submit(SubmitRequest {
                    transaction: vec![0xaa, 0xbb],
                    snapshot_id: Some([1; 32])
                })
                .unwrap(),
            SubmitResponse::Accepted {
                tip: CommittedTip::new(1, [1; 32]),
                tx_id: [7; 32]
            }
        );
        handle.join().unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn rejects_malformed_and_oversized_responses() {
        let (url, handle) = serve_once(|_, _| "not-json".to_string());
        let client = HttpChainClient::with_timeouts(
            Url::parse(&url).unwrap(),
            ApiKey::from_test(b"secret".to_vec()),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        assert!(matches!(
            client.committed_tip(),
            Err(ChainClientError::Unavailable(_))
        ));
        handle.join().unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 1024];
            let _ = stream.read(&mut buffer).unwrap();
            let body = "x".repeat(MAX_RESPONSE_BODY_BYTES + 1024 * 1024);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes());
        });
        let client = HttpChainClient::with_timeouts(
            Url::parse(&format!("http://{address}/")).unwrap(),
            ApiKey::from_test(b"secret".to_vec()),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        assert!(matches!(
            client.committed_tip(),
            Err(ChainClientError::Unavailable(_))
        ));
        handle.join().unwrap();
    }

    /// A `blocks-since` body over the cap is reported in terms of the page: the
    /// typed error carries the cap *and* the page size, which is what lets the
    /// sync loop retry with a smaller page and name both numbers if even a
    /// one-block page does not fit. A generic "body too large" would leave
    /// neither the loop nor the operator anything to act on.
    #[test]
    fn an_oversized_page_carries_the_cap_and_the_page_size() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 1024];
            let _ = stream.read(&mut buffer).unwrap();
            // No `Content-Length`: the cap has to hold from the stream alone,
            // which is the case a chunked node response would take.
            let body = "x".repeat(MAX_RESPONSE_BODY_BYTES + 1024 * 1024);
            let response = format!("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{body}");
            let _ = stream.write_all(response.as_bytes());
        });
        let client = HttpChainClient::with_timeouts(
            Url::parse(&format!("http://{address}/")).unwrap(),
            ApiKey::from_test(b"secret".to_vec()),
            Duration::from_secs(1),
            Duration::from_secs(5),
        )
        .unwrap();
        let error = client
            .blocks_since(ergo_wallet_service::BlocksSinceRequest {
                cursor: ergo_wallet_service::ChainCursor::genesis(),
                limit: 2,
            })
            .unwrap_err();
        handle.join().unwrap();
        assert_eq!(
            error,
            ChainClientError::PageTooLarge {
                blocks: 2,
                limit: MAX_RESPONSE_BODY_BYTES
            }
        );
        let text = error.to_string();
        assert!(
            text.contains(&MAX_RESPONSE_BODY_BYTES.to_string()),
            "{text}"
        );
        assert!(text.contains("2-block page"), "{text}");
    }

    /// A block may be as large here as in a page of one block: what the sync
    /// has read can be read again.
    #[test]
    fn one_block_is_read_up_to_the_limit_of_a_one_block_page() {
        let (url, handle) = serve_once(|path, _| {
            assert!(path.starts_with("/api/v1/wallet-sync/wallet-blocks/7?"));
            // Of another tip, which is looked at before the block itself.
            let answer = serde_json::json!({
                "tip": {"height": 8, "headerId": id(8)},
                "block": {"blockId": id(7), "height": 7, "parentId": id(6),
                          "headerBytes": "00", "transactions": []},
            });
            format!(
                "{answer}{}",
                " ".repeat(MAX_RESPONSE_BODY_BYTES + 1024 * 1024)
            )
        });
        let client = HttpChainClient::with_timeouts(
            Url::parse(&url).unwrap(),
            ApiKey::from_test(b"secret".to_vec()),
            Duration::from_secs(1),
            Duration::from_secs(5),
        )
        .unwrap();
        let error = client
            .block_at(7, CommittedTip::new(9, [9; 32]))
            .unwrap_err();
        assert!(
            matches!(error, ChainClientError::StaleTip { .. }),
            "{error}"
        );
        handle.join().unwrap();
    }

    // ----- construction context -----

    /// `reqwest::blocking` drops a shell Tokio runtime *while it is entered*
    /// inside `ClientBuilder::build`, and Tokio aborts when a runtime is dropped
    /// from a thread inside an async context. So a `#[tokio::test]` body (or an
    /// `async fn`, or anything under `#[tokio::main]`) must not call the
    /// blocking constructor. This pins the supported escape hatch: hand the
    /// build to the runtime's blocking pool, which is not an async context.
    #[tokio::test]
    async fn new_in_runtime_builds_the_client_from_a_blocking_pool_thread() {
        let client = HttpChainClient::new_in_runtime(
            Url::parse("http://127.0.0.1:1/").unwrap(),
            ApiKey::from_test(b"secret".to_vec()),
        )
        .await
        .expect("the blocking pool is not inside an async context");
        assert_eq!(client.base_url().as_str(), "http://127.0.0.1:1/");
        // The finished client is `Send + Sync`, so it can be handed to the
        // daemon's blocking sync loop exactly like one built by `prepare`.
        fn assert_send_sync<T: Send + Sync>(_: &T) {}
        assert_send_sync(&client);

        let client = HttpChainClient::with_timeouts_in_runtime(
            Url::parse("http://127.0.0.1:1").unwrap(),
            ApiKey::from_test(b"secret".to_vec()),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .await
        .expect("the timeout variant takes the same path");
        // The trailing slash is still normalised on the blocking-pool path.
        assert_eq!(client.base_url().as_str(), "http://127.0.0.1:1/");
    }

    /// The blocking constructor is the one `prepare` uses, and a plain `#[test]`
    /// body is not inside an async context — so it must build cleanly. Together
    /// with `new_in_runtime` above this pins both halves of the invariant that
    /// `main` relies on: build before the runtime, or build on the blocking pool.
    #[test]
    fn blocking_constructor_builds_outside_a_runtime() {
        let client = HttpChainClient::new(
            Url::parse("http://127.0.0.1:1").unwrap(),
            ApiKey::from_test(b"secret".to_vec()),
        )
        .expect("a plain test thread is not inside an async context");
        assert_eq!(client.base_url().as_str(), "http://127.0.0.1:1/");
        // The key never appears in a log line.
        let debug = format!("{client:?}");
        assert!(
            !debug.contains("secret"),
            "the api key must be redacted: {debug}"
        );
        assert!(debug.contains("[REDACTED]"), "{debug}");
    }

    /// A node or proxy that sends the `503` headers of a spending-context
    /// answer and then stalls on the body is unavailable after the short
    /// reason deadline, not after the request timeout.
    #[test]
    fn stalled_spending_context_503_body_is_unavailable_at_the_reason_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (done, wait) = std::sync::mpsc::channel::<()>();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = Vec::new();
            while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                let mut buffer = [0; 1024];
                let count = stream.read(&mut buffer).unwrap();
                assert!(count > 0, "request must contain headers");
                request.extend_from_slice(&buffer[..count]);
            }
            assert!(request.starts_with(b"GET /api/v1/wallet-sync/spending-context HTTP/1.1\r\n"));
            stream
                .write_all(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: 200\r\n\r\n{\"error\":",
                )
                .unwrap();
            stream.flush().unwrap();
            // Hold the connection open with the body unfinished.
            let _ = wait.recv_timeout(Duration::from_secs(30));
        });
        let client = HttpChainClient::with_timeouts(
            Url::parse(&format!("http://{address}/")).unwrap(),
            ApiKey::from_test(b"secret".to_vec()),
            Duration::from_secs(1),
            Duration::from_secs(20),
        )
        .unwrap();
        let started = std::time::Instant::now();
        let result = client.spending_context();
        let elapsed = started.elapsed();
        done.send(()).unwrap();
        handle.join().unwrap();
        assert!(
            matches!(result, Err(ChainClientError::Unavailable(_))),
            "{result:?}"
        );
        assert!(
            elapsed < Duration::from_secs(10),
            "a stalled 503 body is given up after the reason deadline, took {elapsed:?}"
        );
    }

    /// Read one request's headers from `stream`.
    fn read_request_head(stream: &mut std::net::TcpStream) -> Vec<u8> {
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut request = Vec::new();
        while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
            let mut buffer = [0; 1024];
            let count = stream.read(&mut buffer).unwrap();
            assert!(count > 0, "request must contain headers");
            request.extend_from_slice(&buffer[..count]);
        }
        request
    }

    /// A node that answers the spending-context `POST` with `200` headers and
    /// then stalls on the body took the request: reading the body times out,
    /// the error is returned, and the request is not paused.
    #[test]
    fn a_stalled_spending_request_answer_body_does_not_pause_the_request() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (done, wait) = std::sync::mpsc::channel::<()>();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let request = read_request_head(&mut stream);
            assert!(request.starts_with(b"POST /api/v1/wallet-sync/spending-context HTTP/1.1\r\n"));
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 200\r\n\r\n{\"tip\":",
                )
                .unwrap();
            stream.flush().unwrap();
            // Hold the connection open with the body unfinished.
            let _ = wait.recv_timeout(Duration::from_secs(30));
        });
        let client = HttpChainClient::with_timeouts(
            Url::parse(&format!("http://{address}/")).unwrap(),
            ApiKey::from_test(b"secret".to_vec()),
            Duration::from_secs(5),
            Duration::from_millis(500),
        )
        .unwrap();
        let answer = client.spending_context_for(&wire::SpendingContextRequest::default());
        done.send(()).unwrap();
        handle.join().unwrap();
        assert!(answer.is_err(), "{answer:?}");
        assert!(!client.spending_request_paused());
    }

    /// A node that closes the connection while a large request body is still
    /// being sent, as an older node can, did not take the request: the
    /// request is paused.
    #[test]
    fn a_connection_closed_while_the_spending_request_is_sent_pauses_it() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let request = read_request_head(&mut stream);
            assert!(request.starts_with(b"POST /api/v1/wallet-sync/spending-context HTTP/1.1\r\n"));
            // Close with most of the body unread and no answer.
            drop(stream);
        });
        let request = wire::SpendingContextRequest {
            relevant_box_ids: (0..16_000).map(|index| format!("{index:064x}")).collect(),
            ..Default::default()
        };
        assert!(serde_json::to_vec(&request).unwrap().len() > 1024 * 1024);
        let client = HttpChainClient::with_timeouts(
            Url::parse(&format!("http://{address}/")).unwrap(),
            ApiKey::from_test(b"secret".to_vec()),
            Duration::from_secs(5),
            Duration::from_secs(10),
        )
        .unwrap();
        let answer = client.spending_context_for(&request);
        handle.join().unwrap();
        assert!(
            matches!(answer, Err(ChainClientError::Transport(_))),
            "{answer:?}"
        );
        assert!(client.spending_request_paused());
    }

    /// A loopback listener whose accept queue is full, with the connections
    /// that fill it. The kernel drops further connection attempts, so a
    /// client's connect does not complete.
    #[cfg(target_os = "linux")]
    fn listener_that_takes_no_connections() -> (TcpListener, Vec<std::net::TcpStream>) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        let listener = runtime.block_on(async {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
            socket.listen(0).unwrap().into_std().unwrap()
        });
        let address = listener.local_addr().unwrap();
        let mut held = Vec::new();
        loop {
            match std::net::TcpStream::connect_timeout(&address, Duration::from_millis(200)) {
                Ok(stream) => held.push(stream),
                Err(error) if error.kind() == std::io::ErrorKind::TimedOut => break,
                Err(error) => panic!("filling the accept queue: {error}"),
            }
            assert!(held.len() < 16, "the accept queue did not fill");
        }
        (listener, held)
    }

    /// A spending-context `POST` whose connection does not open within the
    /// connect timeout is still reported as a timeout, and pauses the request
    /// as a failed connection does. A node that takes the request and does
    /// not answer within the total timeout does not pause it.
    #[cfg(target_os = "linux")]
    #[test]
    fn spending_request_pauses_after_a_connect_timeout_only() {
        let request = wire::SpendingContextRequest::default();
        let (unopened, _held) = listener_that_takes_no_connections();
        let client = HttpChainClient::with_timeouts(
            Url::parse(&format!("http://{}/", unopened.local_addr().unwrap())).unwrap(),
            ApiKey::from_test(b"secret".to_vec()),
            Duration::from_millis(200),
            Duration::from_secs(10),
        )
        .unwrap();
        let answer = client.spending_context_for(&request);
        assert!(
            matches!(answer, Err(ChainClientError::Timeout(_))),
            "{answer:?}"
        );
        assert!(client.spending_request_paused());
        assert!(matches!(
            client.spending_context_for(&request),
            Err(ChainClientError::Unsupported)
        ));

        let silent = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = HttpChainClient::with_timeouts(
            Url::parse(&format!("http://{}/", silent.local_addr().unwrap())).unwrap(),
            ApiKey::from_test(b"secret".to_vec()),
            Duration::from_secs(5),
            Duration::from_millis(300),
        )
        .unwrap();
        let answer = client.spending_context_for(&request);
        assert!(
            matches!(answer, Err(ChainClientError::Timeout(_))),
            "{answer:?}"
        );
        assert!(!client.spending_request_paused());
    }
}
