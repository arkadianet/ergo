//! One address for applications written for the Scala node.
//!
//! The daemon serves `/wallet` and `/scan`; the node serves everything else.
//! With `[api] serve_node_api = true` the daemon passes the public
//! Scala-compatible routes on to `node_url`, so such an application needs one
//! base URL. The reverse, a node that passes wallet requests on, would show the
//! node the wallet password and is not offered.
//!
//! These routes need no credential, as on the node. What keeps them harmless:
//!
//! - [`PASSED_ON`] lists each method and path. The rest is refused, and the
//!   target is `node_url` plus a path in plain form.
//! - Only the headers in `REQUEST_HEADERS` go to the node, never a credential.
//! - Requests a browser sends for a page of another site are refused.
//! - An answer from the node can run nothing in a browser: it shares its origin
//!   with the wallet page, which holds the local credential.
//! - A passed-on request holds one of a few slots until the node's answer is
//!   through or the time is up. The daemon's own routes take no slot.

use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody};
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, Version};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use hyper::body::{Frame, SizeHint};
use reqwest::Url;
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio::time::{timeout, timeout_at, Instant};

/// The node's body limit of an ordinary route.
const ORDINARY: usize = 256 * 1024;
/// The node's body limit of a route that takes a transaction or many ids.
const LARGE: usize = 2 * 1024 * 1024;

/// One operation of the node that the daemon passes on.
#[derive(Debug)]
pub struct PassedOn {
    pub method: Method,
    /// Path template; `{name}` stands for one segment.
    pub path: &'static str,
    /// Largest request body, as on the node.
    pub body_limit: usize,
}

const fn get(path: &'static str) -> PassedOn {
    PassedOn {
        method: Method::GET,
        path,
        body_limit: 0,
    }
}

const fn head(path: &'static str) -> PassedOn {
    PassedOn {
        method: Method::HEAD,
        path,
        body_limit: 0,
    }
}

const fn post(path: &'static str, body_limit: usize) -> PassedOn {
    PassedOn {
        method: Method::POST,
        path,
        body_limit,
    }
}

/// Everything the daemon passes on: public reads, and sending and checking
/// transactions.
pub const PASSED_ON: &[PassedOn] = &[
    get("/info"),
    get("/blocks"),
    get("/blocks/at/{blockHeight}"),
    get("/blocks/chainSlice"),
    post("/blocks/headerIds", LARGE),
    get("/blocks/lastHeaders/{count}"),
    get("/blocks/modifier/{modifierId}"),
    get("/blocks/{headerId}"),
    get("/blocks/{headerId}/header"),
    get("/blocks/{headerId}/proofFor/{txId}"),
    get("/blocks/{headerId}/transactions"),
    post("/blockchain/balance", ORDINARY),
    get("/blockchain/balanceForAddress/{address}"),
    get("/blockchain/block/byHeaderId/{headerId}"),
    post("/blockchain/block/byHeaderIds", LARGE),
    post("/blockchain/box/byAddress", ORDINARY),
    get("/blockchain/box/byAddress/{address}"),
    post("/blockchain/box/byErgoTree", ORDINARY),
    get("/blockchain/box/byId/{boxId}"),
    get("/blockchain/box/byIndex/{boxIndex}"),
    get("/blockchain/box/byTemplateHash/{hash}"),
    get("/blockchain/box/byTokenId/{tokenId}"),
    get("/blockchain/box/range"),
    post("/blockchain/box/range", ORDINARY),
    post("/blockchain/box/unspent/byAddress", ORDINARY),
    get("/blockchain/box/unspent/byAddress/{address}"),
    post("/blockchain/box/unspent/byErgoTree", ORDINARY),
    get("/blockchain/box/unspent/byTemplateHash/{hash}"),
    get("/blockchain/box/unspent/byTokenId/{tokenId}"),
    get("/blockchain/indexedHeight"),
    get("/blockchain/token/byId/{tokenId}"),
    post("/blockchain/tokens", ORDINARY),
    post("/blockchain/transaction/byAddress", ORDINARY),
    get("/blockchain/transaction/byAddress/{address}"),
    get("/blockchain/transaction/byId/{txId}"),
    get("/blockchain/transaction/byIndex/{txIndex}"),
    get("/blockchain/transaction/range"),
    post("/blockchain/transaction/range", ORDINARY),
    get("/emission/at/{blockHeight}"),
    get("/emission/scripts"),
    get("/nipopow/popowHeaderByHeight/{height}"),
    get("/nipopow/popowHeaderById/{headerId}"),
    get("/nipopow/proof/{minChainLength}/{suffixLength}"),
    get("/nipopow/proof/{minChainLength}/{suffixLength}/{headerId}"),
    get("/peers/all"),
    get("/peers/blacklisted"),
    get("/peers/connected"),
    get("/peers/status"),
    get("/peers/syncInfo"),
    get("/peers/trackInfo"),
    get("/script/addressToBytes/{address}"),
    get("/script/addressToTree/{address}"),
    post("/script/p2sAddress", ORDINARY),
    post("/script/p2shAddress", ORDINARY),
    post("/transactions", LARGE),
    post("/transactions/bytes", LARGE),
    post("/transactions/check", LARGE),
    post("/transactions/checkBytes", LARGE),
    get("/transactions/getFee"),
    get("/transactions/poolHistogram"),
    get("/transactions/unconfirmed"),
    post("/transactions/unconfirmed/byErgoTree", ORDINARY),
    get("/transactions/unconfirmed/byTransactionId/{txId}"),
    post("/transactions/unconfirmed/byTransactionIds", ORDINARY),
    get("/transactions/unconfirmed/inputs/byBoxId/{boxId}"),
    get("/transactions/unconfirmed/outputs/byBoxId/{boxId}"),
    post("/transactions/unconfirmed/outputs/byErgoTree", ORDINARY),
    post("/transactions/unconfirmed/outputs/byRegisters", ORDINARY),
    get("/transactions/unconfirmed/outputs/byTokenId/{tokenId}"),
    get("/transactions/unconfirmed/transactionIds"),
    head("/transactions/unconfirmed/{txId}"),
    get("/transactions/waitTime"),
    post("/utils/address", ORDINARY),
    get("/utils/address/{address}"),
    get("/utils/addressToRaw/{address}"),
    post("/utils/ergoTreeToAddress", ORDINARY),
    get("/utils/ergoTreeToAddress/{ergoTreeHex}"),
    post("/utils/hash/blake2b", ORDINARY),
    get("/utils/rawToAddress/{pubkeyHex}"),
    get("/utils/seed"),
    get("/utils/seed/{length}"),
    get("/utxo/byId/{boxId}"),
    get("/utxo/byIdBinary/{boxId}"),
    get("/utxo/genesis"),
    post("/utxo/getBoxesBinaryProof", ORDINARY),
    get("/utxo/getSnapshotsInfo"),
    get("/utxo/withPool/byId/{boxId}"),
    get("/utxo/withPool/byIdBinary/{boxId}"),
    post("/utxo/withPool/byIds", ORDINARY),
];

/// Paths at and below which every path is the daemon's.
const OWN_ROOTS: [&str; 5] = ["api/v1", "wallet", "scan", "js", "fonts"];

/// The daemon's short reads and the files of its page.
const OWN_PATHS: [&str; 13] = [
    "/",
    "/status",
    "/balance",
    "/balances",
    "/boxes",
    "/boxes/{id}",
    "/transactions",
    "/transactions/{id}",
    "/scans",
    "/addresses",
    "/tokens.css",
    "/components.css",
    "/dashboard.css",
];

/// Request headers the node sees besides those of the connection itself.
const REQUEST_HEADERS: [HeaderName; 3] = [
    header::ACCEPT,
    header::ACCEPT_ENCODING,
    header::CONTENT_TYPE,
];

/// Headers of the node's answer the client sees.
const ANSWER_HEADERS: [HeaderName; 7] = [
    header::CONTENT_TYPE,
    header::CONTENT_ENCODING,
    header::CACHE_CONTROL,
    header::ETAG,
    header::RETRY_AFTER,
    header::VARY,
    // The block a box proof belongs to.
    HeaderName::from_static("x-ergo-header-id"),
];

/// Bounds on the passed-on requests as a whole and on each of them.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Requests at the node at the same time. Far below the connections a node
    /// allows one address, so the daemon's own requests find room there too.
    pub parallel: usize,
    /// How long a request waits for a free slot.
    pub slot_wait: Duration,
    pub connect: Duration,
    /// From the free slot to the last byte of the answer.
    pub total: Duration,
    pub answer_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            parallel: 16,
            slot_wait: Duration::from_secs(5),
            connect: Duration::from_secs(5),
            total: Duration::from_secs(60),
            answer_bytes: 64 * 1024 * 1024,
        }
    }
}

/// The passing-on side of the daemon's API.
#[derive(Clone)]
pub struct NodeRoutes {
    client: reqwest::Client,
    base: Url,
    limits: Limits,
    slots: Arc<Semaphore>,
}

impl NodeRoutes {
    /// `roots` replace the system's certificate authorities, as for the
    /// daemon's own requests.
    pub fn new(
        base: Url,
        roots: Option<Vec<reqwest::Certificate>>,
        limits: Limits,
    ) -> Result<Self, reqwest::Error> {
        // The node keeps an idle connection for 75 seconds.
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .referer(false)
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            .connect_timeout(limits.connect)
            .pool_idle_timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(4);
        if let Some(roots) = roots {
            builder = builder.tls_built_in_root_certs(false).https_only(true);
            for root in roots {
                builder = builder.add_root_certificate(root);
            }
        }
        Ok(Self {
            client: builder.build()?,
            base,
            limits,
            slots: Arc::new(Semaphore::new(limits.parallel)),
        })
    }

    /// Put the node's routes in front of the daemon's own.
    pub fn in_front_of(self, own: Router) -> Router {
        // As one service: a layer on the routes themselves would run once a
        // route has matched, and add that route's `Allow` to an answer.
        Router::new()
            .fallback_service(own)
            .layer(axum::middleware::from_fn_with_state(self, route))
    }

    async fn pass_on(&self, route: &PassedOn, request: Request) -> Result<Response, Refusal> {
        let (parts, body) = request.into_parts();
        if body.size_hint().lower() > route.body_limit as u64 && route.method == Method::POST {
            return Err(Refusal::body_too_large(route.body_limit));
        }
        let slot = timeout(self.limits.slot_wait, self.slots.clone().acquire_owned())
            .await
            .ok()
            .and_then(Result::ok)
            .ok_or(Refusal::BUSY)?;
        let deadline = Instant::now() + self.limits.total;

        let mut onward = self
            .client
            .request(route.method.clone(), self.target(&parts.uri));
        for name in &REQUEST_HEADERS {
            for value in parts.headers.get_all(name) {
                onward = onward.header(name, value);
            }
        }
        let failure = Arc::new(OnceLock::new());
        if route.method == Method::POST {
            onward = onward.body(reqwest::Body::wrap(Upload {
                body: parking_lot::Mutex::new(body),
                limit: route.body_limit,
                read: 0,
                failure: failure.clone(),
            }));
        }
        let answer = match timeout_at(deadline, onward.send()).await {
            Ok(Ok(answer)) => answer,
            Ok(Err(error)) => {
                return Err(failure.get().copied().unwrap_or_else(|| {
                    tracing::debug!(path = route.path, %error, "the node gave no answer");
                    if error.is_connect() {
                        Refusal::UNREACHABLE
                    } else {
                        Refusal::NO_ANSWER
                    }
                }))
            }
            Err(_) => return Err(Refusal::TOO_SLOW),
        };

        let length = answer.content_length();
        if length.is_some_and(|length| length > self.limits.answer_bytes) {
            return Err(Refusal::ANSWER_TOO_LARGE);
        }
        let mut response = Response::new(Body::empty());
        *response.status_mut() = answer.status();
        for name in &ANSWER_HEADERS {
            for value in answer.headers().get_all(name) {
                response.headers_mut().append(name, value.clone());
            }
        }
        if route.method != Method::HEAD {
            let (pieces, received) = mpsc::channel(2);
            tokio::spawn(copy_answer(
                answer,
                pieces,
                deadline,
                self.limits.answer_bytes,
                slot,
            ));
            *response.body_mut() = Body::new(Answer {
                pieces: received,
                left: length,
                complete: false,
            });
        }
        Ok(response)
    }

    /// `node_url` with the path and query of a request. The path has passed
    /// [`is_plain`], so the URL library changes nothing in it.
    fn target(&self, uri: &Uri) -> Url {
        let mut url = self.base.clone();
        url.set_path(&format!(
            "{}{}",
            self.base.path().trim_end_matches('/'),
            uri.path()
        ));
        url.set_query(uri.query());
        url
    }
}

async fn route(State(node): State<NodeRoutes>, request: Request, next: Next) -> Response {
    let path = request.uri().path();
    let found = find(request.method(), path);
    if found.is_none() && is_own(path) {
        return next.run(request).await;
    }
    let answer = match admit(found, &request) {
        Ok(found) => node.pass_on(found, request).await,
        Err(refusal) => Err(refusal),
    };
    let mut response = answer.unwrap_or_else(IntoResponse::into_response);
    let headers = response.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'; sandbox"),
    );
    headers.insert(
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    response
}

fn admit(
    found: Option<&'static PassedOn>,
    request: &Request,
) -> Result<&'static PassedOn, Refusal> {
    let uri = request.uri();
    // In HTTP/2 every request names its host this way.
    let names_a_host = uri.authority().is_some() && request.version() < Version::HTTP_2;
    if names_a_host || !is_plain(uri.path()) {
        return Err(Refusal::BAD_PATH);
    }
    if is_from_another_site(request.headers(), uri) {
        return Err(Refusal::ANOTHER_SITE);
    }
    found.ok_or(Refusal::NOT_PASSED_ON)
}

/// Whether a browser sends this for a page of another site. The daemon's own
/// routes need a header such a page cannot set; these need none, and a page may
/// send a simple request without asking. [`crate::host_guard`] has already
/// checked that the host is the daemon's.
fn is_from_another_site(headers: &HeaderMap, uri: &Uri) -> bool {
    let host = headers
        .get(header::HOST)
        .and_then(|host| host.to_str().ok())
        .or_else(|| uri.authority().map(|authority| authority.as_str()));
    let own_origin = |origin: &HeaderValue| {
        let origin = origin.to_str().unwrap_or_default();
        let origin = origin
            .strip_prefix("http://")
            .or_else(|| origin.strip_prefix("https://"));
        matches!((origin, host), (Some(origin), Some(host)) if origin.eq_ignore_ascii_case(host))
    };
    !headers.get_all(header::ORIGIN).iter().all(own_origin)
        || !headers
            .get_all("sec-fetch-site")
            .iter()
            .all(|site| site == "same-origin" || site == "none")
}

/// Whether a path is in the one form the allow list is written in: no empty or
/// dot segment and nothing percent-encoded. No Scala-compatible route needs
/// more, and a path with one reading cannot be read differently by the node.
fn is_plain(path: &str) -> bool {
    path.strip_prefix('/').is_some_and(|rest| {
        rest.split('/').all(|segment| {
            !matches!(segment, "" | "." | "..")
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte))
        })
    })
}

fn find(method: &Method, path: &str) -> Option<&'static PassedOn> {
    PASSED_ON
        .iter()
        .find(|route| route.method == *method && is_plain(path) && matches(route.path, path))
}

/// Whether the daemon answers a path itself, if only to say it has no such
/// route.
fn is_own(path: &str) -> bool {
    let below = |root: &str| {
        path.strip_prefix('/')
            .and_then(|path| path.strip_prefix(root))
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    };
    OWN_ROOTS.into_iter().any(below) || OWN_PATHS.iter().any(|own| matches(own, path))
}

fn matches(template: &str, path: &str) -> bool {
    let mut segments = path.split('/');
    template.split('/').all(|expected| {
        segments
            .next()
            .is_some_and(|segment| expected.starts_with('{') || expected == segment)
    }) && segments.next().is_none()
}

/// Why the daemon answers instead of the node, in the Scala error shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Refusal {
    status: StatusCode,
    reason: &'static str,
    detail: &'static str,
}

impl Refusal {
    const BAD_PATH: Self = Self {
        status: StatusCode::BAD_REQUEST,
        reason: "bad.request",
        detail: "The path must be in plain form: no host, no empty or dot segments and no \
                 percent-encoding.",
    };
    const ANOTHER_SITE: Self = Self {
        status: StatusCode::FORBIDDEN,
        reason: "origin-not-allowed",
        detail: "The wallet daemon does not answer requests from pages of other sites.",
    };
    const NOT_PASSED_ON: Self = Self {
        status: StatusCode::FORBIDDEN,
        reason: "not-passed-on",
        detail: "The wallet daemon passes on only the node's public reads and the sending and \
                 checking of transactions. Send this request to the node itself.",
    };
    const BUSY: Self = Self {
        status: StatusCode::SERVICE_UNAVAILABLE,
        reason: "busy",
        detail: "Too many requests to the node are under way. Try again later.",
    };
    const UNREACHABLE: Self = Self {
        status: StatusCode::SERVICE_UNAVAILABLE,
        reason: "node-unreachable",
        detail: "The wallet daemon cannot reach its node.",
    };
    const NO_ANSWER: Self = Self {
        status: StatusCode::SERVICE_UNAVAILABLE,
        reason: "node-no-answer",
        detail: "The connection to the node ended before its answer. It may have received the \
                 request.",
    };
    const TOO_SLOW: Self = Self {
        status: StatusCode::GATEWAY_TIMEOUT,
        reason: "node-timeout",
        detail: "The node did not answer in time. It may have received the request.",
    };
    const ANSWER_TOO_LARGE: Self = Self {
        status: StatusCode::BAD_GATEWAY,
        reason: "answer-too-large",
        detail: "The node's answer is larger than the wallet daemon passes on. Ask for less or \
                 ask the node itself.",
    };
    const BODY_ABORTED: Self = Self {
        status: StatusCode::BAD_REQUEST,
        reason: "bad.request",
        detail: "The request body ended early.",
    };

    fn body_too_large(limit: usize) -> Self {
        Self {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            reason: "body-too-large",
            detail: if limit == LARGE {
                "The body of this request may be at most 2 MiB."
            } else {
                "The body of this request may be at most 256 KiB."
            },
        }
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        let body = serde_json::json!({
            "error": self.status.as_u16(),
            "reason": self.reason,
            "detail": self.detail,
        });
        let mut response = (self.status, Json(body)).into_response();
        if self == Self::BUSY {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        }
        response
    }
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// A request body on its way to the node, cut off at the route's limit.
struct Upload {
    /// Never locked: the client wants a body that is `Sync`.
    body: parking_lot::Mutex<Body>,
    limit: usize,
    read: usize,
    failure: Arc<OnceLock<Refusal>>,
}

impl HttpBody for Upload {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = &mut *self;
        let Some(frame) = std::task::ready!(Pin::new(this.body.get_mut()).poll_frame(context))
        else {
            return Poll::Ready(None);
        };
        let failure = match frame.map(Frame::into_data) {
            Ok(Ok(data)) => {
                this.read += data.len();
                if this.read <= this.limit {
                    return Poll::Ready(Some(Ok(Frame::data(data))));
                }
                Refusal::body_too_large(this.limit)
            }
            // Trailers are headers too, and none of them is on the list.
            Ok(Err(_trailers)) => return Poll::Ready(None),
            Err(_) => Refusal::BODY_ABORTED,
        };
        let _ = this.failure.set(failure);
        Poll::Ready(Some(Err(failure.reason.into())))
    }

    fn is_end_stream(&self) -> bool {
        self.body.lock().is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.lock().size_hint()
    }
}

enum Piece {
    Data(Bytes),
    End,
}

/// Copy the node's answer to the client. This runs beside the connection, so
/// the slot is free again at the deadline also when the client stops reading.
/// An answer that is cut off never gets its [`Piece::End`].
async fn copy_answer(
    mut answer: reqwest::Response,
    client: mpsc::Sender<Piece>,
    deadline: Instant,
    limit: u64,
    _slot: OwnedSemaphorePermit,
) {
    let copy = async {
        let mut left = limit;
        loop {
            let chunk = tokio::select! {
                () = client.closed() => return,
                chunk = answer.chunk() => chunk,
            };
            let piece = match chunk {
                Ok(Some(data)) => {
                    let Some(rest) = left.checked_sub(data.len() as u64) else {
                        tracing::warn!(limit, "cut off a larger answer from the node");
                        return;
                    };
                    left = rest;
                    Piece::Data(data)
                }
                Ok(None) => Piece::End,
                Err(error) => {
                    tracing::debug!(%error, "the node's answer broke off");
                    return;
                }
            };
            let end = matches!(piece, Piece::End);
            if client.send(piece).await.is_err() || end {
                return;
            }
        }
    };
    if timeout_at(deadline, copy).await.is_err() {
        tracing::debug!("a passed-on answer took too long");
    }
}

/// The answer as the client's connection reads it. One that was cut off ends in
/// an error, which closes the connection instead of looking complete.
struct Answer {
    pieces: mpsc::Receiver<Piece>,
    /// Bytes to come, where the node named the length.
    left: Option<u64>,
    complete: bool,
}

impl HttpBody for Answer {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if self.complete {
            return Poll::Ready(None);
        }
        Poll::Ready(match std::task::ready!(self.pieces.poll_recv(context)) {
            Some(Piece::Data(data)) => {
                self.left = self.left.map(|left| left.saturating_sub(data.len() as u64));
                Some(Ok(Frame::data(data)))
            }
            Some(Piece::End) => {
                self.complete = true;
                None
            }
            None => {
                self.complete = true;
                Some(Err("the node's answer was cut off".into()))
            }
        })
    }

    fn is_end_stream(&self) -> bool {
        self.complete
    }

    fn size_hint(&self) -> SizeHint {
        self.left
            .map_or_else(SizeHint::default, SizeHint::with_exact)
    }
}

#[cfg(test)]
mod tests;
