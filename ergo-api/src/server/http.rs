//! HTTP/1.1 connection handling for the API listener: how long a connection
//! may wait without making progress, and how many may be open at once.
//!
//! The deadlines apply only while the node waits for the client: for request
//! headers, for a request body, for the next request on a kept-alive
//! connection, or for the client to read a response. A request that is being
//! answered has no deadline here, so a mining long poll or an event stream may
//! stay open, and a download may take any time as long as the client keeps
//! reading. An upgraded connection (WebSocket) leaves these deadlines behind
//! but still counts as open.

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::{pin, Pin};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{ready, Context, Poll};
use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody};
use axum::extract::{ConnectInfo, Request};
use axum::http::Uri;
use axum::response::Response;
use axum::Router;
use hyper::body::{Frame, Incoming, SizeHint};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::{Instant, Sleep};
use tower::ServiceExt;
use tracing::{debug, error, warn};

/// Deadlines and connection caps of the API listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpLimits {
    /// From the first byte of a request, or from accept on a new connection,
    /// to the end of its headers.
    pub header_read_timeout: Duration,
    /// For a handler to receive the whole request body.
    pub body_read_timeout: Duration,
    /// Between a finished response and the next request on the connection.
    pub idle_timeout: Duration,
    /// Without the client accepting any response bytes. The kernel reports
    /// room in a full send buffer in steps of up to a megabyte or so, so this
    /// also sets the slowest download: about 5 kB/s at the default.
    pub write_stall_timeout: Duration,
    /// Open API connections, WebSockets included. One sixteenth of them is
    /// kept for loopback clients.
    pub max_connections: usize,
    /// Open API connections of one non-loopback client address.
    pub max_connections_per_ip: usize,
}

impl Default for HttpLimits {
    fn default() -> Self {
        Self {
            header_read_timeout: Duration::from_secs(15),
            body_read_timeout: Duration::from_secs(60),
            idle_timeout: Duration::from_secs(75),
            write_stall_timeout: Duration::from_secs(300),
            max_connections: 512,
            max_connections_per_ip: 128,
        }
    }
}

impl HttpLimits {
    pub fn validate(&self) -> Result<(), String> {
        for (name, value) in [
            ("header_read_timeout", self.header_read_timeout),
            ("body_read_timeout", self.body_read_timeout),
            ("idle_timeout", self.idle_timeout),
            ("write_stall_timeout", self.write_stall_timeout),
        ] {
            if value.is_zero() || value > Duration::from_secs(86_400) {
                return Err(format!(
                    "{name} must be greater than zero and at most one day"
                ));
            }
        }
        if !(1..=65_536).contains(&self.max_connections) {
            return Err("max_connections must be between 1 and 65536".into());
        }
        if !(1..=self.max_connections).contains(&self.max_connections_per_ip) {
            return Err("max_connections_per_ip must be between 1 and max_connections".into());
        }
        Ok(())
    }
}

/// Accept and serve until `shutdown` resolves, then let requests in flight
/// finish before returning.
pub(super) async fn serve(
    listener: TcpListener,
    app: Router,
    limits: HttpLimits,
    shutdown: impl Future<Output = ()>,
) {
    let (stop, stopping) = watch::channel(false);
    let (all_done, open) = watch::channel(());
    let connections = Arc::new(Connections::default());
    let mut shutdown = pin!(shutdown);
    loop {
        let (stream, peer) = tokio::select! {
            () = &mut shutdown => break,
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(error) => {
                    accept_failed(&error).await;
                    continue;
                }
            },
        };
        let Some(slot) = connections.admit(peer.ip(), &limits) else {
            // Dropping the stream closes it.
            continue;
        };
        tokio::spawn(serve_connection(
            stream,
            peer,
            slot,
            app.clone(),
            limits.clone(),
            stopping.clone(),
            open.clone(),
        ));
    }
    drop(listener);
    let _ = stop.send(true);
    drop(open);
    all_done.closed().await;
}

/// A failed handshake concerns one client. Anything else, such as running out
/// of file descriptors, would fail again at once, so wait before retrying.
async fn accept_failed(error: &io::Error) {
    if matches!(
        error.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
    ) {
        return;
    }
    error!(%error, "api accept failed");
    tokio::time::sleep(Duration::from_secs(1)).await;
}

async fn serve_connection(
    stream: TcpStream,
    peer: SocketAddr,
    slot: Slot,
    app: Router,
    limits: HttpLimits,
    mut stopping: watch::Receiver<bool>,
    _open: watch::Receiver<()>,
) {
    let progress = Progress::new();
    let io = TokioIo::new(TrackedStream {
        stream,
        progress: progress.clone(),
        _slot: slot,
    });
    let service = {
        let progress = progress.clone();
        let body_timeout = limits.body_read_timeout;
        hyper::service::service_fn(move |request: hyper::Request<Incoming>| {
            let answering = progress.begin_request();
            let app = app.clone();
            async move {
                let mut request: Request =
                    request.map(|body| Body::new(DeadlineBody::new(body, body_timeout)));
                request.extensions_mut().insert(ConnectInfo(peer));
                drop_trailing_slash(request.uri_mut());
                let response: Response = app.oneshot(request).await?;
                Ok::<_, Infallible>(response.map(|body| AnsweredBody {
                    body,
                    _answering: answering,
                }))
            }
        })
    };
    let mut connection = pin!(hyper::server::conn::http1::Builder::new()
        // `watch_progress` keeps the deadlines, including for writes.
        .header_read_timeout(None)
        .serve_connection(io, service)
        .with_upgrades());
    let mut watchdog = pin!(watch_progress(&progress, &limits));
    let mut stopped = false;
    loop {
        tokio::select! {
            result = connection.as_mut() => {
                if let Err(error) = result {
                    tracing::trace!(%peer, %error, "api connection ended");
                }
                return;
            }
            waiting_for = watchdog.as_mut() => {
                debug!(%peer, waiting_for, "api connection closed: no progress");
                return;
            }
            _ = stopping.wait_for(|stop| *stop), if !stopped => {
                stopped = true;
                connection.as_mut().graceful_shutdown();
            }
        }
    }
}

/// Route families of the Scala-compatible surface that answer the same with
/// one trailing slash. Generated clients such as ergo-appkit send it.
const SLASH_TOLERANT: [&str; 11] = [
    "/info",
    "/blocks",
    "/blockchain",
    "/transactions",
    "/utxo",
    "/peers",
    "/nipopow",
    "/emission",
    "/utils",
    "/script",
    "/mining",
];

fn drop_trailing_slash(uri: &mut Uri) {
    let Some(path) = uri.path().strip_suffix('/') else {
        return;
    };
    let known = SLASH_TOLERANT.iter().any(|family| {
        path.strip_prefix(family)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    });
    if !known || path.ends_with('/') {
        return;
    }
    let target = match uri.query() {
        Some(query) => format!("{path}?{query}"),
        None => path.to_string(),
    };
    let mut parts = uri.clone().into_parts();
    parts.path_and_query = target.parse().ok();
    if let Ok(normalized) = Uri::from_parts(parts) {
        *uri = normalized;
    }
}

/// Resolves, with what the node was waiting for, once a deadline has passed.
/// Polling at a fraction of the shortest deadline keeps this independent of
/// when hyper happens to poll the socket.
async fn watch_progress(progress: &Progress, limits: &HttpLimits) -> &'static str {
    let tick = limits
        .header_read_timeout
        .min(limits.idle_timeout)
        .min(limits.write_stall_timeout)
        / 8;
    loop {
        tokio::time::sleep(tick.max(Duration::from_millis(5))).await;
        if let Some(waiting_for) = progress.expired(Instant::now(), limits) {
            return waiting_for;
        }
    }
}

/// What a connection is waiting for, and since when.
#[derive(Clone)]
struct Progress(Arc<Mutex<ProgressState>>);

struct ProgressState {
    answering: bool,
    answered_any: bool,
    /// Accept time, or the end of the last response.
    waiting_since: Instant,
    /// First bytes of the request that has not started yet.
    request_started: Option<Instant>,
    last_write: Instant,
    write_blocked_since: Option<Instant>,
}

impl Progress {
    fn new() -> Self {
        let now = Instant::now();
        Self(Arc::new(Mutex::new(ProgressState {
            answering: false,
            answered_any: false,
            waiting_since: now,
            request_started: None,
            last_write: now,
            write_blocked_since: None,
        })))
    }

    fn state(&self) -> MutexGuard<'_, ProgressState> {
        self.0.lock().unwrap_or_else(|poison| poison.into_inner())
    }

    fn begin_request(&self) -> Answering {
        let mut state = self.state();
        state.answering = true;
        state.answered_any = true;
        state.request_started = None;
        Answering(self.clone())
    }

    fn bytes_read(&self) {
        let mut state = self.state();
        if !state.answering && state.request_started.is_none() {
            state.request_started = Some(Instant::now());
        }
    }

    fn write_polled(&self, ready: bool) {
        let mut state = self.state();
        let now = Instant::now();
        if ready {
            state.last_write = now;
            state.write_blocked_since = None;
        } else {
            state.write_blocked_since.get_or_insert(now);
        }
    }

    fn expired(&self, now: Instant, limits: &HttpLimits) -> Option<&'static str> {
        let state = self.state();
        let (what, since, timeout) = if let Some(since) = state.write_blocked_since {
            ("response read", since, limits.write_stall_timeout)
        } else if state.answering {
            return None;
        } else if !state.answered_any {
            // The first request is due from the accept, whenever it starts.
            (
                "request headers",
                state.waiting_since,
                limits.header_read_timeout,
            )
        } else if let Some(since) = state.request_started {
            ("request headers", since, limits.header_read_timeout)
        } else {
            // hyper lets go of a response body once it is buffered; the
            // client may still be downloading it.
            let since = state.waiting_since.max(state.last_write);
            ("next request", since, limits.idle_timeout)
        };
        (now.saturating_duration_since(since) >= timeout).then_some(what)
    }
}

/// Held from the start of a request until its response body is handed over.
struct Answering(Progress);

impl Drop for Answering {
    fn drop(&mut self) {
        let mut state = self.0.state();
        state.answering = false;
        state.waiting_since = Instant::now();
    }
}

struct AnsweredBody {
    body: Body,
    _answering: Answering,
}

impl HttpBody for AnsweredBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        Pin::new(&mut self.body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// A request body that fails when it is not complete in time.
struct DeadlineBody {
    body: Incoming,
    timeout: Duration,
    deadline: Option<Pin<Box<Sleep>>>,
}

impl DeadlineBody {
    fn new(body: Incoming, timeout: Duration) -> Self {
        Self {
            body,
            timeout,
            deadline: None,
        }
    }
}

impl HttpBody for DeadlineBody {
    type Data = Bytes;
    type Error = axum::BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::BoxError>>> {
        if let Poll::Ready(frame) = Pin::new(&mut self.body).poll_frame(cx) {
            return Poll::Ready(frame.map(|frame| frame.map_err(Into::into)));
        }
        let timeout = self.timeout;
        let deadline = self
            .deadline
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
        ready!(deadline.as_mut().poll(cx));
        Poll::Ready(Some(Err("the request body did not arrive in time".into())))
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

struct TrackedStream {
    stream: TcpStream,
    progress: Progress,
    /// Here rather than in the connection task, so that an upgraded
    /// connection keeps its slot.
    _slot: Slot,
}

impl AsyncRead for TrackedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = ready!(Pin::new(&mut self.stream).poll_read(cx, buf));
        if buf.filled().len() > before {
            self.progress.bytes_read();
        }
        Poll::Ready(result)
    }
}

impl AsyncWrite for TrackedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        self.progress.write_polled(result.is_ready());
        result
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write_vectored(cx, bufs);
        self.progress.write_polled(result.is_ready());
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Open connections of one listener.
#[derive(Default)]
struct Connections(Mutex<OpenConnections>);

#[derive(Default)]
struct OpenConnections {
    total: usize,
    /// Non-loopback clients only.
    per_client: HashMap<IpAddr, usize>,
    refused: u64,
    last_warning: Option<Instant>,
}

impl Connections {
    fn open(&self) -> MutexGuard<'_, OpenConnections> {
        self.0.lock().unwrap_or_else(|poison| poison.into_inner())
    }

    fn admit(self: &Arc<Self>, ip: IpAddr, limits: &HttpLimits) -> Option<Slot> {
        let ip = ip.to_canonical();
        let client = (!ip.is_loopback()).then(|| client_key(ip));
        let mut open = self.open();
        let total_cap = match client {
            Some(_) => limits.max_connections - limits.max_connections / 16,
            None => limits.max_connections,
        };
        let held = client.map_or(0, |key| open.per_client.get(&key).copied().unwrap_or(0));
        if open.total >= total_cap || held >= limits.max_connections_per_ip {
            open.refused += 1;
            if open
                .last_warning
                .is_none_or(|at| at.elapsed() >= Duration::from_secs(60))
            {
                open.last_warning = Some(Instant::now());
                warn!(
                    client = %ip,
                    open = open.total,
                    held_by_client = held,
                    refused_total = open.refused,
                    "api connection refused: connection limit reached (see [api.http])",
                );
            }
            return None;
        }
        open.total += 1;
        if let Some(key) = client {
            *open.per_client.entry(key).or_insert(0) += 1;
        }
        Some(Slot {
            connections: self.clone(),
            client,
        })
    }
}

/// One client is one IPv4 address or one IPv6 /64, the smallest block
/// normally handed to a single customer.
fn client_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) >> 64 << 64)),
    }
}

/// One admitted connection; dropping it frees the place.
struct Slot {
    connections: Arc<Connections>,
    client: Option<IpAddr>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut open = self.connections.open();
        open.total -= 1;
        let Some(key) = self.client else { return };
        if let Some(held) = open.per_client.get_mut(&key) {
            *held -= 1;
            if *held == 0 {
                open.per_client.remove(&key);
            }
        }
    }
}

#[cfg(test)]
#[path = "http_tests.rs"]
mod tests;
