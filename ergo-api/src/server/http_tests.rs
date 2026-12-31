use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::extract::ws::WebSocketUpgrade;
use axum::routing::{get, post};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;

// ----- helpers -----

const BIG_BODY: usize = 24 * 1024 * 1024;

fn short_limits() -> HttpLimits {
    HttpLimits {
        header_read_timeout: Duration::from_millis(200),
        body_read_timeout: Duration::from_millis(200),
        idle_timeout: Duration::from_millis(800),
        write_stall_timeout: Duration::from_millis(400),
        ..Default::default()
    }
}

struct Server {
    addr: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
    slow_calls: Arc<AtomicUsize>,
}

async fn start(limits: HttpLimits) -> Server {
    let slow_calls = Arc::new(AtomicUsize::new(0));
    let calls = slow_calls.clone();
    let app = Router::new()
        .route("/quick", get(|| async { "ok" }))
        .route(
            "/blocks/at/{height}",
            get(|axum::extract::Path(height): axum::extract::Path<String>| async { height }),
        )
        .route("/echo", post(|body: String| async move { body }))
        .route(
            "/slow",
            get(move || {
                calls.fetch_add(1, Ordering::SeqCst);
                async {
                    tokio::time::sleep(Duration::from_millis(1_200)).await;
                    "slow"
                }
            }),
        )
        .route("/big", get(|| async { vec![b'x'; BIG_BODY] }))
        .route(
            "/ws",
            get(|ws: WebSocketUpgrade| async {
                ws.on_upgrade(|mut socket| async move {
                    while let Some(Ok(message)) = socket.recv().await {
                        if socket.send(message).await.is_err() {
                            return;
                        }
                    }
                })
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(serve(listener, app, limits, async {
        let _ = stopped.await;
    }));
    Server {
        addr,
        stop: Some(stop),
        task,
        slow_calls,
    }
}

async fn connect(server: &Server) -> TcpStream {
    TcpStream::connect(server.addr).await.unwrap()
}

/// Everything the server sends until it closes the connection.
async fn read_to_close(stream: &mut TcpStream) -> String {
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), async {
        // A reset is also a close.
        let _ = stream.read_to_end(&mut out).await;
    })
    .await
    .expect("the server must close the connection");
    String::from_utf8_lossy(&out).into_owned()
}

/// Read one response with a `content-length` and leave the connection open.
async fn read_response(stream: &mut TcpStream) -> String {
    let mut out = Vec::new();
    let mut byte = [0u8; 1];
    while !out.ends_with(b"\r\n\r\n") {
        assert_eq!(stream.read(&mut byte).await.unwrap(), 1, "closed early");
        out.push(byte[0]);
    }
    let head = String::from_utf8(out).unwrap();
    let length: usize = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length: "))
        .expect("content-length")
        .parse()
        .unwrap();
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).await.unwrap();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    String::from_utf8(body).unwrap()
}

// ----- happy path -----

#[tokio::test]
async fn kept_alive_connection_serves_polls_spaced_below_the_idle_timeout() {
    let server = start(short_limits()).await;
    let mut stream = connect(&server).await;
    for _ in 0..5 {
        stream
            .write_all(b"GET /quick HTTP/1.1\r\nhost: x\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(read_response(&mut stream).await, "ok");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

#[tokio::test]
async fn request_being_answered_outlives_every_deadline() {
    let server = start(short_limits()).await;
    let mut stream = connect(&server).await;
    stream
        .write_all(b"GET /slow HTTP/1.1\r\nhost: x\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(read_response(&mut stream).await, "slow");
}

#[tokio::test]
async fn slow_download_that_makes_progress_is_not_cut() {
    let server = start(HttpLimits {
        write_stall_timeout: Duration::from_secs(5),
        ..short_limits()
    })
    .await;
    let mut stream = connect(&server).await;
    stream
        .write_all(b"GET /big HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n")
        .await
        .unwrap();
    let started = Instant::now();
    let mut received = 0usize;
    let mut chunk = vec![0u8; 1024 * 1024];
    loop {
        let read = stream.read(&mut chunk).await.unwrap();
        if read == 0 {
            break;
        }
        received += read;
        if started.elapsed() < Duration::from_millis(1_500) {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    assert!(started.elapsed() >= Duration::from_millis(1_400));
    assert!(received > BIG_BODY, "received {received} bytes");
}

#[tokio::test]
async fn websocket_outlives_the_idle_timeout_and_keeps_its_slot() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    let server = start(HttpLimits {
        max_connections: 1,
        max_connections_per_ip: 1,
        ..short_limits()
    })
    .await;
    let (mut socket, _) = tokio_tungstenite::connect_async(format!("ws://{}/ws", server.addr))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    socket
        .send(Message::Text("still here".into()))
        .await
        .unwrap();
    let echoed = socket.next().await.unwrap().unwrap();
    assert_eq!(echoed.into_text().unwrap().as_str(), "still here");
    // The WebSocket holds the only slot, so another connection is closed
    // without an answer.
    let mut refused = connect(&server).await;
    let _ = refused
        .write_all(b"GET /quick HTTP/1.1\r\nhost: x\r\n\r\n")
        .await;
    assert_eq!(read_to_close(&mut refused).await, "");
}

#[tokio::test]
async fn shutdown_answers_the_request_in_flight_and_closes_idle_connections() {
    let mut server = start(HttpLimits::default()).await;
    let mut busy = connect(&server).await;
    busy.write_all(b"GET /slow HTTP/1.1\r\nhost: x\r\n\r\n")
        .await
        .unwrap();
    while server.slow_calls.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let mut idle = connect(&server).await;
    idle.write_all(b"GET /quick HTTP/1.1\r\nhost: x\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(read_response(&mut idle).await, "ok");
    server.stop.take().unwrap().send(()).unwrap();
    assert_eq!(read_to_close(&mut idle).await, "");
    assert_eq!(read_response(&mut busy).await, "slow");
    tokio::time::timeout(Duration::from_secs(5), server.task)
        .await
        .expect("drained")
        .unwrap();
}

#[test]
fn one_trailing_slash_is_dropped_on_compatible_routes_only() {
    for (given, routed) in [
        ("/blocks/at/1/", "/blocks/at/1"),
        ("/info/?x=1", "/info?x=1"),
        (
            "http://node/blockchain/balance/",
            "http://node/blockchain/balance",
        ),
        ("/blocks/at/1", "/blocks/at/1"),
        ("/blocks//", "/blocks//"),
        ("/", "/"),
        ("/wallet/status/", "/wallet/status/"),
        ("/api/v1/node/sync/", "/api/v1/node/sync/"),
        ("/informal/", "/informal/"),
    ] {
        let mut uri: Uri = given.parse().unwrap();
        drop_trailing_slash(&mut uri);
        assert_eq!(uri.to_string(), routed, "{given}");
    }
}

#[tokio::test]
async fn trailing_slash_reaches_the_route() {
    let server = start(HttpLimits::default()).await;
    let mut stream = connect(&server).await;
    stream
        .write_all(b"GET /blocks/at/7/?x=1 HTTP/1.1\r\nhost: x\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(read_response(&mut stream).await, "7");
}

// ----- error paths -----

#[tokio::test]
async fn silent_and_partial_header_connections_are_closed() {
    let server = start(short_limits()).await;
    let mut silent = connect(&server).await;
    let mut partial = connect(&server).await;
    partial
        .write_all(b"GET /quick HTTP/1.1\r\nhost: ")
        .await
        .unwrap();
    assert_eq!(read_to_close(&mut silent).await, "");
    assert_eq!(read_to_close(&mut partial).await, "");
}

#[tokio::test]
async fn first_request_is_due_from_the_accept() {
    let server = start(HttpLimits {
        header_read_timeout: Duration::from_millis(800),
        ..short_limits()
    })
    .await;
    let accepted = Instant::now();
    let mut stream = connect(&server).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    stream.write_all(b"G").await.unwrap();
    assert_eq!(read_to_close(&mut stream).await, "");
    // Counted from the first byte it would be 1.3 s.
    assert!(accepted.elapsed() < Duration::from_millis(1_200));
}

#[tokio::test]
async fn partial_header_after_a_long_answer_is_closed() {
    let server = start(short_limits()).await;
    let mut stream = connect(&server).await;
    stream
        .write_all(b"GET /slow HTTP/1.1\r\nhost: x\r\n\r\n")
        .await
        .unwrap();
    read_response(&mut stream).await;
    stream.write_all(b"GET /quick HT").await.unwrap();
    assert_eq!(read_to_close(&mut stream).await, "");
}

#[tokio::test]
async fn idle_connection_is_closed_after_a_response() {
    let server = start(short_limits()).await;
    for path in ["/quick", "/slow"] {
        let mut stream = connect(&server).await;
        stream
            .write_all(format!("GET {path} HTTP/1.1\r\nhost: x\r\n\r\n").as_bytes())
            .await
            .unwrap();
        read_response(&mut stream).await;
        assert_eq!(read_to_close(&mut stream).await, "");
    }
}

#[tokio::test]
async fn incomplete_request_body_is_refused_and_the_connection_closed() {
    let server = start(short_limits()).await;
    let mut stream = connect(&server).await;
    stream
        .write_all(b"POST /echo HTTP/1.1\r\nhost: x\r\ncontent-length: 100\r\n\r\nonly part")
        .await
        .unwrap();
    let answer = read_to_close(&mut stream).await;
    assert!(answer.starts_with("HTTP/1.1 400"), "{answer}");
}

#[tokio::test]
async fn client_that_stops_reading_is_closed() {
    let server = start(HttpLimits {
        max_connections: 1,
        max_connections_per_ip: 1,
        ..short_limits()
    })
    .await;
    let mut stalled = connect(&server).await;
    stalled
        .write_all(b"GET /big HTTP/1.1\r\nhost: x\r\n\r\n")
        .await
        .unwrap();
    // The stalled client holds the only slot until the server gives up on it.
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let mut next = connect(&server).await;
            let _ = next
                .write_all(b"GET /quick HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n")
                .await;
            if read_to_close(&mut next).await.ends_with("ok") {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the stalled connection must be closed");
}

#[test]
fn caps_count_per_client_and_keep_room_for_loopback() {
    let limits = HttpLimits {
        max_connections: 32,
        max_connections_per_ip: 20,
        ..Default::default()
    };
    let connections = Arc::new(Connections::default());
    let admit = |ip: &str| connections.admit(ip.parse().unwrap(), &limits);

    let mut first: Vec<Slot> = (0..20).map(|_| admit("203.0.113.1").unwrap()).collect();
    assert!(admit("203.0.113.1").is_none(), "per-client cap");
    assert!(admit("::ffff:203.0.113.1").is_none(), "same client, mapped");
    // Addresses in one /64 are one client.
    let _second: Vec<Slot> = (0..10)
        .map(|n| admit(&format!("2001:db8::{n:x}")).unwrap())
        .collect();
    assert_eq!(connections.open().per_client.len(), 2);
    // 30 of 32 open: the last sixteenth is for loopback.
    assert!(admit("203.0.113.2").is_none());
    let _local = (admit("127.0.0.1").unwrap(), admit("::1").unwrap());
    assert!(admit("127.0.0.1").is_none(), "total cap");
    first.truncate(18);
    assert!(admit("127.0.0.1").is_some());
    first.clear();
    assert_eq!(connections.open().per_client.len(), 1);
}

#[test]
fn invalid_limits_are_rejected() {
    assert_eq!(HttpLimits::default().validate(), Ok(()));
    for limits in [
        HttpLimits {
            idle_timeout: Duration::ZERO,
            ..Default::default()
        },
        HttpLimits {
            max_connections: 0,
            ..Default::default()
        },
        HttpLimits {
            max_connections_per_ip: 513,
            ..Default::default()
        },
    ] {
        assert!(limits.validate().is_err(), "{limits:?}");
    }
}
