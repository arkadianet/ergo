//! How the dashboard's traffic goes over the wire: compressed where the client
//! asks for it, and revalidated instead of sent again where nothing changed.
//!
//! Only the dashboard's own files, `/api/v1/*` and the storage-rent pages it
//! reads are compressed. The other Scala-compatible routes answer as before, so
//! nothing changes for a script or a pool that polls them.

use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use axum::body::{Body, Bytes, HttpBody};
use axum::extract::Request;
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use blake2::digest::consts::U8;
use blake2::{Blake2b, Digest};
use flate2::{write::GzEncoder, Compression};
use tokio::sync::{OnceCell, Semaphore, SemaphorePermit};

/// Smaller bodies fit in one packet either way.
const MIN_BODY: u64 = 1024;
/// Larger bodies go out as they are, so a request never holds more than this
/// for compression.
const MAX_BODY: u64 = 2 * 1024 * 1024;
/// Above this a worker thread compresses, not the async worker.
const INLINE_BODY: usize = 64 * 1024;
/// Worker threads that compress at the same time. The API's blocking reads use
/// the same threads and not every route has a request budget, so an answer that
/// finds no free slot goes out as it is.
const WORKERS: usize = 4;
static FREE_WORKERS: Semaphore = Semaphore::const_new(WORKERS);

/// A script or stylesheet of the dashboard. They are the same for every reader
/// and hold no secret, so a browser may keep them and ask whether they changed.
/// Stylesheets are at the top level only: a route such as
/// `/utils/address/{address}` answers any text, also one that ends in `.css`.
pub(super) fn is_code_asset(path: &str) -> bool {
    path.starts_with("/js/")
        || path
            .strip_prefix('/')
            .is_some_and(|name| name.ends_with(".css") && !name.contains('/'))
}

fn is_compressible(path: &str) -> bool {
    path == "/"
        || path == "/index.html"
        || is_code_asset(path)
        || path.starts_with("/api/v1/")
        || path.starts_with("/blockchain/storageRent/")
}

/// The compressed scripts and stylesheets by entity tag. Anyone may ask for
/// them without a budget, so each is compressed once and not once a request.
/// The files are compiled in, which bounds the number of entries.
static PACKED: LazyLock<Mutex<HashMap<HeaderValue, Packed>>> = LazyLock::new(Mutex::default);

/// Empty until the first request for the file; `None` where compressing it does
/// not make it smaller.
type Packed = Arc<OnceCell<Option<Bytes>>>;

/// Add an entity tag to the dashboard's scripts and stylesheets, answer `304`
/// to a browser that already has the current one, and compress.
pub(super) async fn deliver(req: Request, next: Next) -> Response {
    let path = req.uri().path();
    let code_asset = is_code_asset(path);
    if req.method() != Method::GET || !is_compressible(path) {
        return next.run(req).await;
    }
    let gzip = accepts_gzip(req.headers());
    let known = req.headers().get(header::IF_NONE_MATCH).cloned();
    let mut response = next.run(req).await;
    if response.status() != StatusCode::OK || !is_text(response.headers()) {
        return response;
    }
    // Set for either form and for a 304, so a shared cache keeps the two apart.
    response
        .headers_mut()
        .append(header::VARY, HeaderValue::from_static("accept-encoding"));
    let mut asset = None;
    if code_asset {
        let (mut parts, body) = response.into_parts();
        // The files are compiled in, so the body is already in memory.
        let Ok(bytes) = axum::body::to_bytes(body, usize::MAX).await else {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        let tag = entity_tag(&bytes);
        parts.headers.insert(header::ETAG, tag.clone());
        if known.is_some_and(|known| matches_tag(&known, &tag)) {
            parts.status = StatusCode::NOT_MODIFIED;
            parts.headers.remove(header::CONTENT_LENGTH);
            return Response::from_parts(parts, Body::empty());
        }
        response = Response::from_parts(parts, Body::from(bytes));
        asset = Some(tag);
    }
    let size = response.body().size_hint().exact();
    if gzip && size.is_some_and(|size| (MIN_BODY..=MAX_BODY).contains(&size)) {
        return compress(response, asset).await;
    }
    response
}

/// `asset` is the entity tag of a compiled-in file, whose compressed form is
/// kept.
async fn compress(response: Response, asset: Option<HeaderValue>) -> Response {
    let (mut parts, body) = response.into_parts();
    let Ok(plain) = axum::body::to_bytes(body, MAX_BODY as usize).await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let packed = match asset {
        None if plain.len() <= INLINE_BODY => gzip(&plain),
        None => match FREE_WORKERS.try_acquire() {
            Ok(worker) => gzip_on(worker, &plain).await,
            Err(_) => None,
        },
        Some(tag) => {
            let kept = PACKED
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry(tag)
                .or_default()
                .clone();
            kept.get_or_init(|| async {
                // Kept for good, so this one waits for its turn.
                let worker = FREE_WORKERS.acquire().await.ok()?;
                gzip_on(worker, &plain).await
            })
            .await
            .clone()
        }
    };
    let Some(packed) = packed else {
        return Response::from_parts(parts, Body::from(plain));
    };
    parts
        .headers
        .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    parts.headers.remove(header::CONTENT_LENGTH);
    Response::from_parts(parts, Body::from(packed))
}

/// The job holds its slot until it ends, also when its request is gone by then.
async fn gzip_on(worker: SemaphorePermit<'static>, plain: &Bytes) -> Option<Bytes> {
    let plain = plain.clone();
    tokio::task::spawn_blocking(move || {
        let _worker = worker;
        gzip(&plain)
    })
    .await
    .ok()
    .flatten()
}

/// The compressed form of `plain`, or `None` where that would not be smaller.
fn gzip(plain: &Bytes) -> Option<Bytes> {
    let mut encoder = GzEncoder::new(Vec::with_capacity(plain.len() / 4), Compression::fast());
    encoder.write_all(plain).ok()?;
    let packed = encoder.finish().ok()?;
    (packed.len() < plain.len()).then(|| Bytes::from(packed))
}

/// Whether the body is text this module may repack: not a body that is already
/// encoded, and not one its handler marked as not to be stored.
fn is_text(headers: &HeaderMap) -> bool {
    let of = |name| {
        headers
            .get(name)
            .and_then(|value: &HeaderValue| value.to_str().ok())
            .unwrap_or("")
    };
    let kind = of(header::CONTENT_TYPE);
    let text = ["text/", "application/json", "application/javascript"]
        .iter()
        .any(|prefix| kind.starts_with(prefix));
    text && !kind.starts_with("text/event-stream")
        && !headers.contains_key(header::CONTENT_ENCODING)
        && !of(header::CACHE_CONTROL).contains("no-store")
}

/// `Accept-Encoding` names gzip (or `*`) and does not refuse it with `q=0`.
fn accepts_gzip(headers: &HeaderMap) -> bool {
    let mut any = false;
    for value in headers.get_all(header::ACCEPT_ENCODING) {
        for offer in value.to_str().unwrap_or("").split(',') {
            let mut parts = offer.split(';').map(str::trim);
            let coding = parts.next().unwrap_or("");
            let refused = parts.any(|p| {
                p.strip_prefix("q=")
                    .is_some_and(|q| q.trim().parse::<f32>().map_or(true, |q| q <= 0.0))
            });
            if coding.eq_ignore_ascii_case("gzip") {
                return !refused;
            }
            any |= coding == "*" && !refused;
        }
    }
    any
}

/// Weak, because the plain and the compressed form share it.
fn entity_tag(body: &[u8]) -> HeaderValue {
    let digest = Blake2b::<U8>::digest(body);
    HeaderValue::from_str(&format!("W/\"{}\"", hex::encode(digest)))
        .unwrap_or_else(|_| HeaderValue::from_static("W/\"0\""))
}

fn matches_tag(known: &HeaderValue, tag: &HeaderValue) -> bool {
    let opaque = |tag: &str| tag.trim().trim_start_matches("W/").to_string();
    let (Ok(known), Ok(tag)) = (known.to_str(), tag.to_str()) else {
        return false;
    };
    known.trim() == "*" || known.split(',').any(|each| opaque(each) == opaque(tag))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offers(value: &str) -> bool {
        let mut headers = HeaderMap::new();
        headers.insert(header::ACCEPT_ENCODING, value.parse().unwrap());
        accepts_gzip(&headers)
    }

    #[test]
    fn gzip_is_used_only_when_the_client_offers_it() {
        for yes in ["gzip", "gzip, deflate, br", "br;q=1.0, GZIP;q=0.5", "*"] {
            assert!(offers(yes), "{yes}");
        }
        for no in ["", "identity", "br", "gzip;q=0", "gzip; q=0.0, *", "*;q=0"] {
            assert!(!offers(no), "{no}");
        }
        assert!(!accepts_gzip(&HeaderMap::new()));
    }

    #[test]
    fn a_tag_matches_itself_in_a_list_and_in_strong_form() {
        let tag = entity_tag(b"body");
        let text = tag.to_str().unwrap().to_string();
        for known in [
            text.clone(),
            format!("\"other\", {text}"),
            text.trim_start_matches("W/").to_string(),
            "*".to_string(),
        ] {
            assert!(matches_tag(&known.parse().unwrap(), &tag), "{known}");
        }
        assert!(!matches_tag(&entity_tag(b"changed"), &tag));
    }

    #[tokio::test]
    async fn compression_is_done_once_for_a_file_and_bounded_for_answers() {
        use tower::ServiceExt;

        let text = (
            [(header::CONTENT_TYPE, "text/css")],
            "a{b:c}".repeat(30_000),
        );
        let router = axum::Router::new()
            .route("/large.css", axum::routing::get(text.clone()))
            .route("/api/v1/large", axum::routing::get(text))
            .layer(axum::middleware::from_fn(deliver));
        let read = |path: &'static str| {
            let request = Request::builder()
                .uri(path)
                .header(header::ACCEPT_ENCODING, "gzip")
                .body(Body::empty())
                .unwrap();
            let response = router.clone().oneshot(request);
            async {
                let response = response.await.unwrap();
                let packed = response.headers().contains_key(header::CONTENT_ENCODING);
                let body = axum::body::to_bytes(response.into_body(), usize::MAX);
                (packed, body.await.unwrap())
            }
        };
        // The same buffer, not only the same bytes: nothing was compressed again.
        let (first, second) = tokio::join!(read("/large.css"), read("/large.css"));
        assert!(first.0 && second.0);
        assert_eq!(first.1.as_ptr(), second.1.as_ptr());
        // Answers of the API change and are not kept.
        let (one, other) = (read("/api/v1/large").await, read("/api/v1/large").await);
        assert!(one.0 && other.0);
        assert_ne!(one.1.as_ptr(), other.1.as_ptr());

        let all = FREE_WORKERS.acquire_many(WORKERS as u32).await.unwrap();
        let plain = read("/api/v1/large").await;
        assert!(!plain.0, "no free worker: sent as it is, without waiting");
        assert_eq!(plain.1.len(), 180_000);
        assert_eq!(first.1.as_ptr(), read("/large.css").await.1.as_ptr());
        drop(all);
        assert!(read("/api/v1/large").await.0);
    }

    #[tokio::test]
    async fn an_answer_whose_path_ends_like_a_file_is_not_kept() {
        use tower::ServiceExt;

        // This route needs no key and returns the address it was asked about.
        let router = axum::Router::new()
            .route(
                "/utils/address/{address}",
                axum::routing::get(crate::utils::validate_address_get_handler),
            )
            .with_state(ergo_ser::address::NetworkPrefix::Mainnet)
            .layer(axum::middleware::from_fn(deliver));
        let request = Request::builder()
            .uri(format!("/utils/address/{}.css", "a".repeat(2_000)))
            .header(header::ACCEPT_ENCODING, "gzip")
            .body(Body::empty())
            .unwrap();
        let response = router.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        // Only an answer with an entity tag is kept.
        assert!(!response.headers().contains_key(header::ETAG));
    }

    #[test]
    fn only_the_dashboards_own_reads_are_compressed() {
        for yes in [
            "/",
            "/js/app.js",
            "/tokens.css",
            "/api/v1/network/peers",
            "/blockchain/storageRent/maturesInRange",
        ] {
            assert!(is_compressible(yes), "{yes}");
        }
        for no in [
            "/info",
            "/blocks/at/1",
            "/mining/candidate",
            "/blockchain/indexedHeight",
            "/fonts/inter-variable.woff2",
        ] {
            assert!(!is_compressible(no), "{no}");
        }
    }
}
