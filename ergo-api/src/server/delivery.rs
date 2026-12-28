//! How the dashboard's traffic goes over the wire: compressed where the client
//! asks for it, and revalidated instead of sent again where nothing changed.
//!
//! Only the dashboard's own files, `/api/v1/*` and the storage-rent pages it
//! reads are compressed. The other Scala-compatible routes answer as before, so
//! nothing changes for a script or a pool that polls them.

use std::io::Write;

use axum::body::{Body, Bytes, HttpBody};
use axum::extract::Request;
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use blake2::digest::consts::U8;
use blake2::{Blake2b, Digest};
use flate2::{write::GzEncoder, Compression};

/// Smaller bodies fit in one packet either way.
const MIN_BODY: u64 = 1024;
/// Larger bodies go out as they are, so a request never holds more than this
/// for compression.
const MAX_BODY: u64 = 2 * 1024 * 1024;
/// Above this a worker thread compresses, not the async worker.
const INLINE_BODY: usize = 64 * 1024;

/// A script or stylesheet of the dashboard. They are the same for every reader
/// and hold no secret, so a browser may keep them and ask whether they changed.
pub(super) fn is_code_asset(path: &str) -> bool {
    path.starts_with("/js/") || path.ends_with(".css")
}

fn is_compressible(path: &str) -> bool {
    path == "/"
        || path == "/index.html"
        || is_code_asset(path)
        || path.starts_with("/api/v1/")
        || path.starts_with("/blockchain/storageRent/")
}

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
    }
    let size = response.body().size_hint().exact();
    if gzip && size.is_some_and(|size| (MIN_BODY..=MAX_BODY).contains(&size)) {
        return compress(response).await;
    }
    response
}

async fn compress(response: Response) -> Response {
    let (mut parts, body) = response.into_parts();
    let Ok(plain) = axum::body::to_bytes(body, MAX_BODY as usize).await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let packed = if plain.len() <= INLINE_BODY {
        pack(&plain)
    } else {
        let input = plain.clone();
        tokio::task::spawn_blocking(move || pack(&input))
            .await
            .ok()
            .flatten()
    };
    let Some(packed) = packed.filter(|packed| packed.len() < plain.len()) else {
        return Response::from_parts(parts, Body::from(plain));
    };
    parts
        .headers
        .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    parts.headers.remove(header::CONTENT_LENGTH);
    Response::from_parts(parts, Body::from(packed))
}

fn pack(plain: &Bytes) -> Option<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::with_capacity(plain.len() / 4), Compression::fast());
    encoder.write_all(plain).ok()?;
    encoder.finish().ok()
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

    #[test]
    fn only_the_dashboards_own_reads_are_compressed() {
        for yes in [
            "/",
            "/js/app.js",
            "/tokens.css",
            "/api/v1/peers",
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
