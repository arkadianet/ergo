//! Contiguous headers after one anchor. The connection admits the wire
//! payload only. Decompression requires the original request's limit.

use super::{tagged, ExtensionError, ExtensionMessage, GET, TAGGED_PREFIX};
use crate::block_compression;
use ExtensionError::{InvalidHeaders, InvalidTag};

pub const HEADER_RANGES: [u8; 2] = [4, 1];
pub const MAX_HEADER_COUNT: u16 = 400;
pub const MAX_HEADER_BYTES: usize = 999;
const PLAIN: u8 = 1;
const COMPRESSED: u8 = 2;
const GET_SIZE: usize = TAGGED_PREFIX + 32 + 2;
const MAX_BODY: usize = max_body(MAX_HEADER_COUNT);
pub(super) const MAX_PAYLOAD: usize = TAGGED_PREFIX + MAX_BODY;

const fn max_body(limit: u16) -> usize {
    2 + (limit as usize) * (2 + MAX_HEADER_BYTES)
}

pub(super) fn valid_length(op: u8, len: usize) -> bool {
    match op {
        GET => len == GET_SIZE,
        PLAIN => (TAGGED_PREFIX + 2..=MAX_PAYLOAD).contains(&len),
        COMPRESSED => (TAGGED_PREFIX + 4 + 1..MAX_PAYLOAD).contains(&len),
        _ => false,
    }
}

fn check_limit(limit: u16) -> Result<(), ExtensionError> {
    if !(1..=MAX_HEADER_COUNT).contains(&limit) {
        return Err(InvalidHeaders);
    }
    Ok(())
}

pub(super) fn get(tag: u32, after: &[u8; 32], limit: u16) -> Result<Vec<u8>, ExtensionError> {
    check_limit(limit)?;
    let mut out = tagged(HEADER_RANGES, GET, tag, 32 + 2)?;
    out.extend_from_slice(after);
    out.extend_from_slice(&limit.to_be_bytes());
    Ok(out)
}

fn body_len(headers: &[Vec<u8>], limit: u16) -> Result<usize, ExtensionError> {
    if headers.len() > usize::from(limit) {
        return Err(InvalidHeaders);
    }
    let mut len = 2;
    for header in headers {
        if !(1..=MAX_HEADER_BYTES).contains(&header.len()) {
            return Err(InvalidHeaders);
        }
        len += 2 + header.len();
    }
    Ok(len)
}

pub(super) fn plain(tag: u32, headers: &[Vec<u8>]) -> Result<Vec<u8>, ExtensionError> {
    let len = body_len(headers, MAX_HEADER_COUNT)?;
    let mut out = tagged(HEADER_RANGES, PLAIN, tag, len)?;
    out.extend_from_slice(&(headers.len() as u16).to_be_bytes());
    for header in headers {
        out.extend_from_slice(&(header.len() as u16).to_be_bytes());
        out.extend_from_slice(header);
    }
    Ok(out)
}

fn check_frame(frame: &[u8], len: usize, limit: u16) -> Result<(), ExtensionError> {
    // The two replies share a seven-byte prefix. Include the length field
    // when comparing sizes and the complete envelope in the ratio cap.
    if !(2..=max_body(limit)).contains(&len)
        || frame.len() >= MAX_BODY
        || 4 + frame.len() >= len
        || len > (64 * 1024).max(128 * (TAGGED_PREFIX + 4 + frame.len()))
    {
        return Err(InvalidHeaders);
    }
    block_compression::checked_frame_header(frame, len, MAX_BODY).ok_or(InvalidHeaders)
}

pub(super) fn compressed(tag: u32, len: u32, frame: &[u8]) -> Result<Vec<u8>, ExtensionError> {
    check_frame(frame, len as usize, MAX_HEADER_COUNT)?;
    let mut out = tagged(HEADER_RANGES, COMPRESSED, tag, 4 + frame.len())?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(frame);
    Ok(out)
}

fn visit_headers(
    body: &[u8],
    limit: u16,
    mut visit: impl FnMut(&[u8]),
) -> Result<(), ExtensionError> {
    let (count, mut body) = body.split_first_chunk::<2>().ok_or(InvalidHeaders)?;
    let count = u16::from_be_bytes(*count);
    if count > limit || usize::from(count) * 3 > body.len() {
        return Err(InvalidHeaders);
    }
    for _ in 0..count {
        let (len, rest) = body.split_first_chunk::<2>().ok_or(InvalidHeaders)?;
        let len = usize::from(u16::from_be_bytes(*len));
        if !(1..=MAX_HEADER_BYTES).contains(&len) {
            return Err(InvalidHeaders);
        }
        let (header, rest) = rest.split_at_checked(len).ok_or(InvalidHeaders)?;
        visit(header);
        body = rest;
    }
    if !body.is_empty() {
        return Err(InvalidHeaders);
    }
    Ok(())
}

fn parse_body(body: &[u8], limit: u16) -> Result<Vec<Vec<u8>>, ExtensionError> {
    let mut headers = Vec::new();
    visit_headers(body, limit, |header| headers.push(header.to_vec()))?;
    Ok(headers)
}

fn compress(body: &[u8]) -> Option<Vec<u8>> {
    let budget = body.len().checked_sub(5)?;
    let frame = block_compression::compress_frame(body, budget)?;
    check_frame(&frame, body.len(), MAX_HEADER_COUNT).ok()?;
    Some(frame)
}

/// Convert a queued plain reply to a complete compressed extension
/// payload. Only the framing is checked here. Header validity is a node
/// concern. The queue continues to hold its original byte reservation.
pub fn compress_header_page(payload: &[u8]) -> Option<Vec<u8>> {
    if !valid_length(PLAIN, payload.len())
        || !payload.starts_with(&HEADER_RANGES)
        || payload[2] != PLAIN
    {
        return None;
    }
    let tag = u32::from_be_bytes(payload[3..7].try_into().ok()?);
    if tag == 0 {
        return None;
    }
    let body = &payload[TAGGED_PREFIX..];
    visit_headers(body, MAX_HEADER_COUNT, |_| {}).ok()?;
    let frame = compress(body)?;
    compressed(tag, body.len() as u32, &frame).ok()
}

// The caller has verified the operation and its fixed offsets.
pub(super) fn decode(payload: &[u8]) -> Result<ExtensionMessage, ExtensionError> {
    let tag = u32::from_be_bytes(payload[3..7].try_into().unwrap());
    if tag == 0 {
        return Err(InvalidTag);
    }
    let body = &payload[TAGGED_PREFIX..];
    match payload[2] {
        GET => {
            let limit = u16::from_be_bytes(body[32..].try_into().unwrap());
            check_limit(limit)?;
            Ok(ExtensionMessage::GetHeaders {
                tag,
                after: body[..32].try_into().unwrap(),
                limit,
            })
        }
        PLAIN => Ok(ExtensionMessage::Headers {
            tag,
            headers: parse_body(body, MAX_HEADER_COUNT)?,
        }),
        COMPRESSED => {
            let original_len = u32::from_be_bytes(body[..4].try_into().unwrap());
            let frame = &body[4..];
            check_frame(frame, original_len as usize, MAX_HEADER_COUNT)?;
            Ok(ExtensionMessage::CompressedHeaders {
                tag,
                original_len,
                frame: frame.to_vec(),
            })
        }
        _ => Err(InvalidHeaders),
    }
}

impl ExtensionMessage {
    /// Return the smaller in-policy representation of a bounded page.
    pub fn header_reply(tag: u32, headers: Vec<Vec<u8>>) -> Result<Self, ExtensionError> {
        let wire = plain(tag, &headers)?;
        let body = &wire[TAGGED_PREFIX..];
        if let Some(frame) = compress(body) {
            return Ok(Self::CompressedHeaders {
                tag,
                original_len: body.len() as u32,
                frame,
            });
        }
        Ok(Self::Headers { tag, headers })
    }

    /// Call only after matching and retiring a live tag. Bound the output
    /// by that request before decoding, then enforce the actual count.
    pub fn into_headers(self, limit: u16) -> Result<Vec<Vec<u8>>, ExtensionError> {
        check_limit(limit)?;
        match self {
            Self::Headers { tag, headers } if tag != 0 => {
                body_len(&headers, limit)?;
                Ok(headers)
            }
            Self::CompressedHeaders {
                tag,
                original_len,
                frame,
            } if tag != 0 => {
                let len = original_len as usize;
                check_frame(&frame, len, limit)?;
                let body =
                    block_compression::decompress_single(&frame, len).ok_or(InvalidHeaders)?;
                parse_body(&body, limit)
            }
            _ => Err(InvalidHeaders),
        }
    }
}

#[cfg(test)]
mod tests;
