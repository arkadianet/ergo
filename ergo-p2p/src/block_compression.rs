//! P2P extension (1, 1). After the ID and version are a big-endian u32 length and
//! one independent checksummed Zstd frame of the original code-33 payload.
//! Framing, including its checksum over the envelope, is unchanged.

use std::io::Cursor;

use crate::message::{MAX_MODIFIERS, MAX_MODIFIER_MESSAGE_SIZE};
use crate::types::ModifierTypeId;
use ergo_primitives::reader::VlqReader;
use zstd::zstd_safe::{self, FrameHeaderStatus, FrameType};

/// The same pair identifies the handshake offer and the message payload.
pub const V1: [u8; 2] = [1, 1];
const PREFIX: usize = V1.len() + 4;
/// Leave small replies, including ordinary tip extensions, alone.
pub const MIN_DECODED: usize = 4096;
/// Only the normal reply size, never the extra reserve for proofs.
pub const MAX_DECODED: usize = MAX_MODIFIER_MESSAGE_SIZE;
/// A compressed payload, including the prefix, must save at least one byte.
pub const MAX_ENCODED: usize = MAX_DECODED - 1;

pub(crate) fn encoded_size_ok(len: usize) -> bool {
    (PREFIX + 1..=MAX_ENCODED).contains(&len)
}

/// Leave single-section replies on the normal tip propagation path. Only
/// inspect the type and count. The regular parser still handles all entries.
pub fn eligible(payload: &[u8]) -> bool {
    (MIN_DECODED..=MAX_DECODED).contains(&payload.len())
        && matches!(
            ModifierTypeId::from_byte(payload[0]),
            Some(ModifierTypeId::BlockTransactions | ModifierTypeId::Extension)
        )
        && VlqReader::new(&payload[1..])
            .get_u32_exact()
            .is_ok_and(|n| (2..=MAX_MODIFIERS).contains(&(n as usize)))
}

// Limit the work bought by a short input. Even a tiny packet can cover a
// small reply, but larger replies need proportionally more wire bytes.
fn fits(encoded: usize, decoded: usize) -> bool {
    (MIN_DECODED..=MAX_DECODED).contains(&decoded)
        && encoded < decoded
        && decoded <= (64 * 1024).max(encoded * 128)
}

/// Attempt level 1 with no dictionary. Output pressure, a codec error or
/// an out-of-policy ratio all mean we can send the original reply as-is.
pub fn encode(payload: &[u8]) -> Option<Vec<u8>> {
    if !eligible(payload) {
        return None;
    }
    let mut compressor = zstd::bulk::Compressor::new(1).ok()?;
    compressor.include_checksum(true).ok()?;
    let mut envelope = Vec::with_capacity(payload.len() - 1);
    envelope.extend_from_slice(&V1);
    envelope.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    let mut dest = Cursor::new(envelope);
    dest.set_position(PREFIX as u64);
    compressor.compress_to_buffer(payload, &mut dest).ok()?;
    let envelope = dest.into_inner();
    fits(envelope.len(), payload.len()).then_some(envelope)
}

/// A checked length for admission, before allocating or scheduling a decode.
/// Inspect only the fixed prefix and Zstd header on the I/O task.
pub(crate) fn decoded_len(payload: &[u8]) -> Option<usize> {
    if !encoded_size_ok(payload.len()) || !payload.starts_with(&V1) {
        return None;
    }
    let len = u32::from_be_bytes(payload[V1.len()..PREFIX].try_into().ok()?) as usize;
    if !fits(payload.len(), len) {
        return None;
    }
    let FrameHeaderStatus::Complete(header) =
        zstd_safe::get_frame_header(&payload[PREFIX..]).ok()?
    else {
        return None;
    };
    (header.frameType == FrameType::ZSTD_frame
        && header.dictID == 0
        && header.checksumFlag == 1
        && header.frameContentSize == len as u64
        && header.windowSize <= MAX_DECODED as u64)
        .then_some(len)
}

/// Called on a bounded worker after charging both input and output.
pub(crate) fn decode(payload: &[u8]) -> Option<Vec<u8>> {
    let len = decoded_len(payload)?;
    let compressed = payload.get(PREFIX..)?;
    if zstd_safe::find_frame_compressed_size(compressed) != Ok(compressed.len()) {
        return None;
    }
    let mut output = Vec::with_capacity(len);
    zstd::bulk::Decompressor::new()
        .ok()?
        .decompress_to_buffer(compressed, &mut output)
        .ok()?;
    (output.len() == len && eligible(&output)).then_some(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{deserialize_modifiers, serialize_modifiers};
    use crate::types::ModifiersData;

    fn reply(kind: u8) -> Vec<u8> {
        serialize_modifiers(&ModifiersData {
            type_id: kind,
            modifiers: vec![([1; 32], vec![0xA5; 4096]), ([2; 32], vec![0xBB; 2048])],
        })
        .unwrap()
    }

    // Bypass local send policy to exercise the independent receive checks.
    fn envelope(raw: &[u8], checksum: bool) -> Vec<u8> {
        let mut c = zstd::bulk::Compressor::new(1).unwrap();
        c.include_checksum(checksum).unwrap();
        let mut buf = vec![1, 1];
        buf.extend_from_slice(&(raw.len() as u32).to_be_bytes());
        buf.extend(c.compress(raw).unwrap());
        buf
    }

    #[test]
    fn envelope_contains_exact_code_33_payload() {
        for kind in [102, 108] {
            let raw = reply(kind);
            let packed = encode(&raw).unwrap();
            assert_eq!(&packed[..2], &[1, 1]);
            assert_eq!(&packed[2..6], &(raw.len() as u32).to_be_bytes());
            assert_eq!(&packed[6..10], &[0x28, 0xb5, 0x2f, 0xfd]);
            assert!(packed.len() < raw.len());
            let restored = decode(&packed).unwrap();
            assert_eq!(restored, raw);
            let parsed = deserialize_modifiers(&restored).unwrap();
            assert_eq!(parsed.type_id, kind);
            assert_eq!(
                parsed.modifiers,
                deserialize_modifiers(&raw).unwrap().modifiers
            );
        }
        for kind in [2, 101, 104] {
            let raw = reply(kind);
            assert!(encode(&raw).is_none());
            assert!(decode(&envelope(&raw, true)).is_none());
        }
    }

    #[test]
    fn sizes_and_expansion_are_bounded_on_both_ends() {
        for count in [0, 1, 401] {
            let mut raw = reply(102);
            let mut w = ergo_primitives::writer::VlqWriter::new();
            w.put_u32(count);
            raw.splice(1..2, w.result());
            assert!(encode(&raw).is_none());
            assert!(decode(&envelope(&raw, true)).is_none());
        }
        for len in [0, MIN_DECODED - 1, MAX_DECODED + 1] {
            let raw = vec![102; len];
            assert!(encode(&raw).is_none());
            assert!(decode(&envelope(&raw, true)).is_none());
        }
        assert!(encode(&vec![108; MIN_DECODED]).is_some());
        assert!(!fits(4096, 4096));
        assert!(fits(4095, 4096));
        assert!(!fits(512, 65537));
        // Highly repetitive data beyond the expansion limit goes plain.
        let mut raw = vec![102; MAX_DECODED];
        assert!(encode(&raw).is_none());
        assert!(decode(&envelope(&raw, true)).is_none());
        // Give the full-size reply some entropy, then test a full buffer
        // of incompressible bytes. Keep the type prefix.
        let mut rng = 20270102u32;
        let mut noise = || {
            rng ^= rng << 13;
            rng ^= rng >> 17;
            rng ^= rng << 5;
            rng as u8
        };
        for byte in &mut raw[2..32768] {
            *byte = noise();
        }
        assert_eq!(decode(&encode(&raw).unwrap()).unwrap(), raw);
        for byte in &mut raw[32768..] {
            *byte = noise();
        }
        assert!(encode(&raw).is_none());
    }

    #[test]
    fn rejects_invalid_lengths_truncation_corruption_and_multiple_frames() {
        let raw = reply(102);
        let packed = encode(&raw).unwrap();
        for i in 0..packed.len() {
            assert!(decode(&packed[..i]).is_none(), "cut at {i}");
        }
        for len in [
            0,
            1,
            4095,
            raw.len() as u32 - 1,
            raw.len() as u32 + 1,
            MAX_DECODED as u32 + 1,
            u32::MAX,
        ] {
            let mut bad = packed.clone();
            bad[2..6].copy_from_slice(&len.to_be_bytes());
            assert!(decoded_len(&bad).is_none(), "length {len}");
        }
        for i in [0, 1, PREFIX, packed.len() - 1] {
            let mut bad = packed.clone();
            bad[i] ^= 0x40;
            assert!(decode(&bad).is_none(), "corruption at {i}");
        }
        assert!(decoded_len(&envelope(&raw, false)).is_none());
        for suffix in [
            &[1u8][..],
            &packed[PREFIX..],
            &[0x50, 0x2a, 0x4d, 0x18, 0, 0, 0, 0],
        ] {
            let mut bad = packed.clone();
            bad.extend_from_slice(suffix);
            assert!(decode(&bad).is_none());
        }
    }

    #[test]
    fn rejects_large_window_dictionary_unknown_size_and_skippable_headers() {
        let mut frame = vec![1, 1, 0, 0, 0x10, 0];
        for header in [
            // Regular magic, checksum, 4 KiB content, 4 MiB window.
            &[0x28, 0xb5, 0x2f, 0xfd, 0x44, 0x60, 0x00, 0x0f][..],
            // Single segment, dictionary ID 1, 4 KiB content.
            &[0x28, 0xb5, 0x2f, 0xfd, 0x65, 1, 0, 0x0f],
            &[0x28, 0xb5, 0x2f, 0xfd, 0x04, 0x10],
            &[0x50, 0x2a, 0x4d, 0x18, 0, 0x10, 0, 0],
        ] {
            assert!(matches!(
                zstd_safe::get_frame_header(header),
                Ok(FrameHeaderStatus::Complete(_))
            ));
            frame.truncate(PREFIX);
            frame.extend_from_slice(header);
            assert!(decoded_len(&frame).is_none());
        }
    }
}
