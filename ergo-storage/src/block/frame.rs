//! EGF1 frames. Bounds are independent of the encoder's packing target.

use super::{Dictionary, Section, Stream, BODY_TARGET, LARGE_TX_TARGET};
use crate::{hash, invalid, wire::Cursor};
use std::io::Result;
use zstd::bulk::{Compressor, Decompressor};
use zstd::zstd_safe::{self, FrameHeaderStatus, FrameType};

const MAGIC: &[u8; 4] = b"EGF1";
pub const HEADER: usize = 32;
const ENTRY: usize = 52;
pub const MAX_PARTS: usize = 4096;
pub const MAX_RAW: usize = 1 << 20;
pub const MAX_STORED: usize = MAX_RAW + 8192;
pub const MAX_FRAME: usize = HEADER + MAX_PARTS * ENTRY + MAX_STORED;
pub const MIN_FRAME: usize = HEADER + ENTRY;

/// A part names a range in both the original section and the decoded payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Part {
    pub section: Section,
    pub offset: u32,
    pub length: u32,
    /// Derived from preceding lengths. This field is never serialized.
    pub position: u32,
}

impl Part {
    fn append(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.section.id);
        out.extend_from_slice(&[self.section.kind, 0, 0, 0]);
        out.extend_from_slice(&self.section.height.to_le_bytes());
        out.extend_from_slice(&self.offset.to_le_bytes());
        out.extend_from_slice(&self.section.length.to_le_bytes());
        out.extend_from_slice(&self.length.to_le_bytes());
    }

    fn read(c: &mut Cursor<'_>, stream: Stream, position: u32) -> Result<Self> {
        let id = c.array()?;
        let kind = c.u8()?;
        if Stream::for_kind(kind)? != stream {
            return Err(invalid("part in wrong block stream"));
        }
        c.expect(&[0; 3])?;
        let height = c.u32()?;
        let offset = c.u32()?;
        let total = c.u32()?;
        let length = c.u32()?;
        if offset > total || length > total - offset || (total > 0 && length == 0) {
            return Err(invalid("invalid section part range"));
        }
        Ok(Self {
            section: Section {
                id,
                kind,
                height,
                length: total,
            },
            offset,
            length,
            position,
        })
    }
}

fn bounds(parts: &[Part]) -> Result<(u32, u32)> {
    let mut first = u32::MAX;
    let mut last = 0;
    // Small frames are common near the tip. Larger frames have already
    // passed the part-count bound, so reserve space for all the IDs.
    let mut ids = (parts.len() > 8).then(|| std::collections::HashSet::with_capacity(parts.len()));
    for (i, part) in parts.iter().enumerate() {
        let duplicate = match &mut ids {
            Some(ids) => !ids.insert(&part.section.id),
            None => parts[..i].iter().any(|p| p.section.id == part.section.id),
        };
        if duplicate {
            return Err(invalid("duplicate section ID in one block frame"));
        }
        first = first.min(part.section.height);
        last = last.max(part.section.height);
    }
    Ok((first, last))
}

fn frame_crc(bytes: &[u8]) -> u32 {
    let mut crc = crc32fast::Hasher::new();
    crc.update(&bytes[..28]);
    crc.update(&bytes[HEADER..]);
    crc.finalize()
}

/// Encoded bytes and the information needed to place the frame in a catalog.
#[derive(Debug)]
pub struct Packed {
    pub stream: Stream,
    pub bytes: Vec<u8>,
    pub parts: Vec<Part>,
    pub first: u32,
    pub last: u32,
    pub hash: [u8; 32],
}

impl Packed {
    /// Save just the header and part descriptors while parity is absent.
    pub fn recovery_prefix(&self) -> Result<&[u8]> {
        recovery_prefix(self.stream, &self.bytes)
    }
}

pub(super) fn recovery_prefix(stream: Stream, bytes: &[u8]) -> Result<&[u8]> {
    let h = Header::parse(stream, bytes)?;
    if bytes.len() != h.len() {
        return Err(invalid("wrong length of recovery frame"));
    }
    Ok(&bytes[..HEADER + h.count * ENTRY])
}

/// The independent copy of an active frame's layout. Its section
/// lengths are only used to check replies. They never size a buffer.
pub struct RecoveryPlan {
    stream: Stream,
    header: Header,
    parts: Vec<Part>,
}

impl RecoveryPlan {
    pub fn parse(stream: Stream, prefix: &[u8]) -> Result<Self> {
        let header = Header::parse(stream, prefix)?;
        let parts = Decoder::parts(stream, &header, prefix)?;
        Ok(Self {
            stream,
            header,
            parts,
        })
    }

    pub fn parts(&self) -> &[Part] {
        &self.parts
    }

    pub fn raw_size(&self) -> usize {
        self.header.raw
    }

    pub fn encoded_len(&self) -> usize {
        self.header.len()
    }

    /// Recreate precisely the recorded part boundaries and codec, even
    /// if the node's preferred packing size has changed. Only exact
    /// bytes verified against an independent hash can be installed.
    pub fn rebuild(
        self,
        dictionary: &Dictionary,
        payload: Vec<u8>,
        expected: [u8; 32],
    ) -> Result<Vec<u8>> {
        if payload.len() != self.header.raw || crc32fast::hash(&payload) != self.header.payload_crc
        {
            return Err(invalid("wrong recovered block payload"));
        }
        let mut encoder = Encoder::new(dictionary, self.stream, 1)?;
        encoder.plain = payload;
        encoder.parts = self.parts;
        let packed = encoder.pack(Some(self.header.codec))?;
        if packed.bytes.len() != self.header.len() || packed.hash != expected {
            return Err(invalid("recovered block frame hash mismatch"));
        }
        Ok(packed.bytes)
    }
}

/// Packs whole sections, splitting large sections across independent frames.
/// Discard the encoder and abort publication on any output error.
pub struct Encoder {
    stream: Stream,
    target: usize,
    compressor: Compressor<'static>,
    plain: Vec<u8>,
    parts: Vec<Part>,
}

impl Encoder {
    pub fn new(dictionary: &Dictionary, stream: Stream, target: usize) -> Result<Self> {
        if !(1..=MAX_RAW).contains(&target) {
            return Err(invalid("invalid block frame target"));
        }
        Ok(Self {
            stream,
            target,
            compressor: Compressor::with_prepared_dictionary(&dictionary.compress)?,
            plain: Vec::with_capacity(target),
            parts: Vec::new(),
        })
    }

    /// Start a height in an ordered body batch. Pass zero if its transaction
    /// section is absent. A large section can share with its own extension
    /// but never with either neighbor, even if both neighbors are large.
    pub fn begin_batched_body(
        &mut self,
        transaction_bytes: usize,
        emit: &mut impl FnMut(Packed) -> Result<()>,
    ) -> Result<()> {
        self.begin_body_with_cap(transaction_bytes, LARGE_TX_TARGET, emit)
    }

    pub(super) fn begin_body_with_cap(
        &mut self,
        transaction_bytes: usize,
        cap: usize,
        emit: &mut impl FnMut(Packed) -> Result<()>,
    ) -> Result<()> {
        if self.stream != Stream::Body || !(BODY_TARGET..=MAX_RAW).contains(&cap) {
            return Err(invalid("invalid batched body target"));
        }
        let large = transaction_bytes > BODY_TARGET && cap > BODY_TARGET;
        if large || self.target != BODY_TARGET {
            self.flush(emit)?;
            self.target = if large { cap } else { BODY_TARGET };
            // Grow once, only on demand. Appending a small extension to a
            // nearly full transaction section could otherwise double capacity.
            self.plain.reserve_exact(self.target);
        }
        Ok(())
    }

    /// `emit` receives each complete frame in order. Call `flush` before
    /// committing to include the final short frame.
    pub fn push(
        &mut self,
        id: [u8; 32],
        kind: u8,
        height: u32,
        bytes: &[u8],
        emit: &mut impl FnMut(Packed) -> Result<()>,
    ) -> Result<()> {
        if Stream::for_kind(kind)? != self.stream {
            return Err(invalid("section in wrong block stream"));
        }
        let length = u32::try_from(bytes.len()).map_err(|_| invalid("section exceeds u32"))?;
        let section = Section {
            id,
            kind,
            height,
            length,
        };
        if bytes.is_empty() {
            self.flush(emit)?;
        }
        let mut at = 0;
        loop {
            let n = (bytes.len() - at).min(self.target - self.plain.len());
            self.parts.push(Part {
                section,
                offset: at as u32,
                length: n as u32,
                position: self.plain.len() as u32,
            });
            self.plain.extend_from_slice(&bytes[at..at + n]);
            at += n;
            if self.plain.len() == self.target || self.parts.len() == MAX_PARTS || n == 0 {
                self.flush(emit)?;
            }
            if at == bytes.len() {
                return Ok(());
            }
        }
    }

    pub fn flush(&mut self, emit: &mut impl FnMut(Packed) -> Result<()>) -> Result<()> {
        if self.parts.is_empty() {
            return Ok(());
        }
        emit(self.pack(None)?)
    }

    fn pack(&mut self, codec: Option<u8>) -> Result<Packed> {
        let (first, last) = bounds(&self.parts)?;
        let compressed = self.compressor.compress(&self.plain)?;
        let (codec, stored) = if codec.map_or(compressed.len() < self.plain.len(), |c| c == 1) {
            (1, &compressed)
        } else {
            (0, &self.plain)
        };
        let mut bytes = Vec::with_capacity(HEADER + self.parts.len() * ENTRY + stored.len());
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&[codec, self.stream as u8]);
        bytes.extend_from_slice(&(self.parts.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&(self.plain.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(stored.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&first.to_le_bytes());
        bytes.extend_from_slice(&last.to_le_bytes());
        bytes.extend_from_slice(&crc32fast::hash(&self.plain).to_le_bytes());
        bytes.extend_from_slice(&[0; 4]);
        for part in &self.parts {
            part.append(&mut bytes);
        }
        bytes.extend_from_slice(stored);
        let check = frame_crc(&bytes);
        bytes[28..HEADER].copy_from_slice(&check.to_le_bytes());
        self.plain.clear();
        Ok(Packed {
            stream: self.stream,
            hash: hash(&bytes),
            bytes,
            parts: std::mem::take(&mut self.parts),
            first,
            last,
        })
    }
}

struct Header {
    codec: u8,
    count: usize,
    raw: usize,
    stored: usize,
    first: u32,
    last: u32,
    payload_crc: u32,
    crc: u32,
}

impl Header {
    fn parse(stream: Stream, bytes: &[u8]) -> Result<Self> {
        let mut c = Cursor::new(bytes);
        c.expect(MAGIC)?;
        let codec = c.u8()?;
        c.expect(&[stream as u8])?;
        let count = usize::from(c.u16()?);
        let raw = c.u32()? as usize;
        let stored = c.u32()? as usize;
        let first = c.u32()?;
        let last = c.u32()?;
        if codec > 1
            || !(1..=MAX_PARTS).contains(&count)
            || raw > MAX_RAW
            || stored > MAX_STORED
            || first > last
            || (codec == 0 && raw != stored)
            || (raw == 0 && (count != 1 || codec != 0))
            || (codec == 1 && stored == 0)
        {
            return Err(invalid("invalid block frame header"));
        }
        Ok(Self {
            codec,
            count,
            raw,
            stored,
            first,
            last,
            payload_crc: c.u32()?,
            crc: c.u32()?,
        })
    }

    fn len(&self) -> usize {
        HEADER + self.count * ENTRY + self.stored
    }
}

/// A complete frame whose table and payload have both been checked.
#[derive(Debug)]
pub struct Frame {
    parts: Vec<Part>,
    payload: Vec<u8>,
}

/// A range query always checks the frame CRC and part descriptors.
/// It can omit decompression when none of the requested bytes are here.
#[derive(Debug)]
pub enum ReadFrame {
    Parts(Vec<Part>),
    Decoded(Frame),
}

impl ReadFrame {
    pub fn parts(&self) -> &[Part] {
        match self {
            Self::Parts(p) => p,
            Self::Decoded(f) => f.parts(),
        }
    }
}

impl Frame {
    /// Given at least the first `HEADER` bytes, determine the bounded read
    /// length. Full decoding still checks the CRC and all part descriptors.
    pub fn encoded_len(stream: Stream, bytes: &[u8]) -> Result<usize> {
        Ok(Header::parse(stream, bytes)?.len())
    }

    pub(super) fn checked_parts(stream: Stream, bytes: &[u8]) -> Result<Vec<Part>> {
        let (_, parts, _) = Decoder::checked(stream, bytes)?;
        Ok(parts)
    }

    pub fn parts(&self) -> &[Part] {
        &self.parts
    }

    pub fn pieces(&self) -> impl Iterator<Item = (&Part, &[u8])> {
        self.parts.iter().map(|part| {
            let at = part.position as usize;
            (part, &self.payload[at..at + part.length as usize])
        })
    }
}

/// One decompression context per reader, borrowing the store dictionary.
pub struct Decoder<'a> {
    zstd: Decompressor<'a>,
    dictionary_id: u32,
}

impl<'a> Decoder<'a> {
    pub fn new(dictionary: &'a Dictionary) -> Result<Self> {
        let mut zstd = Decompressor::with_prepared_dictionary(&dictionary.decompress)?;
        zstd.window_log_max(20)?;
        Ok(Self {
            zstd,
            dictionary_id: dictionary.zstd_id,
        })
    }

    /// Decode exactly one frame. For read-back, backup and repair, also
    /// compare the whole encoded frame with its independently stored hash.
    pub fn decode(&mut self, stream: Stream, bytes: &[u8]) -> Result<Frame> {
        let ReadFrame::Decoded(frame) = self.select(stream, bytes, |_| true)? else {
            unreachable!("unconditional frame read")
        };
        Ok(frame)
    }

    pub(super) fn select(
        &mut self,
        stream: Stream,
        bytes: &[u8],
        needed: impl FnOnce(&[Part]) -> bool,
    ) -> Result<ReadFrame> {
        let (h, parts, stored) = Self::checked(stream, bytes)?;
        if !needed(&parts) {
            return Ok(ReadFrame::Parts(parts));
        }
        let payload = if h.codec == 0 {
            stored.to_vec()
        } else {
            self.decompress(stored, h.raw)?
        };
        if crc32fast::hash(&payload) != h.payload_crc {
            return Err(invalid("decoded block frame CRC mismatch"));
        }
        Ok(ReadFrame::Decoded(Frame { parts, payload }))
    }

    fn checked(stream: Stream, bytes: &[u8]) -> Result<(Header, Vec<Part>, &[u8])> {
        let h = Header::parse(stream, bytes)?;
        if bytes.len() != h.len() || frame_crc(bytes) != h.crc {
            return Err(invalid("block frame length or CRC mismatch"));
        }
        let (prefix, stored) = bytes.split_at(HEADER + h.count * ENTRY);
        let parts = Self::parts(stream, &h, prefix)?;
        Ok((h, parts, stored))
    }

    fn parts(stream: Stream, h: &Header, prefix: &[u8]) -> Result<Vec<Part>> {
        let mut c = Cursor::new(&prefix[HEADER..]);
        if h.count == 1 {
            // A single descriptor must cover the entire frame and
            // establish both ends of its height interval.
            let part = Part::read(&mut c, stream, 0)?;
            c.end()?;
            if part.length > h.raw as u32 {
                return Err(invalid("section part exceeds block frame"));
            }
            if part.length != h.raw as u32 || part.section.height != h.first || h.first != h.last {
                return Err(invalid("block frame table disagrees with header"));
            }
            return Ok(vec![part]);
        }
        let mut parts = Vec::with_capacity(h.count);
        let mut position = 0;
        for _ in 0..h.count {
            let part = Part::read(&mut c, stream, position)?;
            if part.length > h.raw as u32 - position {
                return Err(invalid("section part exceeds block frame"));
            }
            position += part.length;
            parts.push(part);
        }
        if position as usize != h.raw || bounds(&parts)? != (h.first, h.last) {
            return Err(invalid("block frame table disagrees with header"));
        }
        c.end()?;
        Ok(parts)
    }

    fn decompress(&mut self, bytes: &[u8], length: usize) -> Result<Vec<u8>> {
        let Ok(FrameHeaderStatus::Complete(h)) = zstd_safe::get_frame_header(bytes) else {
            return Err(invalid("invalid Zstd header"));
        };
        if h.frameType != FrameType::ZSTD_frame
            || (h.dictID != 0 && h.dictID != self.dictionary_id)
            || h.windowSize > MAX_RAW as u64
            || (h.frameContentSize != zstd_safe::CONTENTSIZE_UNKNOWN
                && h.frameContentSize != length as u64)
            || zstd_safe::find_frame_compressed_size(bytes) != Ok(bytes.len())
        {
            return Err(invalid("expected one bounded Zstd frame"));
        }
        // Zstd's Vec adapter exposes the spare capacity and sets the
        // initialized length on success. Avoid clearing a whole frame
        // immediately before the decoder overwrites it.
        let mut out = Vec::with_capacity(length);
        let n = self
            .zstd
            .decompress_to_buffer(bytes, &mut out)
            .map_err(|_| invalid("invalid compressed block frame"))?;
        if n != length || out.len() != length {
            return Err(invalid("wrong decompressed block frame length"));
        }
        Ok(out)
    }
}
