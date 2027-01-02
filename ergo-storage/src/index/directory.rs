//! One group of block records, addressed by height or either global number.
//! Only the two small locator pages are retained by an open directory.

use super::{
    page::{Writer, LOCATORS, RECORDS},
    positions::Block,
    Descriptor, Header, Kind, Reader, Span, GROUP, PAYLOAD,
};
use crate::{invalid, wire::Cursor};
use std::io::Result;
use std::path::Path;

const LOCATOR: usize = 12;
const PER_PAGE: usize = PAYLOAD / LOCATOR;

#[derive(Default, Clone, Copy, Debug)]
struct Offset {
    bytes: u32,
    txs: u32,
    boxes: u32,
}

impl Offset {
    fn write(self, to: &mut Vec<u8>) {
        to.extend_from_slice(&self.bytes.to_le_bytes());
        to.extend_from_slice(&self.txs.to_le_bytes());
        to.extend_from_slice(&self.boxes.to_le_bytes());
    }

    fn next(self, data: usize, txs: usize, boxes: u32) -> Result<Self> {
        let add = |a: u32, b: usize| {
            u32::try_from(b)
                .ok()
                .and_then(|n| a.checked_add(n))
                .ok_or_else(|| invalid("directory offset overflow"))
        };
        Ok(Self {
            bytes: add(self.bytes, data)?,
            txs: add(self.txs, txs)?,
            boxes: add(self.boxes, boxes as usize)?,
        })
    }
}

/// Streams records without retaining an entire group. Finish before publishing.
pub struct DirectoryWriter {
    file: Writer,
    span: Span,
    count: usize,
    offsets: Vec<u8>,
    at: Offset,
    page: Vec<u8>,
}

impl DirectoryWriter {
    pub fn create(path: &Path, span: Span) -> Result<Self> {
        span.check()?;
        let count = span.last - span.first + 1;
        if count > GROUP
            || span.tx_count > u64::from(u32::MAX)
            || span.box_count > u64::from(u32::MAX)
        {
            return Err(invalid("directory span too large"));
        }
        let count = count as usize;
        let mut file = Writer::create(path)?;
        for _ in 0..count.div_ceil(PER_PAGE) {
            file.reserve()?;
        }
        Ok(Self {
            file,
            span,
            count,
            offsets: Vec::with_capacity(count * LOCATOR),
            at: Offset::default(),
            page: Vec::with_capacity(PAYLOAD),
        })
    }

    pub fn push(&mut self, block: &Block) -> Result<()> {
        let i = self.offsets.len() / LOCATOR;
        if i >= self.count || (i + 1 == self.count && block.head != self.span.head) {
            return Err(invalid("wrong block in directory"));
        }
        let (record, boxes) = block.encode_counted()?;
        let next = self
            .at
            .next(record.len(), block.transactions.len(), boxes)?;
        self.at.write(&mut self.offsets);
        let mut rest = record.as_slice();
        while !rest.is_empty() {
            let n = rest.len().min(PAYLOAD - self.page.len());
            self.page.extend_from_slice(&rest[..n]);
            rest = &rest[n..];
            if self.page.len() == PAYLOAD {
                self.file.append(RECORDS, &self.page)?;
                self.page.clear();
            }
        }
        self.at = next;
        Ok(())
    }

    pub fn finish(mut self) -> Result<Descriptor> {
        if self.offsets.len() != self.count * LOCATOR
            || u64::from(self.at.txs) != self.span.tx_count
            || u64::from(self.at.boxes) != self.span.box_count
        {
            return Err(invalid("incomplete directory or mismatched counts"));
        }
        if !self.page.is_empty() {
            self.file.append(RECORDS, &self.page)?;
        }
        for (i, b) in self.offsets.chunks(PAYLOAD).enumerate() {
            self.file.write(i as u32 + 1, LOCATORS, b)?;
        }
        self.file.finish(Header {
            kind: Kind::Directory,
            span: self.span,
            root: 0,
            records: self.count as u64,
        })
    }
}

/// A single block record at a known point in both number sequences.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Located {
    pub height: u32,
    pub first_tx: u64,
    pub first_box: u64,
    pub block: Block,
}

pub struct Directory {
    data: Reader,
    start: u32,
    offsets: Vec<Offset>,
}

impl Directory {
    /// Read the compact locators. A final sentinel gives the record length
    /// and number counts for the last block without scanning earlier ones.
    pub fn open(data: Reader) -> Result<Self> {
        let h = data.header();
        if h.kind != Kind::Directory {
            return Err(invalid("expected an index directory"));
        }
        let n = h.records as usize;
        let start = 1 + n.div_ceil(PER_PAGE) as u32;
        let pages = data.descriptor().seal.pages();
        if pages <= start {
            return Err(invalid("missing directory data"));
        }
        let mut offsets = Vec::with_capacity(n + 1);
        for i in 1..start {
            let page = data.read(i)?;
            let mut c = Cursor::new(page.expect(LOCATORS)?);
            for _ in 0..PER_PAGE.min(n - offsets.len()) {
                offsets.push(Offset {
                    bytes: c.u32()?,
                    txs: c.u32()?,
                    boxes: c.u32()?,
                });
            }
            c.end()?;
        }
        let last = data.read(pages - 1)?;
        let tail = last.expect(RECORDS)?.len() as u32;
        let bytes = (pages - start - 1)
            .checked_mul(PAYLOAD as u32)
            .and_then(|n| n.checked_add(tail))
            .ok_or_else(|| invalid("directory byte count overflow"))?;
        offsets.push(Offset {
            bytes,
            txs: h.span.tx_count as u32,
            boxes: h.span.box_count as u32,
        });
        if tail == 0
            || offsets[0].bytes != 0
            || offsets[0].txs != 0
            || offsets[0].boxes != 0
            || offsets
                .windows(2)
                .any(|p| p[0].bytes >= p[1].bytes || p[0].txs > p[1].txs || p[0].boxes > p[1].boxes)
        {
            return Err(invalid("invalid directory locators"));
        }
        Ok(Self {
            data,
            start,
            offsets,
        })
    }

    pub fn span(&self) -> Span {
        self.data.header().span
    }

    pub fn by_tx(&self, number: u64, budget: usize) -> Result<Located> {
        self.get(self.height_by_tx(number)?, budget)
    }

    pub fn by_box(&self, number: u64, budget: usize) -> Result<Located> {
        self.get(self.height_by_box(number)?, budget)
    }

    pub fn height_by_tx(&self, number: u64) -> Result<u32> {
        self.by_number(number, self.span().first_tx, |o| o.txs)
    }

    pub fn height_by_box(&self, number: u64) -> Result<u32> {
        self.by_number(number, self.span().first_box, |o| o.boxes)
    }

    fn by_number(&self, number: u64, first: u64, count: fn(&Offset) -> u32) -> Result<u32> {
        let rel = number
            .checked_sub(first)
            .ok_or_else(|| invalid("number before directory"))?;
        let next = self.offsets.partition_point(|o| u64::from(count(o)) <= rel);
        if next == 0 || next == self.offsets.len() {
            return Err(invalid("number outside directory"));
        }
        Ok(self.span().first + (next - 1) as u32)
    }

    /// Bound one record by the caller's memory budget before reading a
    /// variable-length stream. Any integer can straddle two pages.
    pub fn get(&self, height: u32, budget: usize) -> Result<Located> {
        let span = self.span();
        if !(span.first..=span.last).contains(&height) {
            return Err(invalid("height outside directory"));
        }
        let i = (height - span.first) as usize;
        let cur = self.offsets[i];
        let next = self.offsets[i + 1];
        let n = (next.bytes - cur.bytes) as usize;
        if n > budget {
            return Err(invalid("directory record exceeds read budget"));
        }
        let mut v = Vec::new();
        v.try_reserve_exact(n).map_err(std::io::Error::other)?;
        let mut at = cur.bytes;
        while at < next.bytes {
            let index = self.start + at / PAYLOAD as u32;
            let page = self.data.read(index)?;
            let bytes = page.expect(RECORDS)?;
            let expected = if index + 1 == self.data.descriptor().seal.pages() {
                (self.offsets.last().unwrap().bytes as usize - 1) % PAYLOAD + 1
            } else {
                PAYLOAD
            };
            if bytes.len() != expected {
                return Err(invalid("incorrect directory page length"));
            }
            let slice = &bytes[at as usize % PAYLOAD..];
            let take = slice.len().min((next.bytes - at) as usize);
            v.extend_from_slice(&slice[..take]);
            at += take as u32;
        }
        let (block, boxes) = Block::decode_counted(&v)?;
        if block.transactions.len() != (next.txs - cur.txs) as usize
            || boxes != next.boxes - cur.boxes
            || (height == span.last && block.head != span.head)
        {
            return Err(invalid(
                "directory record disagrees with its locators or header",
            ));
        }
        Ok(Located {
            height,
            first_tx: span.first_tx + u64::from(cur.txs),
            first_box: span.first_box + u64::from(cur.boxes),
            block,
        })
    }

    /// Verify all page and record boundaries and the independent file hash.
    pub fn inspect(
        &self,
        budget: usize,
        mut visit: impl FnMut(Located) -> Result<()>,
    ) -> Result<()> {
        self.data.verify()?;
        for height in self.span().first..=self.span().last {
            visit(self.get(height, budget)?)?;
        }
        Ok(())
    }
}
