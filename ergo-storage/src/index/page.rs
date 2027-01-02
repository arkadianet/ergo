use super::{Descriptor, Kind, Span, GROUP};
use crate::{fs, invalid, seal::Seal, wire::Cursor, PAGE};
use std::fs::File;
use std::io::Result;
use std::path::{Path, PathBuf};

const PREFIX: usize = 12;
const CRC_START: usize = PAGE - 4;
pub const PAYLOAD: usize = CRC_START - PREFIX;
const HEADER: u8 = 0;
pub(super) const LOCATORS: u8 = 1;
pub(super) const RECORDS: u8 = 2;
pub(super) const LEAF: u8 = 3;
pub(super) const BRANCH: u8 = 4;
pub(super) const OVERFLOW: u8 = 5;

fn encode(index: u32, kind: u8, bytes: &[u8]) -> Result<[u8; PAGE]> {
    if bytes.len() > PAYLOAD || kind > OVERFLOW || (index == 0) != (kind == HEADER) {
        return Err(invalid("invalid index page"));
    }
    let mut page = [0; PAGE];
    page[..4].copy_from_slice(b"EIP1");
    page[4..8].copy_from_slice(&index.to_le_bytes());
    page[8] = kind;
    page[10..12].copy_from_slice(&(bytes.len() as u16).to_le_bytes());
    page[PREFIX..PREFIX + bytes.len()].copy_from_slice(bytes);
    let crc = crc32fast::hash(&page[..CRC_START]);
    page[CRC_START..].copy_from_slice(&crc.to_le_bytes());
    Ok(page)
}

pub(super) struct Page {
    pub kind: u8,
    bytes: [u8; PAGE],
    n: usize,
}

impl Page {
    fn read(file: &File, index: u32) -> Result<Self> {
        let mut page = Self {
            kind: HEADER,
            bytes: [0; PAGE],
            n: 0,
        };
        page.load(file, index)?;
        Ok(page)
    }

    fn load(&mut self, file: &File, index: u32) -> Result<()> {
        fs::read_exact_at(file, &mut self.bytes, u64::from(index) * PAGE as u64)?;
        let bytes = &self.bytes;
        let mut c = Cursor::new(bytes);
        c.expect(b"EIP1")?;
        c.expect(&index.to_le_bytes())?;
        let kind = c.u8()?;
        c.expect(&[0])?;
        let n = usize::from(c.u16()?);
        const ZEROES: [u8; PAYLOAD] = [0; PAYLOAD];
        if n > PAYLOAD
            || kind > OVERFLOW
            || (index == 0) != (kind == HEADER)
            || crc32fast::hash(&bytes[..CRC_START]).to_le_bytes() != bytes[CRC_START..]
            || bytes[PREFIX + n..CRC_START] != ZEROES[..PAYLOAD - n]
        {
            return Err(invalid("corrupt index page"));
        }
        self.kind = kind;
        self.n = n;
        Ok(())
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes[PREFIX..PREFIX + self.n]
    }

    pub fn expect(&self, kind: u8) -> Result<&[u8]> {
        if self.kind != kind {
            return Err(invalid("unexpected index page type"));
        }
        Ok(self.bytes())
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct Header {
    pub kind: Kind,
    pub span: Span,
    pub root: u32,
    pub records: u64,
}

impl Header {
    fn check(self, pages: u32) -> Result<()> {
        self.span.check()?;
        if self.root >= pages {
            return Err(invalid("index root beyond file"));
        }
        match self.kind {
            Kind::Directory
                if self.root == 0
                    && self.records == u64::from(self.span.last - self.span.first + 1)
                    && self.records <= u64::from(GROUP)
                    && pages >= 3
                    && self.span.tx_count <= u64::from(u32::MAX)
                    && self.span.box_count <= u64::from(u32::MAX) =>
            {
                Ok(())
            }
            Kind::Run
                if (self.records == 0 && self.root == 0 && pages == 1)
                    || (self.records != 0
                        && self.root != 0
                        && self.records <= u64::from(pages - 1) * (PAYLOAD as u64 / 4)) =>
            {
                Ok(())
            }
            _ => Err(invalid("invalid index file header")),
        }
    }

    fn bytes(self) -> Vec<u8> {
        let mut v = vec![1, 0, self.kind as u8, 0];
        v.extend_from_slice(&self.span.first.to_le_bytes());
        v.extend_from_slice(&self.span.last.to_le_bytes());
        v.extend_from_slice(&self.span.head);
        for count in [
            self.span.first_tx,
            self.span.tx_count,
            self.span.first_box,
            self.span.box_count,
        ] {
            v.extend_from_slice(&count.to_le_bytes());
        }
        v.extend_from_slice(&self.root.to_le_bytes());
        v.extend_from_slice(&self.records.to_le_bytes());
        debug_assert_eq!(v.len(), 88);
        v
    }

    fn parse(page: &Page, descriptor: Descriptor) -> Result<Self> {
        let mut c = Cursor::new(page.expect(HEADER)?);
        c.expect(&[1, 0, descriptor.kind as u8, 0])?;
        let span = Span {
            first: c.u32()?,
            last: c.u32()?,
            head: c.array()?,
            first_tx: c.u64()?,
            tx_count: c.u64()?,
            first_box: c.u64()?,
            box_count: c.u64()?,
        };
        let h = Self {
            kind: descriptor.kind,
            span,
            root: c.u32()?,
            records: c.u64()?,
        };
        c.end()?;
        if (span.first, span.last) != (descriptor.first, descriptor.last) {
            return Err(invalid("index interval differs from descriptor"));
        }
        h.check(descriptor.seal.pages())?;
        Ok(h)
    }
}

/// A file pinned by a view. All page reads verify position, type, CRC and padding.
pub struct Reader {
    file: File,
    header: Header,
    descriptor: Descriptor,
}

impl Reader {
    /// Open by content-addressed name and check the external length and header.
    pub fn open(dir: &Path, descriptor: Descriptor) -> Result<Self> {
        Self::from_file(File::open(dir.join(descriptor.name()))?, descriptor)
    }

    pub fn from_file(file: File, descriptor: Descriptor) -> Result<Self> {
        descriptor.seal.check_len(&file)?;
        let header = Header::parse(&Page::read(&file, 0)?, descriptor)?;
        Ok(Self {
            file,
            header,
            descriptor,
        })
    }

    /// Verify the entire sealed file against a trusted descriptor.
    pub fn verify(&self) -> Result<()> {
        self.descriptor.seal.verify(&self.file)
    }

    pub fn header(&self) -> Header {
        self.header
    }

    pub fn descriptor(&self) -> Descriptor {
        self.descriptor
    }

    pub(super) fn read(&self, index: u32) -> Result<Page> {
        self.check_index(index)?;
        Page::read(&self.file, index)
    }

    /// Reuse one buffer while descending a run. Discard it on any error.
    pub(super) fn reload(&self, index: u32, page: &mut Page) -> Result<()> {
        self.check_index(index)?;
        page.load(&self.file, index)
    }

    fn check_index(&self, index: u32) -> Result<()> {
        if index >= self.descriptor.seal.pages() {
            return Err(invalid("index page beyond data"));
        }
        Ok(())
    }
}

/// Files are private until the caller publishes a generation. Reserve the
/// header and any forward tables, then fill them after streaming the data.
pub(super) struct Writer {
    file: File,
    path: PathBuf,
    pages: u32,
}

impl Writer {
    pub fn create(path: &Path) -> Result<Self> {
        Ok(Self {
            file: fs::create_new(path)?,
            path: path.to_owned(),
            pages: 1,
        })
    }

    pub fn next(&self) -> u32 {
        self.pages
    }

    pub fn reserve(&mut self) -> Result<u32> {
        let index = self.pages;
        if index >= 1 << 28 {
            return Err(invalid("index file exceeds page limit"));
        }
        self.pages += 1;
        Ok(index)
    }

    pub fn write(&self, index: u32, kind: u8, bytes: &[u8]) -> Result<()> {
        if index >= self.pages {
            return Err(invalid("unreserved index page"));
        }
        fs::write_all_at(
            &self.file,
            &self.path,
            &encode(index, kind, bytes)?,
            u64::from(index) * PAGE as u64,
        )
    }

    pub fn append(&mut self, kind: u8, bytes: &[u8]) -> Result<u32> {
        let index = self.reserve()?;
        self.write(index, kind, bytes)?;
        Ok(index)
    }

    pub fn finish(self, header: Header) -> Result<Descriptor> {
        header.check(self.pages)?;
        self.write(0, HEADER, &header.bytes())?;
        let seal = Seal::append(&self.file, &self.path, self.pages)?;
        fs::sync(&self.file, &self.path)?;
        Ok(Descriptor {
            kind: header.kind,
            first: header.span.first,
            last: header.span.last,
            seal,
        })
    }
}

#[test]
fn page_padding_is_checked_even_with_a_valid_crc() -> Result<()> {
    use std::io::ErrorKind;

    let file = tempfile::NamedTempFile::new()?;
    let payload = [0x55; PAYLOAD];
    let read = |raw: &[u8]| {
        fs::write_all_at(file.as_file(), file.path(), raw, PAGE as u64)?;
        Page::read(file.as_file(), 1)
    };
    let reject = |raw: &mut [u8; PAGE]| {
        let crc = crc32fast::hash(&raw[..CRC_START]);
        raw[CRC_START..].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(read(raw).err().unwrap().kind(), ErrorKind::InvalidData);
    };
    for n in [
        0,
        1,
        31,
        88,
        255,
        256,
        PAYLOAD / 2,
        PAYLOAD - 33,
        PAYLOAD - 1,
        PAYLOAD,
    ] {
        let mut raw = encode(1, LEAF, &payload[..n])?;
        assert_eq!(read(&raw)?.expect(LEAF)?, &payload[..n]);
        if n < PAYLOAD {
            let start = PREFIX + n;
            for at in [start, (start + CRC_START) / 2, CRC_START - 1] {
                raw[at] = 1;
                reject(&mut raw);
                raw[at] = 0;
            }
        }
    }
    let mut bad_len = encode(1, LEAF, &[])?;
    bad_len[10..12].copy_from_slice(&u16::MAX.to_le_bytes());
    reject(&mut bad_len);
    Ok(())
}
