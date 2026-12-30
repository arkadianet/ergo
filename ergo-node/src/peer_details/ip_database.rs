//! MMDB lookups that read from the file. The city database has more than
//! 100 MB and is asked about once per peer and day, so it is not kept in
//! memory. Format: <https://maxmind.github.io/MaxMind-DB/>.

use std::fs::File;
use std::io::{Error, ErrorKind, Read, Result, Seek, SeekFrom};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{Map, Value};

const METADATA_MARK: &[u8] = b"\xab\xcd\xefMaxMind.com";
/// The metadata starts within this many bytes of the end.
const METADATA_AREA: u64 = 128 * 1024;
/// Zero bytes between the search tree and the records.
const SEPARATOR: u64 = 16;
/// Bytes read from the file at a time.
const WINDOW: usize = 4096;
/// A record of a real database nests about five levels and has a few KiB.
const MAX_DEPTH: usize = 32;
const MAX_VALUES: usize = 4096;
const MAX_BYTES: usize = 1024 * 1024;

fn invalid(what: &'static str) -> Error {
    Error::new(ErrorKind::InvalidData, what)
}

#[derive(Debug, Deserialize)]
pub(super) struct Metadata {
    pub database_type: String,
    pub build_epoch: u64,
    node_count: u32,
    record_size: u16,
    ip_version: u16,
}

/// A database file. It is opened for every lookup, so another file can take
/// its place at any time.
#[derive(Debug)]
pub(super) struct IpDatabase {
    path: PathBuf,
    /// Length and modification time of the file `metadata` was read from.
    stamp: (u64, Option<SystemTime>),
    metadata: Metadata,
}

impl IpDatabase {
    pub fn open(path: &Path) -> Result<Self> {
        Self::read(path, &File::open(path)?)
    }

    fn read(path: &Path, file: &File) -> Result<Self> {
        let stamp = stamp(file)?;
        let from = stamp.0.saturating_sub(METADATA_AREA);
        let mut end = Vec::new();
        let mut reader = file;
        reader.seek(SeekFrom::Start(from))?;
        reader.take(METADATA_AREA).read_to_end(&mut end)?;
        let mark = end
            .windows(METADATA_MARK.len())
            .rposition(|bytes| bytes == METADATA_MARK)
            .ok_or_else(|| invalid("no MMDB metadata"))?;
        let start = from + (mark + METADATA_MARK.len()) as u64;
        let value = Decoder::new(file, start, stamp.0).value_at(start)?;
        let metadata: Metadata = serde_json::from_value(value)?;
        let database = Self {
            path: path.to_path_buf(),
            stamp,
            metadata,
        };
        if !matches!(database.metadata.record_size, 24 | 28 | 32)
            || !matches!(database.metadata.ip_version, 4 | 6)
            || database.records_start() > from + mark as u64
        {
            return Err(invalid("unsupported or damaged MMDB file"));
        }
        Ok(database)
    }

    pub fn metadata(&self) -> &Metadata {
        &self.metadata
    }

    fn node_bytes(&self) -> u64 {
        u64::from(self.metadata.record_size) / 4
    }

    fn records_start(&self) -> u64 {
        u64::from(self.metadata.node_count) * self.node_bytes() + SEPARATOR
    }

    /// The file as it is now, for one lookup.
    pub fn current(&self) -> Result<Current<'_>> {
        let file = File::open(&self.path)?;
        let replaced = if stamp(&file)? == self.stamp {
            None
        } else {
            Some(Self::read(&self.path, &file)?)
        };
        Ok(Current {
            file,
            opened: self,
            replaced,
        })
    }

    fn lookup_in<T: DeserializeOwned>(
        &self,
        file: &File,
        ip: IpAddr,
    ) -> Result<(Option<T>, String)> {
        // IPv4 addresses are below `::/96` in a tree for IPv6 addresses.
        let (key, bits) = match (ip, self.metadata.ip_version) {
            (IpAddr::V4(ip), 4) => (u128::from(ip.to_bits()) << 96, 32),
            (IpAddr::V4(ip), _) => (u128::from(ip.to_bits()), 128),
            (IpAddr::V6(ip), 6) => (ip.to_bits(), 128),
            (IpAddr::V6(_), _) => return Err(invalid("no IPv6 addresses in this database")),
        };
        let node_count = self.metadata.node_count;
        let mut source = Source::new(file, self.stamp.0);
        let (mut node, mut prefix) = (0, 0);
        while node < node_count {
            if prefix == bits {
                return Err(invalid("MMDB search tree without an end"));
            }
            let right = key >> (127 - prefix) & 1 == 1;
            node = self.child(&mut source, node, right)?;
            prefix += 1;
        }
        let network = match ip {
            IpAddr::V4(ip) if bits == 32 || prefix > 96 => {
                let prefix = if bits == 32 { prefix } else { prefix - 96 };
                let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
                format!("{}/{prefix}", Ipv4Addr::from_bits(ip.to_bits() & mask))
            }
            _ => {
                let mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
                format!("{}/{prefix}", Ipv6Addr::from_bits(key & mask))
            }
        };
        if node == node_count {
            return Ok((None, network));
        }
        let records = self.records_start();
        let at = records - SEPARATOR + u64::from(node - node_count);
        if at < records {
            return Err(invalid("MMDB record outside the data"));
        }
        let mut decoder = Decoder::new(file, records, self.stamp.0);
        Ok((
            Some(serde_json::from_value(decoder.value_at(at)?)?),
            network,
        ))
    }

    fn child(&self, source: &mut Source<'_>, node: u32, right: bool) -> Result<u32> {
        let at = u64::from(node) * self.node_bytes();
        let node = source.bytes(at, self.node_bytes() as usize)?;
        let number = |bytes: &[u8]| bytes.iter().fold(0, |n, b| n << 8 | u32::from(*b));
        Ok(match (node.len(), right) {
            (6, false) => number(&node[..3]),
            (6, true) => number(&node[3..]),
            (7, false) => u32::from(node[3] >> 4) << 24 | number(&node[..3]),
            (7, true) => u32::from(node[3] & 0x0f) << 24 | number(&node[4..]),
            (_, false) => number(&node[..4]),
            (_, true) => number(&node[4..]),
        })
    }
}

/// An open database file with its own metadata.
pub(super) struct Current<'a> {
    file: File,
    opened: &'a IpDatabase,
    /// Set when the file is not the one `opened` was read from.
    replaced: Option<IpDatabase>,
}

impl Current<'_> {
    fn database(&self) -> &IpDatabase {
        self.replaced.as_ref().unwrap_or(self.opened)
    }

    pub fn metadata(&self) -> &Metadata {
        self.database().metadata()
    }

    /// The record of `ip`, if the database has one, and the network it is for.
    pub fn lookup<T: DeserializeOwned>(&self, ip: IpAddr) -> Result<(Option<T>, String)> {
        self.database().lookup_in(&self.file, ip)
    }
}

fn stamp(file: &File) -> Result<(u64, Option<SystemTime>)> {
    let metadata = file.metadata()?;
    Ok((metadata.len(), metadata.modified().ok()))
}

/// The file, read in blocks.
struct Source<'a> {
    file: &'a File,
    len: u64,
    from: u64,
    window: Vec<u8>,
}

impl<'a> Source<'a> {
    fn new(file: &'a File, len: u64) -> Self {
        Self {
            file,
            len,
            from: 0,
            window: Vec::new(),
        }
    }

    fn bytes(&mut self, at: u64, len: usize) -> Result<&[u8]> {
        let end = at.checked_add(len as u64).filter(|end| *end <= self.len);
        let end = end.ok_or_else(|| invalid("MMDB value outside the file"))?;
        if at < self.from || end > self.from + self.window.len() as u64 {
            let want = len.max(WINDOW).min((self.len - at) as usize);
            self.window.resize(want, 0);
            // Nothing is kept of a failed read.
            self.from = self.len;
            self.file.seek(SeekFrom::Start(at))?;
            self.file.read_exact(&mut self.window)?;
            self.from = at;
        }
        let skip = (at - self.from) as usize;
        Ok(&self.window[skip..skip + len])
    }
}

/// Reads one value, with limits on what a damaged file can ask for.
struct Decoder<'a> {
    source: Source<'a>,
    /// Pointers count from here.
    base: u64,
    values: usize,
    bytes: usize,
}

impl<'a> Decoder<'a> {
    fn new(file: &'a File, base: u64, len: u64) -> Self {
        Self {
            source: Source::new(file, len),
            base,
            values: MAX_VALUES,
            bytes: MAX_BYTES,
        }
    }

    fn value_at(&mut self, mut at: u64) -> Result<Value> {
        self.value(&mut at, MAX_DEPTH)
    }

    fn take(&mut self, at: &mut u64, len: usize) -> Result<&[u8]> {
        self.bytes = self
            .bytes
            .checked_sub(len)
            .ok_or_else(|| invalid("MMDB record too large"))?;
        let from = *at;
        *at += len as u64;
        self.source.bytes(from, len)
    }

    fn number(&mut self, at: &mut u64, len: usize) -> Result<u64> {
        if len > 8 {
            return Err(invalid("MMDB number too long"));
        }
        let bytes = self.take(at, len)?;
        Ok(bytes.iter().fold(0, |n, b| n << 8 | u64::from(*b)))
    }

    fn value(&mut self, at: &mut u64, depth: usize) -> Result<Value> {
        self.values = self
            .values
            .checked_sub(1)
            .filter(|_| depth > 0)
            .ok_or_else(|| invalid("MMDB record too large"))?;
        let control = self.number(at, 1)?;
        let mut kind = control >> 5;
        if kind == 1 {
            let len = (control >> 3 & 3) as usize;
            let low = self.number(at, len + 1)?;
            let high = (control & 7) << (8 * (len + 1));
            let to = match len {
                0 => high | low,
                1 => (high | low) + 2048,
                2 => (high | low) + 526_336,
                _ => low,
            };
            return self.value(&mut (self.base + to), depth - 1);
        }
        if kind == 0 {
            kind = 7 + self.number(at, 1)?;
        }
        let size = match control & 0x1f {
            29 => 29 + self.number(at, 1)?,
            30 => 285 + self.number(at, 2)?,
            31 => 65_821 + self.number(at, 3)?,
            size => size,
        } as usize;
        Ok(match kind {
            2 => {
                let text = std::str::from_utf8(self.take(at, size)?);
                text.map_err(|_| invalid("MMDB text is not UTF-8"))?.into()
            }
            3 if size == 8 => f64::from_bits(self.number(at, size)?).into(),
            // Bytes and 128-bit numbers: no field that is read has these.
            4 | 10 => {
                self.take(at, size)?;
                Value::Null
            }
            5 | 6 | 9 => self.number(at, size)?.into(),
            7 => {
                let mut map = Map::new();
                for _ in 0..size {
                    let Value::String(key) = self.value(at, depth - 1)? else {
                        return Err(invalid("MMDB map key is not text"));
                    };
                    map.insert(key, self.value(at, depth - 1)?);
                }
                map.into()
            }
            8 if size <= 4 => (self.number(at, size)? as u32 as i32).into(),
            11 => {
                let mut items = Vec::new();
                for _ in 0..size {
                    items.push(self.value(at, depth - 1)?);
                }
                items.into()
            }
            14 => (size != 0).into(),
            15 if size == 4 => f64::from(f32::from_bits(self.number(at, size)? as u32)).into(),
            _ => return Err(invalid("unknown MMDB value")),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    // ----- helpers -----

    fn text(value: &str) -> Vec<u8> {
        assert!(value.len() < 29);
        let mut bytes = vec![0x40 | value.len() as u8];
        bytes.extend(value.as_bytes());
        bytes
    }

    fn map(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut bytes = vec![0xe0 | entries.len() as u8];
        for (key, value) in entries {
            bytes.extend(text(key));
            bytes.extend(value);
        }
        bytes
    }

    /// A database with these networks (first address, prefix length, record).
    fn database(record_size: u16, ip_version: u16, networks: &[(u128, u32, Vec<u8>)]) -> Vec<u8> {
        #[derive(Clone, Copy)]
        enum Child {
            None,
            Node(usize),
            Record(usize),
        }
        let mut nodes = vec![[Child::None; 2]];
        let mut records: Vec<u8> = Vec::new();
        for (key, prefix, record) in networks {
            let bit = |n: u32| (key >> (127 - n) & 1) as usize;
            let mut at = 0;
            for n in 0..prefix - 1 {
                at = match nodes[at][bit(n)] {
                    Child::Node(next) => next,
                    _ => {
                        nodes.push([Child::None; 2]);
                        let next = nodes.len() - 1;
                        nodes[at][bit(n)] = Child::Node(next);
                        next
                    }
                };
            }
            nodes[at][bit(prefix - 1)] = Child::Record(records.len());
            records.extend(record);
        }
        let mut bytes = Vec::new();
        for node in &nodes {
            let [left, right] = node.map(|child| match child {
                Child::None => nodes.len() as u32,
                Child::Node(next) => next as u32,
                Child::Record(at) => (nodes.len() + 16 + at) as u32,
            });
            let (l, r) = (left.to_be_bytes(), right.to_be_bytes());
            match record_size {
                24 => bytes.extend([l[1], l[2], l[3], r[1], r[2], r[3]]),
                28 => bytes.extend([l[1], l[2], l[3], l[0] << 4 | r[0], r[1], r[2], r[3]]),
                _ => bytes.extend([l, r].concat()),
            }
        }
        bytes.extend([0; 16]);
        bytes.extend(records);
        bytes.extend(METADATA_MARK);
        let [high, low] = record_size.to_be_bytes();
        let mut nodes_field = vec![0xc4];
        nodes_field.extend((nodes.len() as u32).to_be_bytes());
        bytes.extend(map(&[
            ("binary_format_major_version", vec![0xa1, 2]),
            ("binary_format_minor_version", vec![0xa0]),
            ("build_epoch", vec![4, 2, 1, 2, 3, 4]),
            ("database_type", text("Test-City")),
            ("description", vec![0xe0]),
            ("ip_version", vec![0xa1, ip_version as u8]),
            ("languages", vec![0, 4]),
            ("node_count", nodes_field),
            ("record_size", vec![0xa2, high, low]),
        ]));
        bytes
    }

    fn city(name: &str) -> Vec<u8> {
        let mut latitude = vec![0x68];
        latitude.extend((-33.8688_f64).to_be_bytes());
        let mut longitude = vec![4, 8];
        longitude.extend(151.2093_f32.to_be_bytes());
        map(&[
            ("city", map(&[("names", map(&[("en", text(name))]))])),
            ("latitude", latitude),
            ("longitude", longitude),
            ("list", vec![2, 4, 0xa1, 7, 0xa1, 9]),
            ("yes", vec![1, 7]),
            ("below_zero", vec![4, 1, 0xff, 0xff, 0xff, 0xfe]),
        ])
    }

    #[derive(Debug, PartialEq, Deserialize)]
    struct City {
        city: BTreeMap<String, BTreeMap<String, String>>,
        latitude: f64,
        longitude: f64,
        list: Vec<u16>,
        yes: bool,
        below_zero: i32,
    }

    fn write(bytes: &[u8]) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.mmdb");
        std::fs::write(&path, bytes).unwrap();
        (dir, path)
    }

    // ----- happy path -----

    #[test]
    fn answers_like_the_reader_that_holds_the_file_in_memory() {
        let v4 = |a, b, c, d| u128::from(Ipv4Addr::new(a, b, c, d).to_bits());
        let v6: Ipv6Addr = "2001:db8::".parse().unwrap();
        for record_size in [24, 28, 32] {
            let six = database(
                record_size,
                6,
                &[
                    (v4(1, 2, 3, 0), 120, city("Sydney")),
                    (v4(9, 9, 9, 9), 128, city("Zug")),
                    (v6.to_bits(), 32, city("Example")),
                ],
            );
            let four = database(
                record_size,
                4,
                &[(v4(1, 2, 3, 0) << 96, 24, city("Sydney"))],
            );
            let only_six = database(record_size, 6, &[(v6.to_bits(), 32, city("Example"))]);
            for bytes in [six, four, only_six] {
                let (_dir, path) = write(&bytes);
                let ours = IpDatabase::open(&path).unwrap();
                let theirs = maxminddb::Reader::from_source(bytes).unwrap();
                assert_eq!(ours.metadata().database_type, "Test-City");
                assert_eq!(ours.metadata().build_epoch, theirs.metadata().build_epoch);
                for ip in [
                    "1.2.3.4",
                    "1.2.3.255",
                    "1.2.4.0",
                    "9.9.9.9",
                    "9.9.9.8",
                    "0.0.0.0",
                    "255.1.1.1",
                    "2001:db8::1",
                    "2001:db9::1",
                    "::1",
                    "ffff::",
                ] {
                    let ip: IpAddr = ip.parse().unwrap();
                    let theirs = theirs.lookup(ip).ok().map(|found| {
                        let city = found.decode::<City>().unwrap();
                        (city, found.network().unwrap().to_string())
                    });
                    let ours = ours.current().unwrap().lookup::<City>(ip);
                    assert_eq!(ours.ok(), theirs, "{ip} {record_size}");
                }
            }
        }
    }

    #[test]
    fn follows_pointers_of_every_length() {
        // The value a pointer names is 600,000 bytes into the records.
        let mut records = vec![0_u8; 600_000];
        for at in [5_usize, 3_000, 550_000] {
            records[at..at + 3].copy_from_slice(&[0x42, b'o', b'k']);
        }
        let start = records.len() as u64;
        records.extend([0x20, 5]);
        records.extend([0x28, 3, 184]);
        records.extend([0x30, 0, 0x5c, 0x70]);
        records.extend([0x38, 0, 0, 0x0b, 0xb8]);
        let (_dir, path) = write(&records);
        let file = File::open(&path).unwrap();
        let len = records.len() as u64;
        for skip in [0, 2, 5, 9] {
            let value = Decoder::new(&file, 0, len).value_at(start + skip).unwrap();
            assert_eq!(value, "ok", "{skip}");
        }
    }

    #[test]
    fn a_replaced_file_is_read_as_it_is_now() {
        let ip = "1.2.3.4".parse().unwrap();
        let key = 0x0102_0300 << 96;
        let (_dir, path) = write(&database(24, 4, &[(key, 24, city("Before"))]));
        let ours = IpDatabase::open(&path).unwrap();
        let mut replacement = database(32, 4, &[(key, 16, city("Afterwards"))]);
        let at = replacement.windows(9).position(|w| w == b"Test-City");
        replacement[at.unwrap()..][..9].copy_from_slice(b"Next-City");
        std::fs::write(&path, replacement).unwrap();
        let current = ours.current().unwrap();
        // The metadata is that of the file the record comes from.
        assert_eq!(current.metadata().database_type, "Next-City");
        assert_eq!(ours.metadata().database_type, "Test-City");
        let (found, network) = current.lookup::<City>(ip).unwrap();
        assert_eq!(found.unwrap().city["names"]["en"], "Afterwards");
        assert_eq!(network, "1.2.0.0/16");
    }

    // ----- error paths -----

    #[test]
    fn damaged_files_give_an_error() {
        let good = database(24, 4, &[(0x0102_0300 << 96, 24, city("Sydney"))]);
        let ip = "1.2.3.4".parse().unwrap();
        // Cut anywhere, a file has no complete metadata.
        for len in (0..good.len()).step_by(7) {
            let (_dir, path) = write(&good[..len]);
            assert!(IpDatabase::open(&path).is_err(), "{len}");
        }
        // Any wrong byte gives an answer or an error, never a panic.
        for at in 0..good.len() {
            for wrong in [0, 0x20, 0x3f, 0xff] {
                let mut bytes = good.clone();
                bytes[at] = wrong;
                let (_dir, path) = write(&bytes);
                let _ = IpDatabase::open(&path).map(|found| found.current()?.lookup::<Value>(ip));
            }
        }
    }

    #[test]
    fn a_record_that_points_at_itself_ends() {
        let (_dir, path) = write(&[0x20, 0]);
        let file = File::open(&path).unwrap();
        assert!(Decoder::new(&file, 0, 2).value_at(0).is_err());
        // An array of 28 arrays of 28 arrays ...: each names the next level.
        let mut bytes = Vec::new();
        for level in 1..=8_u16 {
            let [high, low] = (level * 58).to_be_bytes();
            bytes.extend([28, 4]);
            bytes.extend([0x20 | high, low].repeat(28));
        }
        bytes.extend([0xa1, 1]);
        let (_dir, path) = write(&bytes);
        let file = File::open(&path).unwrap();
        let mut decoder = Decoder::new(&file, 0, bytes.len() as u64);
        let error = decoder.value_at(0).unwrap_err();
        assert_eq!(error.to_string(), "MMDB record too large");
    }
}
