use super::*;
use crate::index::page::Page;
use std::collections::VecDeque;
use std::ops::Range;

#[derive(Debug)]
enum Value {
    Deleted,
    Inline(Range<usize>),
    Large { first: u32, len: usize },
}

impl Value {
    fn code(&self) -> u64 {
        match self {
            Self::Deleted => 0,
            Self::Inline(r) => 1 + r.len() as u64,
            Self::Large { len, .. } => 1 + *len as u64,
        }
    }

    /// Overflow data is fetched only for values actually returned.
    fn load(self, data: &Reader, page: &Page) -> Result<Option<Vec<u8>>> {
        match self {
            Self::Deleted => Ok(None),
            Self::Inline(range) => Ok(Some(page.bytes()[range].to_vec())),
            Self::Large { first, len } => {
                let mut v = Vec::with_capacity(len);
                for i in 0..len.div_ceil(PAYLOAD) {
                    let chunk = data.read(first + i as u32)?;
                    let bytes = chunk.expect(OVERFLOW)?;
                    if bytes.len() != (len - v.len()).min(PAYLOAD) {
                        return Err(invalid("wrong overflow page length"));
                    }
                    v.extend_from_slice(bytes);
                }
                Ok(Some(v))
            }
        }
    }
}

// A canonical unsigned base-128 length never needs a second byte for
// these keys. Reject the continuation bit along with other oversize lengths.
const _: () = assert!(MAX_KEY < 128);

// A separator or reconstructed key never outlives a lookup or cursor.
// Its encoded length is already bounded by MAX_KEY.
#[derive(Clone)]
struct Key {
    bytes: [u8; MAX_KEY],
    len: usize,
}

impl Key {
    fn empty() -> Self {
        Self {
            bytes: [0; MAX_KEY],
            len: 0,
        }
    }

    fn replace_suffix(&mut self, prefix: usize, suffix: &[u8]) {
        self.len = prefix + suffix.len();
        self.bytes[prefix..self.len].copy_from_slice(suffix);
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

struct Leaf<'a> {
    first: &'a [u8],
    last: Key,
    count: u64,
    next: u32,
}

/// Reconstruct keys in one bounded scratch buffer. Never trust a recorded
/// length to skip to an unrelated page, even for a value not requested.
fn leaf<'a>(
    page: &'a Page,
    index: u32,
    pages: u32,
    mut visit: impl FnMut(&[u8], Value) -> Result<()>,
) -> Result<Leaf<'a>> {
    let bytes = page.expect(LEAF)?;
    let mut c = Cursor::new(bytes);
    let count = u64::from(c.u16()?);
    if count == 0 || count > c.left() as u64 / 4 {
        return Err(invalid("invalid leaf entry count"));
    }
    let mut next = index + 1;
    let mut first = &[][..];
    let mut key = Key::empty();
    for i in 0..count {
        let [prefix, len] = c.array::<2>()?.map(usize::from);
        if prefix > key.len || prefix + len > MAX_KEY {
            return Err(invalid("length exceeds storage format limit"));
        }
        let suffix = c.take(len)?;
        if suffix.is_empty() || (prefix < key.len && suffix[0] <= key.bytes[prefix]) {
            return Err(invalid("unordered or noncanonical leaf key"));
        }
        key.replace_suffix(prefix, suffix);
        if i == 0 {
            // The first prefix can only be zero.
            first = suffix;
        }
        let code = c.size(MAX_VALUE + 1)?;
        let value = if code == 0 {
            Value::Deleted
        } else if code - 1 <= INLINE {
            let at = bytes.len() - c.left();
            c.take(code - 1)?;
            Value::Inline(at..at + code - 1)
        } else {
            let first = c.u32()?;
            let len = code - 1;
            let n = len.div_ceil(PAYLOAD) as u32;
            if first != next || n > pages - next {
                return Err(invalid("noncontiguous or missing overflow pages"));
            }
            next += n;
            Value::Large { first, len }
        };
        visit(key.as_slice(), value)?;
    }
    c.end()?;
    Ok(Leaf {
        first,
        last: key,
        count,
        next,
    })
}

#[derive(Clone, Copy)]
enum Target<'a> {
    Key(&'a [u8]),
    Rank(u64),
}

struct Found {
    page: Page,
    index: u32,
    first: Key,
    count: u64,
    before: u64,
}

impl Found {
    fn check(&self, l: &Leaf<'_>) -> Result<()> {
        if l.count != self.count || (self.first.len != 0 && self.first.as_slice() != l.first) {
            return Err(invalid("leaf disagrees with its branch"));
        }
        Ok(())
    }
}

// A root child is valid from its separator up to (but excluding) the
// next one. A valid separator is nonempty, so the empty upper bound
// unambiguously denotes the last child.
struct Route {
    first: Key,
    upper: Key,
    index: u32,
    count: u64,
    before: u64,
}

impl Route {
    fn contains(&self, key: &[u8]) -> bool {
        self.first.as_slice() <= key && (self.upper.len == 0 || key < self.upper.as_slice())
    }
}

/// Point reads pinned to one immutable run for the duration of one batch.
/// Up to four root children are retained, under 1 KiB per visited run.
pub struct PointReader<'a> {
    run: &'a Run,
    routes: Vec<Route>,
}

impl PointReader<'_> {
    pub fn get(&mut self, key: &[u8]) -> Result<Option<Record>> {
        let target = Target::Key(key);
        Ok(self
            .run
            .locate_using(target, true, || {
                self.run.walk(target, |_| {}, Some(&mut self.routes))
            })?
            .1)
    }
}

/// One immutable run. Ranks count physical entries including removals.
pub struct Run {
    data: Reader,
}

impl Run {
    pub fn open(data: Reader) -> Result<Self> {
        if data.header().kind != Kind::Run {
            return Err(invalid("expected a sorted run"));
        }
        Ok(Self { data })
    }

    /// Read several keys as one operation. Reuse verified root
    /// separators within this batch. Re-read and verify each leaf.
    pub fn point_reader(&self) -> PointReader<'_> {
        PointReader {
            run: self,
            routes: Vec::new(),
        }
    }

    pub fn header(&self) -> Header {
        self.data.header()
    }

    fn pages(&self) -> u32 {
        self.data.descriptor().seal.pages()
    }

    fn descend(&self, target: Target<'_>) -> Result<Option<Found>> {
        self.descend_with(target, |_| {})
    }

    // Report the first separator to the right of each chosen child.
    // A second key below every such fence follows exactly the same path.
    fn descend_with(&self, target: Target<'_>, fence: impl FnMut(&[u8])) -> Result<Option<Found>> {
        self.walk(target, fence, None)
    }

    fn walk(
        &self,
        target: Target<'_>,
        mut fence: impl FnMut(&[u8]),
        mut routes: Option<&mut Vec<Route>>,
    ) -> Result<Option<Found>> {
        let h = self.header();
        if h.root == 0 {
            return Ok(None);
        }
        let route = match (target, routes.as_deref()) {
            (Target::Key(key), Some(known)) => known.iter().find(|r| r.contains(key)),
            _ => None,
        };
        let (start, index, first, count, before) = match route {
            Some(r) => (2, r.index, r.first.clone(), r.count, r.before),
            None => (1, h.root, Key::empty(), h.records, 0),
        };
        let mut found = Found {
            page: self.data.read(index)?,
            index,
            first,
            count,
            before,
        };
        for depth in start..=MAX_DEPTH {
            if found.page.kind == LEAF {
                return Ok(Some(found));
            }
            let mut c = Cursor::new(found.page.expect(BRANCH)?);
            let n = c.u16()?;
            if n == 0 || (depth == 1 && n == 1) {
                return Err(invalid("invalid branch child count"));
            }
            let mut previous = &[][..];
            let mut prev_page = 0;
            let mut at = found.before;
            let mut chosen = None;
            let mut right = None;
            for i in 0..n {
                let len = usize::from(c.u8()?);
                if len > MAX_KEY {
                    return Err(invalid("length exceeds storage format limit"));
                }
                let key = c.take(len)?;
                let index = c.u32()?;
                let count = c.u64()?;
                if key <= previous
                    || index <= prev_page
                    || index >= found.index
                    || count == 0
                    || (i == 0 && found.first.len != 0 && found.first.as_slice() != key)
                {
                    return Err(invalid("invalid index branch entry"));
                }
                // Keys and child ranks increase strictly. After crossing
                // the target, keep validating without comparing it again.
                if i == 0
                    || (right.is_none()
                        && match target {
                            Target::Key(k) => key <= k,
                            Target::Rank(r) => at <= r,
                        })
                {
                    chosen = Some((key, index, count, at));
                } else if right.is_none() {
                    right = Some(key);
                }
                previous = key;
                prev_page = index;
                at = at
                    .checked_add(count)
                    .ok_or_else(|| invalid("branch count overflow"))?;
            }
            c.end()?;
            if at - found.before != found.count {
                return Err(invalid("wrong branch subtree count"));
            }
            if let Some(key) = right {
                fence(key);
            }
            let (key, index, count, before) = chosen.expect("nonempty branch");
            found.first.replace_suffix(0, key);
            if depth == 1 {
                if let Some(entries) = routes.take().filter(|v| v.len() < 4) {
                    let mut upper = Key::empty();
                    if let Some(high) = right {
                        upper.replace_suffix(0, high);
                    }
                    entries.push(Route {
                        first: found.first.clone(),
                        upper,
                        index,
                        count,
                        before,
                    });
                }
            }
            self.data.reload(index, &mut found.page)?;
            found.index = index;
            found.count = count;
            found.before = before;
        }
        Err(invalid("index branch depth limit exceeded"))
    }

    fn locate(&self, target: Target<'_>, load: bool) -> Result<(u64, Option<Record>)> {
        self.locate_using(target, load, || self.descend(target))
    }

    fn locate_using(
        &self,
        target: Target<'_>,
        load: bool,
        seek: impl FnOnce() -> Result<Option<Found>>,
    ) -> Result<(u64, Option<Record>)> {
        let Some(found) = seek()? else {
            return Ok((0, None));
        };
        let mut rank = found.before;
        let mut matched = None;
        let mut passed = false;
        let l = leaf(&found.page, found.index, self.pages(), |key, value| {
            if passed {
                return Ok(());
            }
            let order = match target {
                Target::Key(k) => key.cmp(k),
                Target::Rank(r) => rank.cmp(&r),
            };
            if order.is_lt() {
                rank += 1;
            } else {
                passed = true;
                if order.is_eq() && load {
                    matched = Some(Record {
                        key: key.to_vec(),
                        value: value.load(&self.data, &found.page)?,
                    });
                }
            }
            Ok(())
        })?;
        found.check(&l)?;
        Ok((rank, matched))
    }

    /// A missing record differs from a present deletion.
    pub fn get(&self, key: &[u8]) -> Result<Option<Record>> {
        Ok(self.locate(Target::Key(key), true)?.1)
    }

    /// Visit matches in nondecreasing key order, including duplicate requests
    /// and deletions. Missing keys are skipped. As with `inspect`, use the
    /// results only after the full operation succeeds.
    pub fn visit_sorted<K: AsRef<[u8]>>(
        &self,
        mut keys: &[K],
        mut visit: impl FnMut(&K, Option<&[u8]>) -> Result<()>,
    ) -> Result<()> {
        if !keys.is_sorted_by(|a, b| a.as_ref() <= b.as_ref()) {
            return Err(invalid("unsorted index lookup"));
        }
        while let Some(first) = keys.first() {
            // Every key below all of these separators takes the same path.
            let mut n = keys.len();
            let Some(found) = self.descend_with(Target::Key(first.as_ref()), |right| {
                n = 1 + keys[1..n].partition_point(|k| k.as_ref() < right);
            })?
            else {
                break;
            };
            let (mut requests, rest) = keys.split_at(n);
            let l = leaf(&found.page, found.index, self.pages(), |key, value| {
                while requests.first().is_some_and(|k| k.as_ref() < key) {
                    requests = &requests[1..];
                }
                if requests.first().is_some_and(|k| k.as_ref() == key) {
                    let overflow;
                    let bytes = match value {
                        Value::Inline(range) => Some(&found.page.bytes()[range]),
                        Value::Deleted => None,
                        Value::Large { .. } => {
                            overflow = value.load(&self.data, &found.page)?;
                            overflow.as_deref()
                        }
                    };
                    while let Some(k) = requests.first().filter(|k| k.as_ref() == key) {
                        visit(k, bytes)?;
                        requests = &requests[1..];
                    }
                }
                Ok(())
            })?;
            found.check(&l)?;
            keys = rest;
        }
        Ok(())
    }

    /// Number of entries strictly below a lexicographic key.
    pub fn before(&self, key: &[u8]) -> Result<u64> {
        Ok(self.locate(Target::Key(key), false)?.0)
    }

    /// Physical ranks of the half-open interval [lo, hi). Most index
    /// prefixes fit in one leaf, including prefixes with no matches.
    /// Check the whole leaf and its branch even when both bounds coincide.
    pub fn bounds(&self, lo: &[u8], hi: &[u8]) -> Result<Range<u64>> {
        self.interval(lo, hi, |_, _| {}, |_| {})
    }

    /// All rows in [lo, hi), in physical key order or its reverse. When
    /// both keys land on the same leaf, keep the checked page and its
    /// matching entries. Overflow values are still loaded on demand.
    pub fn between(&self, lo: &[u8], hi: &[u8], descending: bool) -> Result<Ranked<'_>> {
        let mut rows = self.ranks(0..0, descending)?;
        rows.range = self.interval(
            lo,
            hi,
            |key, value| rows.queue.push_back((key.to_vec(), value)),
            |page| rows.page = Some(page),
        )?;
        Ok(rows)
    }

    fn interval(
        &self,
        lo: &[u8],
        hi: &[u8],
        mut keep: impl FnMut(&[u8], Value),
        keep_page: impl FnOnce(Page),
    ) -> Result<Range<u64>> {
        if hi < lo {
            return Err(invalid("inverted key bounds"));
        }
        let mut together = true;
        let Some(found) = self.descend_with(Target::Key(lo), |key| together &= hi < key)? else {
            return Ok(0..0);
        };
        let mut start = 0;
        let mut end = 0;
        let l = leaf(&found.page, found.index, self.pages(), |key, value| {
            if key < lo {
                start += 1;
                end += 1;
            } else if together && key < hi {
                end += 1;
                keep(key, value);
            }
            Ok(())
        })?;
        found.check(&l)?;
        let start = found.before + start;
        let end = if together {
            let end = found.before + end;
            if start < end {
                keep_page(found.page);
            }
            end
        } else {
            self.before(hi)?
        };
        if end < start {
            return Err(invalid("inverted history bounds"));
        }
        Ok(start..end)
    }

    pub fn at(&self, rank: u64) -> Result<Option<Record>> {
        if rank >= self.header().records {
            return Ok(None);
        }
        self.locate(Target::Rank(rank), true)?
            .1
            .map(Some)
            .ok_or_else(|| invalid("missing entry at index rank"))
    }

    /// Visit a bounded interval of physical ranks in either direction.
    /// A deep offset descends through subtree counts, skipping both
    /// earlier leaves and their overflow values.
    pub fn ranks(&self, range: Range<u64>, descending: bool) -> Result<Ranked<'_>> {
        if range.start > range.end || range.end > self.header().records {
            return Err(invalid("rank interval outside sorted run"));
        }
        Ok(Ranked {
            run: self,
            range,
            descending,
            page: None,
            queue: VecDeque::new(),
            last: None,
        })
    }

    /// Seek once, then read successive leaf pages in physical order.
    pub fn records_from(&self, key: &[u8]) -> Result<Records<'_>> {
        let mut records = Records {
            run: self,
            page: None,
            queue: VecDeque::new(),
            next: 0,
            remaining: 0,
            last: Key::empty(),
        };
        if let Some(found) = self.descend(Target::Key(key))? {
            let mut remaining = self.header().records - found.before;
            let l = leaf(&found.page, found.index, self.pages(), |k, v| {
                if k >= key {
                    records.queue.push_back((k.to_vec(), v));
                } else {
                    remaining = remaining
                        .checked_sub(1)
                        .ok_or_else(|| invalid("leaf exceeds run count"))?;
                }
                Ok(())
            })?;
            found.check(&l)?;
            records.remaining = remaining;
            records.next = l.next;
            records.last = l.last;
            records.page = Some(found.page);
        }
        Ok(records)
    }

    /// Check the complete canonical tree, including branches not visited by
    /// a particular lookup. Rebuild the levels from the physical leaves and
    /// require every branch byte and page number to match.
    pub fn inspect(&self, mut visit: impl FnMut(Record) -> Result<()>) -> Result<()> {
        self.data.verify()?;
        let mut count = 0;
        let mut index = 1;
        let mut children = Vec::new();
        let mut previous = Key::empty();
        let mut used = 0;
        while count < self.header().records {
            let page = self.data.read(index)?;
            let mut first = true;
            let l = leaf(&page, index, self.pages(), |key, value| {
                if first
                    && previous.len != 0
                    && (key <= previous.as_slice()
                        || used + leaf_cost(previous.as_slice(), key, value.code()) <= PAYLOAD)
                {
                    return Err(invalid("unordered or prematurely split index leaf"));
                }
                first = false;
                visit(Record {
                    key: key.to_vec(),
                    value: value.load(&self.data, &page)?,
                })
            })?;
            children.push(Child {
                key: l.first.to_vec(),
                page: index,
                count: l.count,
            });
            count += l.count;
            previous = l.last;
            used = page.bytes().len();
            index = l.next;
        }
        let root = branches(children, |expected| {
            let page = self.data.read(index)?;
            if page.expect(BRANCH)? != expected {
                return Err(invalid("branch disagrees with its children"));
            }
            index += 1;
            Ok(index - 1)
        })?;
        if root != self.header().root || count != self.header().records || index != self.pages() {
            return Err(invalid("unreachable or missing run pages"));
        }
        Ok(())
    }
}

/// The current leaf holds small descriptors. A 16 MiB value is read only
/// when the iterator reaches it, never for all entries in the leaf at once.
pub struct Records<'a> {
    run: &'a Run,
    page: Option<Page>,
    queue: VecDeque<(Vec<u8>, Value)>,
    next: u32,
    remaining: u64,
    last: Key,
}

impl Records<'_> {
    fn read_one(&mut self) -> Result<Record> {
        if self.queue.is_empty() {
            let page = self.run.data.read(self.next)?;
            let l = leaf(&page, self.next, self.run.pages(), |k, v| {
                self.queue.push_back((k.to_vec(), v));
                Ok(())
            })?;
            if l.first <= self.last.as_slice() || l.count > self.remaining {
                return Err(invalid("invalid leaf sequence"));
            }
            self.next = l.next;
            self.last = l.last;
            self.page = Some(page);
        }
        let (key, v) = self
            .queue
            .pop_front()
            .ok_or_else(|| invalid("missing run entry"))?;
        let value = v.load(&self.run.data, self.page.as_ref().expect("current leaf"))?;
        self.remaining -= 1;
        Ok(Record { key, value })
    }
}

impl Iterator for Records<'_> {
    type Item = Result<Record>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let result = self.read_one();
        if result.is_err() {
            self.remaining = 0;
        }
        Some(result)
    }
}

/// One leaf of memory, even for a backwards scan over millions of rows.
pub struct Ranked<'a> {
    run: &'a Run,
    range: Range<u64>,
    descending: bool,
    page: Option<Page>,
    queue: VecDeque<(Vec<u8>, Value)>,
    last: Option<Vec<u8>>,
}

impl Ranked<'_> {
    /// Whether all rows in this interval have been consumed.
    pub fn is_empty(&self) -> bool {
        self.range.is_empty()
    }

    fn read_one(&mut self) -> Result<Record> {
        if self.queue.is_empty() {
            let rank = if self.descending {
                self.range.end - 1
            } else {
                self.range.start
            };
            let found = self
                .run
                .descend(Target::Rank(rank))?
                .ok_or_else(|| invalid("missing sorted run leaf"))?;
            let mut index = found.before;
            let l = leaf(&found.page, found.index, self.run.pages(), |key, v| {
                if self.range.contains(&index) {
                    self.queue.push_back((key.to_vec(), v));
                }
                index = index
                    .checked_add(1)
                    .ok_or_else(|| invalid("leaf rank overflow"))?;
                Ok(())
            })?;
            found.check(&l)?;
            // Within each page leaf() checked consecutive keys. When
            // crossing a page we enter at its first or last rank.
            if self.last.as_deref().is_some_and(|last| {
                if self.descending {
                    last <= l.last.as_slice()
                } else {
                    last >= l.first
                }
            }) {
                return Err(invalid("out-of-order ranked entries"));
            }
            self.page = Some(found.page);
        }
        let pair = if self.descending {
            self.range.end -= 1;
            self.queue.pop_back()
        } else {
            self.range.start += 1;
            self.queue.pop_front()
        };
        let (key, value) = pair.ok_or_else(|| invalid("missing ranked entry"))?;
        if self.queue.is_empty() && !self.range.is_empty() {
            self.last = Some(key.clone());
        }
        let value = value.load(&self.run.data, self.page.as_ref().expect("current leaf"))?;
        Ok(Record { key, value })
    }
}

impl Iterator for Ranked<'_> {
    type Item = Result<Record>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.range.is_empty() {
            return None;
        }
        let result = self.read_one();
        if result.is_err() {
            self.range.end = self.range.start;
        }
        Some(result)
    }
}
