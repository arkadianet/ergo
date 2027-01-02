//! Read the newest binding of each key across all levels. A removal
//! shadows the key in every older run, even in descending order.
use super::{history::Bounds, invalid, rows, Id, Live, View};
use ergo_indexer_types::{
    BalanceDto, BoxId, IndexedTokenDto, Page, SortDir, StorageRentEligibleDto, TokenId,
};
use ergo_storage::{index::run::Record, wire::Cursor};
use std::{collections::BTreeMap, io::Result};

type Source<'a> = Box<dyn Iterator<Item = Result<Record>> + 'a>;
type Heads = BTreeMap<(Vec<u8>, usize), Option<Vec<u8>>>;

fn advance(heads: &mut Heads, i: usize, source: &mut Source<'_>) -> Result<()> {
    if let Some(row) = source.next() {
        let r = row?;
        heads.insert((r.key, i), r.value);
    }
    Ok(())
}

fn signed(n: u64) -> Result<i64> {
    n.try_into()
        .map_err(|_| invalid("index value exceeds signed range"))
}

fn rent_key(key: &[u8], next_box: u64) -> Result<(u32, i64)> {
    let mut c = Cursor::new(&key[1..]);
    let height = u32::from_be_bytes(c.array()?);
    let n = u64::from_be_bytes(c.array()?);
    c.end()?;
    if n >= next_box {
        return Err(invalid("rent row outside view"));
    }
    let number = signed(n)?;
    Ok((height, number))
}

fn rent_value(height: u32, number: i64, value: &[u8]) -> Result<StorageRentEligibleDto> {
    let mut c = Cursor::new(value);
    let id = c.array()?;
    let amount = c.var()?;
    let len = c
        .var()?
        .try_into()
        .map_err(|_| invalid("rent box too large"))?;
    c.end()?;
    if len == 0 {
        return Err(invalid("zero rent size"));
    }
    Ok(StorageRentEligibleDto {
        creation_height: height,
        global_box_index: number,
        box_id: BoxId::from_bytes(id),
        box_value: amount,
        box_bytes_len: len,
    })
}

impl View {
    /// Seek past the last key. Miners never need a total and a small
    /// candidate limit must bound the work even with millions of old boxes.
    pub fn rent_candidates(
        &self,
        cutoff: u32,
        after: Option<(u32, i64)>,
        limit: u32,
    ) -> Result<Vec<StorageRentEligibleDto>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut bounds = Bounds::prefix(rows::rent(cutoff, u64::MAX));
        let (height, first) =
            after.map_or((0, 0), |(h, n)| (h, u64::try_from(n).map_or(0, |i| i + 1)));
        bounds.lo = rows::rent(height, first);
        let mut rows = Vec::new();
        self.live_rows(&bounds, SortDir::Asc, |key, value| {
            let (height, number) = rent_key(key, self.tip().next_box)?;
            rows.push(rent_value(height, number, value)?);
            Ok(rows.len() < limit as usize)
        })?;
        Ok(rows)
    }

    pub(super) fn live_rows(
        &self,
        bounds: &Bounds,
        dir: SortDir,
        mut visit: impl FnMut(&[u8], &[u8]) -> Result<bool>,
    ) -> Result<()> {
        if bounds.lo >= bounds.hi {
            return Ok(());
        }
        let desc = dir == SortDir::Desc;
        let mut sources: Vec<Source<'_>> = vec![];
        for run in &self.prefix().runs {
            let rows = run.between(&bounds.lo, &bounds.hi, desc)?;
            if !rows.is_empty() {
                sources.push(Box::new(rows));
            }
        }
        if let Some(spill) = &self.spill {
            sources.push(Box::new(spill.range(bounds, desc)?));
        }
        for layer in self.layers() {
            let iter = layer.live.range::<[u8], _>(bounds.keys());
            if iter.clone().next().is_none() {
                continue;
            }
            let rows = iter.map(|(key, value)| {
                Ok(Record {
                    key: key.clone(),
                    value: value.clone(),
                })
            });
            sources.push(if desc {
                Box::new(rows.rev())
            } else {
                Box::new(rows)
            });
        }
        let mut heads = Heads::new();
        for (i, source) in sources.iter_mut().enumerate() {
            advance(&mut heads, i, source)?;
        }
        while let Some(((key, i), value)) = if desc {
            heads.pop_last()
        } else {
            heads.pop_first()
        } {
            bounds.check(&key)?;
            let mut newest = (i, value);
            advance(&mut heads, i, &mut sources[i])?;
            while let Some(((next, _), _)) = if desc {
                heads.last_key_value()
            } else {
                heads.first_key_value()
            } {
                if *next != key {
                    break;
                }
                let ((_, i), value) = if desc {
                    heads.pop_last()
                } else {
                    heads.pop_first()
                }
                .expect("examined head");
                if i > newest.0 {
                    newest = (i, value);
                }
                advance(&mut heads, i, &mut sources[i])?;
            }
            if let Some(value) = newest.1 {
                if !visit(&key, &value)? {
                    break;
                }
            }
        }
        Ok(())
    }

    pub fn live_box(&self, id: &Id) -> Result<Option<rows::LiveBox>> {
        let Some(bytes) = self.live(&rows::key(rows::BOX, id))? else {
            return Ok(None);
        };
        let record = rows::LiveBox::decode(&bytes)?;
        let tip = self.tip();
        if record.inclusion > tip.anchor.height || record.number >= tip.next_box {
            return Err(invalid("live box outside view"));
        }
        Ok(Some(record))
    }

    pub fn balance(&self, address: &Id) -> Result<Option<BalanceDto>> {
        let erg = self.live(&rows::key(rows::ERG, address))?;
        let nano_ergs = match erg {
            Some(bytes) => {
                let n = rows::read_amount(&bytes)?;
                if n == 0 {
                    return Err(invalid("zero ERG row"));
                }
                signed(n)?
            }
            None => {
                let mut exists = false;
                self.history_rows(
                    &Bounds::prefix(rows::key(rows::ADDRESS, address)),
                    SortDir::Asc,
                    0,
                    |_, _| {
                        exists = true;
                        Ok(false)
                    },
                )?;
                if !exists {
                    return Ok(None);
                }
                0
            }
        };
        let mut ordered = Vec::new();
        let bounds = Bounds::prefix(rows::key(rows::BALANCE, address));
        self.live_rows(&bounds, SortDir::Asc, |key, value| {
            let id = key[33..]
                .try_into()
                .map_err(|_| invalid("wrong balance key length"))?;
            let b = rows::Balance::decode(value)?;
            if b.first_box >= self.tip().next_box || nano_ergs == 0 {
                return Err(invalid("token balance without a live owner"));
            }
            ordered.push((
                (b.first_box, b.ordinal),
                (TokenId::from_bytes(id), signed(b.amount)?),
            ));
            Ok(true)
        })?;
        ordered.sort_unstable_by_key(|p| p.0);
        if ordered.windows(2).any(|p| p[0].0 == p[1].0) {
            return Err(invalid("duplicate token balance position"));
        }
        Ok(Some(BalanceDto {
            nano_ergs,
            tokens: ordered.into_iter().map(|(_, token)| token).collect(),
        }))
    }

    pub fn token(&self, id: &Id) -> Result<Option<IndexedTokenDto>> {
        let Some(bytes) = self.live(&rows::key(rows::METADATA, id))? else {
            return Ok(None);
        };
        let m = rows::Metadata::decode(&bytes)?;
        Ok(Some(IndexedTokenDto {
            token_id: TokenId::from_bytes(*id),
            creating_box_id: BoxId::from_bytes(m.creating_box),
            emission_amount: signed(m.emission)?,
            name: m.name,
            description: m.description,
            decimals: m.decimals,
        }))
    }

    /// A bounded page also needs the exact count across the inclusive
    /// height interval. None means that the requested scan budget ran out.
    pub fn rent(
        &self,
        heights: std::ops::RangeInclusive<u32>,
        after: Option<(u32, i64)>,
        page: Page,
        dir: SortDir,
        max_rows: u64,
    ) -> Result<Option<(Vec<StorageRentEligibleDto>, u64)>> {
        self.rent_rows(heights, after, page, dir, Some(max_rows))
    }

    /// Offset pages without a total can stop on the final requested row.
    pub(super) fn rent_rows(
        &self,
        heights: std::ops::RangeInclusive<u32>,
        after: Option<(u32, i64)>,
        page: Page,
        dir: SortDir,
        max_rows: Option<u64>,
    ) -> Result<Option<(Vec<StorageRentEligibleDto>, u64)>> {
        if max_rows.is_none() && page.limit == 0 {
            return Ok(Some((Vec::new(), 0)));
        }
        let mut bounds = Bounds::prefix(rows::rent(*heights.end(), u64::MAX));
        bounds.lo = rows::rent(*heights.start(), 0);
        let mut total = 0u64;
        let mut following = 0u64;
        let mut result = Vec::new();
        let wanted = u64::from(page.offset)..u64::from(page.offset) + u64::from(page.limit);
        self.live_rows(&bounds, dir, |key, value| {
            total = total
                .checked_add(1)
                .ok_or_else(|| invalid("rent count overflow"))?;
            if max_rows.is_some_and(|limit| total > limit) {
                return Ok(false);
            }
            let (height, number) = rent_key(key, self.tip().next_box)?;
            if after.is_some_and(|a| !dir.follows(&(height, number), &a)) {
                return Ok(true);
            }
            if wanted.contains(&following) {
                result.push(rent_value(height, number, value)?);
            }
            following += 1;
            Ok(max_rows.is_some() || following < wanted.end)
        })?;
        Ok(max_rows
            .is_none_or(|limit| total <= limit)
            .then_some((result, total)))
    }
}
