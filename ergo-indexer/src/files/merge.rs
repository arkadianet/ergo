//! Reduce keys in increasing height order, both at first seal and when
//! joining equal spans. The same final interval has the same bytes for
//! either construction. An input error always aborts the entire output.
use super::{invalid, rows, Layer};
use ergo_storage::index::run::{Record, Run, RunWriter};
use std::cmp::{Ordering, Reverse};
use std::collections::{binary_heap::PeekMut, BinaryHeap};
use std::io::Result;
use std::iter::Peekable;

fn history(tag: u8) -> bool {
    matches!(tag, rows::BOX_ID..=rows::SPENT | rows::ADDRESS..=rows::TOKEN)
}

/// Outer None is absence from the interval, inner None a removal.
/// At the beginning of history there is no older value to mask.
fn combine<T>(tag: u8, earlier: Option<Option<T>>, later: Option<T>) -> Result<Option<Option<T>>> {
    if history(tag) {
        if earlier.is_some() || later.is_none() {
            return Err(invalid("overwritten or deleted history key"));
        }
    } else if !(rows::BOX..=rows::METADATA).contains(&tag) {
        return Err(invalid("unknown index table"));
    } else if tag <= rows::RENT && earlier.is_some_and(|v| v.is_some()) && later.is_none() {
        return Ok(None);
    }
    Ok(Some(later))
}

fn emit(
    writer: &mut RunWriter,
    key: &[u8],
    value: Option<Option<&[u8]>>,
    from_start: bool,
) -> Result<()> {
    if let Some(v) = value {
        if v.is_some() || !from_start {
            writer.push(key, v)?;
        }
    }
    Ok(())
}

type LayerRow<'a> = (&'a [u8], usize, Option<&'a [u8]>);

/// One head per height, never a second copy of the rows. For equal keys
/// the layer ordinal breaks ties from oldest to newest.
pub(super) fn ordered<'a>(
    layers: impl Iterator<Item = &'a Layer>,
) -> impl Iterator<Item = LayerRow<'a>> {
    let mut streams: Vec<_> = layers
        .map(|b| {
            b.history
                .iter()
                .map(|(k, v)| (k.as_slice(), Some(v.as_slice())))
                .chain(b.live.iter().map(|(k, v)| (k.as_slice(), v.as_deref())))
        })
        .collect();
    // A single oversized block spills on its own. Its keys are already
    // ordered, so no heap is needed.
    let mut single = if streams.len() == 1 {
        streams.pop()
    } else {
        None
    };
    let mut heap = BinaryHeap::with_capacity(streams.len());
    // Do not order by value. A removal at a later height must win.
    for (i, stream) in streams.iter_mut().enumerate() {
        if let Some((key, value)) = stream.next() {
            heap.push(Reverse((key, i, value)));
        }
    }
    std::iter::from_fn(move || {
        if let Some(stream) = &mut single {
            return stream.next().map(|(key, value)| (key, 0, value));
        }
        // Replace the current layer's head in place so the heap needs
        // only one sift per row. The layer ordinal stays the tie breaker.
        let mut head = heap.peek_mut()?;
        let Reverse((key, i, value)) = *head;
        if let Some((next, value)) = streams[i].next() {
            *head = Reverse((next, i, value));
        } else {
            PeekMut::pop(head);
        }
        Some((key, i, value))
    })
}

pub(super) fn layers<'a>(
    writer: &mut RunWriter,
    layers: impl Iterator<Item = &'a Layer>,
    from_start: bool,
) -> Result<()> {
    let mut rows = ordered(layers).peekable();
    while let Some((key, _, v)) = rows.next() {
        let mut reduced = combine(key[0], None, v)?;
        while rows.peek().is_some_and(|(k, _, _)| *k == key) {
            let (_, _, v) = rows.next().expect("checked matching head");
            reduced = combine(key[0], reduced, v)?;
        }
        emit(writer, key, reduced, from_start)?;
    }
    Ok(())
}

/// Stream the two on-disk inputs in order with one current record per
/// input. Overflow values do not accumulate while merging.
pub(super) fn runs(
    writer: &mut RunWriter,
    a: &Run,
    b: &Run,
    cancelled: impl Fn() -> bool,
) -> Result<()> {
    let from_start = a.header().span.first == 1;
    let mut left = a.records_from(&[])?;
    let mut right = b.records_from(&[])?;
    let mut old = left.next().transpose()?;
    let mut new = right.next().transpose()?;
    while old.is_some() || new.is_some() {
        if cancelled() {
            return Err(std::io::ErrorKind::Interrupted.into());
        }
        let ordering = match (&old, &new) {
            (Some(l), Some(r)) => l.key.cmp(&r.key),
            (None, _) => Ordering::Greater,
            (_, None) => Ordering::Less,
        };
        let prior = if ordering == Ordering::Equal {
            let prior = old.take().expect("both heads present");
            old = left.next().transpose()?;
            Some(prior.value)
        } else {
            None
        };
        let Record { key, value } = if ordering == Ordering::Less {
            let entry = old.take().expect("earlier key present");
            old = left.next().transpose()?;
            entry
        } else {
            let entry = new.take().expect("later key present");
            new = right.next().transpose()?;
            entry
        };
        let reduced = combine(key[0], prior, value)?;
        emit(
            writer,
            &key,
            reduced.as_ref().map(|v| v.as_deref()),
            from_start,
        )?;
    }
    Ok(())
}

/// Fold the newer resident versions into the result from older heights.
/// A deletion can cancel a creation across the spill boundary, so only
/// discard tombstones after both sources have been consumed for this key.
fn finish_key<'a>(
    writer: &mut RunWriter,
    key: &[u8],
    prior: Option<Option<&[u8]>>,
    tail: &mut Peekable<impl Iterator<Item = LayerRow<'a>>>,
    from_start: bool,
) -> Result<()> {
    let mut reduced = prior;
    while let Some((_, _, value)) = tail.next_if(|(k, _, _)| *k == key) {
        reduced = combine(key[0], reduced, value)?;
    }
    emit(writer, key, reduced, from_start)
}

/// Both streams are ordered by key and then height. Every spilled height
/// precedes every resident height, including when a key spans both.
pub(super) fn spilled<'a>(
    writer: &mut RunWriter,
    rows: impl Iterator<Item = Result<Record>>,
    tail: impl Iterator<Item = LayerRow<'a>>,
    from_start: bool,
) -> Result<()> {
    let mut rows = rows.peekable();
    let mut tail = tail.peekable();
    while let Some(row) = rows.next() {
        let Record { key, value } = row?;
        let tag = *key.first().ok_or_else(|| invalid("empty private key"))?;
        while let Some(&(k, _, _)) = tail.peek() {
            if k >= key.as_slice() {
                break;
            }
            finish_key(writer, k, None, &mut tail, from_start)?;
        }
        let mut reduced = combine(tag, None, value)?;
        while matches!(rows.peek(),Some(Ok(next)) if next.key==key) {
            let next = rows.next().expect("checked next key")?;
            reduced = combine(tag, reduced, next.value)?;
        }
        finish_key(
            writer,
            &key,
            reduced.as_ref().map(|v| v.as_deref()),
            &mut tail,
            from_start,
        )?;
    }
    while let Some(&(key, _, _)) = tail.peek() {
        finish_key(writer, key, None, &mut tail, from_start)?;
    }
    Ok(())
}
