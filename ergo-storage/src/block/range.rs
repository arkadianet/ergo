use super::{Frame, Part, Section};
use crate::invalid;
use std::io::Result;
use std::ops::Range;

/// Assemble one request from frames in section order. The caller groups
/// requests by file and offset so they can share each verified frame.
/// For a subrange, frames wholly outside the range may be omitted.
pub struct Assembly {
    section: Section,
    range: Range<u32>,
    previous_end: Option<u32>,
    bytes: Vec<u8>,
}

impl Assembly {
    /// `section` must be the identity from the pinned view. The limit is
    /// supplied by the caller, independently of the on-disk length.
    pub fn new(section: Section, range: Range<u32>, limit: u32) -> Result<Self> {
        if section.length > limit || range.end > section.length || range.start > range.end {
            return Err(invalid("block section request outside bounds"));
        }
        Ok(Self {
            section,
            range,
            previous_end: None,
            bytes: Vec::new(),
        })
    }

    pub fn whole(section: Section, limit: u32) -> Result<Self> {
        Self::new(section, 0..section.length, limit)
    }

    /// Return whether the pinned ID appeared in this frame. Scanning a
    /// height can also encounter frames containing only other sections.
    pub fn add(&mut self, frame: &Frame) -> Result<bool> {
        let mut found = false;
        for (part, bytes) in frame.pieces() {
            if part.section.id == self.section.id {
                self.piece(part, bytes)?;
                found = true;
            }
        }
        Ok(found)
    }

    /// Add a descriptor the caller already located in this checked
    /// frame. A missing slot or a different section is an error.
    pub fn add_at(&mut self, frame: &Frame, slot: usize) -> Result<()> {
        let (part, bytes) = frame
            .pieces()
            .nth(slot)
            .ok_or_else(|| invalid("unknown block frame part"))?;
        self.piece(part, bytes)
    }

    fn piece(&mut self, part: &Part, bytes: &[u8]) -> Result<()> {
        if self.section != part.section {
            return Err(invalid("inconsistent block section identity"));
        }
        // The frame decoder already checked that the addition fits.
        let end = part.offset + part.length;
        if let Some(previous) = self.previous_end {
            if part.offset < previous || part.length == 0 {
                return Err(invalid("overlapping or duplicate section parts"));
            }
        }
        let start = self.range.start.max(part.offset);
        let until = self.range.end.min(end);
        if start < until {
            if start - self.range.start != self.bytes.len() as u32 {
                return Err(invalid("missing section part"));
            }
            let chunk = &bytes[(start - part.offset) as usize..(until - part.offset) as usize];
            self.bytes
                .try_reserve(chunk.len())
                .map_err(std::io::Error::other)?;
            self.bytes.extend_from_slice(chunk);
        }
        self.previous_end = Some(end);
        Ok(())
    }

    /// Even an empty result requires proof that the section exists.
    pub fn finish(self) -> Result<Vec<u8>> {
        if self.previous_end.is_none()
            || self.bytes.len() as u32 != self.range.end - self.range.start
        {
            return Err(invalid("incomplete block section"));
        }
        Ok(self.bytes)
    }
}
