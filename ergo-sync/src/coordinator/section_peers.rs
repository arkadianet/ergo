//! Socket-local history hints and tagged misses. Neither can change what is
//! downloaded. The ordinary scheduler, delivery tracker and verifier own that.

use std::collections::{BTreeMap, HashMap};
use std::time::Instant;

use ergo_p2p::extensions::{HistoryRange, HistoryRanges};
use ergo_p2p::partition::{self, Bucket, BucketConfig};
use ergo_p2p::peer::PeerId;

use super::scheduling::request_message;
use super::{Action, SyncCoordinator};

fn coverage(
    hints: &HashMap<PeerId, HistoryRanges>,
    peer: &PeerId,
    kind: u8,
    height: u32,
) -> Option<bool> {
    let hint = hints.get(peer)?;
    // An older anchor says nothing about newer blocks, especially the tip.
    if height > hint.anchor_height {
        return None;
    }
    hint.range_for(kind).covers(height)
}

pub(super) fn rank(covers: Option<bool>) -> u8 {
    match covers {
        Some(true) => 0,
        None => 1,
        Some(false) => 2,
    }
}

impl SyncCoordinator {
    /// Only the live socket's latest, unexpired and chain-checked record may
    /// be installed here. The node removes it on expiry or anchor conflict.
    pub fn set_history_ranges(&mut self, peer: PeerId, ranges: Option<HistoryRanges>) {
        if let Some(ranges) = ranges {
            self.history_ranges.insert(peer, ranges);
        } else {
            self.history_ranges.remove(&peer);
        }
    }

    pub(crate) fn has_history_ranges(&self) -> bool {
        !self.history_ranges.is_empty()
    }

    pub fn forget_extensions(&mut self, peer: &PeerId) {
        self.history_ranges.remove(peer);
        self.delivery.forget_section_tags(peer);
    }

    pub fn section_coverage(&self, peer: &PeerId, kind: u8, id: &[u8; 32]) -> Option<bool> {
        if self.history_ranges.is_empty() {
            return None;
        }
        let (actual, header) = self.assembly.identify_section(id)?;
        if actual != kind || self.side_headers.contains(&header) {
            return None;
        }
        coverage(
            &self.history_ranges,
            peer,
            kind,
            self.sync_state.pending_height(&header)?,
        )
    }

    pub fn tag_section_request(&mut self, peer: PeerId, kind: u8, ids: &[[u8; 32]]) -> Option<u32> {
        self.delivery.tag_section_request(peer, kind, ids)
    }

    pub fn has_section_tag(&self, peer: PeerId, tag: u32) -> bool {
        self.delivery.has_section_tag(peer, tag)
    }

    /// Reroute only still-wanted assignments. No lookups in the store and
    /// no rescan of the download window in response to a control frame.
    pub fn on_section_decline(
        &mut self,
        peer: PeerId,
        tag: u32,
        reasons: &[u8],
        now: Instant,
        eligible_peers: &[PeerId],
    ) -> Result<Vec<Action>, &'static str> {
        let suppressed = self.should_skip_block_sections();
        let moved = self
            .delivery
            .on_section_decline(peer, tag, reasons, now, |delivery, (kind, id)| {
                let (actual, header) = self.assembly.identify_section(&id)?;
                let height = self.sync_state.pending_height(&header)?;
                if suppressed
                    || actual != kind
                    || self.side_headers.contains(&header)
                    || height < self.sync_state.prune_sentinel()
                {
                    return None;
                }
                eligible_peers
                    .iter()
                    .copied()
                    .filter(|p| *p != peer && delivery.may_ask(kind, &id, p))
                    .filter(|p| !delivery.asked_recently(kind, &id, p))
                    .filter(|p| self.section_copies.may_supply(&id, p))
                    .filter(|p| coverage(&self.history_ranges, p, kind, height) != Some(false))
                    .min_by_key(|p| {
                        (
                            delivery.sections_paused(p, now),
                            delivery.recently_declined(p, kind, now),
                            rank(coverage(&self.history_ranges, p, kind, height)),
                            delivery.inflight_count(p),
                        )
                    })
            })
            .map_err(|_| "invalid section decline length or padding")?;

        let mut groups = BTreeMap::<_, Vec<_>>::new();
        for (new, (kind, id)) in moved {
            groups.entry((new, kind)).or_default().push(id);
        }
        let mut actions = Vec::new();
        for ((new, kind), ids) in groups {
            for part in ids.chunks(self.delivery.per_request(kind)) {
                self.delivery.note_one_message(kind, part, &new);
                actions.extend(request_message(new, kind, part.to_vec()));
            }
        }
        Ok(actions)
    }

    /// Keep the legacy partitioner when no peer has supplied new information.
    /// Otherwise assign each ID by its own height, retaining rotation, batch
    /// size and per-type room. Even a peer claiming all heights shares work
    /// with unadvertised peers. A set of all-negative hints cannot veto sync.
    pub(super) fn section_buckets(
        &self,
        peers: &[PeerId],
        by_type: &BTreeMap<u8, Vec<[u8; 32]>>,
        cfg: BucketConfig,
        now: Instant,
    ) -> Vec<Bucket> {
        if peers.is_empty() {
            return Vec::new();
        }
        if self.history_ranges.is_empty()
            && !peers.iter().any(|p| {
                by_type
                    .keys()
                    .any(|&kind| self.delivery.recently_declined(p, kind, now))
            })
        {
            return partition::distribute(peers, by_type, self.download_round, cfg, |p, kind| {
                self.delivery.section_room(p, kind)
            });
        }
        struct Source {
            peer: PeerId,
            limit: usize,
            hint: Option<(u32, HistoryRange)>,
            declined: bool,
            bucket: Vec<[u8; 32]>,
        }
        let start = self.download_round as usize % peers.len();
        let mut out = Vec::new();
        for (&kind, ids) in by_type {
            let mut sources: Vec<_> = peers[start..]
                .iter()
                .chain(&peers[..start])
                .map(|&peer| Source {
                    peer,
                    hint: self
                        .history_ranges
                        .get(&peer)
                        .map(|h| (h.anchor_height, h.range_for(kind))),
                    limit: self
                        .delivery
                        .section_room(&peer, kind)
                        .min(cfg.max_per_bucket),
                    declined: self.delivery.recently_declined(&peer, kind, now),
                    bucket: Vec::new(),
                })
                .collect();
            // Even if every later ID falls in a gap, examine only this
            // round's ordinary capacity, starting with the earliest IDs.
            let room: usize = sources.iter().map(|s| s.limit).sum();
            for (i, id) in ids.iter().take(room).enumerate() {
                let height = self
                    .assembly
                    .identify_section(id)
                    .and_then(|(_, header)| self.sync_state.pending_height(&header));
                // Every fourth position gives unknown peers first choice.
                let explore = self.download_round.wrapping_add(i as u64) % 4 == 3;
                let mut has_source = false;
                let mut best = None;
                for (index, source) in sources.iter().enumerate() {
                    let covered = source
                        .hint
                        .zip(height)
                        .filter(|((anchor, _), height)| height <= anchor)
                        .and_then(|((_, range), height)| range.covers(height));
                    let gap = covered == Some(false);
                    has_source |= !gap && !source.declined;
                    if source.bucket.len() == source.limit {
                        continue;
                    }
                    let priority = (
                        gap,
                        source.declined,
                        if explore {
                            covered.is_some()
                        } else {
                            covered.is_none()
                        },
                    );
                    if best.is_none_or(|(_, previous)| priority < previous) {
                        best = Some((index, priority));
                    }
                }
                if let Some((index, (gap, _, _))) = best {
                    // A real supplier with a full window is preferable to
                    // spending a request on a known gap. A different height
                    // may still fit the available suffix, so keep looking.
                    if gap && has_source {
                        continue;
                    }
                    sources[index].bucket.push(*id);
                }
            }
            out.extend(
                sources
                    .into_iter()
                    .filter(|s| !s.bucket.is_empty())
                    .map(|s| ((s.peer, kind), s.bucket)),
            );
        }
        out
    }
}
