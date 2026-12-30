//! `RealtimeBus` (G5) — the fine-grained fan-out hub.
//!
//! The load-bearing shared primitive behind both `WS /api/v1/ws` and
//! `webhooks/*`. It is a **concrete shared type in `ergo-api`**, mirroring the
//! O4 [`MempoolDepthRing`](crate::v1::mempool_depth) precedent: shared
//! infrastructure lives here and is fed by a task wired at the server seam.
//! The fan-out *hub* is concrete rather than a consumed trait because its
//! drop policy, per-key filtering, and backfill window are directly
//! unit-testable, and node-side taps simply call [`RealtimeBus::publish`].
//!
//! ## Fan-out + drop policy (the slow-consumer contract)
//!
//! Each subscriber gets a **bounded** [`tokio::sync::mpsc`] queue
//! ([`SUB_QUEUE_CAP`] frames) and a shared filter. [`RealtimeBus::publish`]:
//! assigns the next global `seq`, appends to the bounded resume window, then for
//! every subscriber whose filter matches the event's routes it `try_send`s.
//! A **full** queue is NEVER awaited — the event is dropped for that subscriber
//! and its `lagged` flag is raised; the socket task observes the flag and closes
//! the socket with `slow_consumer` so one slow client can never stall the
//! fan-out (or the node). A **closed** queue (socket gone) is reaped.
//!
//! ## Resume window
//!
//! The last [`RESUME_WINDOW`] published events are retained for
//! [`RealtimeBus::backfill`]. `gap = true` is the honest "you fell behind,
//! re-read REST" marker when the requested `since` predates the window.
//!
//! ## Liveness gate
//!
//! A bus is constructed knowing which [`ChannelClass`]es have a live upstream
//! feed. Subscriptions to a class without a live feed are rejected
//! `channel_unavailable` at the WS layer.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use tokio::sync::mpsc;

use super::journal::{EventJournal, JournalStatus, RealtimeStore};
use super::model::{ChannelClass, RealtimeEventBody};

/// Bounded per-subscriber send queue (256 frames). Overflow evicts the
/// socket (`slow_consumer`), never the fan-out.
pub const SUB_QUEUE_CAP: usize = 256;

/// Retained resume window (8192 events). One global cursor across the
/// whole realtime surface.
pub const RESUME_WINDOW: usize = 8192;

/// A published event with its assigned global `seq`. Cheap to `Arc`-clone into
/// every matching subscriber queue.
#[derive(Debug, Clone, serde::Serialize)]
pub struct RealtimeEvent {
    /// The single global monotonic cursor (starts at 1, never reused).
    pub seq: u64,
    /// Wall-clock time the source signal was observed, unix milliseconds.
    pub emitted_at_unix_ms: u64,
    /// Normalized wire keys this event is delivered on.
    pub routes: Vec<String>,
    /// The event-kind token.
    pub event: &'static str,
    /// Mempool-tentative (`false`) vs on-chain (`true`).
    pub confirmed: bool,
    /// Chain height, when applicable.
    pub height: Option<u32>,
    /// The snake_case payload.
    pub data: serde_json::Value,
    /// The `seq` a retraction invalidates, if any.
    pub previous_seq: Option<u64>,
}

impl RealtimeEvent {
    /// True when any of this event's routes is in `filter`.
    fn matches(&self, filter: &HashSet<String>) -> bool {
        self.routes.iter().any(|r| filter.contains(r))
    }
}

/// One bounded backfill page for `resume`.
#[derive(Debug)]
pub struct BackfillPage {
    /// Matching events with `seq > since`, oldest-first, capped at the request
    /// limit.
    pub events: Vec<Arc<RealtimeEvent>>,
    /// `true` when `since` predates the retained window — the client must treat
    /// its state as cold and re-read via REST.
    pub gap: bool,
    /// First missing source cursor after `since`, even beyond this page.
    pub first_missing_seq: Option<u64>,
    /// Inclusive end of that first missing interval.
    pub missing_through_seq: Option<u64>,
    /// `true` when more matching events remain beyond the request limit — the
    /// page is NOT the full catch-up and the caller must not treat it as one.
    pub truncated: bool,
    /// The current global cursor at the time of the read.
    pub latest_seq: u64,
    /// Oldest retained observation, when any exists.
    pub oldest_seq: Option<u64>,
}

struct SubEntry {
    tx: mpsc::Sender<Arc<RealtimeEvent>>,
    filter: Arc<std::sync::RwLock<HashSet<String>>>,
    lagged: Arc<AtomicBool>,
}

/// A retained event with its payload as JSON text: the parsed payload takes
/// about four times as much memory, and few retained events are read again.
struct Retained {
    seq: u64,
    emitted_at_unix_ms: u64,
    previous_seq: Option<u64>,
    height: Option<u32>,
    confirmed: bool,
    event: &'static str,
    routes: Box<[Box<str>]>,
    data: Box<str>,
}

impl Retained {
    fn new(event: &RealtimeEvent) -> Self {
        Self {
            seq: event.seq,
            emitted_at_unix_ms: event.emitted_at_unix_ms,
            previous_seq: event.previous_seq,
            height: event.height,
            confirmed: event.confirmed,
            event: event.event,
            routes: event.routes.iter().map(|r| r.as_str().into()).collect(),
            data: event.data.to_string().into(),
        }
    }

    fn matches(&self, filter: &HashSet<String>) -> bool {
        self.routes.iter().any(|r| filter.contains(&**r))
    }

    fn to_event(&self) -> RealtimeEvent {
        RealtimeEvent {
            seq: self.seq,
            emitted_at_unix_ms: self.emitted_at_unix_ms,
            routes: self.routes.iter().map(|r| r.to_string()).collect(),
            event: self.event,
            confirmed: self.confirmed,
            height: self.height,
            data: serde_json::from_str(&self.data).expect("written from a JSON value"),
            previous_seq: self.previous_seq,
        }
    }
}

struct Inner {
    next_seq: u64,
    next_sub_id: u64,
    subs: HashMap<u64, SubEntry>,
    backfill: VecDeque<Retained>,
}

/// The fan-out hub. `Arc`-shared between the feed task(s) and every socket.
pub struct RealtimeBus {
    enabled: bool,
    inner: Mutex<Inner>,
    live_classes: RwLock<HashSet<ChannelClass>>,
    journal: Option<EventJournal>,
}

/// A live subscription handle held by one socket task. Dropping it deregisters
/// the subscriber from the bus. The `filter` is shared with the socket's
/// [`Session`](super::protocol::Session) — mutating it (subscribe/unsubscribe)
/// takes effect on the next `publish` with no bus-lock contention.
pub struct BusSubscription {
    bus: Arc<RealtimeBus>,
    id: u64,
    /// The receiving end of this subscriber's bounded queue.
    pub rx: mpsc::Receiver<Arc<RealtimeEvent>>,
    /// The shared filter set (normalized wire keys).
    pub filter: Arc<std::sync::RwLock<HashSet<String>>>,
    /// Raised by the bus when this subscriber's queue overflowed — the socket
    /// task closes with `slow_consumer` when it sees this set.
    pub lagged: Arc<AtomicBool>,
    /// The global cursor this stream starts AFTER.
    pub start_seq: u64,
}

impl Drop for BusSubscription {
    fn drop(&mut self) {
        let mut g = self.bus.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.subs.remove(&self.id);
    }
}

impl RealtimeBus {
    /// A bus that feeds the given channel classes live.
    pub fn new(live_classes: HashSet<ChannelClass>) -> Self {
        RealtimeBus {
            enabled: true,
            inner: Mutex::new(Inner {
                next_seq: 1,
                next_sub_id: 1,
                subs: HashMap::new(),
                backfill: VecDeque::with_capacity(RESUME_WINDOW.min(1024)),
            }),
            live_classes: RwLock::new(live_classes),
            journal: None,
        }
    }

    /// An unavailable source which cannot issue cursors, including when a
    /// durable store failed to initialize. Other API services can remain live.
    pub fn disabled() -> Self {
        let mut bus = Self::new(HashSet::new());
        bus.enabled = false;
        bus
    }

    /// Whether this bus can issue observations and expose a live feed.
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Restore bounded history and reserve fresh cursor space before exposing
    /// the bus to publishers. Live delivery remains asynchronous to disk;
    /// `journal_status` identifies the confirmed committed watermark.
    pub fn durable(
        live_classes: HashSet<ChannelClass>,
        store: Arc<dyn RealtimeStore>,
        minimum_next: u64,
    ) -> Result<Self, String> {
        let (journal, recovery) = EventJournal::open(store, minimum_next)?;
        let mut bus = Self::new(live_classes);
        let inner = bus.inner.get_mut().unwrap_or_else(|e| e.into_inner());
        inner.next_seq = recovery.next_seq;
        for event in recovery.events {
            inner
                .backfill
                .push_back(Retained::new(&event.into_event()?));
        }
        bus.journal = Some(journal);
        Ok(bus)
    }

    pub fn journal_status(&self) -> Option<JournalStatus> {
        self.journal.as_ref().map(EventJournal::status)
    }

    /// Stop journal admission and join its confirmed writes off the reactor.
    /// The short bus lock closes the publisher race; disk draining holds none.
    pub async fn shutdown_journal(self: &Arc<Self>) {
        if self.journal.is_none() {
            return;
        }
        let bus = self.clone();
        if let Err(error) = tokio::task::spawn_blocking(move || {
            let thread = {
                let _inner = bus.inner.lock().unwrap_or_else(|error| error.into_inner());
                bus.journal.as_ref().and_then(EventJournal::close)
            };
            if let Some(thread) = thread {
                if thread.join().is_err() {
                    tracing::error!("realtime persistence thread panicked during shutdown");
                }
            }
        })
        .await
        {
            tracing::error!(%error, "realtime persistence shutdown failed");
        }
    }

    /// Seed the next cursor above recovered durable delivery state at boot.
    /// Existing cursors never move backwards. Call before starting publishers.
    pub fn advance_cursor_to(&self, next_seq: u64) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.next_seq = inner.next_seq.max(next_seq);
    }

    /// A bus where only blocks has a live upstream (the coarse-ring bridge).
    pub fn blocks_only() -> Self {
        let mut s = HashSet::new();
        s.insert(ChannelClass::Blocks);
        Self::new(s)
    }

    /// A bus with live block, mempool, peers, and per-tx channels.
    ///
    /// `Tx` is live so `tx_confirmed` / `tx_dropped` terminal subscriptions
    /// work; mempool still carries the class-level feed. `Peers` mirrors the
    /// coarse ring's connect/disconnect events for the operator dashboard.
    pub fn blocks_and_mempool() -> Self {
        let mut s = HashSet::new();
        s.insert(ChannelClass::Blocks);
        s.insert(ChannelClass::Mempool);
        s.insert(ChannelClass::Peers);
        s.insert(ChannelClass::Tx);
        Self::new(s)
    }

    /// Whether `class` has a live upstream feed on this bus.
    pub fn is_live(&self, class: ChannelClass) -> bool {
        self.live_classes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&class)
    }

    /// Enable classes only after their real upstream observer is installed.
    /// Merely mounting an indexer query API does not provide an event source.
    pub fn enable_classes(&self, classes: impl IntoIterator<Item = ChannelClass>) {
        if !self.enabled {
            return;
        }
        self.live_classes
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .extend(classes);
    }

    /// The current global cursor (`0` = nothing published yet).
    pub fn latest_seq(&self) -> u64 {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.next_seq - 1
    }

    /// Register a new subscriber (initially subscribed to nothing). The socket
    /// task fills the filter as the client subscribes.
    pub fn subscribe(self: &Arc<Self>) -> BusSubscription {
        self.subscribe_with_filter(Arc::new(std::sync::RwLock::new(HashSet::new())))
    }

    /// Install an initialized filter before exposing the subscriber to publishers.
    pub(crate) fn subscribe_with_filter(
        self: &Arc<Self>,
        filter: Arc<std::sync::RwLock<HashSet<String>>>,
    ) -> BusSubscription {
        let (tx, rx) = mpsc::channel(SUB_QUEUE_CAP);
        let lagged = Arc::new(AtomicBool::new(false));
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let id = g.next_sub_id;
        g.next_sub_id += 1;
        let start_seq = g.next_seq - 1;
        g.subs.insert(
            id,
            SubEntry {
                tx,
                filter: filter.clone(),
                lagged: lagged.clone(),
            },
        );
        BusSubscription {
            bus: self.clone(),
            id,
            rx,
            filter,
            lagged,
            start_seq,
        }
    }

    /// Publish one event: assign the next global `seq`, retain it in the resume
    /// window, and fan it out to every matching subscriber under the
    /// never-block drop policy. Returns the assigned `seq`. If the u64 cursor
    /// is exhausted, drops the event and returns the last assigned cursor.
    pub fn publish(&self, body: RealtimeEventBody) -> u64 {
        self.try_publish(body).unwrap_or_else(|| self.latest_seq())
    }

    /// Publish and return only a cursor assigned to this observation. Sources
    /// retaining inverse links must not remember a rejected observation.
    pub fn try_publish(&self, body: RealtimeEventBody) -> Option<u64> {
        if !self.enabled {
            return None;
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let seq = g.next_seq;
        if let Some(journal) = &self.journal {
            if !journal.can_publish(seq) {
                if !journal.is_closed() {
                    tracing::error!("realtime boot cursor epoch exhausted; observation dropped");
                }
                return None;
            }
        }
        let Some(next_seq) = g.next_seq.checked_add(1) else {
            tracing::error!("realtime cursor exhausted; event dropped");
            return None;
        };
        g.next_seq = next_seq;
        let event = Arc::new(RealtimeEvent {
            seq,
            emitted_at_unix_ms: body.emitted_at_unix_ms,
            routes: body.routes,
            event: body.event,
            confirmed: body.confirmed,
            height: body.height,
            data: body.data,
            previous_seq: body.previous_seq,
        });
        if g.backfill.len() >= RESUME_WINDOW {
            g.backfill.pop_front();
        }
        g.backfill.push_back(Retained::new(&event));
        if let Some(journal) = &self.journal {
            journal.enqueue(event.clone());
        }

        let mut reap: Vec<u64> = Vec::new();
        for (id, sub) in g.subs.iter() {
            let matched = {
                let f = sub.filter.read().unwrap_or_else(|e| e.into_inner());
                event.matches(&f)
            };
            if !matched {
                continue;
            }
            match sub.tx.try_send(event.clone()) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    // Never block the fan-out on a slow client: drop + flag.
                    sub.lagged.store(true, Ordering::Release);
                }
                Err(mpsc::error::TrySendError::Closed(_)) => reap.push(*id),
            }
        }
        for id in reap {
            g.subs.remove(&id);
        }
        Some(seq)
    }

    /// Bounded resume backfill: events with `seq > since` matching
    /// `filter`, oldest-first, capped at `limit`. `gap = true` when `since`
    /// predates the retained window.
    pub fn backfill(&self, filter: &HashSet<String>, since: u64, limit: usize) -> BackfillPage {
        self.backfill_filtered(Some(filter), since, limit)
    }

    /// Worker catch-up must inspect every source event. A registry/filter
    /// change during a page must not skip newly selected channel observations.
    pub(crate) fn backfill_all(&self, since: u64, limit: usize) -> BackfillPage {
        self.backfill_filtered(None, since, limit)
    }

    fn backfill_filtered(
        &self,
        filter: Option<&HashSet<String>>,
        since: u64,
        limit: usize,
    ) -> BackfillPage {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let latest_seq = g.next_seq - 1;
        let mut first_missing_seq = None;
        let mut missing_through_seq = None;
        let mut expected = since.saturating_add(1);
        for event in g.backfill.iter().filter(|event| event.seq > since) {
            if event.seq != expected && first_missing_seq.is_none() {
                first_missing_seq = Some(expected);
                missing_through_seq = Some(event.seq - 1);
            }
            expected = event.seq.saturating_add(1);
        }
        if latest_seq >= expected && first_missing_seq.is_none() {
            first_missing_seq = Some(expected);
            missing_through_seq = Some(latest_seq);
        }
        let gap = first_missing_seq.is_some();
        // Overfetch by one so a page that exactly fills the limit is
        // distinguishable from one that was cut off.
        let mut events: Vec<_> = g
            .backfill
            .iter()
            .filter(|e| e.seq > since && filter.is_none_or(|filter| e.matches(filter)))
            .take(limit.saturating_add(1))
            .map(|event| Arc::new(event.to_event()))
            .collect();
        let truncated = events.len() > limit;
        if truncated {
            events.truncate(limit);
        }
        BackfillPage {
            events,
            gap,
            first_missing_seq,
            missing_through_seq,
            truncated,
            latest_seq,
            oldest_seq: g.backfill.front().map(|event| event.seq),
        }
    }

    /// Live subscriber count (diagnostics / tests).
    pub fn subscriber_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .subs
            .len()
    }
}

/// Per-IP + global live-connection limiter for `WS /api/v1/ws`. Separate
/// from the per-request token-bucket [`Governor`](crate::v1::governor): this
/// counts *concurrent open sockets*, checked pre-upgrade so an over-limit
/// upgrade gets HTTP 429 `connection_limit` before the WebSocket is accepted.
pub struct ConnLimiter {
    inner: Mutex<ConnInner>,
    max_per_ip: usize,
    global_max: usize,
}

struct ConnInner {
    per_ip: HashMap<IpAddr, usize>,
    total: usize,
}

/// RAII guard released when a socket closes: decrements the per-IP and global
/// counts on drop.
pub struct ConnGuard {
    limiter: Arc<ConnLimiter>,
    ip: IpAddr,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut g = self.limiter.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.total = g.total.saturating_sub(1);
        if let Some(n) = g.per_ip.get_mut(&self.ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                g.per_ip.remove(&self.ip);
            }
        }
    }
}

impl ConnLimiter {
    /// A limiter with the given per-IP and global ceilings (defaults: 16
    /// sockets/IP, an FD-derived global cap).
    pub fn new(max_per_ip: usize, global_max: usize) -> Self {
        ConnLimiter {
            inner: Mutex::new(ConnInner {
                per_ip: HashMap::new(),
                total: 0,
            }),
            max_per_ip,
            global_max,
        }
    }

    /// Try to admit one socket from `ip`. Returns a [`ConnGuard`] to hold for
    /// the socket's life, or `None` when a per-IP or global cap is hit.
    pub fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<ConnGuard> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.total >= self.global_max {
            return None;
        }
        let cur = g.per_ip.get(&ip).copied().unwrap_or(0);
        if cur >= self.max_per_ip {
            return None;
        }
        g.per_ip.insert(ip, cur + 1);
        g.total += 1;
        Some(ConnGuard {
            limiter: self.clone(),
            ip,
        })
    }

    /// Current total open sockets (tests).
    pub fn total(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).total
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    // ----- helpers -----

    fn keyset(keys: &[&str]) -> HashSet<String> {
        keys.iter().map(|s| s.to_string()).collect()
    }

    fn blk(seq_unix: u64) -> RealtimeEventBody {
        RealtimeEventBody::block_applied(seq_unix, format!("h{seq_unix}"), 100, 1, 10)
    }

    fn set_filter(sub: &BusSubscription, keys: &[&str]) {
        *sub.filter.write().unwrap() = keyset(keys);
    }

    // ----- happy path -----

    #[test]
    fn publish_assigns_monotonic_seq_from_one() {
        let bus = Arc::new(RealtimeBus::blocks_only());
        assert_eq!(bus.publish(blk(1)), 1);
        assert_eq!(bus.publish(blk(2)), 2);
        assert_eq!(bus.latest_seq(), 2);
    }

    #[test]
    fn restored_cursor_is_monotonic_and_reports_missing_backfill() {
        let bus = RealtimeBus::blocks_only();
        bus.advance_cursor_to(18);
        assert_eq!(bus.latest_seq(), 17);
        let replay = bus.backfill(&keyset(&["blocks"]), 10, 100);
        assert!(replay.gap);
        assert!(replay.events.is_empty());
        assert_eq!(bus.publish(blk(1)), 18);
        bus.advance_cursor_to(4);
        assert_eq!(bus.publish(blk(2)), 19);
        let replay = bus.backfill(&keyset(&["blocks"]), 17, 100);
        assert!(!replay.gap);
        assert_eq!(
            replay
                .events
                .iter()
                .map(|event| event.seq)
                .collect::<Vec<_>>(),
            vec![18, 19]
        );
    }

    #[test]
    fn a_retained_event_reads_back_as_it_was_published() {
        let bus = RealtimeBus::blocks_only();
        let mut body = blk(7);
        body.routes = vec!["blocks".into(), "address:9f\n\"\u{e9}".into()];
        body.previous_seq = Some(3);
        body.confirmed = false;
        body.data = serde_json::json!({
            "big": 9_223_372_036_854_775_807_i64, "float": 0.1, "none": null,
            "text": "a \"quoted\" \u{1f600} line\n", "list": [1, {"deep": [true, "x"]}],
        });
        let live = serde_json::to_value(RealtimeEvent {
            seq: 1,
            emitted_at_unix_ms: body.emitted_at_unix_ms,
            routes: body.routes.clone(),
            event: body.event,
            confirmed: body.confirmed,
            height: body.height,
            data: body.data.clone(),
            previous_seq: body.previous_seq,
        });
        bus.publish(body);
        let page = bus.backfill(&keyset(&["address:9f\n\"\u{e9}"]), 0, 10);
        assert_eq!(page.events.len(), 1);
        assert_eq!(
            serde_json::to_value(page.events[0].as_ref()).unwrap(),
            live.unwrap()
        );
    }

    #[test]
    fn exhausted_cursor_drops_events_without_wrapping() {
        let bus = RealtimeBus::blocks_only();
        bus.advance_cursor_to(u64::MAX - 1);
        assert_eq!(bus.publish(blk(1)), u64::MAX - 1);
        assert_eq!(bus.publish(blk(2)), u64::MAX - 1);
        assert_eq!(bus.latest_seq(), u64::MAX - 1);
        assert_eq!(
            bus.backfill(&keyset(&["blocks"]), u64::MAX - 2, 100)
                .events
                .len(),
            1
        );
    }

    #[test]
    fn blocks_and_mempool_marks_mempool_live() {
        let bus = RealtimeBus::blocks_and_mempool();
        assert!(bus.is_live(ChannelClass::Blocks));
        assert!(bus.is_live(ChannelClass::Mempool));
        assert!(bus.is_live(ChannelClass::Peers));
        assert!(bus.is_live(ChannelClass::Tx));
    }

    #[test]
    fn enabling_indexed_classes_updates_existing_bus_without_changing_cursor() {
        let bus = RealtimeBus::blocks_and_mempool();
        assert!(!bus.is_live(ChannelClass::Address));
        assert!(!bus.is_live(ChannelClass::Box));
        assert!(!bus.is_live(ChannelClass::Token));
        bus.enable_classes([
            ChannelClass::Address,
            ChannelClass::Box,
            ChannelClass::Token,
        ]);
        assert!(bus.is_live(ChannelClass::Address));
        assert!(bus.is_live(ChannelClass::Box));
        assert!(bus.is_live(ChannelClass::Token));
        assert_eq!(bus.latest_seq(), 0);
    }

    #[tokio::test]
    async fn subscriber_receives_matching_event() {
        let bus = Arc::new(RealtimeBus::blocks_only());
        let mut sub = bus.subscribe();
        set_filter(&sub, &["blocks"]);
        bus.publish(blk(7));
        let ev = sub.rx.try_recv().expect("event delivered");
        assert_eq!(ev.event, "block_applied");
        assert_eq!(ev.seq, 1);
    }

    #[tokio::test]
    async fn per_key_filtering_excludes_nonmatching() {
        let bus = Arc::new(RealtimeBus::new({
            let mut s = HashSet::new();
            s.insert(ChannelClass::Blocks);
            s.insert(ChannelClass::Address);
            s
        }));
        let mut only_addr = bus.subscribe();
        set_filter(&only_addr, &["address:9f"]);
        // A blocks event must NOT reach an address-only socket (the firehose
        // pre-filter that is the cost governor).
        bus.publish(blk(1));
        assert!(only_addr.rx.try_recv().is_err());
        // A matching box_spent addressed to 9f does reach it.
        bus.publish(RealtimeEventBody::box_spent(
            1,
            Some("address:9f".into()),
            "aa".into(),
            true,
            Some(10),
            serde_json::json!({"box_id": "aa"}),
        ));
        assert_eq!(only_addr.rx.try_recv().unwrap().event, "box_spent");
    }

    #[tokio::test]
    async fn unsubscribe_via_filter_stops_delivery() {
        let bus = Arc::new(RealtimeBus::blocks_only());
        let mut sub = bus.subscribe();
        set_filter(&sub, &["blocks"]);
        bus.publish(blk(1));
        assert!(sub.rx.try_recv().is_ok());
        set_filter(&sub, &[]); // unsubscribe
        bus.publish(blk(2));
        assert!(sub.rx.try_recv().is_err());
    }

    #[test]
    fn dropping_subscription_reaps_it() {
        let bus = Arc::new(RealtimeBus::blocks_only());
        let sub = bus.subscribe();
        assert_eq!(bus.subscriber_count(), 1);
        drop(sub);
        assert_eq!(bus.subscriber_count(), 0);
    }

    // ----- slow-consumer drop policy -----

    #[tokio::test]
    async fn slow_consumer_overflow_drops_and_flags_never_blocks() {
        let bus = Arc::new(RealtimeBus::blocks_only());
        let sub = bus.subscribe();
        set_filter(&sub, &["blocks"]);
        // Overfill the bounded queue by one; publish must return promptly for
        // every event (never blocks) and raise the lag flag once full.
        for i in 0..(SUB_QUEUE_CAP as u64 + 5) {
            bus.publish(blk(i));
        }
        assert!(sub.lagged.load(Ordering::Acquire), "lag flag raised");
        // The other subscribers are unaffected — fan-out was not stalled.
        assert_eq!(bus.latest_seq(), SUB_QUEUE_CAP as u64 + 5);
    }

    // ----- backfill / resume -----

    #[test]
    fn backfill_returns_matching_events_after_since() {
        let bus = Arc::new(RealtimeBus::blocks_only());
        for i in 0..5 {
            bus.publish(blk(i));
        }
        let page = bus.backfill(&keyset(&["blocks"]), 2, 100);
        assert!(!page.gap);
        assert_eq!(
            page.events.iter().map(|e| e.seq).collect::<Vec<_>>(),
            vec![3, 4, 5]
        );
        assert_eq!(page.latest_seq, 5);
    }

    #[test]
    fn backfill_reports_gap_when_since_fell_off_window() {
        let bus = Arc::new(RealtimeBus::blocks_only());
        // Overfill the resume window so the oldest retained seq is > 1.
        for i in 0..(RESUME_WINDOW as u64 + 10) {
            bus.publish(blk(i));
        }
        let page = bus.backfill(&keyset(&["blocks"]), 1, 100);
        assert!(page.gap, "since predates the window → gap");
    }

    #[test]
    fn backfill_since_u64_max_no_overflow_no_gap() {
        let bus = Arc::new(RealtimeBus::blocks_only());
        bus.publish(blk(0));
        // A client-supplied `since` of u64::MAX must not overflow the gap
        // check; it is ahead of everything retained, so no gap, no events.
        let page = bus.backfill(&keyset(&["blocks"]), u64::MAX, 100);
        assert!(!page.gap);
        assert!(page.events.is_empty());
    }

    // ----- connection limiter -----

    #[test]
    fn conn_limiter_enforces_per_ip_and_releases_on_drop() {
        let lim = Arc::new(ConnLimiter::new(2, 100));
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let g1 = lim.try_acquire(ip).unwrap();
        let _g2 = lim.try_acquire(ip).unwrap();
        assert!(lim.try_acquire(ip).is_none(), "3rd socket over per-IP cap");
        drop(g1);
        assert!(lim.try_acquire(ip).is_some(), "slot freed on drop");
    }

    #[test]
    fn conn_limiter_enforces_global_ceiling() {
        let lim = Arc::new(ConnLimiter::new(100, 1));
        let a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let _g = lim.try_acquire(a).unwrap();
        assert!(lim.try_acquire(b).is_none(), "global ceiling hit");
        assert_eq!(lim.total(), 1);
    }
}
