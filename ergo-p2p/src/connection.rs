//! Async TCP connection: framed message reading and writing.
//!
//! Wraps a TcpStream with message framing from `framing.rs`.
//! Provides `read_message()` and `write_message()` that handle
//! frame encoding/decoding, buffering, and checksum verification.

use std::collections::HashSet;
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::BufMut;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

use crate::block_compression;
use crate::extensions::{self, Extensions};
use crate::framing::{self, FrameError, FrameHeader, MessageFrame, HEADER_LENGTH};
use crate::handshake::Handshake;
use crate::message::{CODE_MODIFIER, CODE_P2P_EXTENSION};

/// Maximum payload size we'll accept from a peer (8MB — Modifier with ADProof reserve).
pub const MAX_PAYLOAD_SIZE: usize = 8_194_304;

/// Largest `UtxoSnapshotChunk` payload accepted while this node downloads a
/// snapshot (see [`ReadBudget::accept_large_chunks`]).
///
/// A chunk is the state tree below one of the manifest's lowest nodes, however
/// large that is. With boxes of the maximal 4 KiB a balanced subtree 11 levels
/// high serializes to about 8.8 MB, and one level more doubles it. This
/// covers 12 levels.
pub const MAX_CHUNK_PAYLOAD_SIZE: usize = 18 * 1024 * 1024;

/// Read buffer size for TCP — also the ceiling on how far a socket read
/// may run past the framing header a reader asked for. See
/// [`Connection::read_frame_header`].
pub const READ_BUF_SIZE: usize = 65_536;

/// How long a frame body may make NO progress before the peer is judged
/// stalled.
///
/// This is a no-progress deadline, not a total one: it restarts on every
/// byte received, so an honest peer trickling an 8 MB block over minutes
/// stays connected while a peer that declares a body and then goes
/// silent is dropped. Without it, a declared-but-unsent body would hold
/// its reader — and whatever budget it has been admitted — until the
/// 600 s inactivity sweep.
pub const BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a peer has to produce the FIRST byte of a body after its
/// header is complete.
///
/// Deliberately much shorter than [`BODY_IDLE_TIMEOUT`]. A header costs
/// 9 bytes and, for a frame too large to read in one go, claims a
/// [`ReadBudget`] slot — so the cheapest attack on the slot pool is to
/// send headers and nothing else. Holding a slot for 30 s on the
/// strength of 9 bytes is far too generous; a peer that has just
/// announced a frame is already sending it, so 5 s is ample for an
/// honest one. Once any body byte arrives the per-progress
/// [`BODY_IDLE_TIMEOUT`] takes over and slow senders are safe.
pub const FIRST_BODY_TIMEOUT: Duration = Duration::from_secs(5);

/// Wire bytes ONE reader may hold while it is still waiting for more of
/// its frame: the whole frame plus the read it has in flight.
pub const PER_READER_MAX: usize = framing::wire_len(MAX_PAYLOAD_SIZE) + READ_BUF_SIZE;

/// Read-side admission control: the shared byte budget, plus the slot
/// pool that makes waiting on it deadlock-free.
///
/// # Why a slot pool
///
/// Charging for bytes as they arrive means a reader of a large frame
/// holds permits for what it has taken in and then waits for permits to
/// take in more — hold-and-wait. Left unbounded that deadlocks: enough
/// concurrent readers of maximal frames (33 of them against a 256 MiB
/// budget, an attacker's connections or plain IBD) split the budget
/// between them, every reader parks needing one more chunk, nothing is
/// enqueued, so no payload is ever dropped and no permit ever comes
/// back. All P2P reading stops, permanently.
///
/// The slot pool removes the cycle by bounding the readers that may
/// hold-and-wait to `Self::slots` = budget / [`PER_READER_MAX`], so
/// their combined worst case still fits the budget and they can always
/// finish. The rules that make that argument sound:
///
/// 1. **A slot is taken before any byte permit, never after.** A reader
///    waits for a slot holding nothing, then waits for bytes holding a
///    slot — one direction only, so there is no cycle.
/// 2. **Any frame that can need a second charge takes a slot.** A plain frame
///    within a single [`READ_BUF_SIZE`] chunk is charged once, up front,
///    and never tops up, so it never waits while holding. Header and
///    transaction gossip therefore never queues behind block bodies. A
///    compressed frame needs a second charge for its decoded bytes even
///    if the wire bytes fit one read. Both together fit in one slot.
/// 3. **Every other holder releases without needing the budget**: an
///    enqueued payload drains through the action loop, and a reader
///    stuck mid-frame is cut loose by [`BODY_IDLE_TIMEOUT`]. So a
///    slot-holder's wait is always finite even when non-slot holders
///    have transiently taken more than the arithmetic reserves for them.
///    A snapshot chunk above [`MAX_PAYLOAD_SIZE`] takes as many slots, all at
///    once, as cover it, so the arithmetic holds for it as well.
/// 4. **One slot holder per remote address.** A single address cannot hold two
///    slots at once, so occupying the pool costs an attacker one
///    distinct address per slot — across at least ⌈slots/3⌉ different
///    /16s, given the per-subnet connection limit. An honest peer
///    streams one frame at a time and never meets this cap.
#[derive(Clone)]
pub struct ReadBudget {
    bytes: Arc<Semaphore>,
    slots: Arc<Semaphore>,
    /// Remote addresses currently holding a slot, and the wakeup for
    /// readers queued behind one. A `HashSet` guarded by a plain mutex:
    /// the critical section is an insert or a remove, never an await.
    ip_slots: Arc<Mutex<HashSet<IpAddr>>>,
    ip_notify: Arc<Notify>,
    capacity: usize,
    /// Slots the pool was built with.
    slot_count: usize,
    /// Whether snapshot chunks above [`MAX_PAYLOAD_SIZE`] are accepted.
    large_chunks: Arc<AtomicBool>,
    /// Whether the one-slot-per-address cap applies. Always true in
    /// production; tests that need many concurrent slot-holders turn it
    /// off, since every loopback connection shares one address.
    per_address_cap: bool,
}

impl ReadBudget {
    /// Build a budget of `budget_bytes`, with the slot count that keeps
    /// hold-and-wait readers collectively inside it.
    ///
    /// # Panics
    ///
    /// If `budget_bytes` cannot cover a single maximal frame. A budget
    /// that small has no valid slot count: the final charge for a
    /// maximal frame would exceed the semaphore's total permits and park
    /// forever. Production runs 256 MiB against a 8.26 MB
    /// [`PER_READER_MAX`].
    pub fn new(budget_bytes: usize) -> Self {
        assert!(
            budget_bytes >= PER_READER_MAX,
            "read budget of {budget_bytes} B cannot admit one maximal frame ({PER_READER_MAX} B)"
        );
        Self::with_slots(budget_bytes, budget_bytes / PER_READER_MAX, true)
    }

    /// A budget for exercising the SLOT pool on its own: the
    /// per-address cap is off, because every loopback connection shares
    /// one address and would otherwise serialise the readers and hide
    /// what the pool does. `slots: None` removes the pool as well —
    /// the state this branch's deadlock lived in — so a negative control
    /// can prove the workload still deadlocks without it. Never built by
    /// production code.
    #[cfg(test)]
    pub fn for_slot_contention_test(budget_bytes: usize, slots: Option<usize>) -> Self {
        Self::with_slots(budget_bytes, slots.unwrap_or(Semaphore::MAX_PERMITS), false)
    }

    fn with_slots(budget_bytes: usize, slots: usize, per_address_cap: bool) -> Self {
        Self {
            bytes: Arc::new(Semaphore::new(budget_bytes)),
            slots: Arc::new(Semaphore::new(slots)),
            ip_slots: Arc::new(Mutex::new(HashSet::new())),
            ip_notify: Arc::new(Notify::new()),
            capacity: budget_bytes,
            slot_count: slots,
            large_chunks: Arc::new(AtomicBool::new(false)),
            per_address_cap,
        }
    }

    /// Accept or refuse snapshot chunks above [`MAX_PAYLOAD_SIZE`], up to
    /// [`MAX_CHUNK_PAYLOAD_SIZE`]. Only a node that is downloading a snapshot
    /// has a use for them, so they are refused by default. Applies to every
    /// connection that shares this budget.
    pub fn accept_large_chunks(&self, accept: bool) {
        self.large_chunks.store(accept, Ordering::Relaxed);
    }

    /// Whether large snapshot chunks are accepted now.
    pub fn accepts_large_chunks(&self) -> bool {
        self.large_chunks.load(Ordering::Relaxed)
    }

    /// The byte semaphore, for callers that settle their own permits.
    pub fn bytes(&self) -> &Arc<Semaphore> {
        &self.bytes
    }

    /// Total bytes this budget can ever grant.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Hold-and-wait reader slots not currently in use.
    pub fn slots_available(&self) -> usize {
        self.slots.available_permits()
    }

    /// Claim `ip`'s single slot entitlement, waiting — holding nothing —
    /// until any earlier large frame from the same address finishes.
    async fn claim_ip(&self, ip: IpAddr) -> IpClaim {
        let ip = crate::peer::canonical_ip(ip);
        loop {
            // Register for the wakeup BEFORE looking, or a release
            // between the check and the wait would be missed.
            let notified = self.ip_notify.notified();
            if self.lock_ips().insert(ip) {
                return IpClaim {
                    ip,
                    ip_slots: Arc::clone(&self.ip_slots),
                    ip_notify: Arc::clone(&self.ip_notify),
                };
            }
            notified.await;
        }
    }

    fn lock_ips(&self) -> std::sync::MutexGuard<'_, HashSet<IpAddr>> {
        // The guarded section cannot panic, so poisoning is unreachable;
        // recovering rather than propagating keeps a poisoned lock from
        // taking the whole P2P stack down if that ever changes.
        self.ip_slots.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// One address's claim on the slot pool, released on drop — including
/// when its connection discards the frame or closes.
struct IpClaim {
    ip: IpAddr,
    ip_slots: Arc<Mutex<HashSet<IpAddr>>>,
    ip_notify: Arc<Notify>,
}

impl Drop for IpClaim {
    fn drop(&mut self) {
        self.ip_slots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.ip);
        self.ip_notify.notify_waiters();
    }
}

/// Admission belongs to the buffered frame, rather than to an individual
/// read future. `select!` may cancel and resume that future while the
/// connection still owns the bytes and must keep their permits and slot.
#[derive(Default)]
struct FrameAdmission {
    budget: Option<Arc<Semaphore>>,
    bytes: Option<OwnedSemaphorePermit>,
    slot: Option<OwnedSemaphorePermit>,
    claim: Option<IpClaim>,
    waiting_since: Option<tokio::time::Instant>,
    progress_counted: usize,
}

/// A complete, checksum-verified frame. Keep the reader slot until the
/// decoded allocation has also been admitted. Separating this step from
/// socket reads lets a peer task select on outbound work without cancelling
/// a decode after it already consumed the frame.
pub struct AdmittedFrame {
    frame: MessageFrame,
    admission: FrameAdmission,
}

impl AdmittedFrame {
    /// Framed bytes as received, before any decoding.
    pub fn wire_len(&self) -> usize {
        framing::wire_len(self.frame.payload.len())
    }

    /// Return a standard message with permits covering at least its payload
    /// (or none for a plain message entirely buffered in the header read).
    pub async fn into_message(
        self,
    ) -> Result<(MessageFrame, Option<OwnedSemaphorePermit>), ConnectionError> {
        let Self {
            frame,
            mut admission,
        } = self;
        if frame.code != CODE_P2P_EXTENSION || !frame.payload.starts_with(&block_compression::V1) {
            return Ok((frame, admission.bytes));
        }

        let len = block_compression::decoded_len(&frame.payload)
            .ok_or(ConnectionError::InvalidCompressedModifier)?;
        // The read already paid for the input unless it was entirely
        // buffered at header time. Charge both before allocating output.
        const _: () = assert!(
            framing::wire_len(block_compression::MAX_ENCODED)
                + block_compression::MAX_DECODED
                + READ_BUF_SIZE
                <= PER_READER_MAX
        );
        let bytes = admission.budget.take().expect("metered reader");
        let charge = len
            + if admission.bytes.is_none() {
                frame.payload.len()
            } else {
                0
            };
        let mut output = bytes
            .acquire_many_owned(charge as u32)
            .await
            .map_err(|_| ConnectionError::BudgetClosed)?;
        let input = admission.bytes.take();
        drop(admission);

        // One job per peer, two process-wide. A detached blocking job
        // retains the CPU slot and both allocations' permits until it exits.
        static DECODERS: Semaphore = Semaphore::const_new(block_compression::WORKERS_PER_DIRECTION);
        let worker = DECODERS.acquire().await.expect("static semaphore");
        tokio::task::spawn_blocking(move || {
            let _worker = worker;
            let _input = input;
            let payload = block_compression::decode(&frame.payload)
                .ok_or(ConnectionError::InvalidCompressedModifier)?;
            drop(frame);
            if output.num_permits() > len {
                drop(output.split(output.num_permits() - len));
            }
            Ok((
                MessageFrame {
                    code: CODE_MODIFIER,
                    payload,
                },
                Some(output),
            ))
        })
        .await
        .map_err(io::Error::other)?
    }
}

/// A framed P2P connection over TCP.
pub struct Connection {
    stream: TcpStream,
    magic: [u8; 4],
    /// The unread suffix starts at read_pos. Release the whole allocation
    /// when the peer goes quiet between frames.
    read_buf: Vec<u8>,
    read_pos: usize,
    body_idle_timeout: Duration,
    first_body_timeout: Duration,
    /// Absolute deadline for the frame being received, kept ACROSS reads.
    ///
    /// A read is a `select!` branch in the peer task, so an outbound
    /// message cancels it mid-frame. Re-arming the deadline on each call
    /// would restart the clock every time that happened, and a node that
    /// talks to a peer regularly would never accumulate enough silence to
    /// notice it had stopped sending — a stalled peer could hold a slot
    /// and its permits indefinitely. Holding the deadline here instead
    /// means a cancelled read RESUMES it. Cleared on progress, and when
    /// the frame completes or fails.
    frame_deadline: Option<tokio::time::Instant>,
    /// Remote address, resolved once at construction: the key for the
    /// per-address slot cap. `None` only if the socket was already gone,
    /// in which case the next read fails anyway.
    peer_ip: Option<IpAddr>,
    admission: FrameAdmission,
    /// Counts bytes as they arrive, those of an unfinished frame included.
    received: Option<Arc<AtomicU64>>,
    progress: Option<Arc<AtomicU64>>,
    extensions: Extensions,
}

/// Failures produced by [`Connection::read_message`] /
/// [`Connection::write_message`].
#[derive(Debug, thiserror::Error)]
pub enum ConnectionError {
    /// Underlying TCP I/O error.
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    /// Frame decoding rejected the bytes.
    #[error("frame error: {0}")]
    Frame(#[from] FrameError),
    /// Peer closed the TCP stream cleanly (read returned 0 bytes).
    #[error("connection closed by peer")]
    Closed,
    /// Frame's declared payload length exceeded the limit for its code.
    #[error("payload too large: {0} bytes (max {MAX_PAYLOAD_SIZE}, or {MAX_CHUNK_PAYLOAD_SIZE} for a snapshot chunk during a snapshot download)")]
    PayloadTooLarge(usize),
    /// Peer started a frame and then stopped sending: no further byte of
    /// it arrived before the deadline that applied.
    #[error("frame stalled: {got} of {want} bytes, no progress for {after:?}")]
    FrameStalled {
        /// Wire bytes of this frame received so far.
        got: usize,
        /// Wire bytes the frame's header declared.
        want: usize,
        /// The deadline that actually fired — [`FIRST_BODY_TIMEOUT`]
        /// while a body has yet to start, [`BODY_IDLE_TIMEOUT`] once it
        /// has (or whatever a test injected). Reported rather than
        /// assumed, so an operator log names the rule that fired.
        after: Duration,
    },
    /// The read-side byte budget was closed — the node is shutting down.
    #[error("event byte budget closed")]
    BudgetClosed,
    /// An unnegotiated code is a protocol mismatch. Close without scoring.
    #[error("unnegotiated P2P extension")]
    UnnegotiatedExtension,
    /// Malformed or oversized control envelope.
    #[error("invalid P2P extension envelope")]
    InvalidExtension,
    /// An invalid envelope on a connection that agreed to compression.
    #[error("invalid compressed modifier")]
    InvalidCompressedModifier,
}

// Grow geometrically only when the next admitted read no longer fits.
// In particular, a one-byte read must not resize an already roomy buffer.
fn reserve_body(buf: &mut Vec<u8>, chunk: usize, want: usize) {
    let needed = buf.len().saturating_add(chunk);
    if needed > buf.capacity() {
        // Keep the existing wire and admission bounds, even for a peer
        // that sends a large frame's header and nothing else.
        let target = want.min(needed.saturating_mul(2));
        buf.reserve_exact(target - buf.len());
    }
}

impl Connection {
    /// Wrap a TcpStream for P2P communication.
    pub fn new(stream: TcpStream, magic: [u8; 4]) -> Self {
        Self::with_buf(stream, magic, Vec::new())
    }

    /// Wrap a TcpStream with pre-existing buffered data.
    /// Used after handshake when the initial read may contain both the
    /// handshake response AND subsequent framed messages.
    pub fn new_with_buffer(stream: TcpStream, magic: [u8; 4], initial_data: Vec<u8>) -> Self {
        Self::with_buf(stream, magic, initial_data)
    }

    /// The two handshakes exchanged on this socket are the only source
    /// of negotiated capabilities. A fresh connection starts with none.
    pub fn after_handshake(
        stream: TcpStream,
        magic: [u8; 4],
        initial_data: Vec<u8>,
        local: &Handshake,
        remote: &Handshake,
    ) -> Self {
        let mut conn = Self::with_buf(stream, magic, initial_data);
        conn.extensions = Extensions::negotiated(local, remote);
        conn
    }

    /// Whether both ends of this connection offered block compression v1.
    pub fn block_compression(&self) -> bool {
        self.extensions.block_compression
    }

    /// Exact pair intersection for this socket.
    pub fn extensions(&self) -> Extensions {
        self.extensions
    }

    /// Track progress on modifier replies separately from raw byte totals.
    pub fn count_progress(&mut self, counter: Arc<AtomicU64>) {
        self.progress = Some(counter);
    }

    fn with_buf(stream: TcpStream, magic: [u8; 4], read_buf: Vec<u8>) -> Self {
        let peer_ip = stream.peer_addr().ok().map(|addr| addr.ip());
        Self {
            stream,
            magic,
            read_buf,
            read_pos: 0,
            body_idle_timeout: BODY_IDLE_TIMEOUT,
            first_body_timeout: FIRST_BODY_TIMEOUT,
            frame_deadline: None,
            peer_ip,
            admission: FrameAdmission::default(),
            received: None,
            progress: None,
            extensions: Extensions::default(),
        }
    }

    /// Count the bytes read from the socket in `counter`, starting with those
    /// already buffered.
    pub fn count_received(&mut self, counter: Arc<AtomicU64>) {
        counter.fetch_add(self.buffered_bytes() as u64, Ordering::Relaxed);
        self.received = Some(counter);
    }

    /// Override the no-progress deadline for frame bodies. Production
    /// runs the [`BODY_IDLE_TIMEOUT`] default; tests that need to observe
    /// the deadline firing shorten it.
    pub fn with_body_idle_timeout(mut self, timeout: Duration) -> Self {
        self.body_idle_timeout = timeout;
        self
    }

    /// Override the deadline for the first byte of a body. Production
    /// runs the [`FIRST_BODY_TIMEOUT`] default; tests that need to watch
    /// a header-only staller lose its slot shorten it.
    pub fn with_first_body_timeout(mut self, timeout: Duration) -> Self {
        self.first_body_timeout = timeout;
        self
    }

    /// Read one complete message frame from the connection.
    ///
    /// Blocks (async) until a full frame is available. Returns the frame's
    /// wire code and payload, including any negotiated envelope. Only the
    /// metered path decompresses replies, after admitting the output.
    ///
    /// Equivalent to [`read_frame_header`](Self::read_frame_header)
    /// followed by [`read_frame_body`](Self::read_frame_body). A caller
    /// that meters read-side bytes (issue #280) uses
    /// [`read_frame_body_metered`](Self::read_frame_body_metered) for the
    /// second phase.
    pub async fn read_message(&mut self) -> Result<MessageFrame, ConnectionError> {
        self.read_frame_header().await?;
        self.read_frame_body().await
    }

    /// Header phase: read until the next frame's [`HEADER_LENGTH`]-byte
    /// framing header is buffered, then parse and size-check it.
    ///
    /// The header is *peeked*, not consumed: the bytes stay in the read
    /// buffer for the body phase, and calling this again re-parses the
    /// same header. That makes the two phases safe to abandon between
    /// calls (a `select!` branch that loses the race, an admission that
    /// is cancelled) without losing framing position.
    ///
    /// Returning here is the point at which a caller learns `payload_len`
    /// before committing to receive it. A socket read that lands in this
    /// phase runs only while fewer than [`HEADER_LENGTH`] bytes are
    /// buffered and is capped at [`READ_BUF_SIZE`], so at most
    /// `READ_BUF_SIZE + HEADER_LENGTH - 1` bytes can be buffered ahead of
    /// that point — a bounded overshoot that keeps small pipelined frames
    /// at one syscall each, against the megabytes the body phase would
    /// otherwise accept in one go.
    pub async fn read_frame_header(&mut self) -> Result<FrameHeader, ConnectionError> {
        loop {
            match framing::parse_frame_header(&self.magic, &self.read_buf[self.read_pos..]) {
                Ok(Some(header)) => {
                    if header.code == CODE_P2P_EXTENSION {
                        let cap = self.extensions.max_payload();
                        if cap == 0 {
                            self.discard_frame();
                            return Err(ConnectionError::UnnegotiatedExtension);
                        }
                        if !(2..=cap).contains(&header.payload_len) {
                            self.discard_frame();
                            return Err(ConnectionError::InvalidExtension);
                        }
                    }
                    // Reject an oversized declaration before the body is
                    // admitted, allocated, or read.
                    // Whether a large snapshot chunk is welcome now is
                    // decided in the body phase, which has the budget.
                    let max = if header.code == crate::message::CODE_UTXO_CHUNK {
                        MAX_CHUNK_PAYLOAD_SIZE
                    } else {
                        MAX_PAYLOAD_SIZE
                    };
                    if header.payload_len > max {
                        self.discard_frame();
                        return Err(ConnectionError::PayloadTooLarge(header.payload_len));
                    }
                    return Ok(header);
                }
                Ok(None) => {
                    self.compact();
                    let got = self.read_buf.len();
                    if got == 0 {
                        // Between frames. A quiet peer is not a stalled
                        // one — Ergo peers legitimately go minutes
                        // without sending — so this wait is untimed and
                        // left to the 600 s inactivity sweep.
                        self.fill(READ_BUF_SIZE).await?;
                    } else {
                        // A frame has started. Silence now is a stall,
                        // on the same per-progress deadline as the body.
                        let total = self.body_idle_timeout;
                        self.fill_before_deadline(READ_BUF_SIZE, total, got, HEADER_LENGTH)
                            .await?;
                    }
                }
                Err(e) => {
                    // Protocol error — clear buffer and return error
                    self.discard_frame();
                    return Err(ConnectionError::Frame(e));
                }
            }
        }
    }

    /// Body phase with no admission control — the plain read path used by
    /// `read_message` and by callers that do not meter read-side bytes.
    pub async fn read_frame_body(&mut self) -> Result<MessageFrame, ConnectionError> {
        Ok(self.read_body(None).await?.frame)
    }

    /// Body phase that charges a shared byte budget for the bytes it
    /// accepts, returning the frame together with the permits taken
    /// (issue #280).
    ///
    /// Permits for each socket read are acquired BEFORE that read
    /// happens, so the budget is only ever held by bytes that exist or
    /// are about to. When it is exhausted the reader parks with the body
    /// still in the sender's socket: reads stop, kernel buffers fill, and
    /// the TCP window closes on the sender.
    ///
    /// Charging per read rather than for the length the header declared
    /// is what keeps this safe under attack. A peer that declares 8 MB
    /// and then goes silent holds ONE read chunk of budget, not 8 MB, so
    /// 13 wire bytes cannot reserve a thirty-second of the whole node's
    /// budget; [`BODY_IDLE_TIMEOUT`] then takes even that chunk back.
    /// Waiting on the budget is backpressure, not peer inactivity, and
    /// does not count against that deadline.
    ///
    /// Multi-read and compressed frames take a [`ReadBudget`] slot before
    /// the first byte permit. A plain reply returns its read permits (none
    /// when fully buffered at header time). A compressed reply returns its
    /// original code and bytes with an exact decoded-size charge.
    ///
    /// When racing a write, select on [`Self::read_admitted_frame`] instead.
    /// Dropping this combined future during decode discards a consumed frame.
    ///
    /// The buffer grows the same way the budget is charged: never past
    /// what the frame needs, and never more than about twice what has
    /// been admitted, so a bare header cannot make the node reserve 8 MB.
    /// On completion the buffer is released, or cut back to
    /// [`READ_BUF_SIZE`] when it holds the start of the next frame.
    pub async fn read_frame_body_metered(
        &mut self,
        budget: &ReadBudget,
    ) -> Result<(MessageFrame, Option<OwnedSemaphorePermit>), ConnectionError> {
        self.read_admitted_frame(budget).await?.into_message().await
    }

    /// Cancel-safe part of a metered read. Finish the returned frame
    /// outside the read/write select so that an outbound write cannot
    /// lose a received message, or start its decompression twice.
    pub async fn read_admitted_frame(
        &mut self,
        budget: &ReadBudget,
    ) -> Result<AdmittedFrame, ConnectionError> {
        self.read_body(Some(budget)).await
    }

    /// Peek the negotiated pair and operation before any large body read.
    /// These bytes stay in the wire buffer across cancellation. Even when
    /// fragmented this phase only needs six bytes past the normal header
    /// for the checksum and pair, then at most one more for the operation.
    async fn extension_prefix(&mut self, len: usize) -> Result<[u8; 2], ConnectionError> {
        const OFFSET: usize = HEADER_LENGTH + framing::CHECKSUM_LENGTH;
        let want = framing::wire_len(len);
        loop {
            let got = self.buffered_bytes();
            if got >= OFFSET + 2 {
                let start = self.read_pos + OFFSET;
                let pair = [self.read_buf[start], self.read_buf[start + 1]];
                if !self.extensions.supports(pair) {
                    return Err(ConnectionError::UnnegotiatedExtension);
                }
                if len < 3 {
                    return Err(ConnectionError::InvalidExtension);
                }
                if got >= OFFSET + 3 {
                    if !extensions::valid_length(pair, self.read_buf[start + 2], len) {
                        return Err(ConnectionError::InvalidExtension);
                    }
                    return Ok(pair);
                }
            }
            self.compact();
            let timeout = if got == HEADER_LENGTH {
                self.first_body_timeout
            } else {
                self.body_idle_timeout
            };
            self.fill_before_deadline(want.min(OFFSET + 3) - got, timeout, got, want)
                .await?;
        }
    }

    async fn read_body(
        &mut self,
        budget: Option<&ReadBudget>,
    ) -> Result<AdmittedFrame, ConnectionError> {
        // Idempotent: the caller has normally peeked this already. Doing
        // it here means the frame's size is known ONCE, before any
        // admission decision, and the body loop never re-parses.
        let header = self.read_frame_header().await?;
        let want = framing::wire_len(header.payload_len);
        let compressed = if header.code == CODE_P2P_EXTENSION {
            match self.extension_prefix(header.payload_len).await {
                Ok(pair) => pair == block_compression::V1,
                Err(e) => {
                    self.discard_frame();
                    return Err(e);
                }
            }
        } else {
            false
        };
        // Checked before the frame is admitted only, so that a chunk already
        // on its way is not cut off when the download ends.
        if header.payload_len > MAX_PAYLOAD_SIZE
            && self.admission.slot.is_none()
            && !budget.is_some_and(ReadBudget::accepts_large_chunks)
        {
            self.discard_frame();
            return Err(ConnectionError::PayloadTooLarge(header.payload_len));
        }

        // Take a slot before any bytes for frames that can need a second
        // charge, whether for another read or for decompression. Small
        // plain frames still bypass the slot pool.
        //
        // The waits are strictly ordered — address claim, then slot, then
        // bytes — and nothing ever waits in the other direction, so the
        // three cannot form a cycle.
        if let Some(budget) = budget {
            if let Some(previous) = &self.admission.budget {
                if !Arc::ptr_eq(previous, &budget.bytes) {
                    self.discard_frame();
                    return Err(ConnectionError::Io(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "a buffered frame cannot change its read budget",
                    )));
                }
            } else {
                self.admission.budget = Some(budget.bytes.clone());
            }
            if (want > READ_BUF_SIZE || compressed) && self.admission.slot.is_none() {
                self.begin_internal_wait();
                if budget.per_address_cap && self.admission.claim.is_none() {
                    if let Some(ip) = self.peer_ip {
                        self.admission.claim = Some(budget.claim_ip(ip).await);
                    }
                }
                let slots = (want + READ_BUF_SIZE)
                    .div_ceil(PER_READER_MAX)
                    .min(budget.slot_count)
                    .max(1) as u32;
                let slot = match Arc::clone(&budget.slots).acquire_many_owned(slots).await {
                    Ok(slot) => slot,
                    Err(_) => {
                        self.discard_frame();
                        return Err(ConnectionError::BudgetClosed);
                    }
                };
                self.admission.slot = Some(slot);
                self.finish_internal_wait();
            }
        } else if self.admission.budget.is_some() {
            self.discard_frame();
            return Err(ConnectionError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a buffered metered frame must resume with its read budget",
            )));
        }

        loop {
            // A read may include the next frame, and a cancelled body can
            // be polled again. Count this frame's modifier bytes just once.
            if header.code == CODE_MODIFIER || compressed {
                if let Some(counter) = &self.progress {
                    let here = want.min(self.buffered_bytes());
                    let previous = std::mem::replace(&mut self.admission.progress_counted, here);
                    counter.fetch_add((here - previous) as u64, Ordering::Relaxed);
                }
            }
            match framing::verified_payload(header, &self.read_buf[self.read_pos..]) {
                Ok(Some(payload)) => {
                    let payload = if want > READ_BUF_SIZE
                        && self.read_pos == 0
                        && self.read_buf.len() == want
                    {
                        // The admitted allocation contains exactly this frame.
                        // Move the body down over the prefix and return its
                        // storage instead of allocating a second large buffer.
                        let len = payload.len();
                        let mut body = std::mem::take(&mut self.read_buf);
                        body.copy_within(want - len.., 0);
                        body.truncate(len);
                        body.shrink_to_fit();
                        body
                    } else {
                        let body = payload.to_vec();
                        self.read_pos += want;
                        if self.buffered_bytes() == 0 {
                            self.read_buf = Vec::new();
                            self.read_pos = 0;
                        } else if self.read_buf.capacity() > READ_BUF_SIZE
                            && self.buffered_bytes() <= READ_BUF_SIZE
                        {
                            self.compact();
                            self.read_buf.shrink_to(READ_BUF_SIZE);
                        }
                        body
                    };
                    let frame = MessageFrame {
                        code: header.code,
                        payload,
                    };
                    // This frame is done; the next one arms its own.
                    self.frame_deadline = None;
                    return Ok(AdmittedFrame {
                        frame,
                        admission: std::mem::take(&mut self.admission),
                    });
                }
                Ok(None) => {
                    self.compact();
                    let got = self.read_buf.len();
                    // The frame is known incomplete here, so `want`
                    // exceeds what is buffered; the clamp only keeps a
                    // zero-length read — which reads as EOF — out of
                    // `fill`.
                    let chunk = want.saturating_sub(got).clamp(1, READ_BUF_SIZE);

                    // Pay for every wire byte of this frame we hold, plus
                    // the read about to happen. Charging what is HELD —
                    // rather than a fresh chunk per iteration — stops a
                    // peer making many short reads from accumulating
                    // permits far beyond what it has sent. Including the
                    // bytes the header phase had already buffered is what
                    // lets the caller settle by releasing only, never by
                    // acquiring more while it holds permits.
                    if let Some(budget) = budget {
                        let owed = got + chunk;
                        let paid = self.admission.bytes.as_ref().map_or(0, |p| p.num_permits());
                        if owed > paid {
                            // The shortfall never exceeds one chunk plus
                            // the header-phase overshoot, so the cast
                            // cannot truncate.
                            self.begin_internal_wait();
                            let permit = match Arc::clone(&budget.bytes)
                                .acquire_many_owned((owed - paid) as u32)
                                .await
                            {
                                Ok(permit) => permit,
                                Err(_) => {
                                    self.discard_frame();
                                    return Err(ConnectionError::BudgetClosed);
                                }
                            };
                            self.finish_internal_wait();
                            match &mut self.admission.bytes {
                                Some(existing) => existing.merge(permit),
                                None => self.admission.bytes = Some(permit),
                            }
                        }
                    }

                    reserve_body(&mut self.read_buf, chunk, want);

                    // Per-progress: the deadline restarts on every byte a
                    // slow-but-honest peer delivers. Until the first body
                    // byte lands the peer is on the short leash, so a bare
                    // header cannot hold a slot for the full no-progress
                    // deadline. Read from the BUFFER rather than a local
                    // flag, so a read cancelled mid-frame resumes on the
                    // right one instead of demoting a peer that has
                    // already delivered body bytes back to the short leash.
                    let total = if got > HEADER_LENGTH {
                        self.body_idle_timeout
                    } else {
                        self.first_body_timeout
                    };
                    if let Err(error) = self.fill_before_deadline(chunk, total, got, want).await {
                        self.discard_frame();
                        return Err(error);
                    }
                }
                Err(e) => {
                    // Protocol error — clear buffer and return error
                    self.discard_frame();
                    return Err(ConnectionError::Frame(e));
                }
            }
        }
    }

    // One TCP read can contain many complete frames. Only move its suffix
    // when we need to append bytes or shrink a larger buffer.
    fn compact(&mut self) {
        if self.read_pos != 0 {
            self.read_buf.drain(..self.read_pos);
            self.read_pos = 0;
        }
    }

    fn discard_frame(&mut self) {
        self.read_buf = Vec::new();
        self.read_pos = 0;
        self.frame_deadline = None;
        self.admission = FrameAdmission::default();
    }

    fn begin_internal_wait(&mut self) {
        self.admission
            .waiting_since
            .get_or_insert_with(tokio::time::Instant::now);
    }

    fn finish_internal_wait(&mut self) {
        if let Some(started) = self.admission.waiting_since.take() {
            self.credit_internal_wait(started.elapsed());
        }
    }

    /// Wait for one socket read of at most `limit` bytes, under the
    /// deadline for the frame in progress.
    ///
    /// The deadline is armed once per stall window and RESUMED by later
    /// calls, so cancelling a read cannot buy a silent peer more time.
    /// Progress clears it; the next wait arms a fresh one.
    async fn fill_before_deadline(
        &mut self,
        limit: usize,
        total: Duration,
        got: usize,
        want: usize,
    ) -> Result<(), ConnectionError> {
        let deadline = *self
            .frame_deadline
            .get_or_insert_with(|| tokio::time::Instant::now() + total);
        match tokio::time::timeout_at(deadline, self.fill(limit)).await {
            Err(_) => {
                self.frame_deadline = None;
                Err(ConnectionError::FrameStalled {
                    got,
                    want,
                    after: total,
                })
            }
            Ok(result) => {
                // Progress (or a hard error) ends this stall window.
                self.frame_deadline = None;
                result
            }
        }
    }

    /// Push an armed deadline out by `waited`.
    ///
    /// Time spent waiting on our OWN admission control — the byte budget,
    /// a slot, an address claim — is backpressure, not peer silence, and
    /// must not be charged to the peer. It only needs crediting when a
    /// deadline is already armed, which happens when an earlier read of
    /// this frame was cancelled.
    fn credit_internal_wait(&mut self, waited: Duration) {
        if let Some(deadline) = self.frame_deadline.as_mut() {
            *deadline += waited;
        }
    }

    /// Append one socket read of at most `limit` bytes to the read
    /// buffer. A read of 0 bytes is a clean peer close. A cancelled read
    /// has appended nothing.
    async fn fill(&mut self, limit: usize) -> Result<(), ConnectionError> {
        let cap = limit.clamp(1, READ_BUF_SIZE);
        // Between frames, space is taken once there is something to read.
        while self.read_buf.is_empty() {
            self.stream.readable().await?;
            self.read_buf = Vec::with_capacity(cap);
            match self
                .stream
                .try_read_buf(&mut (&mut self.read_buf).limit(cap))
            {
                Ok(n) => return self.count_read(n),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.read_buf = Vec::new();
                }
                Err(error) => return Err(error.into()),
            }
        }
        self.read_buf.reserve_exact(cap);
        let mut room = (&mut self.read_buf).limit(cap);
        let n = self.stream.read_buf(&mut room).await?;
        self.count_read(n)
    }

    fn count_read(&self, n: usize) -> Result<(), ConnectionError> {
        if n == 0 {
            return Err(ConnectionError::Closed);
        }
        if let Some(received) = &self.received {
            received.fetch_add(n as u64, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Bytes accepted from the socket but not yet consumed as a frame —
    /// this connection's share of read-side accumulation.
    pub fn buffered_bytes(&self) -> usize {
        self.read_buf.len() - self.read_pos
    }

    /// Write a message frame to the connection.
    pub async fn write_message(&mut self, frame: &MessageFrame) -> Result<(), ConnectionError> {
        // A contiguous send costs less than a vectored write on small
        // messages. Avoid a second payload-sized allocation for bulk data.
        const BULK: usize = 16 * 1024;
        if (1..BULK).contains(&frame.payload.len()) {
            let bytes = framing::serialize_frame(&self.magic, frame);
            self.stream.write_all(&bytes).await?;
            return Ok(());
        }
        let mut buf = [0; HEADER_LENGTH + framing::CHECKSUM_LENGTH];
        let (header, payload) = framing::wire_parts(&self.magic, frame, &mut buf);
        if payload.is_empty() {
            self.stream.write_all(header).await?;
        } else {
            // Tokio advances the chain across short vectored writes,
            // including a write that only sent part of the header.
            let mut wire = bytes::Buf::chain(header, payload);
            self.stream.write_all_buf(&mut wire).await?;
        }
        Ok(())
    }

    /// Write a message with a specific code and payload.
    pub async fn send(&mut self, code: u8, payload: Vec<u8>) -> Result<(), ConnectionError> {
        self.write_message(&MessageFrame { code, payload }).await
    }

    /// Get a reference to the underlying TcpStream (for address info, etc.).
    pub fn stream(&self) -> &TcpStream {
        &self.stream
    }

    /// Consume the connection and return the TcpStream.
    pub fn into_stream(self) -> TcpStream {
        self.stream
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn mapped_and_native_ipv4_share_one_reader_claim() {
        let budget = super::ReadBudget::new(super::PER_READER_MAX);
        let native = std::net::Ipv4Addr::new(100, 200, 1, 1);
        let held = budget.claim_ip(native.to_ipv6_mapped().into()).await;
        assert!(tokio::time::timeout(
            std::time::Duration::from_millis(20),
            budget.claim_ip(native.into()),
        )
        .await
        .is_err());
        drop(held);
        let released = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            budget.claim_ip(native.into()),
        )
        .await
        .expect("dropping the mapped claim releases the native address");
        drop(released);
    }

    use super::*;
    use crate::framing::{serialize_frame, MAGIC_LENGTH, MAINNET_MAGIC};
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::net::TcpListener;

    // ----- helpers -----

    async fn connected_pair() -> (Connection, Connection) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let client_stream = TcpStream::connect(addr).await.unwrap();
        let (server_stream, _) = listener.accept().await.unwrap();

        (
            Connection::new(client_stream, MAINNET_MAGIC),
            Connection::new(server_stream, MAINNET_MAGIC),
        )
    }

    /// Like [`connected_pair`] with `idle` as the server side's body
    /// no-progress deadline, so a test can watch it fire in milliseconds
    /// instead of the production 30 s.
    async fn connected_pair_with_idle(idle: Duration) -> (Connection, Connection) {
        let (client, server) = connected_pair().await;
        (
            client,
            server
                .with_body_idle_timeout(idle)
                .with_first_body_timeout(idle),
        )
    }

    /// A loopback pair whose server side distinguishes the two deadlines.
    async fn connected_pair_with_deadlines(
        first_body: Duration,
        idle: Duration,
    ) -> (Connection, Connection) {
        let (client, server) = connected_pair().await;
        (
            client,
            server
                .with_body_idle_timeout(idle)
                .with_first_body_timeout(first_body),
        )
    }

    /// One loopback connection whose server side is metered, with both
    /// deadlines long enough to be irrelevant to the test.
    async fn metered_pair() -> (TcpStream, Connection) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (
            client,
            Connection::new(server, MAINNET_MAGIC)
                .with_body_idle_timeout(Duration::from_secs(30))
                .with_first_body_timeout(Duration::from_secs(30)),
        )
    }

    /// The 9-byte framing header a frame with `payload_len` payload bytes
    /// would carry — built by hand so a test can put a header on the wire
    /// without the body it declares.
    fn header_bytes(code: u8, payload_len: i32) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HEADER_LENGTH);
        bytes.extend_from_slice(&MAINNET_MAGIC);
        bytes.push(code);
        bytes.extend_from_slice(&payload_len.to_be_bytes());
        bytes
    }

    // ----- happy path -----

    #[tokio::test]
    async fn complete_large_bodies_keep_boundaries_and_reject_bad_checksums() {
        let (mut client, mut server) = metered_pair().await;
        let budget = ReadBudget::new(PER_READER_MAX);
        let overhead = framing::wire_len(1) - 1;
        for n in [
            READ_BUF_SIZE - overhead,
            READ_BUF_SIZE - overhead + 1,
            3 * READ_BUF_SIZE + 17,
        ] {
            let frame = MessageFrame {
                code: 55,
                payload: (0..n).map(|i| (i % 239) as u8).collect(),
            };
            let mut wire = serialize_frame(&MAINNET_MAGIC, &frame);
            let (sent, read) = tokio::join!(
                client.write_all(&wire),
                server.read_frame_body_metered(&budget)
            );
            sent.unwrap();
            let (got, charge) = read.unwrap();
            assert_eq!(got.code, frame.code);
            assert_eq!(got.payload, frame.payload);
            // Only frames larger than the header peek plus its possible
            // partial prefix are guaranteed to need a metered body read.
            if wire.len() >= READ_BUF_SIZE + HEADER_LENGTH {
                assert_eq!(charge.as_ref().unwrap().num_permits(), wire.len());
            }
            drop(charge);
            assert_eq!(server.read_buf.capacity(), 0);
            assert_eq!(budget.bytes().available_permits(), budget.capacity());

            // The same allocation may contain bytes from the next frame.
            // They must survive extraction of the first one.
            let next = MessageFrame {
                code: 1,
                payload: vec![5; 29],
            };
            server.read_buf = wire.clone();
            server
                .read_buf
                .extend(serialize_frame(&MAINNET_MAGIC, &next));
            assert_eq!(server.read_message().await.unwrap().payload, frame.payload);
            assert_eq!(server.read_message().await.unwrap().payload, next.payload);
            assert_eq!(server.buffered_bytes(), 0);

            *wire.last_mut().unwrap() ^= 1;
            let (sent, bad) = tokio::join!(
                client.write_all(&wire),
                server.read_frame_body_metered(&budget)
            );
            sent.unwrap();
            assert!(matches!(
                bad,
                Err(ConnectionError::Frame(FrameError::ChecksumMismatch))
            ));
            assert_eq!(server.read_buf.capacity(), 0);
            assert_eq!(budget.bytes().available_permits(), budget.capacity());
        }
    }

    #[tokio::test]
    async fn pipelined_frames_count_only_the_unread_suffix_and_resume_partial_reads() {
        let first = MessageFrame {
            code: 1,
            payload: vec![],
        };
        let last = MessageFrame {
            code: 55,
            payload: vec![23; 2048],
        };
        let prefix = serialize_frame(&MAINNET_MAGIC, &first);
        let wire = serialize_frame(&MAINNET_MAGIC, &last);
        for split in [4, HEADER_LENGTH, HEADER_LENGTH + 8] {
            let (mut client, server) = connected_pair().await;
            let mut initial = prefix.repeat(120);
            initial.extend_from_slice(&wire[..split]);
            let mut server =
                Connection::new_with_buffer(server.into_stream(), MAINNET_MAGIC, initial);
            for left in (0..120).rev() {
                let actual = server.read_message().await.unwrap();
                assert_eq!(actual.code, first.code);
                assert_eq!(actual.payload, first.payload);
                assert_eq!(server.buffered_bytes(), left * prefix.len() + split);
            }
            let counter = Arc::new(AtomicU64::new(0));
            server.count_received(counter.clone());
            assert_eq!(counter.load(Ordering::Relaxed), split as u64);
            client.stream.write_all(&wire[split..]).await.unwrap();
            let budget = ReadBudget::new(PER_READER_MAX);
            let (actual, held) = server.read_frame_body_metered(&budget).await.unwrap();
            assert_eq!(actual.code, last.code);
            assert_eq!(actual.payload, last.payload);
            if split >= HEADER_LENGTH {
                assert_eq!(held.unwrap().num_permits(), wire.len());
                assert_eq!(budget.bytes().available_permits(), budget.capacity());
            }
            assert_eq!(counter.load(Ordering::Relaxed), wire.len() as u64);
            assert_eq!(server.buffered_bytes(), 0);
            assert_eq!(server.read_buf.capacity(), 0);
        }
    }

    #[tokio::test]
    async fn roundtrip_empty_payload() {
        let (mut client, mut server) = connected_pair().await;

        client.send(1, Vec::new()).await.unwrap(); // GetPeers
        let msg = server.read_message().await.unwrap();
        assert_eq!(msg.code, 1);
        assert!(msg.payload.is_empty());
    }

    #[tokio::test]
    async fn roundtrip_with_payload() {
        let (mut client, mut server) = connected_pair().await;

        let payload = vec![0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE];
        client.send(55, payload.clone()).await.unwrap();
        let msg = server.read_message().await.unwrap();
        assert_eq!(msg.code, 55);
        assert_eq!(msg.payload, payload);
    }

    #[tokio::test]
    async fn mixed_frame_writes_match_the_wire_bytes_on_a_slow_reader() {
        let (mut client, mut server) = connected_pair().await;
        let frames =
            [0, 1, 322, 16383, 16384, READ_BUF_SIZE + 1, 4 << 20, 0].map(|size| MessageFrame {
                code: 55,
                payload: (0..size).map(|n| n as u8).collect(),
            });
        let send = async {
            for frame in &frames {
                client.write_message(frame).await.unwrap();
            }
            client.stream.shutdown().await.unwrap();
        };
        let receive = async {
            let mut buf = [0; 4093];
            for frame in &frames {
                let expected = serialize_frame(&MAINNET_MAGIC, frame);
                for part in expected.chunks(buf.len()) {
                    let got = &mut buf[..part.len()];
                    server.stream.read_exact(got).await.unwrap();
                    assert_eq!(got, part);
                    tokio::task::yield_now().await;
                }
            }
            assert_eq!(server.stream.read(&mut buf).await.unwrap(), 0);
        };
        tokio::join!(send, receive);
    }

    #[tokio::test]
    async fn multiple_messages() {
        let (mut client, mut server) = connected_pair().await;

        for i in 0..5u8 {
            client
                .send(i + 1, vec![i; (i as usize + 1) * 10])
                .await
                .unwrap();
        }

        for i in 0..5u8 {
            let msg = server.read_message().await.unwrap();
            assert_eq!(msg.code, i + 1);
            assert_eq!(msg.payload.len(), (i as usize + 1) * 10);
        }
    }

    // ----- round-trips -----

    /// The header phase completes on the header bytes ALONE — before a
    /// single body byte exists on the wire. That is the ordering issue
    /// #280 depends on: a caller can admit or refuse `payload_len` bytes
    /// there, and nothing of the body has been allocated or read yet.
    #[tokio::test]
    async fn read_frame_header_returns_before_body_bytes_arrive() {
        let (mut client, mut server) = connected_pair().await;

        let payload_len = 1_000_000;
        client
            .stream
            .write_all(&header_bytes(77, payload_len as i32))
            .await
            .unwrap();

        let header = server.read_frame_header().await.unwrap();
        assert_eq!(header.code, 77);
        assert_eq!(header.payload_len, payload_len);
        // Nothing beyond the header was accepted.
        assert_eq!(server.read_buf.len(), HEADER_LENGTH);
    }

    /// The header is peeked, not consumed: re-reading it is idempotent
    /// and the following body phase still sees a complete frame. This is
    /// what makes abandoning the two-phase read between the phases (a
    /// lost `select!` race, a cancelled budget acquisition) safe.
    #[tokio::test]
    async fn read_frame_header_peeked_twice_still_reads_body() {
        let (mut client, mut server) = connected_pair().await;

        let payload = vec![0x5A; 4_096];
        client.send(33, payload.clone()).await.unwrap();

        let first = server.read_frame_header().await.unwrap();
        let second = server.read_frame_header().await.unwrap();
        assert_eq!(first, second);
        assert_eq!(first.payload_len, payload.len());

        let frame = server.read_frame_body().await.unwrap();
        assert_eq!(frame.code, 33);
        assert_eq!(frame.payload, payload);
    }

    #[test]
    fn short_reads_use_existing_capacity_before_growing_the_frame() {
        let want = framing::wire_len(MAX_PAYLOAD_SIZE);
        let mut buf = vec![0; HEADER_LENGTH];
        let mut grows = 0;
        while buf.len() < want {
            let chunk = (want - buf.len()).min(READ_BUF_SIZE);
            let before = buf.capacity();
            reserve_body(&mut buf, chunk, want);
            assert!(buf.capacity() >= buf.len() + chunk);
            if before >= buf.len() + chunk {
                assert_eq!(buf.capacity(), before);
            } else {
                grows += 1;
            }
            // Fragment the first chunk, then deliver the remaining chunks.
            let n = if buf.len() < READ_BUF_SIZE { 1 } else { chunk };
            buf.resize(buf.len() + n, 0);
        }
        assert!(grows <= 8, "{grows} reservations for a single frame");
    }

    /// The body phase reserves for exactly the frame it is completing and
    /// hands the space back afterwards, so a maximal frame does not leave
    /// an 8 MB buffer attached to the connection for its lifetime.
    #[tokio::test]
    async fn read_frame_body_large_payload_right_sizes_the_buffer() {
        let (mut client, mut server) = connected_pair().await;

        let payload = vec![0xC3; 1 << 20];
        let write = tokio::spawn(async move {
            client.send(44, payload).await.unwrap();
            client
        });

        let header = server.read_frame_header().await.unwrap();
        assert_eq!(header.payload_len, 1 << 20);
        let frame = server.read_frame_body().await.unwrap();
        assert_eq!(frame.payload.len(), 1 << 20);
        assert!(frame.payload.iter().all(|b| *b == 0xC3));
        // The point is that the megabyte was RELEASED, not the exact
        // figure `shrink_to` lands on: assert a bound that holds however
        // the allocator honours the request.
        assert!(
            server.read_buf.capacity() <= 2 * READ_BUF_SIZE,
            "read buffer kept {} bytes of capacity after a 1 MiB frame",
            server.read_buf.capacity()
        );
        // Waiting for the next frame takes no buffer at all.
        let quiet = tokio::time::timeout(Duration::from_millis(50), server.read_frame_header());
        assert!(quiet.await.is_err());
        assert_eq!(server.read_buf.capacity(), 0);

        let _client = write.await.unwrap();
    }

    /// A sender that trickles the frame out a few bytes at a time — the
    /// header split across reads included — still yields one whole frame.
    #[tokio::test]
    async fn read_message_byte_at_a_time_sender_roundtrips() {
        let (mut client, mut server) = connected_pair().await;

        let payload: Vec<u8> = (0..64u8).collect();
        let bytes = serialize_frame(&MAINNET_MAGIC, &MessageFrame { code: 21, payload });
        let drip = tokio::spawn(async move {
            for byte in bytes {
                client.stream.write_all(&[byte]).await.unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
            client
        });

        let frame = server.read_message().await.unwrap();
        assert_eq!(frame.code, 21);
        assert_eq!(frame.payload, (0..64u8).collect::<Vec<u8>>());

        let _client = drip.await.unwrap();
    }

    // ----- error paths -----

    #[tokio::test]
    async fn detects_closed_connection() {
        let (client, mut server) = connected_pair().await;
        drop(client); // close the client side
        let result = server.read_message().await;
        assert!(matches!(result, Err(ConnectionError::Closed)));
    }

    /// An oversized DECLARATION is refused in the header phase — before
    /// any budget is charged, any buffer is reserved, and any body byte
    /// is read. Only the 9 header bytes ever exist here.
    #[tokio::test]
    async fn read_frame_header_declared_length_over_max_errors() {
        let (mut client, mut server) = connected_pair().await;

        let oversized = MAX_PAYLOAD_SIZE + 1;
        client
            .stream
            .write_all(&header_bytes(55, oversized as i32))
            .await
            .unwrap();

        let result = server.read_frame_header().await;
        assert!(
            matches!(result, Err(ConnectionError::PayloadTooLarge(n)) if n == oversized),
            "expected PayloadTooLarge({oversized}), got {result:?}"
        );
    }

    /// Snapshot chunks may be larger than other messages, but only while the
    /// node downloads a snapshot, and they reserve the slots that cover them.
    #[tokio::test]
    async fn large_snapshot_chunk_is_read_only_during_a_snapshot_download() {
        use crate::message::{CODE_MANIFEST, CODE_UTXO_CHUNK};
        let size = MAX_PAYLOAD_SIZE + 1;
        for (code, accept) in [
            (CODE_UTXO_CHUNK, false),
            (CODE_UTXO_CHUNK, true),
            (CODE_MANIFEST, true),
        ] {
            let budget = ReadBudget::new(3 * PER_READER_MAX);
            budget.accept_large_chunks(accept);
            let (mut client, mut server) = connected_pair().await;
            let send = tokio::spawn(async move {
                let _ = client.send(code, vec![7; size]).await;
            });
            let result = server.read_frame_body_metered(&budget).await;
            if accept && code == CODE_UTXO_CHUNK {
                let (frame, held) = result.unwrap();
                assert_eq!(frame.payload.len(), size);
                assert!(held.unwrap().num_permits() >= size);
                assert_eq!(budget.slots_available(), 3);
            } else {
                assert!(
                    matches!(result, Err(ConnectionError::PayloadTooLarge(n)) if n == size),
                    "code {code}, accept {accept}"
                );
            }
            drop(server);
            let _ = send.await;
        }
    }

    #[tokio::test]
    async fn large_snapshot_chunk_holds_several_slots() {
        let budget = ReadBudget::new(4 * PER_READER_MAX);
        budget.accept_large_chunks(true);
        let (mut client, mut server) = metered_pair().await;
        client
            .write_all(&header_bytes(
                crate::message::CODE_UTXO_CHUNK,
                MAX_CHUNK_PAYLOAD_SIZE as i32,
            ))
            .await
            .unwrap();
        let reader = budget.clone();
        let task = tokio::spawn(async move {
            let _ = server.read_frame_body_metered(&reader).await;
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(budget.slots_available(), 1);
        task.abort();
        let _ = task.await;
        assert_eq!(budget.slots_available(), 4);
    }

    /// A peer that sends a header and then vanishes mid-body reports a
    /// clean close from the body phase — the caller's budget permit is
    /// dropped with the failed read rather than stranded.
    #[tokio::test]
    async fn read_frame_body_peer_closes_mid_body_errors() {
        let (mut client, mut server) = connected_pair().await;

        let mut prefix = header_bytes(55, 4_096);
        prefix.extend_from_slice(&[0u8; 16]); // checksum + a few body bytes
        client.stream.write_all(&prefix).await.unwrap();
        drop(client);

        let header = server.read_frame_header().await.unwrap();
        assert_eq!(header.payload_len, 4_096);
        let result = server.read_frame_body().await;
        assert!(
            matches!(result, Err(ConnectionError::Closed)),
            "expected Closed, got {result:?}"
        );
    }

    /// Wrong magic is rejected in the header phase, with the same error
    /// the single-call path reported before the split.
    #[tokio::test]
    async fn read_frame_header_wrong_magic_errors() {
        let (mut client, mut server) = connected_pair().await;

        let frame = MessageFrame {
            code: 1,
            payload: vec![1, 2, 3],
        };
        let bytes = serialize_frame(&crate::framing::TESTNET_MAGIC, &frame);
        client.stream.write_all(&bytes).await.unwrap();

        let result = server.read_frame_header().await;
        assert!(
            matches!(
                result,
                Err(ConnectionError::Frame(FrameError::WrongMagic { .. }))
            ),
            "expected WrongMagic, got {result:?}"
        );
    }

    /// A corrupt checksum is caught in the body phase — the header phase
    /// cannot see it, and the frame is still rejected.
    #[tokio::test]
    async fn read_frame_body_bad_checksum_errors() {
        let (mut client, mut server) = connected_pair().await;

        let frame = MessageFrame {
            code: 55,
            payload: vec![9, 9, 9, 9],
        };
        let mut bytes = serialize_frame(&MAINNET_MAGIC, &frame);
        bytes[9] ^= 0xFF;
        client.stream.write_all(&bytes).await.unwrap();

        server.read_frame_header().await.unwrap();
        let result = server.read_frame_body().await;
        assert!(
            matches!(
                result,
                Err(ConnectionError::Frame(FrameError::ChecksumMismatch))
            ),
            "expected ChecksumMismatch, got {result:?}"
        );
    }

    /// A body that arrives in small pieces over a span far longer than
    /// the deadline still completes: the deadline measures NO PROGRESS,
    /// not total time. An 8 MB block from a 100 KB/s peer takes ~80 s and
    /// must not be mistaken for a stall.
    #[tokio::test]
    async fn read_frame_body_slow_trickle_beats_the_idle_deadline() {
        let (mut client, mut server) = connected_pair_with_idle(Duration::from_millis(250)).await;

        let payload = vec![0x3C; 512];
        let bytes = serialize_frame(&MAINNET_MAGIC, &MessageFrame { code: 12, payload });
        let total = bytes.len();
        let drip = tokio::spawn(async move {
            // Eight pieces, 50 ms apart: ~400 ms overall, past the
            // deadline, but never 250 ms without a byte.
            for piece in bytes.chunks(total.div_ceil(8)) {
                client.stream.write_all(piece).await.unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            client
        });

        let frame = server.read_message().await.expect("trickled frame");
        assert_eq!(frame.code, 12);
        assert_eq!(frame.payload, vec![0x3C; 512]);
        let _client = drip.await.unwrap();
    }

    /// #280: a peer that declares a body and then goes silent — without
    /// closing, so no EOF ever arrives — is cut loose by the no-progress
    /// deadline instead of holding a reader (and its admitted budget)
    /// until the 600 s inactivity sweep.
    #[tokio::test]
    async fn read_frame_body_silent_body_trips_the_idle_deadline() {
        let (mut client, mut server) = connected_pair_with_idle(Duration::from_millis(150)).await;

        client
            .stream
            .write_all(&header_bytes(55, 4_096))
            .await
            .unwrap();
        let header = server.read_frame_header().await.unwrap();
        assert_eq!(header.payload_len, 4_096);

        let result = server.read_frame_body().await;
        match result {
            Err(ConnectionError::FrameStalled { got, want, after }) => {
                assert_eq!(got, HEADER_LENGTH);
                assert_eq!(want, framing::wire_len(4_096));
                assert_eq!(
                    after,
                    Duration::from_millis(150),
                    "the reported deadline must be the one that fired"
                );
            }
            other => panic!("expected BodyStalled, got {other:?}"),
        }
        // The peer never closed — the deadline is what ended this.
        drop(client);
    }

    /// #280 P1, at the transport layer: the budget is charged for bytes
    /// as they are read, so a header declaring a maximal body buys ONE
    /// read chunk. Without this, 13 wire bytes would reserve 8 MB of a
    /// shared budget and a handful of peers could park every reader.
    #[tokio::test]
    async fn read_frame_body_metered_bare_header_holds_one_chunk() {
        let (mut client, mut server) = connected_pair_with_idle(Duration::from_secs(30)).await;
        client
            .stream
            .write_all(&header_bytes(55, MAX_PAYLOAD_SIZE as i32))
            .await
            .unwrap();
        server.read_frame_header().await.unwrap();

        let budget = ReadBudget::new(PER_READER_MAX);
        let observed = Arc::new(AtomicBool::new(false));
        let (probe_budget, probe_seen) = (budget.clone(), observed.clone());
        let probe = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            probe_seen.store(true, Ordering::Relaxed);
            probe_budget.bytes().available_permits()
        });

        // The read cannot finish; run it only until the probe has looked.
        // Well clear of the probe, so a loaded box cannot cancel the read
        // (releasing its permits) before the probe has looked.
        let _ = tokio::time::timeout(
            Duration::from_secs(3),
            server.read_frame_body_metered(&budget),
        )
        .await;

        let available = probe.await.unwrap();
        assert!(observed.load(Ordering::Relaxed));
        assert_eq!(
            available,
            PER_READER_MAX - (HEADER_LENGTH + READ_BUF_SIZE),
            "a bare header must hold the bytes it has plus one read chunk"
        );
        // Cancellation leaves the buffered frame admitted. Only discarding
        // the connection releases its bytes and reader slot.
        assert_eq!(budget.bytes().available_permits(), available);
        assert_eq!(budget.slots_available(), 0);
        drop(server);
        assert_eq!(budget.bytes().available_permits(), PER_READER_MAX);
        assert_eq!(budget.slots_available(), 1);
        drop(client);
    }

    #[tokio::test]
    async fn cancelled_partial_body_keeps_admission_until_completion() {
        let (mut client, mut server) = connected_pair_with_idle(Duration::from_secs(30)).await;
        let payload = vec![0x51; 128 * 1024];
        let wire = framing::serialize_frame(
            &MAINNET_MAGIC,
            &MessageFrame {
                code: 55,
                payload: payload.clone(),
            },
        );
        client
            .stream
            .write_all(&wire[..wire.len() - 1])
            .await
            .unwrap();
        let budget = ReadBudget::new(PER_READER_MAX);
        assert!(tokio::time::timeout(
            Duration::from_millis(100),
            server.read_frame_body_metered(&budget)
        )
        .await
        .is_err());
        assert!(server.read_buf.len() > READ_BUF_SIZE);
        let charged = PER_READER_MAX - budget.bytes().available_permits();
        assert!(charged >= server.read_buf.len());
        assert_eq!(budget.slots_available(), 0);
        assert!(tokio::time::timeout(
            Duration::from_millis(20),
            server.read_frame_body_metered(&budget)
        )
        .await
        .is_err());
        assert_eq!(PER_READER_MAX - budget.bytes().available_permits(), charged);
        client
            .stream
            .write_all(&wire[wire.len() - 1..])
            .await
            .unwrap();
        let (frame, permit) = server.read_frame_body_metered(&budget).await.unwrap();
        assert_eq!(frame.payload, payload);
        assert_eq!(budget.slots_available(), 1);
        assert_eq!(permit.as_ref().unwrap().num_permits(), charged);
        drop(permit);
        assert_eq!(budget.bytes().available_permits(), PER_READER_MAX);
    }

    /// The metered path returns the same frames as the plain one, with a
    /// permit covering what it read.
    #[tokio::test]
    async fn read_frame_body_metered_roundtrips_and_charges() {
        let (mut client, mut server) = connected_pair_with_idle(Duration::from_secs(30)).await;
        let payload = vec![0x11; 200_000];
        let writer = tokio::spawn(async move {
            client.send(9, vec![0x11; 200_000]).await.unwrap();
            client
        });

        let budget = ReadBudget::new(PER_READER_MAX);
        server.read_frame_header().await.unwrap();
        let (frame, permit) = server.read_frame_body_metered(&budget).await.unwrap();
        assert_eq!(frame.code, 9);
        assert_eq!(frame.payload, payload);
        let permit = permit.expect("a 200 KB body crosses several read chunks");
        // Every wire byte of the frame is charged, so the permit always
        // covers the payload — the caller settles by releasing, never by
        // acquiring more while holding permits.
        assert!(
            permit.num_permits() >= payload.len(),
            "permits {} must cover the {} payload bytes",
            permit.num_permits(),
            payload.len()
        );
        drop(permit);
        assert_eq!(budget.bytes().available_permits(), PER_READER_MAX);
        let _client = writer.await.unwrap();
    }

    /// P2-3(a): a peer delivering a large frame at a steady but slow rate
    /// crosses many deadline periods and must survive every one — the
    /// production analogue is an 8 MB block from a 100 KB/s peer, ~80 s
    /// against a 30 s deadline. Same ratio here, in milliseconds.
    ///
    /// Real clock with an injected short deadline rather than
    /// `tokio::time::pause`: this crate deliberately avoids the paused
    /// clock around live sockets, where auto-advance can fire a timer
    /// while bytes are still in the kernel.
    #[tokio::test]
    async fn read_frame_body_steady_slow_sender_survives_many_deadlines() {
        // 200 ms deadline, a piece every 20 ms, 40 pieces: ~800 ms of
        // transfer across four deadline periods, with a 10x margin
        // between the sender's gap and the deadline so a loaded CI box
        // cannot turn scheduling jitter into a false stall.
        let (mut client, mut server) = connected_pair_with_idle(Duration::from_millis(200)).await;

        let payload = vec![0x6B; 240_000];
        let bytes = serialize_frame(&MAINNET_MAGIC, &MessageFrame { code: 44, payload });
        let total = bytes.len();
        let sender = tokio::spawn(async move {
            for piece in bytes.chunks(total.div_ceil(40)) {
                client.stream.write_all(piece).await.unwrap();
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            client
        });

        let frame = server.read_message().await.expect("steady slow sender");
        assert_eq!(frame.code, 44);
        assert_eq!(frame.payload.len(), 240_000);
        let _client = sender.await.unwrap();
    }

    /// The header phase gets the same per-progress deadline, but only
    /// once a frame has actually started: a peer that has sent PART of a
    /// header and stopped is stalled.
    #[tokio::test]
    async fn read_frame_header_partial_header_then_silence_stalls() {
        let (mut client, mut server) = connected_pair_with_idle(Duration::from_millis(150)).await;

        // Four of the nine header bytes, then silence (no close).
        client.stream.write_all(&MAINNET_MAGIC).await.unwrap();

        match server.read_frame_header().await {
            Err(ConnectionError::FrameStalled { got, want, after }) => {
                assert_eq!(got, MAGIC_LENGTH);
                assert_eq!(want, HEADER_LENGTH);
                assert_eq!(after, Duration::from_millis(150));
            }
            other => panic!("expected FrameStalled, got {other:?}"),
        }
        drop(client);
    }

    /// ...but an IDLE connection between frames is not stalled. Ergo
    /// peers legitimately go minutes without sending, and the 600 s
    /// inactivity sweep — not this deadline — is what ends those.
    #[tokio::test]
    async fn read_frame_header_idle_between_frames_is_not_a_stall() {
        let (mut client, mut server) = connected_pair_with_idle(Duration::from_millis(50)).await;

        let waiting = tokio::spawn(async move { server.read_message().await });
        // Many deadline periods of complete silence.
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(
            !waiting.is_finished(),
            "a quiet peer between frames must not be judged stalled"
        );

        client.send(3, vec![1, 2, 3]).await.unwrap();
        let frame = waiting.await.unwrap().expect("frame after a long idle");
        assert_eq!(frame.code, 3);
        assert_eq!(frame.payload, vec![1, 2, 3]);
    }

    // ----- helpers: mixed-reader workload -----

    const LARGE_READERS: usize = 40;
    const SMALL_READERS: usize = 40;
    const LARGE_FRAME: usize = 3 << 20;
    /// Enough of each large frame to put every large reader mid-body,
    /// holding permits and needing more, at the same moment.
    const LARGE_PART_ONE: usize = 2 << 20;
    const SMALL_FRAME: usize = 32 * 1024;

    /// What a [`run_mixed_readers`] run observed.
    struct MixedRun {
        /// Readers that finished inside the watchdog, or `None` if they
        /// did not all finish — which for this workload means deadlock.
        finished: Option<usize>,
        /// Budget still free at the moment the readers settled.
        free_at_quiescence: usize,
        /// LARGE readers that had completed by that moment. Small ones
        /// are the contending gossip traffic and are expected to come and
        /// go throughout; it is a large reader finishing early that would
        /// mean the budget was never contended.
        large_completed_at_quiescence: usize,
    }

    /// Wait until the readers have SETTLED: no reader can make further
    /// progress without more bytes on the wire.
    ///
    /// Returns the budget still free at that point.
    ///
    /// This replaces a fixed sleep, and the difference is the whole point
    /// of this harness. A wall-clock pause makes the deadlock an
    /// environment race: if the readers have not drained the first part
    /// of their frames before the senders resume, the rest arrives while
    /// the budget is still free, readers complete one at a time — each
    /// completion releasing its permits — and the workload drains
    /// sequentially with no deadlock at all. That is exactly how this
    /// passed on Windows and failed nowhere else. Gating on the readers'
    /// own settling instead makes the state deterministic on any target.
    ///
    /// Settled is read from the shared budget: once every reader is
    /// parked — on the budget, or on a socket that has nothing more to
    /// give — the free permit count stops moving.
    async fn wait_until_readers_settle(budget: &ReadBudget) -> usize {
        const POLL: Duration = Duration::from_millis(25);
        /// 300 ms of no movement. Generous on purpose: settling early
        /// only releases the senders sooner, and the callers assert the
        /// state they actually require.
        const STABLE_POLLS: usize = 12;
        const GIVE_UP_AFTER: Duration = Duration::from_secs(20);

        let started = tokio::time::Instant::now();
        let mut last = usize::MAX;
        let mut stable = 0;
        loop {
            let free = budget.bytes().available_permits();
            // Require some progress too, so "nothing has started yet"
            // cannot be mistaken for "everything has stopped".
            if free == last && free < budget.capacity() {
                stable += 1;
                if stable >= STABLE_POLLS {
                    return free;
                }
            } else {
                stable = 0;
                last = free;
            }
            assert!(
                started.elapsed() < GIVE_UP_AFTER,
                "readers never settled: {free} of {} B free after {:?}. \
                 The workload never reached the state under test.",
                budget.capacity(),
                started.elapsed(),
            );
            tokio::time::sleep(POLL).await;
        }
    }

    /// Drive `LARGE_READERS` readers whose senders hold back the tail of
    /// each frame, plus `SMALL_READERS` single-chunk readers, against
    /// `budget`.
    ///
    /// The senders release their tail only once the readers have settled,
    /// so every large reader is provably mid-frame — holding permits and
    /// wanting more — before any of them can finish. No reader can
    /// complete before that point, because the bytes to complete with
    /// have not been sent.
    async fn run_mixed_readers(budget: &ReadBudget, watchdog: Duration) -> MixedRun {
        // With the tail withheld, the readers cannot absorb more than the
        // budget, so it is driven to exhaustion and every reader is left
        // wanting — the hold-and-wait state, reached by construction
        // rather than by timing.
        assert!(
            LARGE_READERS * LARGE_PART_ONE > budget.capacity(),
            "the withheld tails must over-subscribe the budget"
        );

        // Large readers only: see `large_completed_at_quiescence`.
        let completed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (release_tx, release_rx) = tokio::sync::watch::channel(false);

        let mut tasks = Vec::with_capacity(LARGE_READERS + SMALL_READERS);
        for i in 0..LARGE_READERS {
            let (mut client, mut server) = metered_pair().await;
            let bytes = serialize_frame(
                &MAINNET_MAGIC,
                &MessageFrame {
                    code: 88,
                    payload: vec![i as u8; LARGE_FRAME],
                },
            );
            let mut release = release_rx.clone();
            let writer = tokio::spawn(async move {
                client.write_all(&bytes[..LARGE_PART_ONE]).await.unwrap();
                // Hold the tail until the readers have settled. A sender
                // whose own write is still blocked simply arrives here
                // later; the readers it is feeding are parked either way.
                while !*release.borrow_and_update() {
                    if release.changed().await.is_err() {
                        break;
                    }
                }
                client.write_all(&bytes[LARGE_PART_ONE..]).await.unwrap();
                client
            });
            let budget = budget.clone();
            let completed = completed.clone();
            tasks.push(tokio::spawn(async move {
                server.read_frame_header().await.unwrap();
                let (frame, permit) = server.read_frame_body_metered(&budget).await.unwrap();
                assert_eq!(frame.payload.len(), LARGE_FRAME);
                completed.fetch_add(1, Ordering::Relaxed);
                // Drain, as the action loop does.
                drop(permit);
                let _client = writer.await.unwrap();
            }));
        }
        for _ in 0..SMALL_READERS {
            let (mut client, mut server) = metered_pair().await;
            let bytes = serialize_frame(
                &MAINNET_MAGIC,
                &MessageFrame {
                    code: 7,
                    payload: vec![0x5A; SMALL_FRAME],
                },
            );
            let writer = tokio::spawn(async move {
                client.write_all(&bytes).await.unwrap();
                client
            });
            let budget = budget.clone();
            tasks.push(tokio::spawn(async move {
                server.read_frame_header().await.unwrap();
                let (frame, permit) = server.read_frame_body_metered(&budget).await.unwrap();
                assert_eq!(frame.payload.len(), SMALL_FRAME);
                drop(permit);
                let _client = writer.await.unwrap();
            }));
        }

        let free_at_quiescence = wait_until_readers_settle(budget).await;
        let large_completed_at_quiescence = completed.load(Ordering::Relaxed);
        let _ = release_tx.send(true);

        let total = tasks.len();
        let finished = tokio::time::timeout(watchdog, async {
            for task in tasks {
                task.await.unwrap();
            }
            total
        })
        .await
        .ok();

        MixedRun {
            finished,
            free_at_quiescence,
            large_completed_at_quiescence,
        }
    }

    // ----- admission control -----

    /// #280 P0 — the hold-and-wait deadlock. Readers charged per read
    /// hold permits for what they have taken in and then wait for more.
    /// Concurrent readers whose COMBINED demand exceeds the budget used
    /// to split it between themselves, park needing one more chunk each,
    /// and never complete — nothing is enqueued, so no payload is ever
    /// dropped and no permit ever comes back. All P2P reading stops,
    /// permanently.
    ///
    /// Forty large readers, held mid-frame until every one of them is
    /// parked, put the budget in exactly that state (40 x 2 MiB of demand
    /// against an 8-slot budget of 66 MB), with forty single-chunk
    /// readers contending alongside them. Every reader must finish.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_readers_over_budget_all_complete() {
        // Per-address cap off: every loopback reader shares one address,
        // and this test is about the SLOT pool. The cap has its own test.
        let budget = ReadBudget::for_slot_contention_test(8 * PER_READER_MAX, Some(8));
        assert_eq!(budget.slots_available(), 8);

        let run = run_mixed_readers(&budget, Duration::from_secs(60)).await;
        assert_eq!(run.finished, Some(LARGE_READERS + SMALL_READERS));
        assert_eq!(
            budget.bytes().available_permits(),
            budget.capacity(),
            "every byte permit is returned once the payloads are drained"
        );
        assert_eq!(budget.slots_available(), 8, "every slot is returned");
    }

    /// The negative control for the test above: the SAME workload on the
    /// SAME harness, with only the slot pool removed, must deadlock.
    /// Without this, that test only proves the workload runs — not that
    /// the pool is what carries it. Bounded by a watchdog so a failure is
    /// a timeout, not a hung suite.
    ///
    /// The preconditions are asserted rather than assumed. This test
    /// passed on Windows once already, because the workload there never
    /// reached the state under test and finished perfectly happily; a run
    /// that does not establish the deadlock now fails loudly instead of
    /// reporting a green result it did not earn.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_readers_over_budget_deadlock_without_slot_pool() {
        let budget = ReadBudget::for_slot_contention_test(8 * PER_READER_MAX, None);
        let run = run_mixed_readers(&budget, Duration::from_secs(10)).await;

        // Preconditions: by the time the senders were released, the
        // readers had eaten the budget and not one of them had finished.
        assert!(
            run.free_at_quiescence < PER_READER_MAX,
            "precondition not met: {} B still free of {} B when the readers \
             settled, so they were never in hold-and-wait and this run \
             proves nothing about the slot pool",
            run.free_at_quiescence,
            budget.capacity(),
        );
        assert_eq!(
            run.large_completed_at_quiescence, 0,
            "precondition not met: {} large readers had already finished \
             before the tails were released, so the budget was never \
             contended",
            run.large_completed_at_quiescence,
        );

        assert_eq!(
            run.finished, None,
            "without the slot pool these readers must deadlock — if this \
             passes, the pool is no longer what makes the workload finish"
        );
        assert!(
            budget.bytes().available_permits() < PER_READER_MAX,
            "the deadlocked readers should be holding the budget between them"
        );
    }

    /// Rule 4: one slot per remote address. A second large frame from an
    /// address already holding a slot waits for the first to finish, so
    /// occupying the pool costs an attacker one address per slot rather
    /// than one socket. An honest peer streams one frame at a time and
    /// never meets the cap.
    #[tokio::test]
    async fn same_address_cannot_hold_two_slots() {
        // TWO slots, so a blocked second reader can only be the
        // per-address cap — with one slot it would park on the pool
        // whether or not the cap existed, and rule 4 would go unpinned.
        let budget = ReadBudget::new(2 * PER_READER_MAX);
        assert_eq!(budget.slots_available(), 2);

        // Two connections from the same loopback address, each announcing
        // a frame far too large for one read and then going quiet.
        let (mut client_a, mut conn_a) = metered_pair().await;
        let (mut client_b, mut conn_b) = metered_pair().await;
        for client in [&mut client_a, &mut client_b] {
            client
                .write_all(&header_bytes(55, MAX_PAYLOAD_SIZE as i32))
                .await
                .unwrap();
        }

        let budget_a = budget.clone();
        let first = tokio::spawn(async move {
            conn_a.read_frame_header().await.unwrap();
            let _ = conn_a.read_frame_body_metered(&budget_a).await;
        });
        // Let the first reader take the address's claim.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            budget.slots_available(),
            1,
            "the first reader holds one of two slots"
        );

        let budget_b = budget.clone();
        let second = tokio::spawn(async move {
            conn_b.read_frame_header().await.unwrap();
            let _ = conn_b.read_frame_body_metered(&budget_b).await;
            conn_b
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !second.is_finished(),
            "a second large frame from the same address must wait"
        );
        assert_eq!(
            budget.slots_available(),
            1,
            "a slot is FREE — the waiter is held by the address cap, not the pool"
        );
        assert_eq!(
            budget.bytes().available_permits(),
            budget.capacity() - (HEADER_LENGTH + READ_BUF_SIZE),
            "the waiting reader must hold NO bytes — it waits before charging"
        );

        first.abort();
        let _ = first.await;
        // With the address free, the second reader claims it and takes a
        // slot of its own.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            budget.slots_available(),
            1,
            "the claim passes to the waiter, which then takes a slot"
        );
        second.abort();
        let _ = second.await;
        assert_eq!(budget.slots_available(), 2, "and both come back on cancel");
        drop((client_a, client_b));
    }

    /// A header costs 9 bytes but claims a slot, so a header-only staller
    /// is the cheapest attack on the pool. The FIRST body byte is on a
    /// deadline of its own, much shorter than the no-progress one, so
    /// that slot comes back in seconds rather than in
    /// `BODY_IDLE_TIMEOUT`.
    #[tokio::test]
    async fn header_only_staller_loses_its_slot_on_the_first_body_deadline() {
        // First-body deadline an order of magnitude under the idle one,
        // mirroring the production 5 s against 30 s.
        let (mut client, mut server) =
            connected_pair_with_deadlines(Duration::from_millis(150), Duration::from_secs(30))
                .await;
        client
            .stream
            .write_all(&header_bytes(55, MAX_PAYLOAD_SIZE as i32))
            .await
            .unwrap();

        let budget = ReadBudget::new(PER_READER_MAX);
        server.read_frame_header().await.unwrap();

        let started = std::time::Instant::now();
        let result = server.read_frame_body_metered(&budget).await;
        assert!(
            matches!(result, Err(ConnectionError::FrameStalled { .. })),
            "expected FrameStalled, got {result:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the staller must lose its slot on the FIRST-body deadline, \
             not the 30 s no-progress one (took {:?})",
            started.elapsed()
        );
        assert_eq!(budget.slots_available(), 1, "the slot is returned");
        drop(client);
    }

    /// ...while a body that is slow but alive is untouched by the short
    /// first-byte deadline: it only has to START within it.
    #[tokio::test]
    async fn slow_but_live_body_survives_the_first_body_deadline() {
        // The first byte arrives well inside 200 ms; the rest trickles
        // over far longer than that, on the generous no-progress budget.
        let (mut client, mut server) =
            connected_pair_with_deadlines(Duration::from_millis(200), Duration::from_secs(30))
                .await;

        let payload = vec![0x77; 200_000];
        let bytes = serialize_frame(&MAINNET_MAGIC, &MessageFrame { code: 31, payload });
        let total = bytes.len();
        let sender = tokio::spawn(async move {
            for piece in bytes.chunks(total.div_ceil(20)) {
                client.stream.write_all(piece).await.unwrap();
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            client
        });

        let budget = ReadBudget::new(PER_READER_MAX);
        server.read_frame_header().await.unwrap();
        let (frame, _permit) = server
            .read_frame_body_metered(&budget)
            .await
            .expect("a live slow body must survive the first-byte deadline");
        assert_eq!(frame.code, 31);
        assert_eq!(frame.payload.len(), 200_000);
        let _client = sender.await.unwrap();
    }

    #[tokio::test]
    async fn control_caps_are_checked_on_header_and_prefix_before_body_admission() {
        let budget = ReadBudget::new(PER_READER_MAX);
        budget.accept_large_chunks(true);
        let (_tx, mut rx) = connected_pair().await;
        let all = Extensions {
            block_compression: true,
            section_declines: true,
            history_ranges: true,
            header_ranges: true,
            proofs: true,
            addr_v2: true,
            keepalive: true,
            fee_filter: true,
            mempool_sync: true,
        };
        let ranges = Extensions {
            history_ranges: true,
            ..Default::default()
        };
        let declines = Extensions {
            section_declines: true,
            ..Default::default()
        };
        let headers = Extensions {
            header_ranges: true,
            ..Default::default()
        };
        let proofs = Extensions {
            proofs: true,
            ..Default::default()
        };
        let discovery = Extensions {
            addr_v2: true,
            ..Default::default()
        };
        let keepalive = Extensions {
            keepalive: true,
            ..Default::default()
        };
        let fees = Extensions {
            fee_filter: true,
            ..Default::default()
        };
        let mempool = Extensions {
            mempool_sync: true,
            ..Default::default()
        };
        for (agreement, len, prefix, negotiated) in [
            (Extensions::default(), 78u32, &[][..], false),
            (ranges, 79, &[], true),
            (declines, 12811, &[], true),
            (headers, 400_410, &[], true),
            (headers, 400_409, &[4, 1, 2], true),
            (headers, 42, &[4, 1, 0], true),
            (headers, 8, &[4, 1, 1], true),
            (headers, 11, &[4, 1, 2], true),
            (headers, 41, &[4, 1, 3], true),
            (all, 400_410, &[4, 1, 1], true),
            (proofs, 131_080, &[], true),
            (proofs, 71, &[7, 1, 0], true),
            (proofs, 73, &[7, 1, 2], true),
            (proofs, 328, &[7, 1, 2], true),
            (proofs, 7, &[7, 1, 1], true),
            (proofs, 8, &[7, 1, 3], true),
            (proofs, 4_241, &[7, 1, 3], true),
            (proofs, 8, &[7, 1, 4], true),
            (proofs, 72, &[7, 1, 5], true),
            (all, 131_080, &[7, 1, 1], true),
            (headers, 72, &[7, 1], false),
            (all, 72, &[7, 2], false),
            (discovery, 1_161, &[], true),
            (discovery, 8, &[8, 1, 0], true),
            (discovery, 7, &[8, 1, 1], true),
            (discovery, 12, &[8, 1, 1], true),
            (discovery, 17, &[8, 1, 1], true),
            (all, 1_164, &[8, 1, 1], true),
            (all, 8, &[8, 1, 2], true),
            (keepalive, 12, &[], true),
            (keepalive, 10, &[9, 1, 0], true),
            (keepalive, 11, &[9, 1, 2], true),
            (all, 12, &[9, 1, 1], true),
            (discovery, 11, &[9, 1], false),
            (keepalive, 7, &[8, 1], false),
            (fees, 11, &[], true),
            (fees, 9, &[10, 1, 0], true),
            (all, 11, &[10, 1, 255], true),
            (mempool, 131_073, &[], true),
            (mempool, 19, &[11, 1, 0], true),
            (mempool, 21, &[11, 1, 0], true),
            (mempool, 7, &[11, 1, 1], true),
            (mempool, 12, &[11, 1, 1], true),
            (mempool, 20, &[11, 1, 2], true),
            (all, 131_073, &[11, 1, 1], true),
            (fees, 8, &[11, 1], false),
            (mempool, 10, &[10, 1], false),
            (headers, 78, &[1, 1], false),
            (declines, 41, &[4, 1], false),
            (all, 2_048_576, &[], true),
            (all, 1_000_000, &[3, 1, 0], true),
            (all, 1_000_000, &[2, 1, 0], true),
            (all, 108, &[2, 1, 1], true),
            (all, 107, &[2, 1, 2], true),
            (all, 78, &[2, 2], false),
            (all, 78, &[255, 1], false),
            (ranges, 78, &[1, 1], false),
            (declines, 78, &[3, 1], false),
        ] {
            rx.extensions = agreement;
            rx.read_buf.extend_from_slice(&MAINNET_MAGIC);
            rx.read_buf.push(CODE_P2P_EXTENSION);
            rx.read_buf.extend_from_slice(&len.to_be_bytes());
            if !prefix.is_empty() {
                rx.read_buf
                    .extend_from_slice(&[0; framing::CHECKSUM_LENGTH]);
                rx.read_buf.extend_from_slice(prefix);
            }
            let err = tokio::time::timeout(Duration::from_secs(1), rx.read_admitted_frame(&budget))
                .await
                .expect("waited for the rest of an invalid envelope")
                .err()
                .unwrap();
            if negotiated {
                assert!(matches!(err, ConnectionError::InvalidExtension));
            } else {
                assert!(matches!(err, ConnectionError::UnnegotiatedExtension));
            }
            assert_eq!(rx.buffered_bytes(), 0);
            assert_eq!(budget.bytes.available_permits(), PER_READER_MAX);
            assert_eq!(budget.slots_available(), 1);
        }
    }

    #[tokio::test]
    async fn fragmented_controls_are_cancel_safe_and_never_count_as_modifier_progress() {
        let budget = ReadBudget::new(PER_READER_MAX);
        let (mut tx, mut rx) = connected_pair().await;
        rx.extensions.section_declines = true;
        let control = MessageFrame {
            code: CODE_P2P_EXTENSION,
            payload: vec![2, 1, 1, 0, 0, 0, 7, 8],
        };
        let frame = serialize_frame(&MAINNET_MAGIC, &control);
        let data = MessageFrame {
            code: CODE_MODIFIER,
            payload: vec![102; 4096],
        };
        let reply = serialize_frame(&MAINNET_MAGIC, &data);
        let total = Arc::new(AtomicU64::new(0));
        let progress = Arc::new(AtomicU64::new(0));
        rx.read_buf = frame[..15].to_vec();
        rx.count_received(total.clone());
        rx.count_progress(progress.clone());
        tokio::select! {
            biased;
            _ = rx.read_admitted_frame(&budget) => panic!("need the operation byte"),
            _ = std::future::ready(()) => {}
        }
        // Even taking the only large-reader slot must leave control traffic flowing.
        let busy = budget.slots.try_acquire().unwrap();
        tx.stream.write_all(&frame[15..]).await.unwrap();
        let (got, held) =
            tokio::time::timeout(Duration::from_secs(1), rx.read_frame_body_metered(&budget))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(got.code, CODE_P2P_EXTENSION);
        assert_eq!(got.payload, control.payload);
        assert_eq!(progress.load(Ordering::Relaxed), 0);
        drop((held, busy));

        // Coalesced messages belong to separate frames even when a single
        // socket read receives all of them.
        rx.read_buf = [&frame[..], &reply, &frame].concat();
        rx.count_received(total.clone());
        for expected in [CODE_P2P_EXTENSION, CODE_MODIFIER, CODE_P2P_EXTENSION] {
            let (got, _) = rx.read_frame_body_metered(&budget).await.unwrap();
            assert_eq!(got.code, expected);
        }
        assert_eq!(progress.load(Ordering::Relaxed), reply.len() as u64);
        assert_eq!(
            total.load(Ordering::Relaxed),
            (3 * frame.len() + reply.len()) as u64
        );
        assert_eq!(budget.bytes.available_permits(), PER_READER_MAX);
    }

    #[tokio::test]
    async fn large_header_replies_stay_metered_and_opaque_until_a_tag_is_matched() {
        use crate::extensions::{compress_header_page, ExtensionMessage};

        let budget = ReadBudget::new(PER_READER_MAX);
        let (mut tx, mut rx) = connected_pair().await;
        rx.extensions.header_ranges = true;
        rx.extensions.block_compression = true;
        let progress = Arc::new(AtomicU64::new(0));
        rx.count_progress(progress.clone());
        let mut headers = vec![vec![0; 999]; 400];
        let mut x = 1234567u32;
        for byte in headers.iter_mut().take(100).flatten() {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            *byte = x as u8;
        }
        let raw = ExtensionMessage::Headers { tag: 1, headers }
            .encode()
            .unwrap();
        let mut packed = compress_header_page(&raw).unwrap();
        assert!(packed.len() > READ_BUF_SIZE);
        // Deliberately break the inner checksum. The socket has no request
        // state, so it must leave even this decode decision to the node.
        *packed.last_mut().unwrap() ^= 1;
        for payload in [raw, packed] {
            let (sent, read) = tokio::join!(
                tx.send(CODE_P2P_EXTENSION, payload.clone()),
                rx.read_frame_body_metered(&budget)
            );
            sent.unwrap();
            let (received, held) = read.unwrap();
            assert_eq!(received.code, CODE_P2P_EXTENSION);
            assert_eq!(received.payload, payload);
            assert_eq!(progress.load(Ordering::Relaxed), 0);
            assert!(PER_READER_MAX - budget.bytes.available_permits() >= payload.len());
            assert_eq!(budget.slots_available(), 1);
            drop(held);
            assert_eq!(budget.bytes.available_permits(), PER_READER_MAX);
        }
    }

    #[tokio::test]
    async fn compressed_body_keeps_input_and_slot_until_output_fits() {
        let budget = ReadBudget::new(PER_READER_MAX);
        let (mut tx, mut rx) = connected_pair().await;
        rx.extensions.block_compression = true;
        let mut raw = vec![102; 4 * READ_BUF_SIZE];
        // Incompressible prefix, compressible tail. Several socket reads.
        let mut x = 1234567u32;
        for byte in &mut raw[2..2 * READ_BUF_SIZE] {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            *byte = x as u8;
        }
        let packed = block_compression::encode(&raw).unwrap();
        assert!(packed.len() > READ_BUF_SIZE);
        let sender = tokio::spawn(async move {
            tx.send(CODE_P2P_EXTENSION, packed).await.unwrap();
        });
        let admitted = rx.read_admitted_frame(&budget).await.unwrap();
        sender.await.unwrap();
        assert_eq!(budget.slots_available(), 0);
        let available = budget.bytes.available_permits();
        assert!(PER_READER_MAX - available >= admitted.wire_len());
        let queued = budget.bytes.try_acquire_many(available as u32).unwrap();
        let mut pending = Box::pin(admitted.into_message());
        tokio::select! {
            biased;
            _ = &mut pending => panic!("decoded without paying for the output"),
            _ = std::future::ready(()) => {}
        }
        assert_eq!(budget.slots_available(), 0);
        assert_eq!(budget.lock_ips().len(), 1);
        drop(queued);
        let (decoded, held) = pending.await.unwrap();
        assert_eq!(decoded.code, CODE_MODIFIER);
        assert_eq!(decoded.payload, raw);
        assert_eq!(budget.bytes.available_permits(), PER_READER_MAX - raw.len());
        assert_eq!(budget.slots_available(), 1);
        assert!(budget.lock_ips().is_empty());
        drop(held);
        assert_eq!(budget.bytes.available_permits(), PER_READER_MAX);
    }

    #[test]
    fn cancelled_decode_keeps_both_charges_until_worker_exits() {
        // Occupy the only blocking thread so dropping the waiter races
        // deterministically with a queued decode.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let (release, wait) = std::sync::mpsc::channel();
            let busy = tokio::task::spawn_blocking(move || {
                wait.recv_timeout(Duration::from_secs(10)).unwrap();
            });
            let budget = ReadBudget::new(PER_READER_MAX);
            let (_tx, mut rx) = connected_pair().await;
            rx.extensions.block_compression = true;
            let raw = vec![108; 8192];
            let payload = block_compression::encode(&raw).unwrap();
            let cost = raw.len() + payload.len();
            // As in a read that included the handshake and first message.
            rx.read_buf = serialize_frame(
                &MAINNET_MAGIC,
                &MessageFrame {
                    code: CODE_P2P_EXTENSION,
                    payload,
                },
            );
            let admitted = rx.read_admitted_frame(&budget).await.unwrap();
            assert_eq!(budget.slots_available(), 0);
            assert_eq!(budget.bytes.available_permits(), PER_READER_MAX);
            tokio::select! {
                biased;
                _ = admitted.into_message() => panic!("worker still occupied"),
                _ = std::future::ready(()) => {}
            }
            drop(rx);
            assert_eq!(budget.slots_available(), 1);
            assert!(budget.lock_ips().is_empty());
            assert_eq!(budget.bytes.available_permits(), PER_READER_MAX - cost);
            release.send(()).unwrap();
            busy.await.unwrap();
            // A sentinel on the same blocking thread waits for the detached job.
            tokio::task::spawn_blocking(|| ()).await.unwrap();
            assert_eq!(budget.bytes.available_permits(), PER_READER_MAX);
        });
    }
}
