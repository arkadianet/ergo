//! Per-peer outbound limits. Permits cover queued and currently writing frames.

use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ergo_p2p::block_compression;
use ergo_p2p::connection::MAX_PAYLOAD_SIZE;
use ergo_p2p::extensions::{self, ExtensionMessage, Extensions};
use ergo_p2p::framing::{wire_len, MessageFrame};
use ergo_p2p::message::{CODE_MODIFIER, CODE_P2P_EXTENSION};
use tokio::sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore};

/// Enough small messages for a header-download burst, independently of bytes.
pub const MAX_MESSAGES: usize = 2048;
/// Retained payload allocations plus framing. Serialization of the current
/// frame can temporarily require one additional MAX_PAYLOAD_SIZE allocation.
pub const MAX_BYTES: usize = 16 * 1024 * 1024;

pub struct Sender {
    connection: u64,
    tx: mpsc::Sender<QueuedFrame>,
    bytes: Arc<Semaphore>,
    page: Arc<Semaphore>,
    stop: watch::Sender<bool>,
}

pub struct Receiver {
    pub(super) connection: u64,
    rx: mpsc::Receiver<QueuedFrame>,
    pub(super) stop: watch::Receiver<bool>,
    /// How long the first message waits; see [`Self::with_pause`].
    pub(super) pause: Duration,
}

pub struct QueuedFrame {
    frame: MessageFrame,
    _permit: OwnedSemaphorePermit,
    _page: Option<Box<PagePermit>>,
}

/// One page per socket, eight across the process, from the first lookup
/// through compression, queueing and writing. Dropping any stage frees both.
static PAGES: Semaphore = Semaphore::const_new(8);

struct PagePermit {
    _peer: OwnedSemaphorePermit,
    _global: tokio::sync::SemaphorePermit<'static>,
}

pub(crate) struct PageReservation<'a> {
    sender: &'a Sender,
    permit: PagePermit,
}

impl PageReservation<'_> {
    pub(crate) fn send(self, tag: u32, headers: Vec<Vec<u8>>) -> Result<(), SendError> {
        let payload = ExtensionMessage::Headers { tag, headers }
            .encode()
            .map_err(|_| SendError)?;
        self.sender.enqueue(
            MessageFrame {
                code: CODE_P2P_EXTENSION,
                payload,
            },
            Some(Box::new(self.permit)),
        )
    }
}

static ENCODERS: Semaphore = Semaphore::const_new(block_compression::WORKERS_PER_DIRECTION);

impl QueuedFrame {
    /// Keep the original queue charge through the worker and the write.
    /// If both encoder slots are busy, send plain without queuing more work.
    pub(super) async fn prepare(mut self, negotiated: Extensions) -> std::io::Result<Self> {
        if self.code == CODE_P2P_EXTENSION {
            // Only typed APIs can enqueue such a frame. Recheck
            // against this socket immediately before it goes on the wire.
            if !negotiated.supports([self.payload[0], self.payload[1]]) {
                return Err(std::io::Error::other("unnegotiated outbound extension"));
            }
            if self._page.is_none() {
                return Ok(self);
            }
        } else if !negotiated.block_compression
            || self.code != CODE_MODIFIER
            || !block_compression::eligible(&self.payload)
        {
            return Ok(self);
        }
        let Ok(worker) = ENCODERS.try_acquire() else {
            return Ok(self);
        };
        tokio::task::spawn_blocking(move || {
            let _worker = worker;
            let encoded = if self._page.is_some() {
                extensions::compress_header_page(&self.payload)
            } else {
                block_compression::encode(&self.payload)
            };
            if let Some(payload) = encoded {
                self.frame = MessageFrame {
                    code: CODE_P2P_EXTENSION,
                    payload,
                };
            }
            self
        })
        .await
        .map_err(std::io::Error::other)
    }
}

#[derive(Debug)]
pub struct SendError;

pub fn channel(messages: usize) -> (Sender, Receiver) {
    with_limits(messages, MAX_BYTES)
}

fn with_limits(messages: usize, bytes: usize) -> (Sender, Receiver) {
    // Bind messages and teardown to a particular socket even on reconnect
    // to the same address. Zero is reserved for synthetic test messages.
    static NEXT_CONNECTION: AtomicU64 = AtomicU64::new(1);
    let connection = NEXT_CONNECTION.fetch_add(1, Ordering::Relaxed);
    let (tx, rx) = mpsc::channel(messages);
    let (stop, stopped) = watch::channel(false);
    (
        Sender {
            connection,
            tx,
            bytes: Arc::new(Semaphore::new(bytes)),
            page: Arc::new(Semaphore::new(1)),
            stop,
        },
        Receiver {
            connection,
            rx,
            stop: stopped,
            pause: Duration::ZERO,
        },
    )
}

impl Sender {
    /// Payload bytes that can be queued now.
    pub fn room(&self) -> usize {
        self.bytes.available_permits()
    }

    pub fn connection_id(&self) -> u64 {
        self.connection
    }

    /// Remaining queue entries, independent of the byte limit.
    pub fn slots(&self) -> usize {
        self.tx.capacity()
    }

    pub(crate) fn reserve_header_page(&self) -> Option<PageReservation<'_>> {
        if self.slots() == 0 || *self.stop.borrow() {
            return None;
        }
        Some(PageReservation {
            sender: self,
            permit: PagePermit {
                _peer: self.page.clone().try_acquire_owned().ok()?,
                _global: PAGES.try_acquire().ok()?,
            },
        })
    }

    /// Bounded control traffic is best effort. It shares both limits with
    /// data but cannot force a disconnect when no room remains.
    /// Return the charged payload length after successful queue admission.
    pub fn try_send_extension(&self, msg: ExtensionMessage) -> Result<usize, SendError> {
        if matches!(
            msg,
            ExtensionMessage::Headers { .. } | ExtensionMessage::CompressedHeaders { .. }
        ) {
            return Err(SendError);
        }
        let payload = msg.encode().map_err(|_| SendError)?;
        let size = payload.len();
        self.enqueue(
            MessageFrame {
                code: CODE_P2P_EXTENSION,
                payload,
            },
            None,
        )?;
        Ok(size)
    }

    pub fn try_send(&self, frame: MessageFrame) -> Result<(), SendError> {
        // The action loop may never enqueue an arbitrary envelope.
        if frame.code == CODE_P2P_EXTENSION || self.enqueue(frame, None).is_err() {
            // Wake the socket task even when it is blocked writing. Callers
            // that ignore a failed dispatch cannot leave the peer alive.
            let _ = self.stop.send(true);
            return Err(SendError);
        }
        Ok(())
    }

    fn enqueue(&self, frame: MessageFrame, page: Option<Box<PagePermit>>) -> Result<(), SendError> {
        if *self.stop.borrow() || frame.payload.len() > MAX_PAYLOAD_SIZE {
            return Err(SendError);
        }
        // Charge allocation capacity, not just initialized length.
        let charge = u32::try_from(wire_len(frame.payload.capacity())).map_err(|_| SendError)?;
        let permit = self
            .bytes
            .clone()
            .try_acquire_many_owned(charge)
            .map_err(|_| SendError)?;
        self.tx
            .try_send(QueuedFrame {
                frame,
                _permit: permit,
                _page: page,
            })
            .map_err(|_| SendError)
    }
}

impl Receiver {
    /// Hold the first message back until the peer has sent one, or for `pause`.
    pub fn with_pause(mut self, pause: Duration) -> Self {
        self.pause = pause;
        self
    }
}

impl Deref for Receiver {
    type Target = mpsc::Receiver<QueuedFrame>;
    fn deref(&self) -> &Self::Target {
        &self.rx
    }
}
impl DerefMut for Receiver {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.rx
    }
}
impl Deref for QueuedFrame {
    type Target = MessageFrame;
    fn deref(&self) -> &Self::Target {
        &self.frame
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(n: usize) -> MessageFrame {
        MessageFrame {
            code: 1,
            payload: vec![0; n],
        }
    }

    #[tokio::test]
    async fn compression_keeps_the_original_queue_charge_and_never_queues_for_cpu() {
        let original = MessageFrame {
            code: CODE_MODIFIER,
            payload: vec![102; 8192],
        };
        let charge = wire_len(original.payload.len());
        let (tx, mut rx) = with_limits(2, charge);
        tx.try_send(original.clone()).unwrap();
        let busy = ENCODERS
            .try_acquire_many(block_compression::WORKERS_PER_DIRECTION as u32)
            .unwrap();
        let extensions = Extensions {
            block_compression: true,
            ..Default::default()
        };
        let plain = rx.try_recv().unwrap().prepare(extensions).await.unwrap();
        assert_eq!(plain.code, CODE_MODIFIER);
        assert_eq!(plain.payload, original.payload);
        assert_eq!(tx.room(), 0);
        drop((busy, plain));
        assert_eq!(tx.room(), charge);

        tx.try_send(original).unwrap();
        let packed = rx.try_recv().unwrap().prepare(extensions).await.unwrap();
        assert_eq!(packed.code, CODE_P2P_EXTENSION);
        assert!(wire_len(packed.payload.len()) < charge);
        assert_eq!(tx.room(), 0);
        drop(packed);
        assert_eq!(tx.room(), charge);
        assert!(tx
            .try_send(MessageFrame {
                code: CODE_P2P_EXTENSION,
                payload: vec![1, 1],
            })
            .is_err());
        assert_eq!(tx.room(), charge);
    }

    #[tokio::test]
    async fn typed_controls_share_limits_and_require_the_right_negotiated_pair() {
        let msg = ExtensionMessage::Decline {
            tag: 1,
            reasons: vec![1],
        };
        let wire = wire_len(msg.encode().unwrap().len());
        let (tx, mut rx) = with_limits(1, wire);
        let (other, _) = channel(1);
        assert_ne!(tx.connection_id(), other.connection_id());
        tx.try_send_extension(msg.clone()).unwrap();
        assert_eq!(tx.slots(), 0);
        assert_eq!(tx.room(), 0);
        assert!(tx.try_send_extension(msg.clone()).is_err());
        assert!(!*rx.stop.borrow());
        let wrong = Extensions {
            block_compression: true,
            history_ranges: true,
            ..Default::default()
        };
        assert!(rx.try_recv().unwrap().prepare(wrong).await.is_err());
        assert_eq!(tx.room(), wire);
        tx.try_send_extension(msg.clone()).unwrap();
        let right = Extensions {
            section_declines: true,
            ..Default::default()
        };
        let got = rx.try_recv().unwrap().prepare(right).await.unwrap();
        assert_eq!(got.code, CODE_P2P_EXTENSION);
        assert_eq!(ExtensionMessage::decode(&got.payload), Ok(msg));
        assert_eq!(tx.room(), 0);
        drop(got);
        assert_eq!(tx.room(), wire);
    }

    #[test]
    fn byte_limit_includes_in_flight_frame_and_releases_on_drop() {
        let (tx, mut rx) = with_limits(8, wire_len(32));
        tx.try_send(frame(32)).unwrap();
        let writing = rx.try_recv().unwrap();
        assert_eq!(tx.bytes.available_permits(), 0);
        drop(writing);
        tx.try_send(frame(32)).unwrap();
        assert!(tx.try_send(frame(1)).is_err());
        assert!(*rx.stop.borrow());
        drop(rx);
        assert_eq!(tx.bytes.available_permits(), wire_len(32));
    }

    #[test]
    fn message_limit_is_independent_and_failed_enqueue_releases_permit() {
        let (tx, rx) = with_limits(1, 1000);
        tx.try_send(frame(0)).unwrap();
        assert!(tx.try_send(frame(0)).is_err());
        assert_eq!(tx.bytes.available_permits(), 1000 - wire_len(0));
        assert!(*rx.stop.borrow());
        drop(rx);
        assert_eq!(tx.bytes.available_permits(), 1000);
    }

    #[test]
    fn spare_capacity_is_charged_and_closed_receiver_leaks_no_permits() {
        let (tx, rx) = with_limits(8, 100);
        let mut f = frame(0);
        f.payload.reserve(200);
        assert!(tx.try_send(f).is_err());
        assert_eq!(tx.bytes.available_permits(), 100);
        drop(rx);
        let (tx, rx) = with_limits(8, 100);
        drop(rx);
        assert!(tx.try_send(frame(10)).is_err());
        assert_eq!(tx.bytes.available_permits(), 100);
    }
}
