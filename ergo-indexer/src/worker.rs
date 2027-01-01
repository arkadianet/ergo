use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

/// Owned dedicated indexer thread. Dropping requests cancellation. Use
/// [`Self::join`] to wait for the current atomic step and release worker-owned
/// database references. Drop alone cannot synchronously drain a blocking step.
pub struct IndexerWorker {
    cancel: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl IndexerWorker {
    pub(crate) fn spawn(
        cancel: Arc<AtomicBool>,
        run: impl FnOnce(Arc<AtomicBool>) + Send + 'static,
    ) -> std::io::Result<Self> {
        let worker_cancel = Arc::clone(&cancel);
        let thread = std::thread::Builder::new()
            .name("extra-indexer".into())
            .stack_size(ergo_ser::decode_stack::DECODE_THREAD_STACK_BYTES)
            .spawn(move || run(worker_cancel))?;
        Ok(Self {
            cancel,
            thread: Some(thread),
        })
    }

    /// Request cancellation and wait for the worker. This blocks, so async
    /// callers must join through `spawn_blocking`, not on a runtime worker.
    pub fn join(mut self) -> std::thread::Result<()> {
        self.cancel.store(true, Ordering::Release);
        let thread = self.thread.take().expect("owned indexer thread");
        thread.thread().unpark();
        thread.join()
    }
}

impl Drop for IndexerWorker {
    fn drop(&mut self) {
        // Also covers partial node boot failure before RunHandle is created.
        self.cancel.store(true, Ordering::Release);
    }
}
