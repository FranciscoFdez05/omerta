//! Progress reporting and cooperative cancellation.

use std::io::{self, Read};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Receives byte-level progress. Implementations must be cheap: they are
/// called once per buffer.
pub trait ProgressSink: Send + Sync {
    /// `processed` bytes out of `total` (0 if unknown) for the item `label`.
    fn on_progress(&self, label: &str, processed: u64, total: u64);
}

/// Progress sink that ignores everything.
pub struct NoProgress;

impl ProgressSink for NoProgress {
    fn on_progress(&self, _label: &str, _processed: u64, _total: u64) {}
}

/// Shared cancellation flag. Cloning shares the same flag.
#[derive(Clone, Default, Debug)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// Marker carried inside `io::Error` when an operation is cancelled.
#[derive(Debug)]
pub(crate) struct CancelledMarker;

impl std::fmt::Display for CancelledMarker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("cancelled")
    }
}

impl std::error::Error for CancelledMarker {}

pub(crate) fn cancelled_io() -> io::Error {
    io::Error::other(CancelledMarker)
}

pub(crate) fn is_cancelled_io(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<CancelledMarker>())
}

/// Shared progress state for one item.
pub(crate) struct Tracker<'a> {
    pub sink: &'a dyn ProgressSink,
    pub cancel: &'a CancelToken,
    pub label: String,
    pub total: u64,
    pub processed: u64,
}

impl<'a> Tracker<'a> {
    pub fn new(
        sink: &'a dyn ProgressSink,
        cancel: &'a CancelToken,
        label: String,
        total: u64,
    ) -> Self {
        sink.on_progress(&label, 0, total);
        Self {
            sink,
            cancel,
            label,
            total,
            processed: 0,
        }
    }

    pub fn advance(&mut self, amount: usize) -> io::Result<()> {
        if self.cancel.is_cancelled() {
            return Err(cancelled_io());
        }
        self.processed += amount as u64;
        self.sink
            .on_progress(&self.label, self.processed, self.total);
        Ok(())
    }
}

/// Reader adapter that reports progress and honors cancellation.
pub(crate) struct ProgressReader<'t, 'a, R> {
    pub inner: R,
    pub tracker: &'t mut Tracker<'a>,
}

impl<R: Read> Read for ProgressReader<'_, '_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let readCount = self.inner.read(buffer)?;
        self.tracker.advance(readCount)?;
        Ok(readCount)
    }
}
