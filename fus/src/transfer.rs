// Copyright 2026 John "topjohnwu" Wu
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Encapsulated resumable download validation, dictionary loading, and coalesced stream transfer.

use crate::checkpoint::{CheckpointMeta, CheckpointState};
use crate::compat::{Clock, MaybeSend};
use crate::resumable::{Checkpoint, Resumable, ResumableAsyncRead};
use futures::future::{Either, poll_fn, select};
use futures::io::AsyncReadExt;
use std::fmt;
use std::future::Future;
use std::io;
use std::pin::{Pin, pin};
use std::task::Poll;
use std::time::Duration;

const DEFAULT_WRITE_BUF_SIZE: usize = 2 * 1024 * 1024;
const DEFAULT_CHECKPOINT_INTERVAL: u64 = 32 * 1024 * 1024;
const DEFAULT_COALESCE_MAX_WAIT: Duration = Duration::from_millis(250);

/// Validates persisted `SAMLOADR` checkpoint metadata against `checksum`,
/// `existing_len`, and `source`, returning the typed checkpoint and required
/// trailing output dictionary length if resumption is valid.
pub(crate) fn validate_resume_checkpoint<S: Resumable>(
    meta_bytes: &[u8],
    checksum: [u8; 16],
    existing_len: u64,
    source: &S,
) -> Option<(S::Checkpoint, usize)> {
    let target_size = source.output_size();
    let meta = CheckpointMeta::from_bytes(meta_bytes, checksum, target_size)?;
    let cp = S::Checkpoint::try_from(meta.state).ok()?;
    let dict_len = source.resume_dict_len(&cp)?;
    let out = cp.output_offset();
    (cp.source_offset() > 0 && out < target_size && out <= existing_len && (dict_len as u64) <= out)
        .then_some((cp, dict_len))
}

/// Tuning parameters for [`transfer_resumable`].
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct TransferConfig {
    /// Maximum in-memory write coalescing buffer size in bytes (default: 2 MiB).
    pub write_buf_size: usize,
    /// Minimum output byte interval between periodic checkpoints (default: 32 MiB).
    pub checkpoint_interval: u64,
    /// Maximum elapsed time before flushing buffered writes (default: 250 ms).
    pub coalesce_max_wait: Duration,
    /// Optional maximum elapsed time before persisting an available checkpoint (default: `None`).
    pub checkpoint_max_wait: Option<Duration>,
}

impl Default for TransferConfig {
    fn default() -> Self {
        Self {
            write_buf_size: DEFAULT_WRITE_BUF_SIZE,
            checkpoint_interval: DEFAULT_CHECKPOINT_INTERVAL,
            coalesce_max_wait: DEFAULT_COALESCE_MAX_WAIT,
            checkpoint_max_wait: None,
        }
    }
}

impl TransferConfig {
    /// Sets the maximum in-memory write coalescing buffer size in bytes.
    pub const fn with_write_buf_size(mut self, bytes: usize) -> Self {
        self.write_buf_size = bytes;
        self
    }

    /// Sets the minimum output byte interval between periodic checkpoints.
    pub const fn with_checkpoint_interval(mut self, bytes: u64) -> Self {
        self.checkpoint_interval = bytes;
        self
    }

    /// Sets the maximum elapsed time before flushing buffered writes.
    pub const fn with_coalesce_max_wait(mut self, wait: Duration) -> Self {
        self.coalesce_max_wait = wait;
        self
    }

    /// Sets the optional maximum elapsed time before persisting an available checkpoint.
    pub const fn with_checkpoint_max_wait(mut self, wait: Option<Duration>) -> Self {
        self.checkpoint_max_wait = wait;
        self
    }
}

/// Status reported once resume validation completes and streaming is about to begin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransferStart {
    /// Starting a fresh download (no prior partial state).
    Fresh,
    /// Prior partial data or checkpoint metadata was incompatible/corrupt and was cleared.
    Restarted,
    /// Resuming from a validated mid-stream checkpoint.
    Resumed {
        /// Bytes already persisted in the destination output.
        output_offset: u64,
        /// Consumed bytes in the underlying source stream at the resume point.
        source_offset: u64,
    },
}

/// Destination sink for [`transfer_resumable`].
pub trait PartSink: MaybeSend {
    /// Existing byte length of the partial output, or `0` if empty or new.
    fn existing_len(&mut self) -> impl Future<Output = io::Result<u64>> + MaybeSend;

    /// Reads up to `buf.len()` bytes starting at `offset` (used to load Deflate
    /// resume dictionaries when required).
    fn read_at(
        &mut self,
        offset: u64,
        buf: &mut [u8],
    ) -> impl Future<Output = io::Result<usize>> + MaybeSend;

    /// Truncates (or clears) the partial output to `len` bytes.
    fn truncate(&mut self, len: u64) -> impl Future<Output = io::Result<()>> + MaybeSend;

    /// Reads any persisted `SAMLOADR` checkpoint sidecar bytes, if present.
    fn read_checkpoint(&mut self) -> impl Future<Output = io::Result<Option<Vec<u8>>>> + MaybeSend;

    /// Writes `data` at `offset` in the partial output.
    fn write(
        &mut self,
        offset: u64,
        data: &[u8],
    ) -> impl Future<Output = io::Result<()>> + MaybeSend;

    /// Persists a serialized `SAMLOADR` checkpoint sidecar after data writes are flushed.
    fn save_checkpoint(
        &mut self,
        meta_bytes: &[u8],
    ) -> impl Future<Output = io::Result<()>> + MaybeSend;

    /// Removes any stale checkpoint sidecar when restarting from scratch.
    fn clear_checkpoint(&mut self) -> impl Future<Output = io::Result<()>> + MaybeSend;

    /// Called once after resume validation/truncation succeeds and before opening
    /// or resuming the stream.
    fn on_start(&mut self, _start: TransferStart) {}
}

/// Failure returned by [`transfer_resumable`].
#[derive(Debug)]
#[non_exhaustive]
pub enum TransferError {
    /// Transfer was interrupted by the caller's cancellation future.
    Cancelled,
    /// Underlying stream or sink I/O failure.
    Io(io::Error),
}

impl fmt::Display for TransferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("transfer cancelled"),
            Self::Io(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for TransferError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Cancelled => None,
            Self::Io(e) => Some(e),
        }
    }
}

impl From<io::Error> for TransferError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

async fn flush_buf<S: PartSink>(
    sink: &mut S,
    buf: &[u8],
    filled: &mut usize,
    write_pos: &mut u64,
) -> io::Result<()> {
    let n = *filled;
    if n == 0 {
        return Ok(());
    }
    *filled = 0;
    sink.write(*write_pos, &buf[..n]).await?;
    *write_pos += n as u64;
    Ok(())
}

async fn is_cancelled<C: Future<Output = ()>>(mut cancel: Pin<&mut C>) -> bool {
    poll_fn(|cx| Poll::Ready(cancel.as_mut().poll(cx).is_ready())).await
}

async fn select_cancellable<T, F, C>(cancel: Pin<&mut C>, fut: F) -> Result<T, TransferError>
where
    F: Future<Output = io::Result<T>>,
    C: Future<Output = ()>,
{
    match select(cancel, pin!(fut)).await {
        Either::Left(((), _)) => Err(TransferError::Cancelled),
        Either::Right((res, _)) => Ok(res?),
    }
}

async fn write_resumable_stream<R, S, C>(
    mut reader: R,
    sink: &mut S,
    start_pos: u64,
    target_size: u64,
    checksum: [u8; 16],
    config: &TransferConfig,
    mut cancel: Pin<&mut C>,
) -> Result<(), TransferError>
where
    R: ResumableAsyncRead,
    R::Checkpoint: Into<CheckpointState>,
    S: PartSink,
    C: Future<Output = ()>,
{
    let remaining = target_size.saturating_sub(start_pos);
    // Keep `buf_size >= 1` so `reader.read` still polls EOF/CRC verification
    // even on 0-byte streams or streams already resumed at `target_size`.
    let buf_size = (remaining.min(config.write_buf_size.max(1) as u64) as usize).max(1);
    let mut buf = vec![0u8; buf_size];
    let mut filled = 0usize;
    let mut write_pos = start_pos;
    let mut last_persisted_offset = start_pos;
    let mut latest_cp: Option<R::Checkpoint> = None;
    let min_delta = config.checkpoint_interval.max(1);
    let mut last_flush = Clock::now();
    let mut last_checkpoint = last_flush;

    enum ReadStep {
        Cancelled,
        Data(io::Result<usize>),
    }

    let (is_cancelled, read_err): (bool, Option<io::Error>) = loop {
        let step = match select(cancel.as_mut(), pin!(reader.read(&mut buf[filled..]))).await {
            Either::Left(((), _)) => ReadStep::Cancelled,
            Either::Right((res, _)) => ReadStep::Data(res),
        };

        match step {
            ReadStep::Cancelled => break (true, None),
            ReadStep::Data(Ok(0)) => {
                drop(reader);
                flush_buf(sink, &buf, &mut filled, &mut write_pos).await?;
                if write_pos != target_size {
                    return Err(TransferError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!("incomplete download: wrote {write_pos} of {target_size} bytes"),
                    )));
                }
                return Ok(());
            }
            ReadStep::Data(Ok(n)) => {
                let new_filled = filled + n;
                if write_pos
                    .checked_add(new_filled as u64)
                    .is_none_or(|end| end > target_size)
                {
                    return Err(TransferError::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "stream exceeded declared target size",
                    )));
                }
                filled = new_filled;

                if let Some(cp) = reader.checkpoint().filter(|cp| {
                    cp.output_offset() > last_persisted_offset && cp.output_offset() < target_size
                }) {
                    latest_cp = Some(cp);
                }

                let cp_due = latest_cp.take_if(|cp| {
                    cp.output_offset() >= last_persisted_offset.saturating_add(min_delta)
                        || config
                            .checkpoint_max_wait
                            .is_some_and(|max_wait| last_checkpoint.elapsed_at_least(max_wait))
                });

                if let Some(cp) = cp_due {
                    let cp_offset = cp.output_offset();
                    flush_buf(sink, &buf, &mut filled, &mut write_pos).await?;
                    let meta_bytes = CheckpointMeta {
                        checksum,
                        target_size,
                        state: cp.into(),
                    }
                    .to_bytes();
                    sink.save_checkpoint(&meta_bytes).await?;
                    last_persisted_offset = cp_offset;
                    let done = Clock::now();
                    last_flush = done;
                    last_checkpoint = done;
                } else if filled == buf.len()
                    || last_flush.elapsed_at_least(config.coalesce_max_wait)
                {
                    flush_buf(sink, &buf, &mut filled, &mut write_pos).await?;
                    last_flush = Clock::now();
                }
            }
            ReadStep::Data(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
            ReadStep::Data(Err(e)) => break (false, Some(e)),
        }
    };

    drop(reader);
    let allow_checkpoint = read_err
        .as_ref()
        .is_none_or(|e| e.kind() != io::ErrorKind::InvalidData);
    if allow_checkpoint
        && let Some(cp) = latest_cp.filter(|cp| cp.output_offset() > last_persisted_offset)
        && flush_buf(sink, &buf, &mut filled, &mut write_pos)
            .await
            .is_ok()
    {
        let meta_bytes = CheckpointMeta {
            checksum,
            target_size,
            state: cp.into(),
        }
        .to_bytes();
        let _ = sink.save_checkpoint(&meta_bytes).await;
    }

    if is_cancelled {
        Err(TransferError::Cancelled)
    } else {
        Err(TransferError::Io(read_err.unwrap_or_else(|| {
            io::Error::other("unknown stream error")
        })))
    }
}

/// Transfers a [`Resumable`] source to `sink`, automatically handling checkpoint
/// validation, dictionary loading, stream opening/resumption, write coalescing,
/// periodic checkpoint persistence, and exact `output_size` validation.
pub async fn transfer_resumable<S, K, C>(
    source: &S,
    sink: &mut K,
    checksum: [u8; 16],
    config: &TransferConfig,
    cancel: C,
) -> Result<(), TransferError>
where
    S: Resumable,
    K: PartSink,
    C: Future<Output = ()>,
{
    let mut cancel = pin!(cancel);
    let target_size = source.output_size();
    let existing_len = sink.existing_len().await?;
    let meta_bytes = sink.read_checkpoint().await?;
    let valid_resume = meta_bytes
        .as_deref()
        .and_then(|b| validate_resume_checkpoint(b, checksum, existing_len, source));

    if let Some((cp, dict_len)) = valid_resume {
        let start_pos = cp.output_offset();
        if existing_len > start_pos {
            sink.truncate(start_pos).await?;
        }

        let mut dict = vec![0u8; dict_len];
        if dict_len > 0 {
            let dict_start = start_pos - dict_len as u64;
            let mut filled = 0;
            while filled < dict_len {
                match sink
                    .read_at(dict_start + filled as u64, &mut dict[filled..])
                    .await
                {
                    Ok(0) => {
                        return Err(TransferError::Io(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            format!(
                                "short resume dictionary read: expected {dict_len} bytes, got {filled}"
                            ),
                        )));
                    }
                    Ok(n) => filled += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e.into()),
                }
            }
        }

        if is_cancelled(cancel.as_mut()).await {
            return Err(TransferError::Cancelled);
        }

        sink.on_start(TransferStart::Resumed {
            output_offset: start_pos,
            source_offset: cp.source_offset(),
        });

        let reader = select_cancellable(cancel.as_mut(), source.resume(&cp, &dict)).await?;
        drop(dict);
        write_resumable_stream(
            reader,
            sink,
            start_pos,
            target_size,
            checksum,
            config,
            cancel,
        )
        .await
    } else {
        let had_prior_state = existing_len > 0 || meta_bytes.is_some();
        if had_prior_state {
            sink.clear_checkpoint().await?;
            if existing_len > 0 {
                sink.truncate(0).await?;
            }
        }

        if is_cancelled(cancel.as_mut()).await {
            return Err(TransferError::Cancelled);
        }

        sink.on_start(if had_prior_state {
            TransferStart::Restarted
        } else {
            TransferStart::Fresh
        });

        let reader = select_cancellable(cancel.as_mut(), source.open_resumable()).await?;
        write_resumable_stream(reader, sink, 0, target_size, checksum, config, cancel).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::DataSource;
    use crate::resumable::OffsetCheckpoint;
    use crate::resumable::sealed::ResumableInternal;
    use futures::channel::oneshot;
    use futures::executor::block_on;
    use futures::io::AsyncRead;
    use std::task::Context;

    const CHECKSUM: [u8; 16] = [0x5A; 16];

    struct MemSink {
        data: Vec<u8>,
        checkpoint: Option<Vec<u8>>,
        writes: usize,
        saved_checkpoints: Vec<Vec<u8>>,
        starts: Vec<TransferStart>,
        max_read_chunk: Option<usize>,
        inject_eintr_reads: usize,
        force_short_read: bool,
    }

    impl MemSink {
        fn new() -> Self {
            Self {
                data: Vec::new(),
                checkpoint: None,
                writes: 0,
                saved_checkpoints: Vec::new(),
                starts: Vec::new(),
                max_read_chunk: None,
                inject_eintr_reads: 0,
                force_short_read: false,
            }
        }
    }

    impl PartSink for MemSink {
        async fn existing_len(&mut self) -> io::Result<u64> {
            Ok(self.data.len() as u64)
        }

        async fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            if self.inject_eintr_reads > 0 {
                self.inject_eintr_reads -= 1;
                return Err(io::Error::new(io::ErrorKind::Interrupted, "eintr"));
            }
            if self.force_short_read {
                return Ok(0);
            }
            let start = offset as usize;
            if start >= self.data.len() {
                return Ok(0);
            }
            let avail = self.data.len() - start;
            let limit = self.max_read_chunk.unwrap_or(buf.len());
            let n = buf.len().min(avail).min(limit);
            buf[..n].copy_from_slice(&self.data[start..start + n]);
            Ok(n)
        }

        async fn truncate(&mut self, len: u64) -> io::Result<()> {
            self.data.truncate(len as usize);
            Ok(())
        }

        async fn read_checkpoint(&mut self) -> io::Result<Option<Vec<u8>>> {
            Ok(self.checkpoint.clone())
        }

        async fn write(&mut self, offset: u64, chunk: &[u8]) -> io::Result<()> {
            self.writes += 1;
            let end = offset as usize + chunk.len();
            if self.data.len() < end {
                self.data.resize(end, 0);
            }
            self.data[offset as usize..end].copy_from_slice(chunk);
            Ok(())
        }

        async fn save_checkpoint(&mut self, meta_bytes: &[u8]) -> io::Result<()> {
            let bytes = meta_bytes.to_vec();
            self.checkpoint = Some(bytes.clone());
            self.saved_checkpoints.push(bytes);
            Ok(())
        }

        async fn clear_checkpoint(&mut self) -> io::Result<()> {
            self.checkpoint = None;
            Ok(())
        }

        fn on_start(&mut self, start: TransferStart) {
            self.starts.push(start);
        }
    }

    struct ScriptedReader {
        steps: Vec<io::Result<Vec<u8>>>,
        idx: usize,
        pos: u64,
        target: u64,
    }

    impl AsyncRead for ScriptedReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            if self.idx >= self.steps.len() {
                return Poll::Pending;
            }
            let idx = self.idx;
            self.idx += 1;
            let next = std::mem::replace(&mut self.steps[idx], Ok(Vec::new()));
            match next {
                Ok(chunk) => {
                    let n = chunk.len().min(buf.len());
                    buf[..n].copy_from_slice(&chunk[..n]);
                    self.pos += n as u64;
                    Poll::Ready(Ok(n))
                }
                Err(e) => Poll::Ready(Err(e)),
            }
        }
    }

    impl ResumableAsyncRead for ScriptedReader {
        type Checkpoint = OffsetCheckpoint;
        fn checkpoint(&self) -> Option<OffsetCheckpoint> {
            (self.pos > 0 && self.pos < self.target).then_some(OffsetCheckpoint::new(self.pos))
        }
    }

    struct ScriptedSource {
        target: u64,
        steps: Vec<io::Result<Vec<u8>>>,
        hang_open: bool,
    }

    impl ResumableInternal for ScriptedSource {
        type Checkpoint = OffsetCheckpoint;

        fn resume_dict_len(&self, cp: &OffsetCheckpoint) -> Option<usize> {
            (cp.source_offset() > 0 && cp.output_offset() < self.target).then_some(0)
        }

        async fn open_resumable(
            &self,
        ) -> io::Result<impl ResumableAsyncRead<Checkpoint = OffsetCheckpoint>> {
            if self.hang_open {
                std::future::pending::<()>().await;
            }
            Ok(ScriptedReader {
                steps: self
                    .steps
                    .iter()
                    .map(|s| match s {
                        Ok(v) => Ok(v.clone()),
                        Err(e) => Err(io::Error::new(e.kind(), e.to_string())),
                    })
                    .collect(),
                idx: 0,
                pos: 0,
                target: self.target,
            })
        }

        async fn resume<'a>(
            &'a self,
            _cp: &OffsetCheckpoint,
            _dict: &[u8],
        ) -> io::Result<impl ResumableAsyncRead<Checkpoint = OffsetCheckpoint> + use<'a>> {
            self.open_resumable().await
        }
    }

    impl Resumable for ScriptedSource {
        fn output_size(&self) -> u64 {
            self.target
        }

        fn source_size(&self) -> u64 {
            self.target
        }
    }

    #[test]
    fn test_validate_resume_checkpoint_and_coalescing() {
        let payload: Vec<u8> = (0..64_000).map(|i| (i * 13) as u8).collect();
        let source = payload.as_slice();

        let cp = OffsetCheckpoint::new(16_384);
        let meta = CheckpointMeta {
            checksum: CHECKSUM,
            target_size: payload.len() as u64,
            state: CheckpointState::Offset(cp),
        }
        .to_bytes();

        assert_eq!(
            validate_resume_checkpoint(&meta, CHECKSUM, 20_000, &source),
            Some((cp, 0))
        );
        assert_eq!(
            validate_resume_checkpoint(&meta, CHECKSUM, 16_000, &source),
            None
        );
        assert_eq!(
            validate_resume_checkpoint(&meta, [0x99; 16], 20_000, &source),
            None
        );

        let scripted = ScriptedSource {
            target: payload.len() as u64,
            steps: vec![
                Ok(payload[..16_000].to_vec()),
                Err(io::Error::new(io::ErrorKind::Interrupted, "eintr")),
                Ok(payload[16_000..40_000].to_vec()),
                Ok(payload[40_000..].to_vec()),
                Ok(Vec::new()),
            ],
            hang_open: false,
        };
        let mut sink = MemSink::new();
        let cfg = TransferConfig {
            write_buf_size: 128 * 1024,
            checkpoint_interval: 32 * 1024,
            coalesce_max_wait: Duration::from_secs(60),
            checkpoint_max_wait: None,
        };
        block_on(transfer_resumable(
            &scripted,
            &mut sink,
            CHECKSUM,
            &cfg,
            futures::future::pending(),
        ))
        .unwrap();

        assert_eq!(sink.starts, [TransferStart::Fresh]);
        assert_eq!(sink.data, payload);
        assert_eq!(sink.writes, 2);
        assert_eq!(sink.saved_checkpoints.len(), 1);
        let parsed =
            CheckpointMeta::from_bytes(&sink.saved_checkpoints[0], CHECKSUM, payload.len() as u64)
                .unwrap();
        assert_eq!(
            parsed.state,
            CheckpointState::Offset(OffsetCheckpoint::new(40_000))
        );
    }

    #[test]
    fn test_time_based_checkpoint_cancel_and_invalid_data() {
        let mut sink = MemSink::new();
        let source = ScriptedSource {
            target: 3072,
            steps: vec![
                Ok(vec![1; 1024]),
                Ok(vec![2; 1024]),
                Ok(vec![3; 1024]),
                Ok(Vec::new()),
            ],
            hang_open: false,
        };
        let cfg = TransferConfig {
            write_buf_size: 64 * 1024,
            checkpoint_interval: 10 * 1024 * 1024,
            coalesce_max_wait: Duration::from_secs(60),
            checkpoint_max_wait: Some(Duration::ZERO),
        };
        block_on(transfer_resumable(
            &source,
            &mut sink,
            CHECKSUM,
            &cfg,
            futures::future::pending(),
        ))
        .unwrap();
        assert_eq!(sink.data.len(), 3072);
        assert!(!sink.saved_checkpoints.is_empty());

        // Cancel during open_resumable returns TransferError::Cancelled before reading
        let mut open_cancel_sink = MemSink::new();
        let (open_tx, open_rx) = oneshot::channel::<()>();
        let _ = open_tx.send(());
        let err = block_on(transfer_resumable(
            &ScriptedSource {
                target: 4096,
                steps: Vec::new(),
                hang_open: true,
            },
            &mut open_cancel_sink,
            CHECKSUM,
            &TransferConfig::default(),
            async move {
                let _ = open_rx.await;
            },
        ))
        .unwrap_err();
        assert!(matches!(err, TransferError::Cancelled));
        assert!(open_cancel_sink.starts.is_empty());

        // Cancel mid-stream saves latest checkpoint
        let (tx, rx) = oneshot::channel::<()>();
        let mut tx = Some(tx);
        struct CancelAfterFirst {
            tx: Option<oneshot::Sender<()>>,
            pos: u64,
        }
        impl AsyncRead for CancelAfterFirst {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                if self.pos == 0 {
                    let n = 1024.min(buf.len());
                    buf[..n].fill(0xAA);
                    self.pos += n as u64;
                    if let Some(t) = self.tx.take() {
                        let _ = t.send(());
                    }
                    return Poll::Ready(Ok(n));
                }
                Poll::Pending
            }
        }
        impl ResumableAsyncRead for CancelAfterFirst {
            type Checkpoint = OffsetCheckpoint;
            fn checkpoint(&self) -> Option<OffsetCheckpoint> {
                (self.pos > 0 && self.pos < 4096).then_some(OffsetCheckpoint::new(self.pos))
            }
        }
        let mut cancel_sink = MemSink::new();
        let reader = CancelAfterFirst {
            tx: tx.take(),
            pos: 0,
        };
        let mut cancel = pin!(async move {
            let _ = rx.await;
        });
        let default_cfg = TransferConfig::default();
        let err = block_on(write_resumable_stream(
            reader,
            &mut cancel_sink,
            0,
            4096,
            CHECKSUM,
            &default_cfg,
            cancel.as_mut(),
        ))
        .unwrap_err();
        assert!(matches!(err, TransferError::Cancelled));
        assert_eq!(cancel_sink.saved_checkpoints.len(), 1);
        assert_eq!(cancel_sink.data, vec![0xAA; 1024]);

        // InvalidData does NOT persist checkpoint
        let bad_source = ScriptedSource {
            target: 4096,
            steps: vec![
                Ok(vec![0xBB; 1024]),
                Err(io::Error::new(io::ErrorKind::InvalidData, "bad crc")),
            ],
            hang_open: false,
        };
        let mut bad_sink = MemSink::new();
        let err = block_on(transfer_resumable(
            &bad_source,
            &mut bad_sink,
            CHECKSUM,
            &default_cfg,
            futures::future::pending(),
        ))
        .unwrap_err();
        assert!(matches!(err, TransferError::Io(ref e) if e.kind() == io::ErrorKind::InvalidData));
        assert!(bad_sink.saved_checkpoints.is_empty());
    }

    #[test]
    fn test_transfer_resumable_dict_loading_truncation_and_restart() {
        struct DictSource {
            data: Vec<u8>,
            dict_len: usize,
        }

        impl ResumableInternal for DictSource {
            type Checkpoint = OffsetCheckpoint;

            fn resume_dict_len(&self, cp: &OffsetCheckpoint) -> Option<usize> {
                self.data.resume_dict_len(cp).map(|_| self.dict_len)
            }

            async fn open_resumable(
                &self,
            ) -> io::Result<impl ResumableAsyncRead<Checkpoint = OffsetCheckpoint>> {
                self.data.open_resumable().await
            }

            async fn resume<'a>(
                &'a self,
                cp: &OffsetCheckpoint,
                dict: &[u8],
            ) -> io::Result<impl ResumableAsyncRead<Checkpoint = OffsetCheckpoint> + use<'a>>
            {
                assert_eq!(
                    dict,
                    &self.data
                        [cp.output_offset() as usize - dict.len()..cp.output_offset() as usize]
                );
                self.data.resume(cp, dict).await
            }
        }

        impl Resumable for DictSource {
            fn output_size(&self) -> u64 {
                self.data.size()
            }

            fn source_size(&self) -> u64 {
                self.data.size()
            }
        }

        let payload: Vec<u8> = (0..8192).map(|i| ((i * 17) ^ (i >> 3)) as u8).collect();
        let src = DictSource {
            data: payload.clone(),
            dict_len: 512,
        };
        let cp = OffsetCheckpoint::new(4096);
        let meta = CheckpointMeta {
            checksum: CHECKSUM,
            target_size: payload.len() as u64,
            state: CheckpointState::Offset(cp),
        }
        .to_bytes();

        // 1. Valid resume truncates trailing uncommitted tail, retries Interrupted,
        // and loops on short read_at chunks.
        let mut sink = MemSink::new();
        sink.data = [&payload[..4096], b"uncommitted-tail"].concat();
        sink.checkpoint = Some(meta.clone());
        sink.max_read_chunk = Some(100);
        sink.inject_eintr_reads = 2;

        block_on(transfer_resumable(
            &src,
            &mut sink,
            CHECKSUM,
            &TransferConfig::default(),
            futures::future::pending(),
        ))
        .unwrap();
        assert_eq!(
            sink.starts,
            [TransferStart::Resumed {
                output_offset: 4096,
                source_offset: 4096,
            }]
        );
        assert_eq!(sink.data, payload);

        // 2. Unexpected EOF while reading resume dictionary fails with UnexpectedEof.
        let mut short_sink = MemSink::new();
        short_sink.data = payload[..4096].to_vec();
        short_sink.checkpoint = Some(meta.clone());
        short_sink.force_short_read = true;
        let err = block_on(transfer_resumable(
            &src,
            &mut short_sink,
            CHECKSUM,
            &TransferConfig::default(),
            futures::future::pending(),
        ))
        .unwrap_err();
        assert!(
            matches!(err, TransferError::Io(ref e) if e.kind() == io::ErrorKind::UnexpectedEof)
        );

        // 3. Invalid dict_len > output_offset safely clears checkpoint, truncates, and restarts.
        let bad_src = DictSource {
            data: payload.clone(),
            dict_len: 8192,
        };
        let mut restart_sink = MemSink::new();
        restart_sink.data = payload[..4096].to_vec();
        restart_sink.checkpoint = Some(meta);

        block_on(transfer_resumable(
            &bad_src,
            &mut restart_sink,
            CHECKSUM,
            &TransferConfig::default(),
            futures::future::pending(),
        ))
        .unwrap();
        assert_eq!(restart_sink.starts, [TransferStart::Restarted]);
        assert_eq!(restart_sink.data, payload);

        // 4. Truncated partial data (< checkpoint offset) also clears state and restarts.
        let mut truncated_sink = MemSink::new();
        truncated_sink.data = payload[..1024].to_vec();
        truncated_sink.checkpoint = Some(
            CheckpointMeta {
                checksum: CHECKSUM,
                target_size: payload.len() as u64,
                state: CheckpointState::Offset(cp),
            }
            .to_bytes(),
        );
        block_on(transfer_resumable(
            &src,
            &mut truncated_sink,
            CHECKSUM,
            &TransferConfig::default(),
            futures::future::pending(),
        ))
        .unwrap();
        assert_eq!(truncated_sink.starts, [TransferStart::Restarted]);
        assert_eq!(truncated_sink.data, payload);

        // 5. 0-byte source completes cleanly.
        let mut empty_sink = MemSink::new();
        block_on(transfer_resumable(
            &Vec::<u8>::new(),
            &mut empty_sink,
            CHECKSUM,
            &TransferConfig::default(),
            futures::future::pending(),
        ))
        .unwrap();
        assert_eq!(empty_sink.starts, [TransferStart::Fresh]);
        assert!(empty_sink.data.is_empty());

        // 6. Stream exceeding declared output_size fails fast with InvalidData without polling further.
        struct OverflowSource;
        struct OverflowReader {
            step: usize,
        }
        impl AsyncRead for OverflowReader {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                match self.step {
                    0 | 1 => {
                        self.step += 1;
                        let n = 1024.min(buf.len());
                        buf[..n].fill(0xAA);
                        Poll::Ready(Ok(n))
                    }
                    2 => {
                        self.step += 1;
                        let n = 1024.min(buf.len());
                        buf[..n].fill(0xBB);
                        Poll::Ready(Ok(n))
                    }
                    _ => panic!("overflow reader must not be polled after exceeding target_size"),
                }
            }
        }
        impl ResumableAsyncRead for OverflowReader {
            type Checkpoint = OffsetCheckpoint;
            fn checkpoint(&self) -> Option<OffsetCheckpoint> {
                None
            }
        }
        impl ResumableInternal for OverflowSource {
            type Checkpoint = OffsetCheckpoint;
            fn resume_dict_len(&self, _cp: &OffsetCheckpoint) -> Option<usize> {
                None
            }
            async fn open_resumable(
                &self,
            ) -> io::Result<impl ResumableAsyncRead<Checkpoint = OffsetCheckpoint>> {
                Ok(OverflowReader { step: 0 })
            }
            async fn resume<'a>(
                &'a self,
                _cp: &OffsetCheckpoint,
                _dict: &[u8],
            ) -> io::Result<impl ResumableAsyncRead<Checkpoint = OffsetCheckpoint> + use<'a>>
            {
                self.open_resumable().await
            }
        }
        impl Resumable for OverflowSource {
            fn output_size(&self) -> u64 {
                2048
            }
            fn source_size(&self) -> u64 {
                2048
            }
        }

        let mut overflow_sink = MemSink::new();
        let err = block_on(transfer_resumable(
            &OverflowSource,
            &mut overflow_sink,
            CHECKSUM,
            &TransferConfig::default().with_write_buf_size(4096),
            futures::future::pending(),
        ))
        .unwrap_err();
        assert!(matches!(err, TransferError::Io(ref e) if e.kind() == io::ErrorKind::InvalidData));
    }
}
