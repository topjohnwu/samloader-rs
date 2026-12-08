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

//! Resumable `.part` file management, `SAMLOADR` v5 sidecar checkpoint metadata,
//! and coalesced blocking disk writing.

use samloader_fus::{
    PartSink, Resumable, TransferConfig, TransferError, TransferStart, transfer_resumable,
};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use tokio::sync::watch;

const CHECKPOINT_INTERVAL: u64 = 32 * 1024 * 1024;

fn append_ext(path: &Path, ext: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(ext);
    PathBuf::from(s)
}

pub(crate) fn part_path_for(final_path: &Path) -> PathBuf {
    append_ext(final_path, ".part")
}

fn meta_path_for(part_path: &Path) -> PathBuf {
    append_ext(part_path, ".meta")
}

fn remove_meta_files(meta_path: &Path) {
    let _ = std::fs::remove_file(meta_path);
    let _ = std::fs::remove_file(append_ext(meta_path, ".tmp"));
}

fn io_with_path(path: &Path, action: &str, err: io::Error) -> io::Error {
    io::Error::new(
        err.kind(),
        format!("failed to {action} '{}': {err}", path.display()),
    )
}

fn persist_checkpoint_bytes(file: &File, meta_path: &Path, bytes: &[u8]) -> io::Result<()> {
    // Flush data blocks before advancing the persisted sidecar so power loss
    // cannot leave a newer checkpoint pointing past unwritten data.
    let result = (|| {
        file.sync_data()?;
        let tmp_path = append_ext(meta_path, ".tmp");
        let replace_res = (|| {
            let mut tmp = File::create(&tmp_path)?;
            tmp.write_all(bytes)?;
            tmp.sync_data()?;
            drop(tmp);
            std::fs::rename(&tmp_path, meta_path)
        })();
        if let Err(e) = replace_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
        Ok(())
    })();
    result.map_err(|e| io_with_path(meta_path, "persist checkpoint for", e))
}

fn finalize_part_file(
    file: File,
    part_path: &Path,
    meta_path: &Path,
    final_path: &Path,
) -> io::Result<()> {
    file.sync_data()
        .map_err(|e| io_with_path(part_path, "sync", e))?;
    drop(file);

    // `std::fs::rename` replaces existing files atomically on both Unix and Windows
    // (`SetFileInformationByHandle` / `MoveFileExW` with replace-if-exists).
    std::fs::rename(part_path, final_path).map_err(|e| io_with_path(final_path, "finalize", e))?;
    remove_meta_files(meta_path);
    Ok(())
}

/// Resolves once `cancel_rx` becomes `true`, staying pending forever if the sender is dropped.
pub(crate) async fn wait_cancelled(cancel_rx: &mut watch::Receiver<bool>) {
    if cancel_rx.wait_for(|&cancelled| cancelled).await.is_err() {
        std::future::pending::<()>().await;
    }
}

fn cancelled_error() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "download interrupted")
}

/// Progress callback interface notified once [`PartFile::transfer_from`]
/// resolves start state and as coalesced writes hit disk.
pub(crate) trait PartObserver: Send {
    fn on_start(&mut self, _start: TransferStart) {}
    fn on_written(&mut self, _bytes: u64) {}
}

impl PartObserver for () {}

/// An open sequential `.part` file paired with a `.part.meta` checkpoint sidecar,
/// prepared to receive a [`Resumable`] transfer and atomically rename on completion.
pub(crate) struct PartFile {
    file: File,
    part_path: PathBuf,
    meta_path: PathBuf,
    final_path: PathBuf,
}

impl PartFile {
    /// Opens or creates `<final_path>.part`, deleting prior `.part` and `.part.meta`
    /// state when `force` is `true`.
    pub(crate) fn open(final_path: PathBuf, force: bool) -> io::Result<Self> {
        let part_path = part_path_for(&final_path);
        let meta_path = meta_path_for(&part_path);

        tokio::task::block_in_place(|| {
            if let Some(parent) = final_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent)
                    .map_err(|e| io_with_path(parent, "create directory", e))?;
            }

            if force {
                // Keep any existing `final_path` intact until the replacement download finishes
                // cleanly and replaces it atomically in `finalize_part_file`.
                let _ = std::fs::remove_file(&part_path);
                remove_meta_files(&meta_path);
            }

            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(force)
                .open(&part_path)
                .map_err(|e| io_with_path(&part_path, "open", e))?;

            Ok(Self {
                file,
                part_path,
                meta_path,
                final_path,
            })
        })
    }

    /// Streams `source` into this `.part` file using [`transfer_resumable`] inside
    /// `block_in_place`, persisting periodic checkpoints and finalizing the file on completion.
    pub(crate) fn transfer_from<S: Resumable, O: PartObserver>(
        self,
        source: &S,
        checksum: [u8; 16],
        cancel_rx: watch::Receiver<bool>,
        observer: &mut O,
    ) -> io::Result<()> {
        self.transfer_from_with_interval(source, checksum, CHECKPOINT_INTERVAL, cancel_rx, observer)
    }

    fn transfer_from_with_interval<S: Resumable, O: PartObserver>(
        self,
        source: &S,
        checksum: [u8; 16],
        checkpoint_interval: u64,
        mut cancel_rx: watch::Receiver<bool>,
        observer: &mut O,
    ) -> io::Result<()> {
        struct FilePartSink<'a, O> {
            file: File,
            part_path: &'a Path,
            meta_path: &'a Path,
            observer: &'a mut O,
        }

        impl<O: PartObserver> PartSink for FilePartSink<'_, O> {
            async fn existing_len(&mut self) -> io::Result<u64> {
                self.file
                    .metadata()
                    .map(|m| m.len())
                    .map_err(|e| io_with_path(self.part_path, "stat", e))
            }

            async fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
                self.file
                    .seek(SeekFrom::Start(offset))
                    .map_err(|e| io_with_path(self.part_path, "seek", e))?;
                self.file
                    .read(buf)
                    .map_err(|e| io_with_path(self.part_path, "read resume dictionary from", e))
            }

            async fn truncate(&mut self, len: u64) -> io::Result<()> {
                self.file
                    .set_len(len)
                    .map_err(|e| io_with_path(self.part_path, "truncate", e))
            }

            async fn read_checkpoint(&mut self) -> io::Result<Option<Vec<u8>>> {
                match std::fs::read(self.meta_path) {
                    Ok(bytes) => Ok(Some(bytes)),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                    Err(e) => Err(io_with_path(self.meta_path, "read checkpoint for", e)),
                }
            }

            async fn write(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
                self.file
                    .seek(SeekFrom::Start(offset))
                    .map_err(|e| io_with_path(self.part_path, "seek", e))?;
                self.file
                    .write_all(data)
                    .map_err(|e| io_with_path(self.part_path, "write", e))?;
                self.observer.on_written(data.len() as u64);
                Ok(())
            }

            async fn save_checkpoint(&mut self, meta_bytes: &[u8]) -> io::Result<()> {
                persist_checkpoint_bytes(&self.file, self.meta_path, meta_bytes)
            }

            async fn clear_checkpoint(&mut self) -> io::Result<()> {
                remove_meta_files(self.meta_path);
                Ok(())
            }

            fn on_start(&mut self, start: TransferStart) {
                self.observer.on_start(start);
            }
        }

        let handle = tokio::runtime::Handle::current();

        tokio::task::block_in_place(move || {
            let mut sink = FilePartSink {
                file: self.file,
                part_path: &self.part_path,
                meta_path: &self.meta_path,
                observer,
            };
            let config = TransferConfig::default().with_checkpoint_interval(checkpoint_interval);

            let res = handle.block_on(transfer_resumable(
                source,
                &mut sink,
                checksum,
                &config,
                wait_cancelled(&mut cancel_rx),
            ));

            match res {
                Ok(()) => finalize_part_file(
                    sink.file,
                    &self.part_path,
                    &self.meta_path,
                    &self.final_path,
                ),
                Err(TransferError::Cancelled) => Err(cancelled_error()),
                Err(TransferError::Io(e)) => Err(e),
                Err(e) => Err(io::Error::other(e)),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use samloader_fus::DataSource;
    use samloader_fus::futures::io::AsyncRead;
    use std::ops::RangeBounds;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};

    const TEST_CHECKSUM: [u8; 16] = [0x42; 16];

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "samloader-part-test-{}-{id}-{tag}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Default)]
    struct TestObserver {
        starts: Vec<TransferStart>,
        write_calls: u64,
        written_bytes: u64,
    }

    impl PartObserver for TestObserver {
        fn on_start(&mut self, start: TransferStart) {
            self.starts.push(start);
        }

        fn on_written(&mut self, bytes: u64) {
            self.write_calls += 1;
            self.written_bytes += bytes;
        }
    }

    #[test]
    fn test_part_file_checkpoint_resume_and_restart() {
        struct ChunkedFailSource {
            data: Vec<u8>,
            fail_after: Option<usize>,
        }

        struct ChunkedReader {
            data: Vec<u8>,
            pos: usize,
            fail_after: Option<usize>,
        }

        impl AsyncRead for ChunkedReader {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                if let Some(limit) = self.fail_after
                    && self.pos >= limit
                {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "simulated mid-download drop",
                    )));
                }
                let max = self
                    .fail_after
                    .map_or(self.data.len(), |l| l.min(self.data.len()));
                let n = (max - self.pos).min(16 * 1024).min(buf.len());
                buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
                Poll::Ready(Ok(n))
            }
        }

        impl DataSource for ChunkedFailSource {
            fn size(&self) -> u64 {
                self.data.len() as u64
            }

            async fn fetch_range(
                &self,
                range: impl RangeBounds<u64> + Send,
            ) -> io::Result<impl AsyncRead + Send + Unpin> {
                let start = match range.start_bound() {
                    std::ops::Bound::Included(&s) => s as usize,
                    std::ops::Bound::Excluded(&s) => (s + 1) as usize,
                    std::ops::Bound::Unbounded => 0,
                };
                let slice = if start < self.data.len() {
                    self.data[start..].to_vec()
                } else {
                    Vec::new()
                };
                Ok(ChunkedReader {
                    data: slice,
                    pos: 0,
                    fail_after: self.fail_after,
                })
            }
        }

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();

        let dir = TempDir::new("resume");
        let final_path = dir.0.join("firmware.zip");
        let checksum = TEST_CHECKSUM;
        let payload: Vec<u8> = (0..128_000).map(|i| ((i * 29) ^ (i >> 5)) as u8).collect();

        rt.block_on(async {
            let never_cancel = || watch::channel(false).1;

            // 1. First attempt fails after 64 KiB, leaving a valid checkpoint in .part
            let flaky = ChunkedFailSource {
                data: payload.clone(),
                fail_after: Some(64 * 1024),
            };
            let part = PartFile::open(final_path.clone(), false).unwrap();
            let mut obs = TestObserver::default();
            let err = part
                .transfer_from_with_interval(&flaky, checksum, 16 * 1024, never_cancel(), &mut obs)
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
            assert_eq!(obs.starts, [TransferStart::Fresh]);
            assert!(!final_path.exists());
            let part_path = part_path_for(&final_path);
            let meta_path = meta_path_for(&part_path);
            assert!(part_path.exists());
            assert!(meta_path.exists());

            // Simulate an uncommitted tail written past the last persisted checkpoint;
            // resume must truncate it cleanly back to the checkpoint offset.
            std::fs::OpenOptions::new()
                .append(true)
                .open(&part_path)
                .unwrap()
                .write_all(b"uncommitted-tail")
                .unwrap();

            // 2. Second attempt resumes from persisted checkpoint and finalizes cleanly
            let healthy = ChunkedFailSource {
                data: payload.clone(),
                fail_after: None,
            };
            let part = PartFile::open(final_path.clone(), false).unwrap();
            let mut obs = TestObserver::default();
            part.transfer_from_with_interval(
                &healthy,
                checksum,
                16 * 1024,
                never_cancel(),
                &mut obs,
            )
            .unwrap();
            let resumed_offset = match obs.starts.as_slice() {
                [TransferStart::Resumed { output_offset, .. }] => *output_offset,
                other => panic!("expected Resumed state, got {other:?}"),
            };
            assert!((16 * 1024..=64 * 1024).contains(&resumed_offset));
            assert_eq!(resumed_offset + obs.written_bytes, payload.len() as u64);
            assert!(!part_path.exists());
            assert!(!meta_path.exists());
            assert_eq!(std::fs::read(&final_path).unwrap(), payload);

            // 3. Corrupt .part file triggers Restarted; force=true starts Fresh while keeping final_path
            let corrupt_target = dir.0.join("corrupt.bin");
            std::fs::write(&corrupt_target, b"existing good file").unwrap();
            std::fs::write(part_path_for(&corrupt_target), b"corrupt data").unwrap();
            let part = PartFile::open(corrupt_target.clone(), false).unwrap();
            let mut obs = TestObserver::default();
            part.transfer_from(&healthy, checksum, never_cancel(), &mut obs)
                .unwrap();
            assert_eq!(obs.starts, [TransferStart::Restarted]);
            assert_eq!(std::fs::read(&corrupt_target).unwrap(), payload);

            std::fs::write(&corrupt_target, b"existing good file").unwrap();
            std::fs::write(part_path_for(&corrupt_target), b"corrupt data").unwrap();
            let part = PartFile::open(corrupt_target.clone(), true).unwrap();
            let mut obs = TestObserver::default();
            // Verify force=true leaves existing final_path intact until transfer finishes.
            assert_eq!(
                std::fs::read(&corrupt_target).unwrap(),
                b"existing good file"
            );
            part.transfer_from(&healthy, checksum, never_cancel(), &mut obs)
                .unwrap();
            assert_eq!(obs.starts, [TransferStart::Fresh]);
            assert_eq!(std::fs::read(&corrupt_target).unwrap(), payload);

            // 4. Coalescing + final checkpoint flush on transient error even when interval > written bytes
            let coalesce_target = dir.0.join("coalesce.bin");
            let part = PartFile::open(coalesce_target.clone(), false).unwrap();
            let mut obs = TestObserver::default();
            part.transfer_from_with_interval(
                &healthy,
                checksum,
                1024 * 1024,
                never_cancel(),
                &mut obs,
            )
            .unwrap();
            // 128_000 bytes delivered in 16 KiB chunks coalesces into a single disk write.
            assert_eq!(obs.write_calls, 1);

            let flush_target = dir.0.join("flush_on_err.bin");
            let part = PartFile::open(flush_target.clone(), false).unwrap();
            let err = part
                .transfer_from_with_interval(&flaky, checksum, 1024 * 1024, never_cancel(), &mut ())
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
            let part = PartFile::open(flush_target, false).unwrap();
            let mut obs = TestObserver::default();
            part.transfer_from(&healthy, checksum, never_cancel(), &mut obs)
                .unwrap();
            assert_eq!(
                obs.starts,
                [TransferStart::Resumed {
                    output_offset: 64 * 1024,
                    source_offset: 64 * 1024,
                }]
            );

            // 5. Cancellation saves checkpoint
            struct CancelAfterFirstSource {
                data: Vec<u8>,
                cancel_tx: Arc<Mutex<Option<watch::Sender<bool>>>>,
            }
            struct CancelAfterFirstReader {
                data: Vec<u8>,
                pos: usize,
                cancel_tx: Arc<Mutex<Option<watch::Sender<bool>>>>,
            }
            impl AsyncRead for CancelAfterFirstReader {
                fn poll_read(
                    mut self: Pin<&mut Self>,
                    _cx: &mut Context<'_>,
                    buf: &mut [u8],
                ) -> Poll<io::Result<usize>> {
                    if self.pos == 0 {
                        let n = (32 * 1024).min(self.data.len()).min(buf.len());
                        buf[..n].copy_from_slice(&self.data[..n]);
                        self.pos = n;
                        if let Some(tx) = self.cancel_tx.lock().unwrap().take() {
                            let _ = tx.send(true);
                        }
                        return Poll::Ready(Ok(n));
                    }
                    Poll::Pending
                }
            }
            impl DataSource for CancelAfterFirstSource {
                fn size(&self) -> u64 {
                    self.data.len() as u64
                }

                async fn fetch_range(
                    &self,
                    _range: impl RangeBounds<u64> + Send,
                ) -> io::Result<impl AsyncRead + Send + Unpin> {
                    Ok(CancelAfterFirstReader {
                        data: self.data.clone(),
                        pos: 0,
                        cancel_tx: Arc::clone(&self.cancel_tx),
                    })
                }
            }

            let cancel_target = dir.0.join("cancelled.bin");
            let (cancel_tx, cancel_rx) = watch::channel(false);
            let cancel_source = CancelAfterFirstSource {
                data: payload.clone(),
                cancel_tx: Arc::new(Mutex::new(Some(cancel_tx))),
            };
            let part = PartFile::open(cancel_target.clone(), false).unwrap();
            let err = part
                .transfer_from_with_interval(
                    &cancel_source,
                    checksum,
                    1024 * 1024,
                    cancel_rx,
                    &mut (),
                )
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::Interrupted);
            let part = PartFile::open(cancel_target, false).unwrap();
            let mut obs = TestObserver::default();
            part.transfer_from(&healthy, checksum, never_cancel(), &mut obs)
                .unwrap();
            assert_eq!(
                obs.starts,
                [TransferStart::Resumed {
                    output_offset: 32 * 1024,
                    source_offset: 32 * 1024,
                }]
            );

            // 6. 0-byte stream opens, writes, and finalizes cleanly without empty-buffer stalls.
            let empty_path = dir.0.join("empty.bin");
            let empty_src = Vec::<u8>::new();
            let part = PartFile::open(empty_path.clone(), false).unwrap();
            part.transfer_from(&empty_src, checksum, never_cancel(), &mut ())
                .unwrap();
            assert_eq!(std::fs::read(&empty_path).unwrap(), b"");
        });
    }
}
