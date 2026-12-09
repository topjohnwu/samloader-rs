// Copyright 2026 John Wu
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#![cfg_attr(target_arch = "wasm32", allow(clippy::arc_with_non_send_sync))]

use std::cell::RefCell;
use std::future::Future;
use std::sync::Arc;

use crate::SalesCode;
use crate::compat::{MaybeSend, MaybeSync};

/// Reason a package entry or partition was skipped during flash resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SkipReason {
    /// Excluded because `download-list.txt` omitted this package entry.
    NotInDownloadList,
    /// Ignored because no matching partition exists in the device PIT.
    NotInPit,
    /// Excluded by the caller's skip filter.
    Excluded,
}

/// Non-fatal flash configuration or payload warning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FlashWarning<'a> {
    /// Skip targets were supplied when no partitions are being flashed.
    UnusedSkipTargets,
    /// Disabling dm-verity was requested when no partitions are being flashed.
    UnusedDisableVerity,
    /// Disabling AVB verification was requested when no partitions are being flashed.
    UnusedDisableVerification,
    /// Target vbmeta or boot payload is smaller than a vbmeta header, so AVB
    /// flags were left unchanged.
    VbmetaTooSmall {
        /// Name of the partition whose payload was too small.
        partition: &'a str,
    },
    /// AVB flags were requested, but no vbmeta or boot partition is being flashed.
    NoVbmetaFlashed,
}

/// Events reported by the crate, from connecting to a device to flashing and
/// verifying firmware.
///
/// Lower layers report their progress as events rather than messages, so
/// frontends decide how to present it.
#[derive(Debug)]
#[non_exhaustive]
pub enum FlashEvent<'a> {
    /// No device is connected yet, and it is being waited for.
    WaitingForDevice,
    /// The Odin handshake with the device has started.
    HandshakeStart,
    /// The Odin handshake has succeeded.
    HandshakeEnd,
    /// An Odin session is being requested from the device.
    SessionStart,
    /// The device accepted the session, which is now being set up. Some
    /// devices take up to 2 minutes to respond from here on.
    SessionSetup,
    /// The session is ready for commands.
    SessionReady,
    /// The session is being ended.
    SessionEnd,
    /// The device is being rebooted.
    Reboot {
        /// Whether the device reboots into Download Mode rather than normally.
        download: bool,
    },
    /// The USERDATA partition is being erased.
    EraseStart,
    /// The USERDATA partition has been erased.
    EraseEnd {
        /// The number of erased sectors reported by the device.
        sectors: u32,
    },
    /// Flashing the local PIT to the device has started.
    PitFlashStart,
    /// Flashing the local PIT completed successfully.
    PitFlashEnd,
    /// Downloading the device's PIT has started.
    PitDownloadStart,
    /// Setting the device sales code (CSC).
    SalesCodeSet(SalesCode),
    /// Checking available super partition size on the device.
    SuperSizeCheckStart,
    /// A partition or package entry was skipped.
    PartitionSkipped {
        /// Name of the skipped partition or file.
        name: &'a str,
        /// Why the partition or entry was skipped.
        reason: SkipReason,
    },
    /// AVB flags were rewritten in a vbmeta struct.
    VbmetaRewritten {
        /// Name of the partition whose vbmeta struct was patched.
        partition: &'a str,
        /// Byte offset within the partition payload where the vbmeta header starts.
        offset: u64,
    },
    /// Non-fatal flash configuration or payload warning.
    Warning(FlashWarning<'a>),
    /// Flashing partitions is about to begin, after the flash has been resolved
    /// against the device's PIT. Reported once per flash, before the first
    /// [`PartitionStart`](Self::PartitionStart).
    FlashStart {
        /// Total uncompressed size in bytes of all partitions to be flashed, the
        /// sum of `uncompressed_size` reported by each
        /// [`PartitionStart`](Self::PartitionStart).
        total_bytes: u64,
        /// Number of partitions to be flashed.
        partitions: usize,
    },
    /// Partition flashing has started.
    PartitionStart {
        /// Name of the partition being flashed.
        name: &'a str,
        /// Uncompressed size of the partition image in bytes.
        uncompressed_size: u64,
        /// Byte count transferred over USB for this partition (compressed when
        /// LZ4 passthrough is active, uncompressed otherwise).
        transfer_size: u64,
    },
    /// Partition flashing completed successfully.
    PartitionEnd(&'a str),
    /// Partition flashing failed.
    PartitionFail(&'a str),
    /// MD5 verification for a package has started.
    Md5Start {
        /// Name of the package file being verified.
        name: &'a str,
        /// Total payload size to hash in bytes.
        size: u64,
    },
    /// MD5 verification completed successfully.
    Md5End(&'a str),
    /// MD5 verification failed.
    Md5Fail(&'a str),
}

/// A trait for reporting partition flash/upload progress and status messages.
///
/// Besides progress and lifecycle events, reporters also receive the crate's
/// diagnostic warnings and verbose logs via [`eprintln`](Self::eprintln).
/// This is deliberate: frontends such as a web app can show them in their own
/// UI, which the `log` crate makes difficult on WASM as its loggers must be
/// `Send + Sync` and cannot hold JavaScript callbacks.
///
/// Implementations must be `Send + Sync` on non-WASM targets. On WASM, these
/// bounds are lifted so implementations can hold JavaScript values.
pub trait FlashProgress: MaybeSend + MaybeSync {
    /// Increments the progress by the specified number of bytes.
    fn inc(&self, _bytes: u64) {}

    /// Prints a diagnostic warning or verbose log message.
    fn eprintln(&self, _msg: &str) {}

    /// Returns whether verbose messages are shown. Used to skip collecting
    /// diagnostics that are expensive to obtain (e.g. USB string descriptors).
    fn is_verbose(&self) -> bool {
        false
    }

    /// Handles a flashing or verification lifecycle event.
    fn on_event(&self, _event: FlashEvent<'_>) {}
}

impl FlashProgress for () {}

impl<P: FlashProgress + ?Sized> FlashProgress for Arc<P> {
    fn inc(&self, bytes: u64) {
        (**self).inc(bytes);
    }

    fn eprintln(&self, msg: &str) {
        (**self).eprintln(msg);
    }

    fn is_verbose(&self) -> bool {
        (**self).is_verbose()
    }

    fn on_event(&self, event: FlashEvent<'_>) {
        (**self).on_event(event);
    }
}

thread_local! {
    static SCOPED_PROGRESS: RefCell<Option<Arc<dyn FlashProgress>>> = const { RefCell::new(None) };
}

#[cfg(not(target_arch = "wasm32"))]
static GLOBAL_PROGRESS: std::sync::RwLock<Option<Arc<dyn FlashProgress>>> =
    std::sync::RwLock::new(None);

// Reporters are not required to be `Sync` on WASM, so they cannot be stored in
// a static. Instead, each thread has its own fallback reporter.
#[cfg(target_arch = "wasm32")]
thread_local! {
    static GLOBAL_PROGRESS: RefCell<Option<Arc<dyn FlashProgress>>> = const { RefCell::new(None) };
}

/// Sets the fallback progress reporter used when no [`with_progress`] scope is active.
///
/// The reporter is active process-wide on native targets and thread-locally on
/// WebAssembly. Prefer [`with_progress`] when isolating concurrent operations.
pub fn set_progress(progress: impl FlashProgress + 'static) {
    replace_progress(Some(Arc::new(progress)));
}

/// Clears the fallback progress reporter, reverting to no-op.
pub fn clear_progress() {
    replace_progress(None);
}

#[cfg(not(target_arch = "wasm32"))]
fn replace_progress(progress: Option<Arc<dyn FlashProgress>>) {
    let _old = {
        let mut lock = GLOBAL_PROGRESS.write().unwrap();
        std::mem::replace(&mut *lock, progress)
    };
}

#[cfg(target_arch = "wasm32")]
fn replace_progress(progress: Option<Arc<dyn FlashProgress>>) {
    let _old = GLOBAL_PROGRESS.with(|cell| std::mem::replace(&mut *cell.borrow_mut(), progress));
}

struct ProgressGuard(Option<Arc<dyn FlashProgress>>);

impl ProgressGuard {
    fn enter(progress: Arc<dyn FlashProgress>) -> Self {
        let prev = SCOPED_PROGRESS.with(|cell| cell.borrow_mut().replace(progress));
        Self(prev)
    }
}

impl Drop for ProgressGuard {
    fn drop(&mut self) {
        let _old = SCOPED_PROGRESS
            .try_with(|cell| std::mem::replace(&mut *cell.borrow_mut(), self.0.take()));
    }
}

/// Runs `future` with `progress` active during every poll.
///
/// Spawned tasks or threads do not inherit this scope and fall back to
/// [`set_progress`].
pub fn with_progress<F: Future>(
    progress: impl FlashProgress + 'static,
    future: F,
) -> impl Future<Output = F::Output> {
    let progress: Arc<dyn FlashProgress> = Arc::new(progress);
    async move {
        let mut future = std::pin::pin!(future);
        futures::future::poll_fn(|cx| {
            let _guard = ProgressGuard::enter(Arc::clone(&progress));
            future.as_mut().poll(cx)
        })
        .await
    }
}

fn current_progress() -> Option<Arc<dyn FlashProgress>> {
    if let Some(p) = SCOPED_PROGRESS
        .try_with(|cell| cell.borrow().clone())
        .ok()
        .flatten()
    {
        return Some(p);
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        GLOBAL_PROGRESS
            .read()
            .ok()
            .and_then(|guard| guard.as_ref().map(Arc::clone))
    }

    #[cfg(target_arch = "wasm32")]
    {
        GLOBAL_PROGRESS
            .try_with(|cell| cell.borrow().clone())
            .ok()
            .flatten()
    }
}

/// Invokes a closure with a reference to the active progress reporter,
/// falling back to a no-op reporter if none is configured.
fn with_active_progress<R>(f: impl FnOnce(&dyn FlashProgress) -> R) -> R {
    match current_progress() {
        Some(p) => f(&*p),
        None => f(&()),
    }
}

/// Increments the active progress by the specified number of bytes.
pub(crate) fn inc(bytes: u64) {
    with_active_progress(|p| p.inc(bytes));
}

/// Prints a diagnostic or warning message through the active progress reporter.
#[cfg_attr(not(real_backend), allow(dead_code))]
pub(crate) fn eprintln(msg: &str) {
    with_active_progress(|p| p.eprintln(msg));
}

/// Prints a verbose message through the active progress reporter.
pub(crate) fn println_verbose<S: AsRef<str>>(f: impl FnOnce() -> S) {
    with_active_progress(|p| {
        if p.is_verbose() {
            p.eprintln(f().as_ref());
        }
    });
}

/// Returns whether verbose messages are shown through the active progress reporter.
#[cfg(feature = "rusb")]
pub(crate) fn is_verbose() -> bool {
    with_active_progress(|p| p.is_verbose())
}

/// Dispatches a flashing lifecycle event through the active progress reporter.
pub(crate) fn on_event(event: FlashEvent<'_>) {
    with_active_progress(|p| p.on_event(event));
}
