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

//! Samsung FUS (Firmware Update Server) WASM bindings for history lookup,
//! archive inspection, and parallel resumable downloads.

use crate::http::JsHttpClient;
use crate::storage::{DownloadStorage, DownloadTarget, PartHandle};
use crate::{js_obj, to_js_err};
use futures::channel::oneshot;
use futures::future::{Either, FutureExt, Shared, select, try_join_all};
use futures_timer::Delay;
use samloader_fus::{
    BinaryInform, DataSource, DownloadSession, FusClient, FusRoute, OdinComponent,
    ParallelDataSource, PartSink, Resumable, TransferConfig, TransferError, TransferObserver,
    TransferStart, TransferWarning, ZipArchive, ZipEntry, transfer_resumable,
};
use std::cell::{Cell, RefCell};
use std::fmt::Write as _;
use std::future::Future;
use std::io;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;
use wasm_bindgen::prelude::*;
use web_sys::AbortSignal;

const CHECKPOINT_INTERVAL: u64 = 128 * 1024 * 1024;
const CHECKPOINT_MAX_WAIT: Duration = Duration::from_secs(15);
const PROGRESS_THROTTLE_MS: f64 = 250.0;
const DEFAULT_CONCURRENCY: usize = 4;
const MIN_CONCURRENCY: usize = 1;
const MAX_BUFFERED_CONCURRENCY: usize = 4;
const MAX_STREAM_CONCURRENCY: usize = 8;
const BUFFERED_MIN_TASK_BLOCKS: u64 = 1; // 2 MiB initial sub-range for buffered transports
const BUFFERED_MAX_TASK_BLOCKS: u64 = 16; // 32 MiB max sub-range for buffered transports
const STREAM_TASK_BLOCKS: u64 = 8; // 16 MiB streaming sub-range (192 MiB 1.5x window at K=8)
const CANCELLED_ERR: &str = "Download cancelled";

fn format_hex_16(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DownloadMode {
    Zip,
    Entries,
}

/// A resolved server choice passed from lookup to inspection and the download worker.
/// Older bridges omit it to keep using the original global download URL.
#[wasm_bindgen]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FusServer {
    Global,
    China,
    /// Only a gateway-selected China session may fall back to Global.
    AutoChina,
}

/// Resolve the preference once per lookup, not once per firmware request.
/// Notify the UI only when the IP lookup fails, not when Samsung selects Global.
#[wasm_bindgen]
pub async fn fus_resolve_server(
    mode: String,
    transport: js_sys::Function,
    on_lookup_failure: Option<js_sys::Function>,
) -> Result<FusServer, JsValue> {
    match mode.as_str() {
        "global" => return Ok(FusServer::Global),
        "cn" => return Ok(FusServer::China),
        "auto" => {}
        _ => return Err(JsValue::from_str("Invalid firmware server selection")),
    }
    let http = JsHttpClient::new(transport);
    let lookup = pin!(FusRoute::detect(&http));
    match select(lookup, Delay::new(Duration::from_secs(4))).await {
        Either::Left((Ok(FusRoute::China), _)) => {
            crate::progress::emit_log("Samsung selected mainland China FUS");
            return Ok(FusServer::AutoChina);
        }
        Either::Left((Ok(FusRoute::Global), _)) => {
            crate::progress::emit_log("Samsung selected global FUS");
            return Ok(FusServer::Global);
        }
        Either::Left((Err(err), _)) => crate::progress::emit_log(&format!(
            "Samsung region lookup failed ({err}); using global FUS"
        )),
        Either::Right(_) => {
            crate::progress::emit_log("Samsung region lookup timed out; using global FUS")
        }
    }
    if let Some(notify) = on_lookup_failure {
        let _ = notify.call0(&JsValue::NULL);
    }
    Ok(FusServer::Global)
}

fn fus_client(transport: &js_sys::Function, server: Option<FusServer>) -> FusClient<JsHttpClient> {
    let client = FusClient::with_client(JsHttpClient::new(transport.clone()));
    match server {
        None => client,
        Some(FusServer::Global) => client.with_route(FusRoute::Global),
        Some(FusServer::China | FusServer::AutoChina) => client.with_route(FusRoute::China),
    }
}

/// Options for [`fus_download`]. Constructed in JavaScript with `new FusDownloadOptions()`
/// and set field by field.
#[wasm_bindgen]
#[derive(Default)]
pub struct FusDownloadOptions {
    /// Device model (e.g. `"SM-S931U1"`).
    #[wasm_bindgen(getter_with_clone)]
    pub model: Option<String>,
    /// Region / CSC code (e.g. `"XAA"`).
    #[wasm_bindgen(getter_with_clone)]
    pub region: Option<String>,
    /// Firmware version string (`PDA/CSC/CP` or `PDA/CSC/CP/BL`).
    #[wasm_bindgen(getter_with_clone)]
    pub version: Option<String>,
    /// Resolved route returned by firmware inspection.
    pub server: Option<FusServer>,
    /// Bind the download to the inspected archive, including across a fallback.
    #[wasm_bindgen(getter_with_clone, js_name = expectedFingerprint)]
    pub expected_fingerprint: Option<String>,
    /// Download mode: `"zip"` or `"entries"`.
    #[wasm_bindgen(getter_with_clone)]
    pub mode: Option<String>,
    /// Optional list of archive entry names to extract when `mode` is `"entries"`.
    #[wasm_bindgen(getter_with_clone, js_name = entryNames)]
    pub entry_names: Option<Vec<String>>,
    /// Parallel HTTP connection count (defaults to `4`; clamped to `1..=4` when
    /// `buffered` is true, or `1..=8` for native streaming bridges such as Android
    /// WebView).
    pub concurrency: Option<f64>,
    /// Use adaptive 2-32 MiB sub-ranges for buffered (`responseType: "arraybuffer"`)
    /// transports (e.g. Tampermonkey MV3) instead of fixed 16 MiB streaming ranges.
    pub buffered: bool,
    /// Overwrites existing complete files and discards any partial download.
    pub force: bool,
}

#[wasm_bindgen]
impl FusDownloadOptions {
    /// Creates options with every setting at its default.
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }
}

struct ParsedDownloadOptions {
    model: String,
    region: String,
    version: String,
    server: Option<FusServer>,
    expected_fingerprint: Option<String>,
    mode: DownloadMode,
    entry_names: Option<Vec<String>>,
    concurrency: usize,
    buffered: bool,
    force: bool,
}

fn parse_required_str(val: Option<&str>, name: &str) -> Result<String, JsValue> {
    let raw = val.ok_or_else(|| JsValue::from_str(&format!("Missing required '{name}'")))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(JsValue::from_str(&format!(
            "Parameter '{name}' must not be empty"
        )));
    }
    Ok(trimmed.to_string())
}

impl ParsedDownloadOptions {
    fn from_options(opts: FusDownloadOptions) -> Result<Self, JsValue> {
        let model = parse_required_str(opts.model.as_deref(), "model")?;
        let region = parse_required_str(opts.region.as_deref(), "region")?;
        let version = parse_required_str(opts.version.as_deref(), "version")?;
        let mode = match parse_required_str(opts.mode.as_deref(), "mode")?.as_str() {
            "zip" => DownloadMode::Zip,
            "entries" => DownloadMode::Entries,
            other => {
                return Err(JsValue::from_str(&format!(
                    "Invalid download mode '{other}'; expected 'zip' or 'entries'"
                )));
            }
        };
        let max_concurrency = if opts.buffered {
            MAX_BUFFERED_CONCURRENCY
        } else {
            MAX_STREAM_CONCURRENCY
        };
        let concurrency = match opts.concurrency {
            Some(n) => {
                if !n.is_finite() {
                    return Err(JsValue::from_str(
                        "Parameter 'concurrency' must be a finite number",
                    ));
                }
                (n.round() as i64).clamp(MIN_CONCURRENCY as i64, max_concurrency as i64) as usize
            }
            None => DEFAULT_CONCURRENCY,
        };
        Ok(Self {
            model,
            region,
            version,
            server: opts.server,
            expected_fingerprint: opts.expected_fingerprint,
            mode,
            entry_names: opts.entry_names,
            concurrency,
            buffered: opts.buffered,
            force: opts.force,
        })
    }
}

struct CancelWatcher {
    signal: Option<AbortSignal>,
    cancelled: Option<Shared<oneshot::Receiver<()>>>,
    listener: Option<Closure<dyn FnMut()>>,
}

impl CancelWatcher {
    fn new(signal: Option<AbortSignal>) -> Result<Self, JsValue> {
        let mut cancelled = None;
        let mut listener = None;

        if let Some(sig) = &signal
            && !sig.aborted()
        {
            let (tx, rx) = oneshot::channel();
            let mut tx = Some(tx);
            let closure = Closure::<dyn FnMut()>::new(move || {
                if let Some(tx) = tx.take() {
                    let _ = tx.send(());
                }
            });
            sig.add_event_listener_with_callback("abort", closure.as_ref().unchecked_ref())?;
            cancelled = Some(rx.shared());
            listener = Some(closure);
        }

        Ok(Self {
            signal,
            cancelled,
            listener,
        })
    }

    fn is_cancelled(&self) -> bool {
        self.signal.as_ref().is_some_and(AbortSignal::aborted)
    }

    async fn wait_cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        match &self.cancelled {
            Some(cancelled) => {
                let _ = cancelled.clone().await;
            }
            None => std::future::pending::<()>().await,
        }
    }

    async fn run<T>(&self, fut: impl Future<Output = T>) -> Result<T, ()> {
        if self.is_cancelled() {
            return Err(());
        }
        let Some(cancelled) = &self.cancelled else {
            return Ok(fut.await);
        };
        match select(cancelled.clone(), pin!(fut)).await {
            Either::Left(_) => Err(()),
            Either::Right((val, _)) => Ok(val),
        }
    }
}

impl Drop for CancelWatcher {
    fn drop(&mut self) {
        if let (Some(sig), Some(listener)) = (&self.signal, self.listener.take()) {
            let _ =
                sig.remove_event_listener_with_callback("abort", listener.as_ref().unchecked_ref());
        }
    }
}

async fn run_cancellable<T, E: std::fmt::Display>(
    cancel: &CancelWatcher,
    fut: impl Future<Output = Result<T, E>>,
) -> Result<T, JsValue> {
    cancel
        .run(fut)
        .await
        .map_err(|()| JsValue::from_str(CANCELLED_ERR))?
        .map_err(to_js_err)
}

fn elapsed_at_least(now_ms: f64, last_ms: f64, threshold_ms: f64) -> bool {
    now_ms < last_ms || (now_ms - last_ms) >= threshold_ms
}

struct ProgressState {
    wire_bytes: Cell<u64>,
    last_emit_ms: Cell<f64>,
    overall_base: Cell<u64>,
    overall_total: Cell<u64>,
    file_index: Cell<usize>,
    file_count: Cell<usize>,
    file_name: RefCell<String>,
    file_written: Cell<u64>,
    file_total: Cell<u64>,
    resumed: Cell<bool>,
    active: Cell<bool>,
    on_progress: js_sys::Function,
}

impl ProgressState {
    #[allow(clippy::arc_with_non_send_sync)]
    fn new_arc(file_count: usize, overall_total: u64, on_progress: js_sys::Function) -> Arc<Self> {
        Arc::new(Self {
            wire_bytes: Cell::new(0),
            last_emit_ms: Cell::new(f64::NEG_INFINITY),
            overall_base: Cell::new(0),
            overall_total: Cell::new(overall_total),
            file_index: Cell::new(0),
            file_count: Cell::new(file_count),
            file_name: RefCell::new(String::new()),
            file_written: Cell::new(0),
            file_total: Cell::new(0),
            resumed: Cell::new(false),
            active: Cell::new(false),
            on_progress,
        })
    }

    fn start_file(
        &self,
        file_index: usize,
        file_name: &str,
        file_written: u64,
        file_total: u64,
        resumed: bool,
    ) {
        self.file_index.set(file_index);
        *self.file_name.borrow_mut() = file_name.to_string();
        self.file_written.set(file_written);
        self.file_total.set(file_total);
        self.resumed.set(resumed);
        self.active.set(true);
        self.emit_progress(true);
    }

    fn set_file_written(&self, written: u64, force: bool) {
        self.file_written.set(written);
        self.emit_progress(force);
    }

    fn finish_file(&self, file_index: usize, file_name: &str, skipped: bool, size: u64) {
        if !skipped {
            self.set_file_written(size, true);
        }
        self.active.set(false);
        let overall_written = self.overall_base.get().saturating_add(size);
        self.overall_base.set(overall_written);

        let obj = js_obj! {
            "type" => "file_done",
            "fileIndex" => file_index as f64,
            "fileCount" => self.file_count.get() as f64,
            "fileName" => file_name,
            "skipped" => skipped,
            "size" => size as f64,
            "overallWritten" => overall_written as f64,
            "overallTotal" => self.overall_total.get() as f64,
        };
        let _ = self.on_progress.call1(&JsValue::NULL, &obj);
    }

    fn emit_progress(&self, force: bool) {
        if !self.active.get() {
            return;
        }
        let now = js_sys::Date::now();
        if !force && !elapsed_at_least(now, self.last_emit_ms.get(), PROGRESS_THROTTLE_MS) {
            return;
        }
        self.last_emit_ms.set(now);

        let file_written = self.file_written.get();
        let file_total = self.file_total.get();
        let overall_written = self.overall_base.get().saturating_add(file_written);
        let overall_total = self.overall_total.get();
        let wire_bytes = self.wire_bytes.get();

        let percent = if overall_total > 0 {
            (overall_written as f64 / overall_total as f64) * 100.0
        } else if file_total > 0 {
            (file_written as f64 / file_total as f64) * 100.0
        } else {
            0.0
        };

        let obj = {
            let file_name = self.file_name.borrow();
            js_obj! {
                "type" => "progress",
                "fileIndex" => self.file_index.get() as f64,
                "fileCount" => self.file_count.get() as f64,
                "fileName" => file_name.as_str(),
                "fileWritten" => file_written as f64,
                "fileTotal" => file_total as f64,
                "overallWritten" => overall_written as f64,
                "overallTotal" => overall_total as f64,
                "wireBytes" => wire_bytes as f64,
                "percent" => percent,
                "resumed" => self.resumed.get(),
            }
        };
        let _ = self.on_progress.call1(&JsValue::NULL, &obj);
    }
}

impl TransferObserver for ProgressState {
    fn on_bytes(&self, wire_bytes: u64, _net_bytes: u64) {
        if !self.active.get() {
            return;
        }
        self.wire_bytes
            .set(self.wire_bytes.get().saturating_add(wire_bytes));
        self.emit_progress(false);
    }

    fn on_warning(&self, warning: TransferWarning) {
        let msg = match warning {
            TransferWarning::Retry {
                offset,
                attempt,
                max_attempts,
                error,
            } => format!(
                "Download error ({error}); retry {attempt}/{max_attempts} at offset {offset}"
            ),
            TransferWarning::Throttled {
                offset,
                remaining_connections,
            } => format!(
                "Connection throttled at offset {offset}; \
                 reducing to {remaining_connections} connection(s)"
            ),
            other => format!("Download warning: {other:?}"),
        };
        let obj = js_obj! {
            "type" => "warning",
            "message" => msg,
        };
        let _ = self.on_progress.call1(&JsValue::NULL, &obj);
    }
}

struct TransferContext<'a> {
    storage: &'a DownloadStorage,
    checksum: [u8; 16],
    force: bool,
    cancel: &'a CancelWatcher,
    progress: &'a ProgressState,
}

struct WebPartSink<'a> {
    part: &'a mut PartHandle,
    filename: &'a str,
    file_index: usize,
    target_size: u64,
    progress: &'a ProgressState,
}

impl PartSink for WebPartSink<'_> {
    async fn existing_len(&mut self) -> io::Result<u64> {
        self.part.size().await.map_err(io::Error::other)
    }

    async fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let chunk = self
            .part
            .read_at(offset, buf.len())
            .await
            .map_err(io::Error::other)?;
        let n = chunk.len().min(buf.len());
        buf[..n].copy_from_slice(&chunk[..n]);
        Ok(n)
    }

    async fn truncate(&mut self, len: u64) -> io::Result<()> {
        self.part.truncate(len).await.map_err(io::Error::other)
    }

    async fn read_checkpoint(&mut self) -> io::Result<Option<Vec<u8>>> {
        self.part.read_meta().await.map_err(io::Error::other)
    }

    async fn write(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.part
            .write(offset, data)
            .await
            .map_err(|e| io::Error::other(format!("Failed writing '{}': {e}", self.filename)))?;
        self.progress
            .set_file_written(offset + data.len() as u64, false);
        Ok(())
    }

    async fn save_checkpoint(&mut self, meta_bytes: &[u8]) -> io::Result<()> {
        self.part.save_meta(meta_bytes).await.map_err(|e| {
            io::Error::other(format!(
                "Failed to save checkpoint for '{}': {e}",
                self.filename
            ))
        })
    }

    async fn clear_checkpoint(&mut self) -> io::Result<()> {
        self.part.clear_meta().await.map_err(io::Error::other)
    }

    fn on_start(&mut self, start: TransferStart) {
        let (start_pos, is_resumed) = match start {
            TransferStart::Restarted => {
                crate::progress::emit_log(&format!(
                    "Existing partial download for '{}' is incompatible or corrupted, restarting from scratch...",
                    self.filename
                ));
                crate::progress::emit_log(&format!(
                    "Downloading {} ({} bytes)...",
                    self.filename, self.target_size
                ));
                (0, false)
            }
            TransferStart::Resumed { output_offset, .. } => {
                let pct = if self.target_size > 0 {
                    (output_offset as f64 / self.target_size as f64) * 100.0
                } else {
                    100.0
                };
                crate::progress::emit_log(&format!(
                    "Resuming {} ({output_offset} / {} bytes, {pct:.1}%)",
                    self.filename, self.target_size
                ));
                (output_offset, true)
            }
            _ => {
                crate::progress::emit_log(&format!(
                    "Downloading {} ({} bytes)...",
                    self.filename, self.target_size
                ));
                (0, false)
            }
        };

        self.progress.start_file(
            self.file_index,
            self.filename,
            start_pos,
            self.target_size,
            is_resumed,
        );
    }
}

fn transfer_err_to_js(err: TransferError, filename: &str, cancelled: bool) -> JsValue {
    if cancelled || matches!(err, TransferError::Cancelled) {
        JsValue::from_str(CANCELLED_ERR)
    } else if let TransferError::Io(e) = err {
        JsValue::from_str(&format!("Download failed for '{filename}': {e}"))
    } else {
        JsValue::from_str(&format!("Download failed for '{filename}': {err}"))
    }
}

async fn transfer_file<S: Resumable>(
    source: &S,
    filename: &str,
    file_index: usize,
    ctx: &TransferContext<'_>,
) -> Result<u64, JsValue> {
    if ctx.cancel.is_cancelled() {
        return Err(JsValue::from_str(CANCELLED_ERR));
    }

    let mut part = ctx
        .storage
        .open_part(filename, ctx.force)
        .await
        .map_err(|e| JsValue::from_str(&e))?;
    if ctx.cancel.is_cancelled() {
        part.close().await;
        return Err(JsValue::from_str(CANCELLED_ERR));
    }

    let target_size = source.output_size();
    let config = TransferConfig::default()
        .with_checkpoint_interval(CHECKPOINT_INTERVAL)
        .with_checkpoint_max_wait(Some(CHECKPOINT_MAX_WAIT));

    let mut sink = WebPartSink {
        part: &mut part,
        filename,
        file_index,
        target_size,
        progress: ctx.progress,
    };

    let transfer_res = transfer_resumable(
        source,
        &mut sink,
        ctx.checksum,
        &config,
        ctx.cancel.wait_cancelled(),
    )
    .await
    .map_err(|e| transfer_err_to_js(e, filename, ctx.cancel.is_cancelled()));

    match transfer_res {
        Ok(()) => {
            part.finalize().await.map_err(|e| JsValue::from_str(&e))?;
            ctx.progress
                .finish_file(file_index, filename, false, target_size);
            Ok(target_size)
        }
        Err(err) => {
            part.close().await;
            Err(err)
        }
    }
}

fn select_entries_by_name<'a, S: DataSource>(
    archive: &'a ZipArchive<S>,
    requested: Option<&[String]>,
) -> Result<Vec<&'a ZipEntry>, String> {
    let Some(names) = requested else {
        if archive.entries().is_empty() {
            return Err("Firmware archive contains no downloadable files".to_string());
        }
        return Ok(archive.entries().iter().collect());
    };

    if names.is_empty() {
        return Err("No archive entries selected".to_string());
    }

    let mut selected: Vec<&ZipEntry> = Vec::with_capacity(names.len());
    for raw_name in names {
        let name = raw_name.trim();
        let entry = archive
            .entry(name)
            .ok_or_else(|| format!("Archive entry '{name}' not found in firmware package"))?;

        if !selected
            .iter()
            .any(|existing| existing.name() == entry.name())
        {
            selected.push(entry);
        }
    }
    Ok(selected)
}

fn push_downloaded_file(files_js: &js_sys::Array, name: &str, component: Option<&str>, size: u64) {
    let comp_js = match component {
        Some(c) => JsValue::from_str(c),
        None => JsValue::NULL,
    };
    files_js.push(&js_obj! {
        "name" => name,
        "component" => comp_js,
        "size" => size as f64,
    });
}

/// Fetches available firmware version history for `model` and `region` from FUS.
///
/// Returns `{ latest, previous, beta }`.
#[wasm_bindgen]
pub async fn fus_fetch_history(
    model: String,
    region: String,
    transport: js_sys::Function,
    server: Option<FusServer>,
) -> Result<JsValue, JsValue> {
    let model = model.trim();
    let region = region.trim();
    if model.is_empty() || region.is_empty() {
        return Err(JsValue::from_str("Model and region must not be empty"));
    }

    let client = fus_client(&transport, server);
    let info = client
        .fetch_history(model, region)
        .await
        .map_err(to_js_err)?;

    let previous: js_sys::Array = info.previous.iter().map(JsValue::from).collect();
    let beta: js_sys::Array = info.beta.iter().map(JsValue::from).collect();

    Ok(js_obj! {
        "latest" => info.latest,
        "previous" => previous,
        "beta" => beta,
    })
}

enum PreparedDownload {
    Complete(BinaryInform, u64),
    Ready(DownloadSession<JsHttpClient>),
}

impl PreparedDownload {
    fn into_session(self) -> DownloadSession<JsHttpClient> {
        match self {
            Self::Ready(session) => session,
            Self::Complete(..) => unreachable!("only a complete local ZIP can skip setup"),
        }
    }
}

// Retry only FUS setup and the initial tail probe. A local storage error,
// cancellation or failure after setup must never restart a transfer.
async fn prepare_download(
    transport: &js_sys::Function,
    mut server: Option<FusServer>,
    model: &str,
    region: &str,
    version: &str,
    check_zip: Option<&DownloadStorage>,
    expected_fingerprint: Option<&str>,
) -> Result<(Option<FusServer>, PreparedDownload), String> {
    loop {
        let client = fus_client(transport, server);
        let result = match client.fetch_binary_info(model, region, version).await {
            Ok(info) => {
                // Check the inspected build before accessing storage or requesting a ticket.
                // A different build is not a transport failure and must not trigger a retry.
                if let Some(expected) = expected_fingerprint
                    && expected != format_hex_16(&info.fingerprint())
                {
                    return Err(
                        "Firmware differs from the inspected archive; check versions again".into(),
                    );
                }
                if let Some(storage) = check_zip
                    && let Some(size) = storage
                        .is_complete(info.decrypted_filename(), info.decrypted_size_bounds())
                        .await?
                {
                    return Ok((server, PreparedDownload::Complete(info, size)));
                }
                client.init_download(info).await
            }
            Err(err) => Err(err),
        };
        match result {
            Ok(session) => return Ok((server, PreparedDownload::Ready(session))),
            Err(err) if server == Some(FusServer::AutoChina) => {
                crate::progress::emit_log(&format!(
                    "China FUS setup failed ({err}); retrying with global FUS"
                ));
                server = Some(FusServer::Global);
            }
            Err(err) => return Err(err.to_string()),
        }
    }
}

/// Queries firmware metadata and reads the encrypted ZIP Central Directory without downloading payloads.
///
/// Returns `{ version, filename, decryptedFilename, encryptedSize, decryptedSize, fingerprintHex, server, entries }`.
#[wasm_bindgen]
pub async fn fus_inspect_firmware(
    model: String,
    region: String,
    version: String,
    transport: js_sys::Function,
    server: Option<FusServer>,
) -> Result<JsValue, JsValue> {
    let model = model.trim();
    let region = region.trim();
    let version = version.trim();
    if model.is_empty() || region.is_empty() || version.is_empty() {
        return Err(JsValue::from_str(
            "Model, region, and version must not be empty",
        ));
    }

    let (server, prepared) =
        prepare_download(&transport, server, model, region, version, None, None)
            .await
            .map_err(to_js_err)?;
    let session = prepared.into_session();
    let info = session.info();
    let resolved_version = info.version().to_string();
    let filename = info.filename().to_string();
    let decrypted_filename = info.decrypted_filename().to_string();
    let encrypted_size = info.encrypted_size();
    let fingerprint_hex = format_hex_16(&info.fingerprint());

    let decrypted_size = session.size();
    let source = ParallelDataSource::new(session, 1);
    let archive = ZipArchive::open(source).await.map_err(to_js_err)?;

    let entries = js_sys::Array::new();
    for entry in archive.entries() {
        entries.push(&js_obj! {
            "name" => entry.name(),
            "component" => entry.component().map_or(JsValue::NULL, |c| JsValue::from_str(c.key())),
            "compressedSize" => entry.compressed_size() as f64,
            "uncompressedSize" => entry.uncompressed_size() as f64,
        });
    }

    Ok(js_obj! {
        "version" => resolved_version,
        "filename" => filename,
        "decryptedFilename" => decrypted_filename,
        "encryptedSize" => encrypted_size as f64,
        "decryptedSize" => decrypted_size as f64,
        "fingerprintHex" => fingerprint_hex,
        "server" => server.map(|s| s as u32),
        "entries" => entries,
    })
}

/// Downloads and decrypts (or extracts selected entries from) a FUS firmware package with
/// resumable `SAMLOADR` v5 checkpointing and optional `AbortSignal` cancellation.
#[wasm_bindgen]
pub async fn fus_download(
    options: FusDownloadOptions,
    target: JsValue,
    transport: js_sys::Function,
    on_progress: js_sys::Function,
    signal: Option<AbortSignal>,
) -> Result<JsValue, JsValue> {
    let parsed = ParsedDownloadOptions::from_options(options)?;
    let target = DownloadTarget::from_js(&target).map_err(|e| JsValue::from_str(&e))?;

    let cancel = CancelWatcher::new(signal)?;
    if cancel.is_cancelled() {
        return Err(JsValue::from_str(CANCELLED_ERR));
    }

    let storage = DownloadStorage::open(&target);

    let check_zip = (parsed.mode == DownloadMode::Zip && !parsed.force).then_some(&storage);
    let (_, prepared) = run_cancellable(
        &cancel,
        prepare_download(
            &transport,
            parsed.server,
            &parsed.model,
            &parsed.region,
            &parsed.version,
            check_zip,
            parsed.expected_fingerprint.as_deref(),
        ),
    )
    .await?;
    let info = match &prepared {
        PreparedDownload::Complete(info, _) => info,
        PreparedDownload::Ready(session) => session.info(),
    };

    let resolved_version = info.version().to_string();
    let filename = info.filename().to_string();
    let decrypted_filename = info.decrypted_filename().to_string();
    let checksum = info.fingerprint();
    let fingerprint_hex = format_hex_16(&checksum);
    let size_bounds = info.decrypted_size_bounds();

    let files_js = js_sys::Array::new();

    match parsed.mode {
        DownloadMode::Zip => {
            let progress = ProgressState::new_arc(1, *size_bounds.end(), on_progress);

            if let PreparedDownload::Complete(_, size) = prepared {
                progress.overall_total.set(size);
                progress.finish_file(1, &decrypted_filename, true, size);
                push_downloaded_file(&files_js, &decrypted_filename, None, size);
            } else {
                let session = prepared.into_session();
                let decrypted_size = session.size();
                progress.overall_total.set(decrypted_size);

                let parallel = ParallelDataSource::new(session, parsed.concurrency)
                    .with_observer(Arc::clone(&progress))
                    .with_task_blocks(if parsed.buffered {
                        BUFFERED_MIN_TASK_BLOCKS..=BUFFERED_MAX_TASK_BLOCKS
                    } else {
                        STREAM_TASK_BLOCKS..=STREAM_TASK_BLOCKS
                    });

                let ctx = TransferContext {
                    storage: &storage,
                    checksum,
                    force: parsed.force,
                    cancel: &cancel,
                    progress: &progress,
                };
                let written = transfer_file(&parallel, &decrypted_filename, 1, &ctx).await?;

                push_downloaded_file(&files_js, &decrypted_filename, None, written);
            }
        }
        DownloadMode::Entries => {
            let progress = ProgressState::new_arc(0, 0, on_progress);

            let session = prepared.into_session();
            let parallel = ParallelDataSource::new(session, parsed.concurrency)
                .with_observer(Arc::clone(&progress))
                .with_task_blocks(if parsed.buffered {
                    BUFFERED_MIN_TASK_BLOCKS..=BUFFERED_MAX_TASK_BLOCKS
                } else {
                    STREAM_TASK_BLOCKS..=STREAM_TASK_BLOCKS
                });
            let archive = run_cancellable(&cancel, ZipArchive::open(parallel)).await?;

            let selected = select_entries_by_name(&archive, parsed.entry_names.as_deref())
                .map_err(|e| JsValue::from_str(&e))?;

            let file_count = selected.len();
            let overall_total: u64 = selected
                .iter()
                .fold(0u64, |acc, e| acc.saturating_add(e.uncompressed_size()));
            progress.file_count.set(file_count);
            progress.overall_total.set(overall_total);

            let mut to_open = Vec::with_capacity(file_count);
            for &entry in &selected {
                if cancel.is_cancelled() {
                    return Err(JsValue::from_str(CANCELLED_ERR));
                }
                let size = entry.uncompressed_size();
                let complete = !parsed.force
                    && run_cancellable(&cancel, storage.is_complete(entry.name(), size..=size))
                        .await?
                        .is_some();
                to_open.push((!complete).then_some(entry));
            }

            let streams = run_cancellable(
                &cancel,
                try_join_all(to_open.into_iter().map(|maybe_entry| {
                    let archive = &archive;
                    async move {
                        match maybe_entry {
                            Some(entry) => archive.open_entry(entry).await.map(Some).map_err(|e| {
                                format!("Failed to open archive entry '{}': {e}", entry.name())
                            }),
                            None => Ok(None),
                        }
                    }
                })),
            )
            .await?;

            let ctx = TransferContext {
                storage: &storage,
                checksum,
                force: parsed.force,
                cancel: &cancel,
                progress: &progress,
            };

            for (idx, (&entry, maybe_stream)) in selected.iter().zip(streams).enumerate() {
                if cancel.is_cancelled() {
                    return Err(JsValue::from_str(CANCELLED_ERR));
                }
                let file_index = idx + 1;
                let entry_name = entry.name();
                let component = entry.component().map(OdinComponent::key);

                if let Some(stream) = maybe_stream {
                    let written = transfer_file(&stream, entry_name, file_index, &ctx).await?;
                    push_downloaded_file(&files_js, entry_name, component, written);
                } else {
                    let size = entry.uncompressed_size();
                    progress.finish_file(file_index, entry_name, true, size);
                    push_downloaded_file(&files_js, entry_name, component, size);
                }
            }
        }
    }

    Ok(js_obj! {
        "version" => resolved_version,
        "filename" => filename,
        "decryptedFilename" => decrypted_filename,
        "fingerprintHex" => fingerprint_hex,
        "files" => files_js,
    })
}
