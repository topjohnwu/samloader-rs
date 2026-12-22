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

// OPFS cache banner, folder picker / confirmation prompts, and download progress UI.

import {
  clearOpfsStagingCache,
  executeDownloadAndFlash,
  executeDownloadOnly,
  loadLastDownloadIntoLocalSlots,
  refreshOpfsCacheInfo,
} from "../app/download.js";
import {
  createProgressThrottler,
  createTransferSpeedTracker,
  formatTransferMeta,
} from "../app/format.js";
import { appendLog, reportError } from "../app/logger.js";
import { getOpfsBuildFiles } from "../app/opfs.js";
import { getDerivedState, state, subscribe } from "../app/state.js";
import {
  beginOperation,
  clearDownloadFileRows,
  endOperation,
  hasMultipleDownloadRows,
  hideOperationResult,
  initDownloadFileRows,
  markDownloadFileDone,
  setCancelOperationButton,
  showOperationResult,
  updateDownloadFileRow,
  updateOperationProgress,
} from "./operation.js";
import { announce, formatBytes } from "./util.js";

let activeDownloadUrls = [];
let activeDownloadTimers = [];
let savingOpfsCache = false;

function revokeDownloadUrls() {
  for (const id of activeDownloadTimers) {
    clearTimeout(id);
  }
  activeDownloadTimers = [];
  for (const url of activeDownloadUrls) {
    try {
      URL.revokeObjectURL(url);
    } catch {
      // Ignore revoke errors
    }
  }
  activeDownloadUrls = [];
}

function triggerBrowserFileDownloads(entries) {
  revokeDownloadUrls();
  entries
    .filter((entry) => entry?.file)
    .forEach(({ file }, i) => {
      const url = URL.createObjectURL(file);
      activeDownloadUrls.push(url);
      const clickDownload = () => {
        const a = document.createElement("a");
        a.href = url;
        a.download = file.name;
        a.rel = "noopener";
        a.style.display = "none";
        document.body.appendChild(a);
        a.click();
        a.remove();
      };
      if (i === 0) {
        clickDownload();
      } else {
        activeDownloadTimers.push(setTimeout(clickDownload, i * 250));
      }
    });
}

function hasDirectoryPickerSupport() {
  return typeof window !== "undefined" && typeof window.showDirectoryPicker === "function";
}

// --- OPFS Cache Banner ---
function renderOpfsCacheBanner(info) {
  const banner = document.getElementById("opfs-cache-banner");
  const titleEl = document.getElementById("opfs-cache-title");
  const metaEl = document.getElementById("opfs-cache-meta");
  const saveBtn = document.getElementById("btn-save-opfs-cache");

  if (!banner || !info) {
    if (saveBtn) saveBtn.hidden = true;
    if (banner) banner.hidden = true;
    return;
  }

  const label = [info.model, info.region ? `(${info.region})` : null]
    .filter(Boolean)
    .join(" ");
  const buildDesc = info.version || info.decryptedFilename || info.buildKey;
  if (titleEl) {
    titleEl.textContent = label
      ? `Cached build: ${label} · ${buildDesc}`
      : `Cached build: ${buildDesc}`;
  }
  const hasCompleteFiles = Boolean(
    info.complete && Array.isArray(info.files) && info.files.length > 0
  );
  const hasOdinFiles = hasCompleteFiles && info.files.some((f) => f.component !== null);
  // Only offer Blob-based "Save Files" on browsers without `showDirectoryPicker`
  // (e.g. Firefox); Android WebView's blob-download shim buffers files in RAM.
  const showSave = hasCompleteFiles && !hasDirectoryPickerSupport();
  if (metaEl) {
    let statusLabel = "Partial download — resumable";
    if (hasCompleteFiles) {
      const actions = [
        state.capabilities.canFlash && hasOdinFiles && "flash",
        showSave && "save",
      ].filter(Boolean);
      statusLabel = actions.length > 0 ? `Ready to ${actions.join(" or ")}` : "Complete";
    }
    metaEl.textContent = `${formatBytes(info.totalBytes || 0)} · ${statusLabel}`;
  }
  if (saveBtn) {
    saveBtn.hidden = !showSave;
  }
  banner.hidden = false;
}

// --- Download Progress & Result UI Adapter ---
const DOWNLOAD_PROGRESS_UPDATE_MS = 1000;

function createDownloadUiCallbacks() {
  let lastAnnouncedFile = null;
  let lastFileIndex = 0;
  let lastRenderedFileIndex = 0;
  let lastFileWritten = 0;
  let lastWireBytes = 0;
  let sessionOutBytes = 0;
  const speedTracker = createTransferSpeedTracker();

  const renderProgress = ({ data, params, outBytes }, nowMs) => {
    const {
      fileIndex,
      fileCount,
      fileName,
      fileWritten = 0,
      fileTotal = 0,
      overallWritten = 0,
      overallTotal = 0,
      wireBytes = 0,
      percent = 0,
    } = data;

    lastRenderedFileIndex = fileIndex;

    const { wireSpeed, outSpeed } = speedTracker.update(wireBytes, outBytes, nowMs);
    const displaySpeed = wireSpeed >= 1024 ? wireSpeed : 0;
    const calcEta = (remaining) =>
      outSpeed > 1024 && remaining > 0 ? remaining / outSpeed : null;

    const multiFile = hasMultipleDownloadRows();
    const statusText = multiFile
      ? `Downloading firmware (${fileIndex} of ${fileCount})`
      : `Downloading ${fileName || params.version}...`;

    updateOperationProgress({
      statusText,
      percent,
      detailText: formatTransferMeta({
        written: overallWritten,
        total: overallTotal,
        speed: displaySpeed,
        etaSecs: calcEta(Math.max(0, overallTotal - overallWritten)),
      }),
    });

    updateDownloadFileRow(fileName, {
      written: fileWritten,
      total: fileTotal,
      speed: displaySpeed,
      etaSecs: calcEta(Math.max(0, fileTotal - fileWritten)),
    });
  };

  const progressThrottler = createProgressThrottler({
    intervalMs: DOWNLOAD_PROGRESS_UPDATE_MS,
    steadyTick: true,
    onUpdate: renderProgress,
  });

  return {
    onOperationStart: () => {
      beginOperation({ statusText: "Preparing firmware..." });
    },
    onDownloadPrepare: (statusText, files = []) => {
      revokeDownloadUrls();
      lastAnnouncedFile = null;
      lastFileIndex = 0;
      lastRenderedFileIndex = 0;
      lastFileWritten = 0;
      lastWireBytes = 0;
      sessionOutBytes = 0;
      speedTracker.reset();
      progressThrottler.reset();
      initDownloadFileRows(files);
      updateOperationProgress({ statusText, percent: 0, detailText: "" });
    },
    onCancelReady: (cancelFn) => {
      setCancelOperationButton({
        visible: true,
        disabled: false,
        label: "Cancel",
        onCancel: () => {
          progressThrottler.cancel();
          setCancelOperationButton({ visible: true, disabled: true, label: "Cancelling..." });
          updateOperationProgress({ statusText: "Cancelling download and saving checkpoint..." });
          cancelFn();
        },
      });
    },
    onProgress: (data, params) => {
      const { fileIndex, fileCount, fileName, fileWritten = 0, wireBytes = 0 } = data;

      if (fileIndex !== lastFileIndex) {
        lastFileIndex = fileIndex;
        lastFileWritten = fileWritten;
      } else {
        sessionOutBytes += Math.max(0, fileWritten - lastFileWritten);
        lastFileWritten = fileWritten;
      }
      lastWireBytes = wireBytes;

      speedTracker.update(wireBytes, sessionOutBytes);

      if (fileName && fileName !== lastAnnouncedFile) {
        lastAnnouncedFile = fileName;
        const multiFile = hasMultipleDownloadRows();
        announce(
          multiFile
            ? `Downloading ${fileName} (${fileIndex} of ${fileCount})`
            : `Downloading ${fileName || params.version}...`
        );
      }

      progressThrottler.push(
        { data, params, outBytes: sessionOutBytes },
        { immediate: fileIndex !== lastRenderedFileIndex }
      );
    },
    onFileDone: (data) => {
      progressThrottler.cancel();
      const { fileName, skipped, size, overallWritten = 0, overallTotal = 0 } = data || {};
      if (overallTotal > 0) {
        const isComplete = overallWritten >= overallTotal;
        let speed = 0;
        let etaSecs = null;
        if (!isComplete && lastWireBytes > 0) {
          const { wireSpeed, outSpeed } = speedTracker.update(lastWireBytes, sessionOutBytes);
          if (wireSpeed >= 1024) speed = wireSpeed;
          if (outSpeed > 1024) etaSecs = (overallTotal - overallWritten) / outSpeed;
        }
        updateOperationProgress({
          percent: (overallWritten / overallTotal) * 100,
          detailText: formatTransferMeta({
            written: overallWritten,
            total: overallTotal,
            speed,
            etaSecs,
          }),
        });
      }
      markDownloadFileDone(fileName, { skipped, size });
    },
    onCancelled: (cancelMsg) => {
      progressThrottler.cancel();
      showOperationResult("warning", cancelMsg);
      announce("Download cancelled");
    },
    onDownloadSuccess: (summary, { canLoadIntoLocal }) => {
      progressThrottler.cancel();
      updateOperationProgress({ percent: 100 });
      showOperationResult("success", summary, { showLoadIntoLocal: canLoadIntoLocal });
      announce("Download complete");
    },
    onBeforeFlash: () => {
      progressThrottler.cancel();
      clearDownloadFileRows();
      setCancelOperationButton({ visible: false });
    },
    onFlashAborted: () => {
      showOperationResult(
        "warning",
        "Flashing cancelled — downloaded firmware cached for retry."
      );
    },
    onOperationError: (err) => {
      progressThrottler.cancel();
      const firstLine = String(err?.message || err).split("\n")[0];
      showOperationResult("error", `Download failed: ${firstLine}`, { showLog: true });
      announce("Download failed");
    },
    onOperationFinally: () => {
      progressThrottler.reset();
      endOperation();
    },
  };
}

export function setupDownloadUi() {
  const saveBtn = document.getElementById("btn-save-opfs-cache");
  const clearBtn = document.getElementById("btn-clear-opfs-cache");
  let lastCache = undefined;
  let lastCanFlash = undefined;
  const render = (s, d) => {
    const cacheChanged = s.opfsCache !== lastCache;
    const canFlashChanged = s.capabilities.canFlash !== lastCanFlash;
    if (cacheChanged) {
      if (!s.opfsCache || s.opfsCache.buildKey !== lastCache?.buildKey) {
        revokeDownloadUrls();
      }
      lastCache = s.opfsCache;
    }
    if (cacheChanged || canFlashChanged) {
      lastCanFlash = s.capabilities.canFlash;
      renderOpfsCacheBanner(s.opfsCache);
    }
    if (saveBtn) saveBtn.disabled = d.serverBusy || savingOpfsCache;
    if (clearBtn) clearBtn.disabled = d.serverBusy;
  };
  window.addEventListener("pagehide", revokeDownloadUrls);
  subscribe(render);
  render(state, getDerivedState(state));
  void refreshOpfsCacheInfo();
}

export async function handleSaveOpfsCache() {
  if (savingOpfsCache || state.isBusy || state.serverQuerying) return;
  const info = state.opfsCache;
  if (!info?.complete || !info.buildKey) return;
  const saveBtn = document.getElementById("btn-save-opfs-cache");
  savingOpfsCache = true;
  if (saveBtn) saveBtn.disabled = true;
  try {
    const files = await getOpfsBuildFiles(info.buildKey);
    if (files.length === 0) return;
    triggerBrowserFileDownloads(files);
    appendLog(`Triggered browser save for ${files.length} cached file(s).`);
  } catch (err) {
    reportError(`Failed to save cached OPFS files: ${err?.message || err}`);
  } finally {
    savingOpfsCache = false;
    if (saveBtn) saveBtn.disabled = getDerivedState(state).serverBusy;
  }
}

export function handleClearOpfsCache() {
  return clearOpfsStagingCache();
}

export async function handleLoadIntoLocalFlash(onSwitchToLocal) {
  try {
    const res = await loadLastDownloadIntoLocalSlots();
    if (!res) return;
    if (res.loadedCount === 0) {
      showOperationResult(
        "warning",
        "No flashable Odin packages (.tar / .tar.md5) were found in the downloaded files."
      );
      return;
    }
    hideOperationResult();
    onSwitchToLocal?.();
  } catch (err) {
    reportError(`Failed to load downloaded files into Local Flash: ${err?.message || err}`);
  }
}

export async function handleDownloadOnly({ selectedEntries = [] } = {}) {
  const hasDirectoryPicker = hasDirectoryPickerSupport();
  await executeDownloadOnly({
    selectedEntries,
    pickDirectory: hasDirectoryPicker
      ? async () => {
          // Pick a directory so single-file and full-ZIP downloads can store
          // `.part.meta` sidecars for resumable transfers.
          try {
            return await window.showDirectoryPicker({ mode: "readwrite" });
          } catch (err) {
            if (err?.name !== "AbortError") {
              reportError(`Could not open save location: ${err?.message || err}`);
            }
            return false;
          }
        }
      : null,
    onExportFiles: hasDirectoryPicker ? null : triggerBrowserFileDownloads,
    ui: createDownloadUiCallbacks(),
  });
}

export async function handleDownloadAndFlash(selectionInfo = {}) {
  await executeDownloadAndFlash({
    ...selectionInfo,
    eraseChecked: Boolean(state.flashOptions.erase),
    confirmWipe: (wipeReasons) =>
      confirm(`${wipeReasons.join("\n")}\n\nThis will wipe the device's data. Continue?`),
    ui: createDownloadUiCallbacks(),
  });
}
