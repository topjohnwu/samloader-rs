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

// OPFS firmware cache management, download worker orchestration, and Download & Flash flows.

import { runExclusive, runExclusiveWithSetup } from "./exclusive.js";
import { executeFlashWithFiles } from "./flash.js";
import { formatBytes } from "./format.js";
import { openBridgePort } from "./fus_bridge.js";
import { appendLog, reportError } from "./logger.js";
import {
  clearOpfsCache,
  getOpfsBuildFiles,
  getOpfsCacheInfo,
} from "./opfs.js";
import { loadFilesIntoSlots } from "./slots.js";
import { COMPONENT_META, getDerivedState, notifyStateChange, state } from "./state.js";

export async function mapEntriesToOdinSlots(
  entries,
  { resolveFile = (entry) => entry.file, onSkipCsc = null } = {}
) {
  const slotFiles = {};
  const hasHomeCsc = entries.some((entry) => entry.component === "home_csc");

  for (const entry of entries) {
    const meta = entry.component ? COMPONENT_META[entry.component] : null;
    if (!meta) continue;
    if (entry.component === "csc" && hasHomeCsc) {
      onSkipCsc?.(entry);
      continue;
    }
    const file = await resolveFile(entry);
    if (file) {
      slotFiles[meta.slot] = file;
    }
  }
  return slotFiles;
}

// --- OPFS Staging Cache Management ---
export async function refreshOpfsCacheInfo() {
  let info = null;
  try {
    info = await getOpfsCacheInfo();
  } catch {
    info = null;
  }
  state.opfsCache = info;
  notifyStateChange();
  return info;
}

export async function clearOpfsStagingCache() {
  if (state.isBusy || state.serverQuerying) return;
  await runExclusive(async () => {
    try {
      await clearOpfsCache();
      if (state.lastDownloaded?.kind === "opfs") {
        state.lastDownloaded = null;
      }
      appendLog("Cleared OPFS firmware download cache.");
      await refreshOpfsCacheInfo();
    } catch (err) {
      reportError(`Failed to clear OPFS cache: ${err?.message || err}`);
    }
  });
}

// --- Download Worker Execution ---
export async function runDownloadWorker({
  target,
  params,
  onProgress = null,
  onFileDone = null,
  onCancelReady = null,
} = {}) {
  const { port, dispose: disposeHost } = await openBridgePort();
  let workerTarget = target;
  let dirChannel = null;
  let disposeDirChannel = null;
  if (
    target?.kind === "directory" &&
    typeof target.dirHandle?.__samloaderOpenWorkerChannel === "function"
  ) {
    try {
      const ch = target.dirHandle.__samloaderOpenWorkerChannel();
      dirChannel = ch.port;
      disposeDirChannel = ch.dispose;
      workerTarget = {
        kind: "directory",
        dirChannel,
        dirMeta: ch.meta,
      };
    } catch (err) {
      try {
        port.close();
      } catch {
        // Ignore close errors
      }
      disposeHost();
      throw err;
    }
  }

  const cleanupHost = () => {
    try {
      disposeDirChannel?.();
    } catch {
      // Ignore close errors
    }
    disposeHost();
  };

  let worker;
  try {
    worker = new Worker(new URL("../workers/download.js", import.meta.url), {
      type: "module",
    });
  } catch (err) {
    for (const p of [port, dirChannel]) {
      try {
        p?.close();
      } catch {
        // Ignore close errors
      }
    }
    cleanupHost();
    throw err;
  }

  let cancelRequested = false;

  onCancelReady?.(() => {
    if (cancelRequested) return;
    cancelRequested = true;
    appendLog("Cancelling firmware download...");
    worker.postMessage({ type: "CANCEL" });
  });

  return await new Promise((resolve, reject) => {
    let settled = false;
    const finish = (fn) => {
      if (settled) return;
      settled = true;
      worker.terminate();
      cleanupHost();
      fn();
    };

    worker.onmessage = ({ data }) => {
      if (!data || typeof data !== "object") return;
      switch (data.type) {
        case "PROGRESS":
          if (!cancelRequested) {
            onProgress?.(data);
          }
          break;
        case "FILE_DONE": {
          const verb = data.skipped ? "Skipped (already complete)" : "Downloaded";
          appendLog(`${verb}: ${data.fileName} (${formatBytes(data.size || 0)})`);
          if (!cancelRequested) {
            onFileDone?.(data);
          }
          break;
        }
        case "WARNING":
          appendLog(`[FUS WARNING] ${data.message}`);
          break;
        case "LOG":
          if (data.message) appendLog(data.message);
          break;
        case "COMPLETE":
          finish(() => resolve({ status: "complete", result: data.result }));
          break;
        case "CANCELLED":
          finish(() => resolve({ status: "cancelled" }));
          break;
        case "ERROR":
          finish(() => reject(new Error(data.error || "Download failed")));
          break;
      }
    };

    worker.onerror = (e) => {
      finish(() =>
        reject(new Error(e.message || "Download worker encountered an unexpected error"))
      );
    };

    const transferables = dirChannel ? [port, dirChannel] : [port];
    try {
      worker.postMessage(
        {
          type: "START",
          port,
          target: workerTarget,
          params,
          verbose: Boolean(state.verbose),
        },
        transferables
      );
    } catch (err) {
      for (const p of transferables) {
        try {
          p.close();
        } catch {
          // Ignore close errors
        }
      }
      finish(() => reject(err));
    }
  });
}

export async function loadLastDownloadIntoLocalSlots() {
  if (state.isBusy || !state.lastDownloaded) return null;
  const { kind, dirHandle, buildKey, files } = state.lastDownloaded;

  let sourceName;
  let resolveFile;
  if (kind === "directory" && dirHandle) {
    sourceName = dirHandle.name;
    resolveFile = async (entry) => {
      const handle = await dirHandle.getFileHandle(entry.name);
      return await handle.getFile();
    };
  } else if (kind === "opfs" && buildKey) {
    sourceName = "browser cache";
    const opfsFiles = await getOpfsBuildFiles(buildKey);
    const byName = new Map(opfsFiles.map((f) => [f.name, f.file]));
    resolveFile = (entry) => byName.get(entry.name) ?? null;
  } else {
    return null;
  }

  const slotMapping = await mapEntriesToOdinSlots(files, {
    resolveFile,
    onSkipCsc: (entry) => {
      appendLog(
        `Skipped loading ${entry.name} into CSC slot (preferring HOME_CSC to preserve data).`
      );
    },
  });

  const loadedCount = Object.keys(slotMapping).length;
  if (loadedCount === 0) {
    return { loadedCount: 0, dirName: sourceName };
  }

  loadFilesIntoSlots(slotMapping);
  appendLog(
    `Loaded ${loadedCount} package(s) from "${sourceName}" into Local Files.`
  );
  return { loadedCount, dirName: sourceName };
}

// --- Shared Download Lifecycle Helpers ---
const OPFS_QUOTA_HEADROOM_BYTES = 64 * 1024 * 1024;

async function safeStorageCall(storage, method, fallback = null) {
  if (typeof storage?.[method] !== "function") return fallback;
  try {
    return await storage[method]();
  } catch {
    return fallback;
  }
}

function computeReusableOpfsBytes(cache, buildKey, entryNames) {
  if (!cache || !(cache.totalBytes > 0)) return 0;
  // Different buildKey: prepareOpfsBuild() clears the entire files/ directory upfront.
  if (!buildKey || !cache.buildKey || cache.buildKey !== buildKey) {
    return cache.totalBytes;
  }
  // Same buildKey: existing files stay on disk, so only overlapping entries are reused
  // in-place (full ZIP mode has no entryNames and reuses the single archive).
  if (Array.isArray(entryNames)) {
    if (!Array.isArray(cache.files) || cache.files.length === 0) return 0;
    const wanted = new Set(entryNames);
    return cache.files.reduce(
      (sum, f) => (wanted.has(f.name) && f.size > 0 ? sum + f.size : sum),
      0
    );
  }
  return cache.totalBytes;
}

export async function ensureOpfsStorageQuota(
  requiredBytes,
  { buildKey = null, entryNames = null, env = globalThis } = {}
) {
  const storage = env?.navigator?.storage;
  if (!(requiredBytes > 0) || typeof storage?.estimate !== "function") {
    return;
  }

  const reusableBytes = computeReusableOpfsBytes(state.opfsCache, buildKey, entryNames);
  const availableOf = (est) => {
    if (!Number.isFinite(est?.quota)) return Infinity;
    const usage = Number.isFinite(est.usage) ? est.usage : 0;
    // Subtract reusable staged bytes from usage without exceeding `est.quota`.
    return Math.max(0, est.quota - Math.max(0, usage - reusableBytes));
  };

  let available = availableOf(await safeStorageCall(storage, "estimate"));
  // Proactively request persistent storage when within 64 MiB of the current quota.
  if (requiredBytes + OPFS_QUOTA_HEADROOM_BYTES <= available) {
    return;
  }

  const persisted = Boolean(await safeStorageCall(storage, "persisted", false));
  if (!persisted && typeof storage.persist === "function") {
    appendLog("Requesting persistent browser storage permission for large firmware download...");
    await safeStorageCall(storage, "persist");
    const updated = await safeStorageCall(storage, "estimate");
    if (updated) available = availableOf(updated);
  }

  if (requiredBytes > available) {
    const hint = persisted
      ? "Clear cached files or select fewer components."
      : "Allow persistent storage when prompted, clear cached files, or select fewer components.";
    throw new Error(
      `Insufficient browser storage quota: need ${formatBytes(requiredBytes)}, but only ${formatBytes(available)} is available. ${hint}`
    );
  }
}

function createOpfsTarget(buildKey, { model, region, version, info }) {
  return {
    kind: "opfs",
    buildKey,
    meta: {
      buildKey,
      model,
      region,
      version,
      decryptedFilename: info.decryptedFilename,
      fingerprintHex: info.fingerprintHex,
    },
  };
}

async function readWantedOpfsFiles(buildKey, wantedNames) {
  const allOpfsFiles = await getOpfsBuildFiles(buildKey);
  const wanted = new Set(wantedNames);
  return wanted.size > 0 ? allOpfsFiles.filter((f) => wanted.has(f.name)) : allOpfsFiles;
}

async function executeServerOperation(logTitle, targetKind, ui, bodyFn) {
  ui?.onOperationStart?.();
  appendLog(logTitle);

  try {
    await bodyFn();
  } catch (err) {
    if (targetKind === "opfs") {
      await refreshOpfsCacheInfo();
    }
    ui?.onOperationError?.(err);
    reportError(`[DOWNLOAD ERROR] ${err}`);
  } finally {
    ui?.onOperationFinally?.();
  }
}

async function performDownload({
  target,
  params,
  files = [],
  requiredBytes = 0,
  statusText,
  cancelLog,
  ui,
}) {
  if (target.kind === "opfs") {
    await ensureOpfsStorageQuota(requiredBytes, {
      buildKey: target.buildKey,
      entryNames: params.entryNames,
    });
  }
  ui?.onDownloadPrepare?.(statusText, files);

  const outcome = await runDownloadWorker({
    target,
    params,
    onProgress: (data) => ui?.onProgress?.(data, params),
    onFileDone: (data) => ui?.onFileDone?.(data),
    onCancelReady: (cancel) => ui?.onCancelReady?.(cancel),
  });
  if (target.kind === "opfs") {
    await refreshOpfsCacheInfo();
  }
  if (outcome.status === "cancelled") {
    const cancelMsg = "Download cancelled — progress saved for resume.";
    ui?.onCancelled?.(cancelMsg);
    appendLog(cancelLog || cancelMsg);
    return null;
  }

  return outcome.result;
}

// --- Download Only Action ---
export async function executeDownloadOnly({
  selectedEntries = [],
  pickDirectory = null,
  onExportFiles = null,
  ui,
} = {}) {
  if (state.isBusy || state.serverQuerying) return;
  if (!state.fusBridge.connected) return;
  if (!state.serverInspect) return;

  const { model, region, version, info } = state.serverInspect;
  const mode = state.serverOutputMode === "zip" ? "zip" : "entries";

  if (mode === "entries" && selectedEntries.length === 0) return;

  const requiredBytes =
    mode === "zip"
      ? info.decryptedSize || info.encryptedSize || 0
      : selectedEntries.reduce((sum, e) => sum + (e.uncompressedSize || 0), 0);

  await runExclusiveWithSetup(
    async () => {
      let target;
      if (typeof pickDirectory === "function") {
        const dirHandle = await pickDirectory();
        if (!dirHandle) return false;
        target = { kind: "directory", dirHandle };
      } else {
        target = createOpfsTarget(`${info.fingerprintHex}:${mode}`, { model, region, version, info });
      }
      state.lastDownloaded = null;
      return target;
    },
    async (target) => {
      await executeServerOperation(
        `=== Starting Firmware Download (${model} / ${region} / ${version}) ===`,
        target.kind,
        ui,
        async () => {
          const result = await performDownload({
            target,
            params: {
              model,
              region,
              version,
              mode,
              entryNames: mode === "entries" ? selectedEntries.map((e) => e.name) : undefined,
              concurrency: getDerivedState(state).serverConcurrency,
              buffered: !state.fusBridge.builtin,
              force: false,
            },
            files: mode === "entries" ? selectedEntries : [],
            requiredBytes,
            statusText:
              target.kind === "opfs"
                ? "Preparing browser cache & connecting to Samsung FUS..."
                : "Connecting to Samsung FUS...",
            ui,
          });
          if (!result) return;

          const files = result.files || [];
          const hasOdin = files.some((f) => f.component !== null);
          const canLoadIntoLocal = hasOdin && state.capabilities.canFlash;

          if (target.kind === "directory") {
            const { dirHandle } = target;
            if (canLoadIntoLocal) {
              state.lastDownloaded = { kind: "directory", dirHandle, files };
            }
            const summary =
              files.length === 1
                ? `Downloaded ${files[0].name} to "${dirHandle.name}".`
                : `Downloaded ${files.length} file(s) to "${dirHandle.name}".`;
            ui?.onDownloadSuccess?.(summary, { canLoadIntoLocal });
          } else {
            const { buildKey } = target;
            const opfsFiles = await readWantedOpfsFiles(
              buildKey,
              files.map((f) => f.name)
            );
            if (canLoadIntoLocal) {
              state.lastDownloaded = { kind: "opfs", buildKey, files };
            }
            onExportFiles?.(opfsFiles);
            const noun = opfsFiles.length === 1 ? "file" : "files";
            ui?.onDownloadSuccess?.(
              `Downloaded ${opfsFiles.length} ${noun}. Saving to your Downloads folder — if blocked, click Save Files above. Click Clear Cache when done to free browser storage.`,
              { canLoadIntoLocal }
            );
          }

          appendLog("=== Firmware Download Complete ===");
        }
      );
    }
  );
}

// --- Download & Flash Action ---
async function tryGetCompleteCachedFiles(buildKey, requiredEntries) {
  try {
    const cacheInfo = await getOpfsCacheInfo();
    if (!cacheInfo || !cacheInfo.complete || cacheInfo.buildKey !== buildKey) {
      return null;
    }
    const files = await getOpfsBuildFiles(buildKey);
    const byName = new Map(files.map((f) => [f.name, f]));
    for (const entry of requiredEntries) {
      const cached = byName.get(entry.name);
      if (!cached || !cached.file || cached.file.size !== entry.uncompressedSize) {
        return null;
      }
    }
    return requiredEntries.map((entry) => byName.get(entry.name));
  } catch {
    return null;
  }
}

export async function executeDownloadAndFlash({
  odinEntries = [],
  hasBothCsc = false,
  hasCscWipe = false,
  hasUserdata = false,
  eraseChecked = false,
  confirmWipe = null,
  ui = null,
} = {}) {
  if (!state.capabilities.canFlash || !state.capabilities.canDownload) return;
  if (state.isBusy || state.serverQuerying) return;
  if (!state.fusBridge.connected) return;
  if (!state.serverInspect || state.device?.mode !== "download") return;
  if (state.serverOutputMode !== "entries") return;

  if (odinEntries.length === 0 || hasBothCsc) return;

  // Ask upfront before spending minutes downloading if this selection wipes user data
  const wipeReasons = [];
  if (hasCscWipe) {
    wipeReasons.push("CSC (wipe data) is selected instead of HOME_CSC.");
  }
  if (hasUserdata) {
    wipeReasons.push("USERDATA package is selected.");
  }
  if (eraseChecked) {
    wipeReasons.push("NAND Erase (USERDATA) is enabled.");
  }
  if (wipeReasons.length > 0 && confirmWipe && !confirmWipe(wipeReasons)) {
    appendLog("Download & Flash cancelled before starting (wipe confirmation declined).");
    return;
  }
  if (state.device?.mode !== "download") {
    reportError("Download Mode device disconnected before flashing started.");
    return;
  }
  const skipWipeConfirmAlreadyAsked = wipeReasons.length > 0;

  const { model, region, version, info } = state.serverInspect;
  const buildKey = `${info.fingerprintHex}:entries`;
  const requiredBytes = odinEntries.reduce((sum, e) => sum + (e.uncompressedSize || 0), 0);
  state.lastDownloaded = null;

  await runExclusive(async () => {
    await executeServerOperation(
      `=== Starting Download & Flash (${model} / ${region} / ${version}) ===`,
      "opfs",
      ui,
      async () => {
        let cachedEntries = await tryGetCompleteCachedFiles(buildKey, odinEntries);

        if (cachedEntries) {
          appendLog(
            "Found complete OPFS firmware cache — skipping download and proceeding to flash."
          );
        } else {
          const result = await performDownload({
            target: createOpfsTarget(buildKey, { model, region, version, info }),
            params: {
              model,
              region,
              version,
              mode: "entries",
              entryNames: odinEntries.map((e) => e.name),
              concurrency: getDerivedState(state).serverConcurrency,
              buffered: !state.fusBridge.builtin,
              force: false,
            },
            files: odinEntries,
            requiredBytes,
            statusText: "Preparing OPFS cache & connecting to Samsung FUS...",
            cancelLog: "Download cancelled — OPFS partial checkpoint kept for resume.",
            ui,
          });
          if (!result) return;

          cachedEntries = await readWantedOpfsFiles(
            buildKey,
            odinEntries.map((e) => e.name)
          );
        }

        const slotFiles = await mapEntriesToOdinSlots(cachedEntries);
        if (Object.keys(slotFiles).length === 0) {
          throw new Error("Downloaded files could not be mapped to any Odin package slot.");
        }

        ui?.onBeforeFlash?.();
        const flashRes = await executeFlashWithFiles(slotFiles, {
          skipWipeConfirmAlreadyAsked,
          manageLifecycle: false,
        });

        if (flashRes.success) {
          try {
            await clearOpfsCache();
            await refreshOpfsCacheInfo();
            appendLog("Cleared OPFS staging cache after successful flash.");
          } catch (err) {
            appendLog(`[OPFS WARNING] Flash succeeded, but failed to clear staging cache: ${err?.message || err}`);
          }
        } else {
          await refreshOpfsCacheInfo();
          if (flashRes.aborted) {
            ui?.onFlashAborted?.();
          }
          appendLog(
            "Kept OPFS firmware files so retrying Download & Flash skips re-downloading."
          );
        }
      }
    );
  });
}
